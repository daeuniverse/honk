use crate::proxy::vless::decoder::{AddrDecoder, Decoder};
use crate::proxy::{PacketSend, PacketSlots, RecvUdpFuture, SendUdpFuture};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::proxy::chain::native_udp_writer_handoff;
use crate::proxy::packet::frame_storage;
use crate::proxy::uot::{AddrFraming, MAX_PACKET_SIZE, release_drained_jumbo};
use crate::proxy::vless::cool;
use crate::proxy::{AsyncReadWrite, FramePoison, MultiTargetTransport, PacketTransport};

type Reader = tokio::io::ReadHalf<Box<dyn AsyncReadWrite>>;

struct VlessPacketWriter {
    stream: tokio::io::WriteHalf<Box<dyn AsyncReadWrite>>,
    /// UoT request, sent in front of the first datagram.
    setup: Option<bytes::Bytes>,
    scratch: Vec<u8>,
}

/// Native command-UDP: one fixed target, bare `[u16 length][payload]` frames.
pub(super) struct VlessConnectedTransport {
    reader: tokio::sync::Mutex<(Reader, Decoder)>,
    writer: tokio::sync::Mutex<VlessPacketWriter>,
    poison: FramePoison,
    target: SocketAddr,
    tls_handoff: Option<bool>,
}

impl VlessConnectedTransport {
    pub(super) fn new(
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        tls_handoff: Option<bool>,
    ) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: tokio::sync::Mutex::new((reader, Decoder::default())),
            writer: tokio::sync::Mutex::new(VlessPacketWriter {
                stream: writer,
                setup: None,
                scratch: Vec::new(),
            }),
            poison: FramePoison::default(),
            target,
            tls_handoff,
        }
    }

    async fn send(
        &self,
        data: &[u8],
        current: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> std::io::Result<()> {
        if data.is_empty() || data.len() > MAX_NATIVE_PACKET_SIZE {
            return Err(crate::proxy::PacketRejection::InvalidSize.into());
        }
        let mut writer = self.writer.lock().await;
        let VlessPacketWriter {
            stream, scratch, ..
        } = &mut *writer;
        let mut jumbo = Vec::new();
        let packet = frame_storage(scratch, &mut jumbo, 2 + data.len());
        packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
        packet.extend_from_slice(data);
        self.poison
            .write_frame(stream, packet, None, self.tls_handoff, current)
            .await
    }
}

impl std::fmt::Debug for VlessConnectedTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessConnectedTransport")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl PacketTransport for VlessConnectedTransport {
    fn max_payload_size(&self) -> u16 {
        MAX_NATIVE_PACKET_SIZE as u16
    }

    fn relay_addr(&self) -> SocketAddr {
        self.target
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        if let Some(reason) = send.refusal(self.tls_handoff.is_some()) {
            return SendUdpFuture::Rejected(reason);
        }
        SendUdpFuture::stateful(self.send(send.data, send.current))
    }

    fn receive<'a>(&'a self, mut slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        RecvUdpFuture::new(async move {
            let mut reader = self.reader.lock().await;
            let (stream, decoder) = &mut *reader;
            let buf = slots.first()?;
            let len = std::future::poll_fn(|cx| {
                std::pin::pin!(decoder.read_packet(stream, buf)).poll(cx)
            })
            .await?;
            Ok(slots.tail((len, self.target), |buf| {
                Ok(decoder.next_packet(buf)?.map(|n| (n, self.target)))
            }))
        })
    }

    fn receive_backlog(&self) -> bool {
        self.reader
            .try_lock()
            .is_ok_and(|r| !r.1.buffered.is_empty())
    }
}

/// Non-connect UoT v2 over a VLESS TCP command stream: the request names the
/// first destination, then every datagram in both directions carries its own
/// address, so one stream serves all destinations of a client source and
/// replies keep their real source. The request and first datagram share one
/// write; the open-time target is the default for ordinary sends and the only
/// domain a reply source may project back to.
pub(crate) struct VlessUotTransport {
    reader: tokio::sync::Mutex<(Reader, AddrDecoder)>,
    backlog: AtomicBool,
    writer: tokio::sync::Mutex<VlessPacketWriter>,
    poison: FramePoison,
    target: SocketAddr,
    target_domain: Option<Box<str>>,
    reply_ports: crate::proxy::addr::ReplyPorts,
    tls_handoff: Option<bool>,
}

impl VlessUotTransport {
    pub(super) fn new(
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        request: bytes::Bytes,
        tls_handoff: Option<bool>,
    ) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: tokio::sync::Mutex::new((reader, AddrDecoder::new(AddrFraming::UOT_V1))),
            backlog: AtomicBool::new(false),
            writer: tokio::sync::Mutex::new(VlessPacketWriter {
                stream: writer,
                setup: Some(request),
                scratch: Vec::new(),
            }),
            poison: FramePoison::default(),
            target,
            target_domain: target_domain.map(Box::from),
            reply_ports: Default::default(),
            tls_handoff,
        }
    }

    /// All sends serialize here so a withdrawn first send leaves setup for the next view.
    async fn send_inner(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&AtomicBool>,
        current: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> std::io::Result<()> {
        let mut writer = self.writer.lock().await;
        let VlessPacketWriter {
            stream,
            setup,
            scratch,
        } = &mut *writer;
        let prefix = setup.as_deref().unwrap_or_default();
        let size = AddrFraming::packet_len(target, domain, data, MAX_PACKET_SIZE)?;
        let mut jumbo = Vec::new();
        let frame = frame_storage(scratch, &mut jumbo, prefix.len() + size);
        frame.extend_from_slice(prefix);
        AddrFraming::UOT_V1.put_packet(frame, target, domain, data);
        self.poison
            .write_frame(stream, frame, admitted, self.tls_handoff, current)
            .await?;
        if confirmed {
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TargetRequestSent,
            );
        }
        *setup = None;
        Ok(())
    }
}

impl std::fmt::Debug for VlessUotTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessUotTransport")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl PacketTransport for VlessUotTransport {
    fn multi_target(&self) -> Option<&dyn crate::proxy::MultiTargetTransport> {
        Some(self)
    }

    fn relay_addr(&self) -> SocketAddr {
        self.target
    }

    fn allows_full_cone_replies(&self) -> bool {
        true
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        if let Some(reason) = send.refusal(send.destination.is_some() && self.tls_handoff.is_some())
        {
            return SendUdpFuture::Rejected(reason);
        }
        let (target, domain) = send.target(self.target, self.target_domain.as_deref());
        let domain = crate::proxy::addr::dialed_name(self.target_domain.as_deref(), domain);
        SendUdpFuture::stateful(self.send_inner(
            target,
            domain,
            send.data,
            send.confirmed,
            send.admitted,
            send.current,
        ))
    }

    fn receive<'a>(&'a self, mut slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        RecvUdpFuture::new(async move {
            let (first, rest) = slots.split()?;
            let mut reader = self.reader.lock().await;
            let (stream, decoder) = &mut *reader;
            let domain = self.reply_ports.bind(self.target_domain.as_deref());
            let result = std::future::poll_fn(|cx| {
                // A refill consumes bytes into the persistent decoder before it can return Pending.
                std::pin::pin!(decoder.read_packet(stream, first, self.target, domain)).poll(cx)
            })
            .await
            .and_then(|(len, peer)| {
                let mut filled = 0;
                AddrFraming::UOT_V1.drain_tail(
                    &mut decoder.buffered,
                    rest,
                    &mut filled,
                    self.target,
                    domain,
                    |_| Ok(()),
                )?;
                Ok((1 + filled, (len, peer)))
            });
            release_drained_jumbo(&mut decoder.buffered);
            self.backlog
                .store(!decoder.buffered.is_empty(), Ordering::Release);
            let (count, packet) = result?;
            slots.filled(packet);
            Ok((count, Some(packet)))
        })
    }

    fn receive_backlog(&self) -> bool {
        self.backlog.load(Ordering::Acquire)
    }
}

impl MultiTargetTransport for VlessUotTransport {
    fn enable_dialed_domain_reply_ports(&self) {
        self.reply_ports.enable();
    }

    fn frame_stream_torn(&self) -> bool {
        self.poison.is_set()
    }
}

impl VLessHandler {
    pub(in crate::proxy) async fn dial_udp_hop(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: crate::proxy::TunnelDialOptions,
        exit: Option<crate::proxy::chain::UdpExit>,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        if !runtime.node.supports_tunneled_udp() {
            return Err(crate::proxy::TunnelUnsupported("vless udp").into());
        }
        let stream = Self::start_tunneled(
            &runtime.node,
            carrier,
            CMD_UDP,
            target,
            target_domain,
            options,
        )
        .await?;
        let stream = match exit {
            Some(exit) => crate::proxy::chain::hop_carrier(exit.index, stream, true, false),
            None => stream,
        };
        Ok(Arc::new(VlessConnectedTransport::new(
            stream,
            target,
            exit.map(|e| e.tls_handoff),
        )))
    }

    /// Non-connect UoT v2 over the retained carrier. Nothing is published
    /// until the returned preparation commits.
    pub(super) async fn prepare_uot_transport(
        &self,
        runtime: &Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: std::time::Duration,
    ) -> anyhow::Result<(
        Arc<VlessUotTransport>,
        crate::proxy::transport::TransportPreparation,
    )> {
        let vless = runtime.node.vless().unwrap();
        let uuid = Self::parse_uuid(vless.uuid.as_deref().unwrap_or(""))?;
        let header = Self::build_request_header(
            &uuid,
            CMD_TCP,
            Some(SocketAddr::from(([0, 0, 0, 0], 0))),
            Some(crate::proxy::uot::MAGIC_ADDRESS),
            vless.wire_flow(),
        )?;
        let request = crate::proxy::uot::request(false, target, domain)?;
        let (stream, preparation) = self
            .prepare_retained_carrier(runtime, uuid, header, timeout)
            .await?;
        Ok((
            Arc::new(VlessUotTransport::new(
                stream,
                target,
                domain,
                request,
                native_udp_writer_handoff(&runtime.node),
            )),
            preparation,
        ))
    }

    pub(super) async fn prepare_protocol_udp(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        path: VlessUdpPath,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: std::time::Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let vless = runtime.node.vless().unwrap();
        let uuid = Self::parse_uuid(vless.uuid.as_deref().unwrap_or(""))?;
        let (command, header_target, header_domain) = match path {
            VlessUdpPath::Native => (CMD_UDP, Some(target), domain),
            VlessUdpPath::Xudp => (cool::VLESS_MUX_COMMAND, None, None),
            _ => unreachable!("protocol UDP preparation excludes UoT and pooled mux paths"),
        };
        let header = Self::build_request_header(
            &uuid,
            command,
            header_target,
            header_domain,
            vless.wire_flow(),
        )?;
        let (stream, preparation) = self
            .prepare_retained_carrier(&runtime, uuid, header, timeout)
            .await?;
        if path == VlessUdpPath::Native {
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TargetRequestSent,
            );
        }
        let transport: Arc<dyn PacketTransport> = if path == VlessUdpPath::Xudp {
            cool::connect_single_xudp(stream, target, domain, [0; 8]).await?
        } else {
            Arc::new(VlessConnectedTransport::new(
                stream,
                target,
                native_udp_writer_handoff(&runtime.node),
            ))
        };
        Ok(publish_on_commit(transport, preparation))
    }

    async fn prepare_mux_udp<S, T, Dial, DialFuture, Open, OpenFuture>(
        pool: Arc<crate::session::SessionPool<S>>,
        dial: Dial,
        open: Open,
        retired_error: &'static str,
    ) -> anyhow::Result<PreparedUdpTransport<T>>
    where
        S: MuxSession,
        T: PacketTransport + ?Sized + 'static,
        Dial: FnOnce() -> DialFuture + Send,
        DialFuture: Future<Output = anyhow::Result<(Arc<S>, crate::proxy::transport::TransportPreparation)>>
            + Send,
        Open: Fn(Arc<S>, crate::session::SessionPermit<S>) -> OpenFuture + Send,
        OpenFuture: Future<Output = Result<Arc<T>, OpenError>> + Send,
    {
        let mut dial = Some(dial);
        let mut last_error = None;
        for _ in 0..2 {
            match pool.checkout_speculative().await? {
                SpeculativeCheckout::Shared { session, permit } => {
                    let observation = crate::session::ObservedSessionOpen::start();
                    let result = open(Arc::clone(&session), permit).await;
                    observation.finish_open(&result);
                    match result {
                        Ok(transport) => return Ok(PreparedUdpTransport::ready(transport)),
                        Err(OpenError::Refused(error)) => return Err(error),
                        Err(OpenError::Draining(error)) => {
                            crate::session::ManagedSession::begin_drain(session.as_ref());
                            last_error = Some(error);
                        }
                        Err(OpenError::Session(error)) => {
                            pool.invalidate(&session);
                            last_error = Some(error);
                        }
                    }
                }
                SpeculativeCheckout::Detached(mut reservation) => {
                    let dial = dial.take().expect("speculative dial runs at most once");
                    let (session, preparation) = tokio::select! {
                        result = dial() => result?,
                        _ = reservation.cancelled() => anyhow::bail!(retired_error),
                    };
                    let permit = reservation.attach(&session)?;
                    let observation = crate::session::ObservedSessionOpen::start();
                    let result = open(session, permit).await;
                    observation.finish_open(&result);
                    let transport = result.map_err(Self::open_error)?;
                    return Ok(PreparedUdpTransport::new(async move {
                        preparation.commit()?;
                        // Mux rejection may leave valid warm carriers in the capped XHTTP pool.
                        reservation.commit()?;
                        Ok(transport)
                    }));
                }
            }
        }
        Err(last_error.expect("shared mux open attempts record an error"))
    }

    /// Prepare a concrete source-scoped XUDP child without sending NEW; commit
    /// promotes only a detached physical carrier after the caller wins admission.
    pub async fn prepare_source_udp(
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: std::time::Duration,
        global_id: [u8; 8],
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        // This large cold handshake must not inflate each task-scope poll frame.
        runtime
            .scope_tasks(Box::pin(async {
                match Self::udp_path(&runtime.node, target.port())? {
                    VlessUdpPath::Xudp => {
                        let (stream, preparation) = Self::new()
                            .prepare_retained_mux_carrier(&runtime, timeout)
                            .await?;
                        let transport =
                            cool::connect_single_xudp(stream, target, domain, global_id).await?;
                        Ok(publish_on_commit(
                            transport as Arc<dyn MultiTargetTransport>,
                            preparation,
                        ))
                    }
                    path @ (VlessUdpPath::CoolShared | VlessUdpPath::CoolSeparate) => {
                        let separate = path == VlessUdpPath::CoolSeparate;
                        let pool = if separate {
                            runtime.vless_separate_cool_pool()?
                        } else {
                            runtime.vless_shared_cool_pool()?
                        };
                        let active_limit = Self::cool_limit(&runtime.node, separate)?;
                        let dial_runtime = Arc::clone(&runtime);
                        Self::prepare_mux_udp(
                            pool,
                            move || Self::prepare_cool_session(dial_runtime, active_limit, timeout),
                            move |session, permit| async move {
                                Ok(cool::open_xudp(session, permit, target, domain, global_id)
                                    .await?
                                    as Arc<dyn MultiTargetTransport>)
                            },
                            if separate {
                                "VLESS separate Cool pool retired during source preparation"
                            } else {
                                "VLESS shared Cool pool retired during source preparation"
                            },
                        )
                        .await
                    }
                    VlessUdpPath::Native | VlessUdpPath::UotV2 | VlessUdpPath::H2 => {
                        Err(crate::proxy::PacketRejection::Policy.into())
                    }
                }
            }))
            .await
    }

    /// Prepare the one UoT v2 / H2MUX PacketAddr association of a client
    /// source scope. Retained carriers and pooled H2 sessions follow the same
    /// commit-only publication as [`Self::prepare_source_udp`]; the explicit
    /// paths carry no VLESS-only empty-first or poisoned-child rules.
    pub async fn prepare_shared_udp(
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: std::time::Duration,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        runtime
            .scope_tasks(Box::pin(async {
                match Self::udp_path(&runtime.node, target.port())? {
                    VlessUdpPath::UotV2 => {
                        let (transport, preparation) = Self::new()
                            .prepare_uot_transport(&runtime, target, domain, timeout)
                            .await?;
                        Ok(publish_on_commit(
                            transport as Arc<dyn MultiTargetTransport>,
                            preparation,
                        ))
                    }
                    VlessUdpPath::H2 => {
                        let pool = runtime.vless_h2_pool()?;
                        let dial_runtime = Arc::clone(&runtime);
                        Self::prepare_mux_udp(
                            pool,
                            move || Self::prepare_h2_session(dial_runtime, timeout),
                            move |session, permit| async move {
                                let transport: Arc<dyn MultiTargetTransport> =
                                    crate::runtime::flow_observation::without_target_milestones(
                                        session.open_packet(permit, target, domain),
                                    )
                                    .await?;
                                Ok(transport)
                            },
                            "VLESS H2 pool retired during source preparation",
                        )
                        .await
                    }
                    VlessUdpPath::Native
                    | VlessUdpPath::Xudp
                    | VlessUdpPath::CoolShared
                    | VlessUdpPath::CoolSeparate => {
                        Err(crate::proxy::PacketRejection::Policy.into())
                    }
                }
            }))
            .await
    }
}

#[async_trait]
impl SharedSourceOutbound for VLessHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
        speculative: bool,
        context: crate::proxy::SharedSourceContext,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let _ = speculative;
        match Self::udp_path(&runtime.node, target.port())? {
            path @ (VlessUdpPath::Xudp | VlessUdpPath::CoolShared | VlessUdpPath::CoolSeparate) => {
                let id = runtime.vless_source_id(
                    context.domain_id,
                    context.client,
                    path,
                    context.reply_destination,
                    context.packet_source,
                )?;
                Self::prepare_source_udp(runtime, target, target_domain, connect_timeout, id).await
            }
            VlessUdpPath::UotV2 | VlessUdpPath::H2 => {
                Self::prepare_shared_udp(runtime, target, target_domain, connect_timeout).await
            }
            VlessUdpPath::Native => Err(crate::proxy::PacketRejection::Policy.into()),
        }
    }
}

#[async_trait]
impl PacketOutbound for VLessHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let path = Self::udp_path(node, target.port())?;
        let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(node)?;
        let transport = self
            .open_udp(
                owner.runtime(),
                path,
                target,
                target_domain,
                connect_timeout,
            )
            .await?;
        Ok(crate::proxy::packet_transport_with_owner(transport, owner))
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let path = Self::udp_path(&runtime.node, target.port())?;
        self.open_udp(runtime, path, target, target_domain, connect_timeout)
            .await
    }

    /// Native UDP only: XUDP and the multiplexed paths need sessions owned
    /// by this node's runtime, which a tunneled hop does not dial.
    async fn dial_udp_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: crate::proxy::TunnelDialOptions,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.dial_udp_hop(runtime, carrier, target, target_domain, options, None)
            .await
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let path = Self::udp_path(&runtime.node, target.port())?;
        match path {
            VlessUdpPath::H2 => {
                let pool = runtime.vless_h2_pool()?;
                let dial_runtime = Arc::clone(&runtime);
                Self::prepare_mux_udp(
                    pool,
                    move || Self::prepare_h2_session(dial_runtime, connect_timeout),
                    move |session, permit| async move {
                        let transport: Arc<dyn PacketTransport> =
                            session.open_packet(permit, target, target_domain).await?;
                        Ok(transport)
                    },
                    "VLESS H2 pool retired during speculative dial",
                )
                .await
            }
            path @ (VlessUdpPath::CoolShared | VlessUdpPath::CoolSeparate) => {
                let separate = path == VlessUdpPath::CoolSeparate;
                let pool = if separate {
                    runtime.vless_separate_cool_pool()?
                } else {
                    runtime.vless_shared_cool_pool()?
                };
                let active_limit = Self::cool_limit(&runtime.node, separate)?;
                let dial_runtime = Arc::clone(&runtime);
                Self::prepare_mux_udp(
                    pool,
                    move || Self::prepare_cool_session(dial_runtime, active_limit, connect_timeout),
                    move |session, permit| async move {
                        let transport: Arc<dyn PacketTransport> =
                            session.open_packet(permit, target, target_domain).await?;
                        Ok(transport)
                    },
                    if separate {
                        "VLESS separate Cool pool retired during speculative dial"
                    } else {
                        "VLESS shared Cool pool retired during speculative dial"
                    },
                )
                .await
            }
            VlessUdpPath::UotV2 => {
                let (transport, preparation) = self
                    .prepare_uot_transport(&runtime, target, target_domain, connect_timeout)
                    .await?;
                Ok(publish_on_commit(
                    transport as Arc<dyn PacketTransport>,
                    preparation,
                ))
            }
            VlessUdpPath::Native | VlessUdpPath::Xudp => {
                self.prepare_protocol_udp(runtime, path, target, target_domain, connect_timeout)
                    .await
            }
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn addressed_uot_batch_preserves_short_tail_and_backlog() {
    use crate::proxy::DatagramSlot;
    use tokio::io::AsyncWriteExt;
    let (client, mut server) = tokio::io::duplex(1024);
    let peer = "192.0.2.1:53".parse().unwrap();
    let udp = VlessUotTransport::new(Box::new(client), peer, None, bytes::Bytes::new(), None);
    for byte in 1..=4 {
        server
            .write_all(&[0, 192, 0, 2, 1, 0, 53, 0, 1, byte])
            .await
            .unwrap();
    }
    let mut slots = [DatagramSlot::new(1), DatagramSlot::new(0)];
    assert_eq!(udp.recv_packets(&mut slots).await.unwrap(), 1);
    assert_eq!(slots[0].take_packet().unwrap(), Some((&[1][..], peer)));
    assert!(udp.receive_backlog());
    slots[1] = DatagramSlot::new(1);
    assert_eq!(udp.recv_packets(&mut slots).await.unwrap(), 2);
    for (slot, byte) in slots.iter_mut().zip([2, 3]) {
        assert_eq!(slot.take_packet().unwrap(), Some((&[byte][..], peer)));
    }
    let mut last = [0];
    assert_eq!(udp.recv_packet(&mut last).await.unwrap(), (1, peer));
    assert_eq!(last, [4]);
    assert!(!udp.receive_backlog());
}
