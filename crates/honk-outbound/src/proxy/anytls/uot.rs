use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

use super::writer::seal_data_frame;
use super::*;
use crate::proxy::uot::{AddrFraming, release_drained_jumbo};
use crate::proxy::{DatagramSlot, MultiTargetTransport, PacketTransport};

#[cfg(test)]
use super::{
    CMD_FIN, CMD_PSH, CMD_SETTINGS, CMD_SYN, CMD_SYNACK, INBOUND_PAYLOAD_BUDGET,
    InboundPayloadBudget, PaddingScheme, PaddingState, WRITER_CONTROL_RESERVED, WRITER_IO_TIMEOUT,
    WRITER_QUEUE_CAP, read_frame, write_frame,
};
#[cfg(test)]
use crate::session::ManagedSession as _;
#[cfg(test)]
use std::time::Duration;
#[cfg(test)]
use tokio::io::AsyncReadExt;

/// Framed non-connect UoT v2 transport over a multiplexed AnyTLS stream: the
/// request names the first destination, then every datagram in both directions
/// is a v1 address packet, so one stream carries all destinations of a client
/// source and replies keep their real source. The request and first datagram
/// share one PSH; later datagrams go straight to the session writer. Inbound
/// bytes arrive directly from the demux through a bounded queue; saturation
/// retires the sid rather than corrupting the UoT byte stream.
pub(crate) struct AnyTlsUotTransport {
    pub(super) session: Arc<AnyTlsSession>,
    pub(super) sid: u32,
    pub(super) receive: tokio::sync::Mutex<UotReceiveState>,
    pub(super) backlog: AtomicBool,
    /// UoT v2 request, atomically consumed when its first datagram is queued.
    pub(super) setup: tokio::sync::Mutex<Option<bytes::Bytes>>,
    /// The open-time destination: the default for ordinary sends and the only
    /// domain a reply source may project back to.
    pub(super) target: SocketAddr,
    pub(super) target_domain: Option<String>,
    /// Stream-slot capacity, held for the transport's life.
    pub(super) _permit: crate::session::SessionPermit<AnyTlsSession>,
}

pub(super) struct UotReceiveState {
    rx: mpsc::Receiver<StreamEvent>,
    buffered: bytes::BytesMut,
    credit: Option<tokio::sync::OwnedSemaphorePermit>,
    deferred: Option<std::io::Error>,
}

impl UotReceiveState {
    pub(super) fn new(rx: mpsc::Receiver<StreamEvent>) -> Self {
        Self {
            rx,
            buffered: bytes::BytesMut::new(),
            credit: None,
            deferred: None,
        }
    }

    /// Return the pool credit of `bytes` consumed from `buffered`.
    fn release(credit: &mut Option<tokio::sync::OwnedSemaphorePermit>, bytes: usize) {
        let held = credit
            .as_mut()
            .expect("buffered UoT bytes own payload credit");
        drop(held.split(bytes).expect("UoT credit covers consumed frame"));
        if held.num_permits() == 0 {
            *credit = None;
        }
    }

    fn append(
        &mut self,
        event: Option<StreamEvent>,
        session: &AnyTlsSession,
    ) -> std::io::Result<()> {
        use std::io::{Error, ErrorKind};
        let data = match event {
            Some(StreamEvent::Data(data)) => data,
            Some(StreamEvent::Fin) => {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "UoT stream closed by server",
                ));
            }
            Some(StreamEvent::Error(error)) => {
                return Err(Error::new(ErrorKind::ConnectionReset, error));
            }
            None => {
                return Err(session.session_error(ErrorKind::UnexpectedEof, "UoT stream closed"));
            }
        };
        if self.buffered.len().saturating_add(data.len()) > UOT_MAX_BUFFERED_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "UoT stream frame exceeds buffer limit",
            ));
        }
        let (data, credit) = data.into_parts();
        self.buffered.extend_from_slice(&data);
        if let Some(held) = self.credit.as_mut() {
            held.merge(credit);
        } else {
            self.credit = Some(credit);
        }
        Ok(())
    }

    async fn first(
        &mut self,
        owner: &AnyTlsUotTransport,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr)> {
        if let Some(error) = self.deferred.take() {
            return Err(error);
        }
        loop {
            if let Some(frame) = AddrFraming::UOT_V1.take_frame(
                &mut self.buffered,
                buf,
                owner.target,
                owner.target_domain.as_deref(),
            )? {
                Self::release(&mut self.credit, frame.wire_len);
                if let Some(packet) = frame.packet {
                    return Ok(packet);
                }
            } else {
                let event = self.rx.recv().await;
                self.append(event, &owner.session)?;
            }
        }
    }

    fn tail(&mut self, owner: &AnyTlsUotTransport, slots: &mut [DatagramSlot]) -> usize {
        let mut filled = 0;
        while !AddrFraming::UOT_V1
            .drain_tail(
                &mut self.buffered,
                slots,
                &mut filled,
                owner.target,
                owner.target_domain.as_deref(),
                |bytes| {
                    Self::release(&mut self.credit, bytes);
                    Ok(())
                },
            )
            .expect("refunding UoT payload credit is infallible")
        {
            let event = match self.rx.try_recv() {
                Ok(event) => Some(event),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => None,
            };
            if let Err(error) = self.append(event, &owner.session) {
                self.deferred = Some(error);
                break;
            }
        }
        filled
    }

    fn publish_backlog(&mut self, backlog: &AtomicBool) {
        release_drained_jumbo(&mut self.buffered);
        backlog.store(
            !self.buffered.is_empty() || !self.rx.is_empty(),
            Ordering::Release,
        );
    }
}

// The largest valid buffered state is one byte short of a maximum v1
// domain-form datagram followed by one full AnyTLS PSH.
const UOT_MAX_V1_HEADER_BYTES: usize = 1 + 1 + u8::MAX as usize + 2 + 2;
const UOT_MAX_BUFFERED_BYTES: usize =
    UOT_MAX_V1_HEADER_BYTES + u16::MAX as usize + u16::MAX as usize - 1;
// anytls-go 0.0.13 relays through sing v0.5.1's 16 KiB UDP buffer; a larger
// UoT packet makes the reference server close the logical stream.
const UOT_MAX_PACKET_SIZE: usize = 16 * 1024;

/// Per-stream UoT demux queue depth. At ~1.2KB per datagram, 4096 entries
/// absorb a ~40ms burst at 100k pps while the reply handler drains. A full
/// queue retires only this sid; arbitrary chunks cannot be dropped safely.
pub(super) const UOT_DRAIN_QUEUE_CAP: usize = 4096;

impl Drop for AnyTlsUotTransport {
    fn drop(&mut self) {
        self.session.end_uot_stream(self.sid, true);
    }
}

impl std::fmt::Debug for AnyTlsUotTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsUotTransport")
            .field("sid", &self.sid)
            .field("target", &self.target)
            .finish()
    }
}

impl AnyTlsUotTransport {
    /// The one send path of `send_packet`, `send_packet_confirmed` and
    /// `send_to`. `admitted` is set once the frame is owned by the session
    /// writer; waiting before that (cancellable, setup kept) never sets it,
    /// and a confirmed wait after it is not replayed on cancellation.
    async fn send_inner(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&AtomicBool>,
    ) -> std::io::Result<()> {
        crate::proxy::uot::validate_packet_len(data, UOT_MAX_PACKET_SIZE)?;
        self.session.ensure_stream_registered(self.sid)?;
        let mut setup = self.setup.lock().await;
        let Some(request) = setup.as_ref() else {
            drop(setup);
            let frame = self.frame(&[], target, domain, data)?;
            let permit = self
                .session
                .acquire_data_permit(frame.len() - FRAME_HEADER_LEN)
                .await?;
            let completed = self.enqueue(frame, permit, confirmed)?;
            admit(admitted);
            return self.flushed(completed).await;
        };

        let frame = self.frame(request, target, domain, data)?;
        let permit = self
            .session
            .acquire_data_permit(frame.len() - FRAME_HEADER_LEN)
            .await?;
        let completed = self.enqueue(frame, permit, confirmed)?;
        setup.take();
        drop(setup);
        admit(admitted);
        self.flushed(completed).await
    }

    /// One PSH frame carrying `prefix` and the UoT v1 packet.
    fn frame(
        &self,
        prefix: &[u8],
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
    ) -> std::io::Result<bytes::Bytes> {
        let frame = AddrFraming::UOT_V1.encode_after(
            FRAME_HEADER_LEN,
            prefix,
            target,
            domain,
            data,
            UOT_MAX_PACKET_SIZE,
        )?;
        Ok(seal_data_frame(self.sid, frame))
    }

    fn enqueue(
        &self,
        frame: bytes::Bytes,
        permit: DataPermit,
        confirmed: bool,
    ) -> std::io::Result<Option<tokio::sync::oneshot::Receiver<bool>>> {
        if confirmed {
            self.session
                .enqueue_confirmed_data_with_permit(self.sid, frame, permit)
                .map(Some)
        } else {
            self.session
                .enqueue_data_with_permit(self.sid, frame, permit)
                .map(|()| None)
        }
    }

    async fn flushed(
        &self,
        completed: Option<tokio::sync::oneshot::Receiver<bool>>,
    ) -> std::io::Result<()> {
        match completed {
            Some(completed) => self.session.wait_for_confirmed_data(completed).await,
            None => Ok(()),
        }
    }
}

fn admit(admitted: Option<&AtomicBool>) {
    if let Some(admitted) = admitted {
        admitted.store(true, Ordering::Release);
    }
}

#[async_trait]
impl PacketTransport for AnyTlsUotTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }

    /// Every packet carries its real source, so a peer other than the dialed
    /// target (e.g. the address a server resolved a name to) is authoritative.
    fn allows_full_cone_replies(&self) -> bool {
        true
    }

    async fn send_packet(&self, data: &[u8]) -> std::io::Result<()> {
        self.send_inner(
            self.target,
            self.target_domain.as_deref(),
            data,
            false,
            None,
        )
        .await
    }

    async fn send_packet_confirmed(&self, data: &[u8]) -> std::io::Result<()> {
        self.send_inner(self.target, self.target_domain.as_deref(), data, true, None)
            .await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let mut receive = self.receive.lock().await;
        let result = receive.first(self, buf).await;
        receive.publish_backlog(&self.backlog);
        result
    }

    async fn recv_packets(&self, slots: &mut [DatagramSlot]) -> std::io::Result<usize> {
        let (first, rest) = slots
            .split_first_mut()
            .ok_or(std::io::ErrorKind::InvalidInput)?;
        let mut receive = self.receive.lock().await;
        let result = receive
            .first(self, &mut first.wire)
            .await
            .map(|(len, peer)| {
                first.packet = Ok(Some((0..len, peer)));
                1 + receive.tail(self, rest)
            });
        receive.publish_backlog(&self.backlog);
        result
    }

    fn receive_backlog(&self) -> bool {
        self.backlog.load(Ordering::Acquire)
    }
}

#[async_trait]
impl MultiTargetTransport for AnyTlsUotTransport {
    async fn send_to(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&AtomicBool>,
    ) -> std::io::Result<()> {
        let domain = crate::proxy::addr::dialed_name(self.target_domain.as_deref(), domain);
        self.send_inner(target, domain, data, confirmed, admitted)
            .await?;
        // The stream's own observation belongs to whoever opened it; each
        // flow sharing the stream reports its own first flush in its context.
        if confirmed && let Some(observer) = crate::runtime::flow_observation::current() {
            observer.milestone_once(crate::runtime::flow_observation::Milestone::TargetRequestSent);
        }
        Ok(())
    }
}

#[cfg(test)]
mod uot_transport_tests;

impl AnyTlsHandler {
    /// Prepare an AnyTLS UoT transport on an explicitly captured pool without
    /// publishing a detached session or starting the janitor. The injected
    /// dial seam keeps cancellation observable in tests.
    pub(super) async fn dial_udp_transport_speculative_for_pool_with<F, Fut>(
        node: &Node,
        pool: Arc<AnyTlsPool>,
        target: SocketAddr,
        target_domain: Option<&str>,
        runtime: Option<Arc<crate::runtime::NodeRuntime>>,
        dial: F,
    ) -> anyhow::Result<PreparedUdpTransport<AnyTlsUotTransport>>
    where
        F: FnOnce() -> Fut + Send,
        Fut: Future<Output = anyhow::Result<Arc<AnyTlsSession>>> + Send,
    {
        if !crate::descriptor::network_allows_udp(node) {
            anyhow::bail!("node '{}' does not allow UDP", node.name);
        }
        pool.sessions.bind_current_dial_admission_if_unbound();

        let (session, permit, detached) = match pool.checkout_speculative().await? {
            SpeculativeCheckout::Shared { session, permit } => (session, permit, None),
            SpeculativeCheckout::Detached(mut reservation) => {
                let session = tokio::select! {
                    result = dial() => result?,
                    _ = reservation.cancelled() => {
                        anyhow::bail!("AnyTLS speculative dial cancelled by pool shutdown")
                    }
                };
                let permit = reservation.attach(&session)?;
                (session, permit, Some(reservation))
            }
        };

        let transport = session
            .open_packet(permit, target, target_domain)
            .await
            .map_err(|error| match error {
                crate::session::OpenError::Session(error)
                | crate::session::OpenError::Draining(error)
                | crate::session::OpenError::Refused(error) => error,
            })?;

        let commit_node = node.clone();
        Ok(PreparedUdpTransport::new(async move {
            if let Some(reservation) = detached {
                reservation.commit()?;
            }
            if runtime.is_some() {
                Self::ensure_janitor(&commit_node, &pool, runtime);
            }
            Ok(transport)
        }))
    }

    async fn dial_udp_transport_typed(
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<AnyTlsUotTransport>> {
        let pool = runtime.anytls_pool()?;
        let node = Arc::clone(&runtime.node);
        if !crate::descriptor::network_allows_udp(&node) {
            anyhow::bail!("node '{}' does not allow UDP", node.name);
        }

        if !runtime.is_ephemeral() {
            Self::ensure_janitor(&node, &pool, Some(Arc::clone(&runtime)));
        }
        let dial_node = Arc::clone(&node);
        let dial_runtime = Arc::clone(&runtime);
        let dial_addr = format!("{}:{}", node.host(), node.port);
        let padding_state = pool.padding_state();
        let inbound_payload_budget = pool.inbound_payload_budget();
        pool.open_with(
            move || {
                let node = Arc::clone(&dial_node);
                let runtime = Arc::clone(&dial_runtime);
                let addr = dial_addr.clone();
                let padding_state = Arc::clone(&padding_state);
                let inbound_payload_budget = Arc::clone(&inbound_payload_budget);
                async move {
                    let tls_connector = runtime.anytls_tls_connector()?;
                    runtime
                        .transport_quality()
                        .scope(dial_session(
                            &node,
                            &addr,
                            connect_timeout,
                            Some(tls_connector),
                            padding_state,
                            inbound_payload_budget,
                        ))
                        .await
                }
            },
            move |session, permit| {
                let domain = target_domain.map(str::to_string);
                async move { session.open_packet(permit, target, domain.as_deref()).await }
            },
        )
        .await
    }

    async fn dial_udp_transport_speculative_typed(
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport<AnyTlsUotTransport>> {
        let pool = runtime.anytls_pool()?;
        let node = Arc::clone(&runtime.node);
        let dial_node = Arc::clone(&node);
        let dial_runtime = Arc::clone(&runtime);
        let dial_addr = format!("{}:{}", node.host(), node.port);
        let padding_state = pool.padding_state();
        let inbound_payload_budget = pool.inbound_payload_budget();
        runtime
            .scope_tasks(Self::dial_udp_transport_speculative_for_pool_with(
                node.as_ref(),
                pool,
                target,
                target_domain,
                Some(Arc::clone(&runtime)),
                move || async move {
                    let tls_connector = dial_runtime.anytls_tls_connector()?;
                    let padding_state = Arc::clone(&padding_state);
                    let inbound_payload_budget = Arc::clone(&inbound_payload_budget);
                    dial_runtime
                        .transport_quality()
                        .scope(dial_session(
                            dial_node.as_ref(),
                            &dial_addr,
                            connect_timeout,
                            Some(tls_connector),
                            padding_state,
                            inbound_payload_budget,
                        ))
                        .await
                },
            ))
            .await
    }

    /// One UoT stream for every destination of a client source, on the
    /// node's own pool: ordinary checkout, or the provisional reservation
    /// that publishes only at commit. A dropped preparation unregisters its
    /// stream.
    pub(crate) async fn prepare_udp_source(
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        // The open-time flow observation would credit every later flow's
        // first flush to the opener; confirmed sends report in their own
        // context instead.
        let source = |transport: Arc<AnyTlsUotTransport>| -> Arc<dyn MultiTargetTransport> {
            transport.session.end_observation(transport.sid);
            transport
        };
        if speculative {
            let prepared = Self::dial_udp_transport_speculative_typed(
                runtime,
                target,
                target_domain,
                connect_timeout,
            )
            .await?;
            return Ok(erase_prepared(prepared, source));
        }
        let transport =
            Self::dial_udp_transport_typed(runtime, target, target_domain, connect_timeout).await?;
        Ok(PreparedUdpTransport::ready(source(transport)))
    }
}

/// Re-type a prepared transport for its consumer; promotion still runs in
/// the original `commit`.
fn erase_prepared<T: ?Sized + Send + Sync + 'static>(
    prepared: PreparedUdpTransport<AnyTlsUotTransport>,
    erase: fn(Arc<AnyTlsUotTransport>) -> Arc<T>,
) -> PreparedUdpTransport<T> {
    PreparedUdpTransport::new(async move { prepared.commit().await.map(erase) })
}

#[async_trait]
impl SharedSourceOutbound for AnyTlsHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        Self::prepare_udp_source(runtime, target, target_domain, connect_timeout, speculative).await
    }
}

#[async_trait]
impl PacketOutbound for AnyTlsHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(node)?;
        let transport = self
            .dial_udp_transport_runtime(owner.runtime(), target, target_domain, connect_timeout)
            .await?;
        Ok(crate::proxy::packet_transport_with_owner(transport, owner))
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let transport =
            Self::dial_udp_transport_typed(runtime, target, target_domain, connect_timeout).await?;
        Ok(transport)
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let prepared = Self::dial_udp_transport_speculative_typed(
            runtime,
            target,
            target_domain,
            connect_timeout,
        )
        .await?;
        Ok(erase_prepared(prepared, |transport| {
            transport as Arc<dyn PacketTransport>
        }))
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    async fn association(limit: usize) -> (Arc<AnyTlsUotTransport>, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(1 << 17);
        let (read, write) = tokio::io::split(client);
        let session = AnyTlsSession::establish(
            "batch",
            Box::new(read),
            Box::new(write),
            &[],
            bytes::Bytes::from_static(b"v=2"),
            Arc::new(PaddingState::default()),
            InboundPayloadBudget::new(limit),
        )
        .await
        .unwrap();
        let udp = Arc::clone(&session)
            .open_packet(
                session.try_reserve().unwrap(),
                "192.0.2.1:53".parse().unwrap(),
                None,
            )
            .await
            .unwrap_or_else(|_| panic!("UDP open"));
        (udp, server)
    }

    #[tokio::test]
    async fn queued_frames_return_prefix_credit_and_deferred_terminal() {
        use std::io::ErrorKind;
        for (terminal, body, error) in [
            (CMD_FIN, &b""[..], ErrorKind::UnexpectedEof),
            (CMD_SYNACK, &b"refused"[..], ErrorKind::ConnectionReset),
        ] {
            let frame = |i| [0, 192, 0, 2, 1, 0, 53, 0, 1, i];
            let dropped = [2, 1, b'x', 0, 53, 0, 1, 9];
            let limit = 3 * frame(0).len() + dropped.len();
            let (udp, mut server) = association(limit).await;
            write_frame(&mut server, CMD_PSH, udp.sid, &frame(1))
                .await
                .unwrap();
            write_frame(
                &mut server,
                CMD_PSH,
                udp.sid,
                &[dropped.as_slice(), &frame(2), &frame(3)].concat(),
            )
            .await
            .unwrap();
            write_frame(&mut server, terminal, udp.sid, body)
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while udp.receive.lock().await.rx.len() < 3 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let budget = &udp.session.inbound_payload_budget;
            assert!(budget.try_acquire(1).is_err());
            let mut slots: [_; 4] = std::array::from_fn(|_| DatagramSlot::new(1));
            assert_eq!(udp.recv_packets(&mut slots[..1]).await.unwrap(), 1);
            assert!(udp.receive_backlog(), "another PSH is queued");
            assert!(budget.try_acquire(frame(1).len()).is_ok());
            assert!(budget.try_acquire(frame(1).len() + 1).is_err());
            assert_eq!(
                udp.recv_packets(&mut slots[1..]).await.unwrap(),
                2,
                "queued datagrams precede FIN/error"
            );
            for (slot, byte) in slots.iter_mut().zip(1..=3) {
                assert_eq!(slot.take_packet().unwrap(), Some((&[byte][..], udp.target)));
            }
            assert!(!udp.receive_backlog());
            assert!(
                budget.try_acquire(limit).is_ok(),
                "including unprojectable frame credit"
            );
            let received = udp.recv_packet(&mut [0]).await.unwrap_err();
            assert_eq!(received.kind(), error);
            if terminal == CMD_SYNACK {
                assert!(crate::group::ScoreOutcome::from_io_error(&received).is_node_failure());
            }
        }
    }

    #[tokio::test]
    async fn saturation_warns_and_keeps_sibling_tcp_readable() {
        #[derive(Clone, Default)]
        struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Log::default();
        let sink = log.clone();
        let _subscriber = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .with_writer(move || sink.clone())
                .finish(),
        );
        for (limit, reason, count) in [
            (1, "budget_exhausted", 2),
            (
                UOT_DRAIN_QUEUE_CAP + 1,
                "queue_full",
                UOT_DRAIN_QUEUE_CAP + 1,
            ),
        ] {
            let (udp, mut server) = association(limit).await;
            let session = &udp.session;
            let mut tcp = Arc::clone(session)
                .open_stream(session.try_reserve().unwrap(), udp.target, None)
                .await
                .unwrap_or_else(|_| panic!("TCP open"));
            for _ in 0..count {
                write_frame(&mut server, CMD_PSH, udp.sid, b"x")
                    .await
                    .unwrap();
            }
            write_frame(&mut server, CMD_PSH, tcp.sid, b"t")
                .await
                .unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), tcp.read_u8())
                    .await
                    .unwrap()
                    .unwrap(),
                b't'
            );
            assert!(!session.streams.lock().unwrap().contains_key(&udp.sid));
            let bytes = std::mem::take(&mut *log.0.lock().unwrap());
            let text = String::from_utf8(bytes).unwrap();
            let line = text
                .lines()
                .find(|line| line.contains(reason))
                .expect("saturated sid must warn");
            for field in [
                "WARN".into(),
                format!("session_seq={}", session.seq),
                format!("sid={}", udp.sid),
                "payload_len=1".into(),
            ] {
                assert!(line.contains(&field), "{line}");
            }
        }
    }
}
