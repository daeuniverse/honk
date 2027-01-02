//! Physical chain hops consume a stream or a datagram association exported by their prefix.

use async_trait::async_trait;
use honk_config::node::{MAX_CHAIN_HOPS, Node};
use honk_config::types::NodeProtocol;
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

#[cfg(test)]
use super::ProtocolEntry;
use super::error::{
    HopIoFailure, IntermediateTargetFailure, UdpEntrySetupFailure, hop_io_failure,
    intermediate_target_hop,
};
use super::{
    AsyncReadWrite, ChainHopFailure, MissingProtocolHandler, MultiTargetTransport, PacketOutbound,
    PacketRejection, PacketTransport, PreparedUdpTransport, ProxyStream, RegisteredProtocol,
    SharedSourceOutbound, TcpOutbound, TunnelDialOptions, TunnelUnsupported,
};
use crate::runtime::flow_observation::without_target_milestones;
use crate::runtime::{NodeRuntime, RouteRuntime};

#[derive(Clone, Copy, PartialEq, Eq)]
enum DialPurpose {
    ConfiguredTcp,
    RoutedTcp,
    Udp(bool),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct UdpExit {
    pub(super) index: usize,
    pub(super) tls_handoff: bool,
}

impl UdpExit {
    fn from_hops(hops: &[Arc<NodeRuntime>]) -> Self {
        Self::new(hops.len() - 1, hops.iter().map(|h| &*h.node))
    }

    fn new<'a>(index: usize, hops: impl DoubleEndedIterator<Item = &'a Node>) -> Self {
        // Walk through pass-through writers to the first layer that takes custody.
        Self {
            index,
            tls_handoff: hops.rev().find_map(udp_writer_handoff).unwrap_or(false),
        }
    }
}

fn udp_writer_handoff(node: &Node) -> Option<bool> {
    if node.datagram_ingress()
        || matches!(node.protocol(), NodeProtocol::SS | NodeProtocol::VMess)
        || node
            .transport()
            .is_some_and(|transport| matches!(transport.transport.as_str(), "grpc" | "ws"))
    {
        return Some(false);
    }
    node.tls().filter(|tls| tls.is_secure()).map(|_| true)
}

pub(super) fn native_udp_writer_handoff(node: &Node) -> Option<bool> {
    // These extra writer layers are outside the collapsed UDP route shapes.
    if node.is_xhttp()
        || node
            .vless()
            .is_some_and(|vless| vless.is_encrypted() || vless.is_vision())
    {
        return None;
    }
    Some(udp_writer_handoff(node).unwrap_or(false))
}

type Handlers<'a> = [&'a RegisteredProtocol; MAX_CHAIN_HOPS];
type StreamCarrier = Option<Box<dyn AsyncReadWrite>>;
type Located<T> = Result<T, (usize, anyhow::Error)>;

/// A cold QUIC dial retains only its upstream segment, never its own slot or a caller's deadline.
pub(crate) struct PacketPrefix {
    legs: Box<[(Arc<NodeRuntime>, RegisteredProtocol)]>,
    start: usize,
    hopping: bool,
    retired: Arc<std::sync::atomic::AtomicBool>,
}

impl PacketPrefix {
    pub(crate) fn outer_hop(&self) -> usize {
        self.start + self.legs.len() - 1
    }

    pub(super) fn peer(
        host: &str,
        port: u16,
        outer: NodeProtocol,
    ) -> anyhow::Result<(SocketAddr, Option<&str>)> {
        let ip = host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .ok()
            .or_else(|| crate::runtime::pinned_server_address(host));
        match ip.map(|ip| ip.to_canonical()) {
            Some(ip) if ip.is_unspecified() => {
                Err(anyhow::Error::new(crate::fault::LocalRefusal::Capability)
                    .context("routed server address is unspecified"))
            }
            Some(ip) => Ok((SocketAddr::new(ip, port), None)),
            None if outer == NodeProtocol::WireGuard => Err(anyhow::Error::new(
                crate::fault::LocalRefusal::Capability,
            )
            .context("WireGuard requires a numeric or explicitly pinned QUIC server address")),
            // Only a protocol frame carries this destination. The unspecified IP is a local label for a domain carried on the wire.
            None => Ok((SocketAddr::from(([0; 4], port)), Some(host))),
        }
    }

    pub(crate) fn target<'a>(
        &self,
        host: &'a str,
        port: u16,
    ) -> anyhow::Result<(SocketAddr, Option<&'a str>)> {
        Self::peer(host, port, self.legs.last().unwrap().0.node.protocol())
    }

    pub(crate) fn live(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.retired.load(std::sync::atomic::Ordering::Acquire),
            "QUIC prefix generation is retired"
        );
        Ok(())
    }

    pub(crate) async fn open(
        &self,
        peer: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.live()?;
        let deadline = Instant::now() + timeout;
        let index = self.outer_hop();
        let open = |reality_key_shares| async move {
            let options = TunnelDialOptions {
                connect_timeout: timeout,
                reality_key_shares,
            };
            // Only the first leg can open a physical carrier; later legs use its stream.
            let owner = self.legs[0]
                .0
                .private_prefix(speculative)
                .map_err(|e| (self.start, e))?;
            let private = owner.as_ref().map(|guard| guard.runtime());
            let entry = private.as_ref().unwrap_or(&self.legs[0].0);
            let legs = self
                .legs
                .iter()
                .enumerate()
                .map(|(i, (hop, handler))| (if i == 0 { entry } else { hop }, handler));
            let (last, handler) = legs.clone().next_back().unwrap();
            let stream = stream_carrier(
                legs,
                self.start,
                options,
                deadline,
                DialPurpose::Udp(speculative),
            )
            .await?;
            let options = remaining(options, deadline);
            let packet = async {
                let hop = last.clone();
                let Some(stream) = stream else {
                    let timeout = options.connect_timeout;
                    return handler
                        .dial_packet_entry(hop, peer, domain, timeout, speculative)
                        .await;
                };
                // Unlike a terminal UDP exit, this carrier must run for the QUIC handshake.
                let exit = UdpExit::new(index, self.legs.iter().map(|(h, _)| &*h.node));
                handler
                    .prepare_chain_packet(
                        hop,
                        Some(stream),
                        (peer, domain),
                        options,
                        exit,
                        speculative,
                    )
                    .await?
                    .commit()
                    .await
            };
            let packet = hop_scope(last, without_target_milestones(packet))
                .await
                .map_err(|e| (index, IntermediateTargetFailure::dial(index + 1, e)))?;
            if self.hopping {
                let mt = packet
                    .multi_target()
                    .ok_or_else(|| (index, TunnelUnsupported("multi-target UDP").into()))?;
                if domain.is_some() {
                    mt.enable_dialed_domain_reply_ports();
                }
            }
            Ok(match owner {
                Some(owner) => super::packet_transport_with_owner(packet, owner),
                None => packet,
            })
        };
        let scope = crate::runtime::capture_dial_scope();
        let attempt = |shares| scope.physical_setup().scope(open(shares));
        let result = match attempt(true).await {
            Err((i, e))
                if i > 0 && super::failed_hop(&e).is_none() && reality_mask_certificate(&e) =>
            {
                attempt(false).await
            }
            result => result,
        };
        result.map_err(|(i, error)| {
            if super::failed_hop(&error).is_some() {
                return error;
            }
            ChainHopFailure {
                hop: i,
                node: self.legs[i - self.start].0.node.id,
                error,
            }
            .into()
        })
    }
}

fn remaining(options: TunnelDialOptions, deadline: Instant) -> TunnelDialOptions {
    TunnelDialOptions {
        connect_timeout: options
            .connect_timeout
            .min(deadline.saturating_duration_since(Instant::now())),
        ..options
    }
}

async fn stream_carrier<'a>(
    mut legs: impl Iterator<Item = (&'a Arc<NodeRuntime>, &'a RegisteredProtocol)> + Send,
    start: usize,
    options: TunnelDialOptions,
    deadline: Instant,
    purpose: DialPurpose,
) -> Located<StreamCarrier> {
    let located = purpose != DialPurpose::ConfiguredTcp;
    let mut prior = legs.next().expect("nonempty physical segment");
    let mut carrier = None;
    for (offset, next) in legs.enumerate() {
        let (hop, handler) = prior;
        let (server, domain) = server_target(&next.0.node);
        let options = remaining(options, deadline);
        let dial = match carrier {
            None => handler.dial_stream_entry(
                hop.clone(),
                server,
                domain,
                options.connect_timeout,
                purpose == DialPurpose::Udp(true),
            ),
            Some(stream) => {
                handler.dial_chain_stream(hop.clone(), stream, server, domain, options, located)
            }
        };
        let result = hop_scope(hop, without_target_milestones(dial)).await;
        carrier = Some(intermediate_carrier(start + offset, result, located)?);
        prior = next;
    }
    Ok(carrier)
}

impl<T: ?Sized + PacketTransport + 'static> PreparedUdpTransport<T> {
    fn guard_hops(self, path: &RouteRuntime, used: usize) -> Self {
        let live = path.hop_liveness(used);
        Self::new(async move {
            anyhow::ensure!(live(), PacketRejection::Cancelled);
            let result = self.commit().await;
            anyhow::ensure!(live(), PacketRejection::Cancelled);
            result
        })
    }
}

/// Dials a chain through the hop runtimes of its own generation, using the
/// same handler instances the registry dispatches to.
pub struct ChainHandler {
    handlers: super::registry::ProtocolTable,
}

impl ChainHandler {
    pub(super) fn new(handlers: super::registry::ProtocolTable) -> Self {
        Self { handlers }
    }

    pub(super) fn handler(&self, protocol: NodeProtocol) -> Option<&RegisteredProtocol> {
        self.handlers[crate::descriptor::protocol_index(protocol)].as_ref()
    }

    /// On failure, also returns the index of the executing hop.
    async fn dial_hops<'a, T, Fut>(
        handlers: &[&'a RegisteredProtocol],
        path: &RouteRuntime,
        options: TunnelDialOptions,
        deadline: Instant,
        purpose: DialPurpose,
        exit: &impl Fn(
            &'a RegisteredProtocol,
            Arc<NodeRuntime>,
            StreamCarrier,
            TunnelDialOptions,
        ) -> Fut,
    ) -> Result<T, (usize, anyhow::Error)>
    where
        Fut: Future<Output = anyhow::Result<T>>,
    {
        let hops = &path.hops()[..handlers.len()];
        let mut start = 0;
        let mut entry = hops[0].clone();
        for i in 1..hops.len() {
            if !hops[i].node.datagram_ingress() {
                continue;
            }
            let node = &hops[i].node;
            PacketPrefix::peer(node.host(), node.port, hops[i - 1].node.protocol())
                .map_err(|e| (i, e))?;
            entry = path
                .quic_hop(i, |retired| PacketPrefix {
                    legs: (start..i)
                        .map(|j| {
                            (
                                if j == start {
                                    entry.clone()
                                } else {
                                    hops[j].clone()
                                },
                                handlers[j].clone(),
                            )
                        })
                        .collect(),
                    start,
                    hopping: node
                        .hysteria2()
                        .is_some_and(|cfg| cfg.port_hopping.is_some()),
                    retired,
                })
                .map_err(|e| (i, e))?;
            start = i;
        }
        let last = hops.len() - 1;
        let legs =
            (start..=last).map(|i| (if i == start { &entry } else { &hops[i] }, handlers[i]));
        let carrier = stream_carrier(legs, start, options, deadline, purpose).await?;
        let hop = if start == last { &entry } else { &hops[last] };
        hop_scope(
            hop,
            exit(
                handlers[last],
                hop.clone(),
                carrier,
                remaining(options, deadline),
            ),
        )
        .await
        .map_err(|e| (last, e))
    }
}

/// Each hop owns its tasks and transport evidence, leaving the chain's
/// `TransportQuality` empty. The entry inherits the chain's dial admission scope.
fn hop_scope<T>(
    hop: &Arc<NodeRuntime>,
    dial: impl Future<Output = anyhow::Result<T>>,
) -> impl Future<Output = anyhow::Result<T>> {
    hop.scope_tasks(hop.transport_quality().scope(dial))
}

/// The next hop's server as a dial target. A domain stays unresolved for the
/// hop before it to resolve, as a proxied target domain always is.
fn server_target(node: &Node) -> (SocketAddr, Option<&str>) {
    let host = node.host();
    match host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        Ok(ip) => (SocketAddr::new(ip, node.port), None),
        Err(_) => (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), node.port),
            Some(host),
        ),
    }
}

fn intermediate_carrier(
    index: usize,
    result: anyhow::Result<ProxyStream>,
    routed: bool,
) -> Result<Box<dyn AsyncReadWrite>, (usize, anyhow::Error)> {
    let stream = result
        .map_err(|error| (index, IntermediateTargetFailure::dial(index + 1, error)))?
        .into_boxed_io();
    Ok(hop_carrier(index, stream, routed, true))
}

pub(super) fn hop_carrier(
    index: usize,
    stream: Box<dyn AsyncReadWrite>,
    routed: bool,
    targets_next_hop: bool,
) -> Box<dyn AsyncReadWrite> {
    // A pass-through hop adds no codec to blame. In particular, a plain
    // SOCKS5 chain still returns the original socket for splice.
    let concrete = (*stream).as_any();
    if concrete.is::<tokio::net::TcpStream>() || concrete.is::<HopCarrier>() {
        return stream;
    }
    // Stock tunneled handlers do not return Vision. A custom handler can
    // nevertheless return a native spliceable stream instead of a new codec.
    if !targets_next_hop && ProxyStream::is_vision_splice_stream(concrete) {
        return stream;
    }
    Box::new(HopCarrier {
        index,
        routed,
        targets_next_hop,
        stream,
    })
}

#[derive(Debug)]
struct HopCarrier {
    index: usize,
    routed: bool,
    targets_next_hop: bool,
    stream: Box<dyn AsyncReadWrite>,
}

impl HopCarrier {
    fn map_error(&self, error: io::Error) -> io::Error {
        if self.routed {
            HopIoFailure::io(self.index, error, self.targets_next_hop)
        } else {
            IntermediateTargetFailure::io(self.index + 1, error)
        }
    }
}

impl AsyncRead for HopCarrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream)
            .poll_read(cx, buf)
            .map_err(|error| self.map_error(error))
    }
}

impl AsyncWrite for HopCarrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream)
            .poll_write(cx, buf)
            .map_err(|error| self.map_error(error))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream)
            .poll_write_vectored(cx, bufs)
            .map_err(|error| self.map_error(error))
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream)
            .poll_flush(cx)
            .map_err(|error| self.map_error(error))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream)
            .poll_shutdown(cx)
            .map_err(|error| self.map_error(error))
    }
}

fn reality_mask_certificate(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<crate::reality::RealityMaskCertificate>())
}

#[async_trait]
impl TcpOutbound for ChainHandler {
    async fn dial(
        &self,
        node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::bail!(
            "chain node '{}' dials only through a runtime generation",
            node.name
        )
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        self.dial_tcp(
            runtime.chain_path()?,
            target,
            target_domain,
            connect_timeout,
            false,
        )
        .await
    }
}

impl ChainHandler {
    /// Dial a route through group exits over its generation's hop runtimes.
    pub(super) fn dial_route_tcp<'a>(
        &'a self,
        route: &'a RouteRuntime,
        target: SocketAddr,
        target_domain: Option<&'a str>,
        connect_timeout: Duration,
    ) -> impl Future<Output = anyhow::Result<ProxyStream>> + 'a {
        self.dial_tcp(route, target, target_domain, connect_timeout, true)
    }

    async fn dial_tcp(
        &self,
        path: &RouteRuntime,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        routed: bool,
    ) -> anyhow::Result<ProxyStream> {
        let hops = path.hops();
        let purpose = if routed {
            DialPurpose::RoutedTcp
        } else {
            DialPurpose::ConfiguredTcp
        };
        let handlers = self.tcp_handlers(hops, false)?;
        let mut result = self
            .dial_chain(
                path,
                &handlers[..hops.len()],
                connect_timeout,
                purpose,
                |handler, hop, carrier, options| match carrier {
                    Some(stream) => handler.dial_chain_stream(
                        hop,
                        stream,
                        target,
                        target_domain,
                        options,
                        routed,
                    ),
                    None => {
                        handler.dial_runtime(hop, target, target_domain, options.connect_timeout)
                    }
                },
            )
            .await?;
        if routed {
            result.stream = hop_carrier(path.hops().len() - 1, result.stream, true, false);
        }
        Ok(result)
    }

    /// UDP through a route's exit over its generation's hop runtimes.
    pub(super) async fn prepare_route_udp(
        &self,
        path: &RouteRuntime,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let hops = path.hops();
        let (index, handlers) = self.udp_handlers(hops, false)?;
        let exit = &hops.last().unwrap().node;
        let handlers = &handlers[..=index];
        if !crate::descriptor::udp_target_allowed(exit, target.port()) {
            return Err(PacketRejection::Policy.into());
        }
        if exit.protocol() == NodeProtocol::SS {
            return self
                .prepare_ss_exit::<dyn PacketTransport>(
                    path,
                    handlers,
                    (target, target_domain),
                    connect_timeout,
                    speculative,
                    |io| io,
                )
                .await;
        }
        self.dial_chain(
            path,
            handlers,
            connect_timeout,
            DialPurpose::Udp(speculative),
            |handler, hop, carrier, options| {
                handler.prepare_chain_packet(
                    hop,
                    carrier,
                    (target, target_domain),
                    options,
                    UdpExit::from_hops(hops),
                    speculative,
                )
            },
        )
        .await
        .map(|p| p.guard_hops(path, handlers.len()))
    }

    pub(super) fn udp_terminal<'a>(
        &self,
        hops: &'a [Arc<NodeRuntime>],
    ) -> anyhow::Result<&'a Node> {
        self.udp_handlers(hops, false)?;
        Ok(&hops.last().unwrap().node)
    }

    pub(super) fn udp_handlers(
        &self,
        hops: &[Arc<NodeRuntime>],
        shared: bool,
    ) -> anyhow::Result<(usize, Handlers<'_>)> {
        let index = crate::descriptor::udp_carrier_index(hops, |hop| Some(&hop.node))
            .ok_or(PacketRejection::Policy)?;
        let handlers = self.tcp_handlers(hops, true)?;
        let entry = handlers[index];
        let ss = index + 1 < hops.len();
        let supported = if ss && matches!(entry, RegisteredProtocol::Custom(_)) {
            false
        } else if !ss && shared {
            entry.has_tunneled_shared()
        } else if index == 0 || hops[index].node.datagram_ingress() {
            entry.has_packet()
        } else {
            entry.has_tunneled_packet()
        };
        if !supported {
            return Err(TunnelUnsupported(entry.protocol().as_str()).into());
        }
        for relay in &handlers[index + 1..hops.len()] {
            if !matches!(relay, RegisteredProtocol::Shadowsocks) {
                return Err(TunnelUnsupported(relay.protocol().as_str()).into());
            }
        }
        Ok((index, handlers))
    }

    // A missing backend is knowable before any prefix traffic. Use the
    // same frozen handlers for both attempts; no allocation is needed.
    fn tcp_handlers(&self, hops: &[Arc<NodeRuntime>], udp: bool) -> anyhow::Result<Handlers<'_>> {
        let handler = |hop: &Arc<NodeRuntime>| {
            let protocol = hop.node.protocol();
            self.handler(protocol)
                .ok_or(MissingProtocolHandler(protocol))
        };
        let mut handlers = [handler(&hops[0])?; MAX_CHAIN_HOPS];
        for (index, pair) in hops.windows(2).enumerate() {
            let (prev, hop) = (&pair[0], &pair[1]);
            let protocol = hop.node.protocol();
            let entry = handler(hop)?;
            if (!udp && !hop.node.accepts_chain_from(&prev.node, index == 0))
                || (hop.node.datagram_ingress()
                    && !matches!(
                        entry,
                        RegisteredProtocol::Hysteria2
                            | RegisteredProtocol::Tuic
                            | RegisteredProtocol::Juicity
                    ))
            {
                return Err(TunnelUnsupported(protocol.as_str()).into());
            }
            if hop.node.datagram_ingress() {
                let front = handlers[index];
                let supported = if index == 0 || prev.node.datagram_ingress() {
                    front.has_packet()
                } else {
                    front.has_tunneled_packet()
                };
                if !supported {
                    return Err(TunnelUnsupported(prev.node.protocol().as_str()).into());
                }
            } else if udp && index + 2 < hops.len() && !entry.has_tunneled_tcp() {
                return Err(TunnelUnsupported(protocol.as_str()).into());
            }
            handlers[index + 1] = entry;
        }
        Ok(handlers)
    }

    fn failure(
        hops: &[Arc<NodeRuntime>],
        purpose: DialPurpose,
        index: usize,
        error: anyhow::Error,
    ) -> anyhow::Error {
        let error = crate::socket_error::at_hop(index, error);
        if purpose == DialPurpose::ConfiguredTcp {
            return error;
        }
        let source = error.as_ref();
        let hop = intermediate_target_hop(source)
            .or_else(|| hop_io_failure(source))
            .or_else(|| super::failed_hop(&error).map(|f| f.hop))
            .unwrap_or(index);
        Self::located_failure(purpose, hop, hops[hop].node.id, error)
    }

    fn located_failure(
        purpose: DialPurpose,
        hop: usize,
        node: uuid::Uuid,
        error: anyhow::Error,
    ) -> anyhow::Error {
        let failure = ChainHopFailure { hop, node, error };
        if matches!(purpose, DialPurpose::Udp(_)) && hop == 0 {
            UdpEntrySetupFailure(failure).into()
        } else {
            failure.into()
        }
    }

    async fn prepare_ss_exit<T: ?Sized + PacketTransport + 'static>(
        &self,
        path: &RouteRuntime,
        handlers: &[&RegisteredProtocol],
        (target, domain): (SocketAddr, Option<&str>),
        timeout: Duration,
        speculative: bool,
        project: fn(Arc<dyn MultiTargetTransport>) -> Arc<T>,
    ) -> anyhow::Result<PreparedUdpTransport<T>> {
        let hops = path.hops();
        let index = handlers.len() - 1;
        let native_udp = matches!(
            handlers[index],
            RegisteredProtocol::Shadowsocks | RegisteredProtocol::Socks5
        );
        let mut codec = super::shadowsocks::SsExit::new(&hops[index..], target, domain)?;
        let (peer, name) = codec.server();
        let exit = UdpExit::from_hops(&hops[..=index]);
        let dial = self.dial_chain(
            path,
            handlers,
            timeout,
            DialPurpose::Udp(speculative),
            |handler, hop, carrier, options| async move {
                if matches!(handler, RegisteredProtocol::Shadowsocks) {
                    let dial = super::shadowsocks::ShadowsocksHandler::udp_transport(
                        &hop.node,
                        peer,
                        name,
                        options.connect_timeout,
                    );
                    Box::pin(dial).await.map(|io| {
                        let io = Arc::new(io);
                        (
                            PreparedUdpTransport::ready(io.clone() as Arc<dyn PacketTransport>),
                            Some(io),
                        )
                    })
                } else {
                    handler
                        .prepare_chain_packet(
                            hop,
                            carrier,
                            (peer, name),
                            options,
                            exit,
                            speculative,
                        )
                        .await
                        .map(|prepared| (prepared, None))
                }
                .map_err(|e| IntermediateTargetFailure::dial(index + 1, e))
            },
        );
        let (prepared, entry) = without_target_milestones(std::pin::pin!(dial)).await?;
        codec.entry = entry;
        let node = hops[index].node.id;
        Ok(PreparedUdpTransport::new(async move {
            let carrier = prepared.commit().await.map_err(|error| {
                if crate::fault::is_local_refusal(error.as_ref())
                    || super::failed_hop(&error).is_some()
                {
                    return error;
                }
                let error = IntermediateTargetFailure::dial(index + 1, error);
                Self::located_failure(DialPurpose::Udp(speculative), index, node, error)
            })?;
            Ok(project(codec.attach(carrier, index, native_udp)))
        })
        .guard_hops(path, handlers.len()))
    }

    /// One deadline covers the whole chain, the caller's per-candidate bound;
    /// each hop gets what remains of it, capped at `connect_timeout`. A REALITY
    /// mask certificate on a tunneled hop redials the chain once without
    /// hybrid key shares, as a direct REALITY dial retries once. The first hop
    /// dials directly and has already had that retry, so its failure stands.
    /// Routed TCP and composed UDP attach their locator after the retry decision.
    /// The deadline belongs to no hop.
    async fn dial_chain<'a, T, Fut>(
        &'a self,
        path: &RouteRuntime,
        handlers: &[&'a RegisteredProtocol],
        connect_timeout: Duration,
        purpose: DialPurpose,
        exit: impl Fn(&'a RegisteredProtocol, Arc<NodeRuntime>, StreamCarrier, TunnelDialOptions) -> Fut,
    ) -> anyhow::Result<T>
    where
        Fut: Future<Output = anyhow::Result<T>>,
    {
        let deadline = Instant::now() + connect_timeout * 3;
        let scope = crate::runtime::capture_dial_scope();
        let attempt = |reality_key_shares| {
            // Retain physical dial credits through this attempt's handshakes.
            // A serial retry drops the failed carrier and owns fresh credits.
            scope.physical_setup().scope(Self::dial_hops(
                handlers,
                path,
                TunnelDialOptions {
                    connect_timeout,
                    reality_key_shares,
                },
                deadline,
                purpose,
                &exit,
            ))
        };
        let dial = async {
            let first = attempt(true).await;
            match first {
                Err((hop, error))
                    if hop > 0
                        && super::failed_hop(&error).is_none()
                        && reality_mask_certificate(&error) =>
                {
                    attempt(false).await
                }
                result => result,
            }
            .map_err(|(index, error)| Self::failure(path.hops(), purpose, index, error))
        };
        tokio::time::timeout_at(deadline, dial).await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy chain setup timeout")
        })?
    }
}

#[async_trait]
impl PacketOutbound for ChainHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        anyhow::bail!(
            "chain node '{}' dials only through a runtime generation",
            node.name
        )
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.prepare_route_udp(
            runtime.chain_path()?,
            target,
            target_domain,
            connect_timeout,
            false,
        )
        .await?
        .commit()
        .await
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        self.prepare_route_udp(runtime.chain_path()?, target, domain, timeout, true)
            .await
    }
}

/// One association through the chain for a whole client source, over the
/// exit's tunneled shared slot.
#[async_trait]
impl SharedSourceOutbound for ChainHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
        _context: crate::proxy::SharedSourceContext,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let path = runtime.chain_path()?;
        let hops = path.hops();
        let (index, handlers) = self.udp_handlers(hops, true)?;
        let exit = &hops.last().unwrap().node;
        let handlers = &handlers[..=index];
        if !crate::descriptor::udp_target_allowed(exit, target.port()) {
            return Err(PacketRejection::Policy.into());
        }
        if exit.protocol() == NodeProtocol::SS {
            return self
                .prepare_ss_exit(
                    path,
                    handlers,
                    (target, target_domain),
                    connect_timeout,
                    speculative,
                    |io| io,
                )
                .await;
        }
        self.dial_chain(
            path,
            handlers,
            connect_timeout,
            DialPurpose::Udp(speculative),
            |shared, hop, carrier, options| {
                shared.prepare_chain_source(
                    hop,
                    carrier.expect("only tunneled stream exits register a shared chain source"),
                    target,
                    target_domain,
                    options,
                    UdpExit::from_hops(hops),
                )
            },
        )
        .await
        .map(|p| p.guard_hops(path, handlers.len()))
    }
}

#[cfg(test)]
mod tests;
