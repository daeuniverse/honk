use crate::control::retirement_worker::RetirementWorker;
use crate::control::udp_endpoint::UdpEndpointPool;
use crate::control::{ControlPlane, ControlPlaneHandle};
use crate::dns::{self};
use crate::ebpf::mock::MockEbpfBackend;
use crate::proxy::ProxyRegistry;
use crate::routing::Router;
use crate::stats::StatsManager;
use honk_config::Config;
use honk_config::node::{Group, GroupPolicy, Node, OutboundConfig};
use honk_config::types::NodeProtocol;
#[cfg(all(feature = "legacy-tc", feature = "native-api", target_os = "linux"))]
use honk_ebpf_common::DAE_BYPASS_MARK;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};

#[cfg(all(feature = "legacy-tc", target_os = "linux"))]
pub(crate) mod netns;
#[cfg(all(feature = "legacy-tc", target_os = "linux"))]
pub(super) mod shared_udp;
#[cfg(all(feature = "legacy-tc", target_os = "linux"))]
pub(super) mod wire;

pub(in crate::control) struct TestRetirement {
    pub(in crate::control) task: RetirementWorker,
    pub(in crate::control) fatal: tokio::sync::mpsc::UnboundedReceiver<anyhow::Error>,
}

impl TestRetirement {
    pub(in crate::control) fn start(handle: &ControlPlaneHandle) -> Self {
        let (fatal_tx, fatal) = tokio::sync::mpsc::unbounded_channel();
        let task = crate::control::spawn_retirement_worker(
            Arc::clone(&handle.udp_pool),
            handle.tc_kernel.clone().unwrap(),
            Arc::clone(&handle.connection_tracker),
            fatal_tx,
            Arc::clone(&handle.tcp_flow_pins),
            Arc::clone(&handle.retirement),
        );
        Self { task, fatal }
    }

    pub(in crate::control) async fn join(
        mut self,
        handle: &ControlPlaneHandle,
    ) -> anyhow::Result<()> {
        let shutdown = handle.udp_pool.shutdown().await;
        handle.retirement.sink.lock().take();
        self.task.await?;
        anyhow::ensure!(shutdown.joined, "test UDP retirement did not join");
        if let Ok(error) = self.fatal.try_recv() {
            return Err(error);
        }
        Ok(())
    }
}

/// A minimal DNS query payload for "a.com" (A record).
pub(in crate::control) fn dns_query_payload() -> Vec<u8> {
    let mut q = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    q.extend_from_slice(&[
        0x01, b'a', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ]);
    q
}

pub(in crate::control) fn bytes_of<T>(value: &T) -> &[u8] {
    // SAFETY: the returned slice borrows `value` and has its exact layout size.
    unsafe {
        std::slice::from_raw_parts((value as *const T).cast::<u8>(), std::mem::size_of::<T>())
    }
}
pub(in crate::control) type CapturedTcpTarget =
    Arc<std::sync::Mutex<Option<(SocketAddr, Option<String>)>>>;

#[derive(Debug, Clone)]
pub(in crate::control) enum UdpTestMode {
    #[cfg(feature = "legacy-tc")]
    TcpConnect,
    DialError,
    SendError,
    /// Records real application-send attempts made by the production
    /// PacketTransport call path.
    CountSends(Arc<std::sync::atomic::AtomicUsize>),
    /// Counts dial and send attempts while making the first application send
    /// ambiguous. A later candidate must never be tried after that send.
    CountFirstSendError {
        dials: Arc<std::sync::atomic::AtomicUsize>,
        sends: Arc<std::sync::atomic::AtomicUsize>,
    },
    CountDialAndSend {
        dials: Arc<std::sync::atomic::AtomicUsize>,
        sends: Arc<std::sync::atomic::AtomicUsize>,
    },
    CountDialError {
        dials: Arc<std::sync::atomic::AtomicUsize>,
    },
    PreparedCommitError {
        dials: Arc<std::sync::atomic::AtomicUsize>,
        commits: Arc<std::sync::atomic::AtomicUsize>,
        sends: Arc<std::sync::atomic::AtomicUsize>,
    },
    PreparedCommitHold {
        dials: Arc<std::sync::atomic::AtomicUsize>,
        commits: Arc<std::sync::atomic::AtomicUsize>,
        sends: Arc<std::sync::atomic::AtomicUsize>,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    },
    Success,
    DnsResponse {
        dials: Arc<std::sync::atomic::AtomicUsize>,
    },
    GatedDnsResponse {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        sends: Arc<std::sync::atomic::AtomicUsize>,
        hold_reply: bool,
    },
    DnsResponseCaptureTarget(Arc<parking_lot::Mutex<Option<SocketAddr>>>),
    #[cfg(all(feature = "legacy-tc", feature = "native-api", target_os = "linux"))]
    KernelSocket(Arc<UdpSocket>),
    TcpHold {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    },
    TcpCaptureTarget(CapturedTcpTarget),
    UdpCaptureTarget(CapturedTcpTarget),
    Hold {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    },
    HoldAndCount {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        dials: Arc<std::sync::atomic::AtomicUsize>,
    },
    HoldAndCountDialAndSend {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        dials: Arc<std::sync::atomic::AtomicUsize>,
        sends: Arc<std::sync::atomic::AtomicUsize>,
    },
}

#[derive(Debug)]
struct UdpTestTransport {
    mode: UdpTestMode,
    relay: SocketAddr,
    /// Last DNS query sent in a `DnsResponse` mode, answered once by `recv_packet`.
    sent: std::sync::Mutex<Option<Vec<u8>>>,
}

impl honk_outbound::proxy::PacketTransport for UdpTestTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.relay
    }

    fn start_send<'a>(
        &'a self,
        send: honk_outbound::proxy::PacketSend<'a>,
    ) -> honk_outbound::proxy::SendUdpFuture<'a> {
        if send.current.is_some() {
            return honk_outbound::proxy::SendUdpFuture::Rejected(
                honk_outbound::proxy::PacketRejection::Policy,
            );
        }
        honk_outbound::proxy::SendUdpFuture::stateful(async move {
            let _data = send.data;
            match &self.mode {
                UdpTestMode::SendError => Err(std::io::Error::other("first UDP send failed")),
                UdpTestMode::CountSends(sends) => {
                    sends.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(())
                }
                UdpTestMode::CountFirstSendError { sends, .. } => {
                    sends.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Err(std::io::Error::other("ambiguous first UDP send failure"))
                }
                UdpTestMode::CountDialAndSend { sends, .. }
                | UdpTestMode::HoldAndCountDialAndSend { sends, .. }
                | UdpTestMode::PreparedCommitError { sends, .. }
                | UdpTestMode::PreparedCommitHold { sends, .. } => {
                    sends.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(())
                }
                #[cfg(all(feature = "legacy-tc", feature = "native-api", target_os = "linux"))]
                UdpTestMode::KernelSocket(socket) => {
                    socket.send_to(_data, self.relay).await?;
                    Ok(())
                }
                UdpTestMode::GatedDnsResponse {
                    entered,
                    release,
                    sends,
                    hold_reply,
                } => {
                    if !hold_reply {
                        entered.notify_one();
                        release.notified().await;
                    }
                    *self.sent.lock().expect("sent query") = Some(_data.to_vec());
                    sends.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(())
                }
                UdpTestMode::DnsResponse { .. } | UdpTestMode::DnsResponseCaptureTarget(_) => {
                    *self.sent.lock().expect("sent query") = Some(_data.to_vec());
                    Ok(())
                }
                _ => Ok(()),
            }
        })
    }

    fn receive<'a>(
        &'a self,
        mut slots: honk_outbound::proxy::PacketSlots<'a>,
    ) -> honk_outbound::proxy::RecvUdpFuture<'a> {
        honk_outbound::proxy::RecvUdpFuture::new(Box::pin(async move {
            let buf = slots.first()?;
            let result: std::io::Result<(usize, std::net::SocketAddr)> = async {
                #[cfg(all(feature = "legacy-tc", feature = "native-api", target_os = "linux"))]
                if let UdpTestMode::KernelSocket(socket) = &self.mode {
                    let (size, _) = socket.recv_from(buf).await?;
                    return Ok((size, self.relay));
                }
                if let UdpTestMode::GatedDnsResponse {
                    entered,
                    release,
                    hold_reply: true,
                    ..
                } = &self.mode
                {
                    entered.notify_one();
                    release.notified().await;
                }
                if matches!(
                    self.mode,
                    UdpTestMode::DnsResponse { .. }
                        | UdpTestMode::DnsResponseCaptureTarget(_)
                        | UdpTestMode::GatedDnsResponse { .. }
                ) {
                    // Echo the query as a NOERROR answer (QR set, question intact).
                    let sent = self.sent.lock().expect("sent query").take();
                    if let Some(mut response) = sent {
                        response[2] |= 0x80;
                        buf[..response.len()].copy_from_slice(&response);
                        return Ok((response.len(), self.relay));
                    }
                    return std::future::pending().await;
                }
                Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
            }
            .await;
            Ok(slots.filled(result?))
        }))
    }
}

#[derive(Debug)]
pub(in crate::control) struct UdpTestReplySocketFactory;

impl crate::control::udp_endpoint::UdpReplySocketFactory for UdpTestReplySocketFactory {
    fn create(
        &self,
        scope: honk_datapath::ScopeId,
        _original_dst: SocketAddr,
        _packet_source: Option<&crate::control::netstack::SourceWork>,
    ) -> std::io::Result<crate::control::udp_endpoint::ReplySocketFd> {
        if scope != honk_datapath::ScopeId::HOST {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unreserved test scope",
            ));
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket).map(crate::control::udp_endpoint::ReplySocketFd::Kernel)
    }
}

#[cfg(all(feature = "legacy-tc", feature = "native-api", target_os = "linux"))]
#[derive(Debug)]
pub(super) struct KernelUdpReplySocketFactory;

#[cfg(all(feature = "legacy-tc", feature = "native-api", target_os = "linux"))]
impl crate::control::udp_endpoint::UdpReplySocketFactory for KernelUdpReplySocketFactory {
    fn create(
        &self,
        scope: honk_datapath::ScopeId,
        original_dst: SocketAddr,
        _packet_source: Option<&crate::control::netstack::SourceWork>,
    ) -> std::io::Result<crate::control::udp_endpoint::ReplySocketFd> {
        if scope != honk_datapath::ScopeId::HOST {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "kernel replies require HOST scope",
            ));
        }
        let domain = if original_dst.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, None)?;
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(true)?;
        if original_dst.is_ipv4() {
            socket.set_ip_transparent_v4(true)?;
        } else {
            socket.set_ip_transparent_v6(true)?;
        }
        socket.set_mark(DAE_BYPASS_MARK)?;
        socket.bind(&original_dst.into())?;
        UdpSocket::from_std(socket.into()).map(crate::control::udp_endpoint::ReplySocketFd::Kernel)
    }
}

#[derive(Debug)]
pub(super) struct FailingUdpTestReplySocketFactory;

impl crate::control::udp_endpoint::UdpReplySocketFactory for FailingUdpTestReplySocketFactory {
    fn create(
        &self,
        scope: honk_datapath::ScopeId,
        _original_dst: SocketAddr,
        _packet_source: Option<&crate::control::netstack::SourceWork>,
    ) -> std::io::Result<crate::control::udp_endpoint::ReplySocketFd> {
        if scope != honk_datapath::ScopeId::HOST {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unreserved test scope",
            ));
        }
        Err(std::io::Error::other("scripted anyfrom setup failure"))
    }
}

#[derive(Debug)]
pub(in crate::control) struct UdpTestHandler {
    pub(in crate::control) mode: UdpTestMode,
}

#[async_trait::async_trait]
impl honk_outbound::proxy::TcpOutbound for UdpTestHandler {
    async fn dial(
        &self,
        _node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<honk_outbound::proxy::ProxyStream> {
        let stream = match &self.mode {
            #[cfg(feature = "legacy-tc")]
            UdpTestMode::TcpConnect => TcpStream::connect(target).await?,
            UdpTestMode::TcpHold { entered, release } => {
                let stream = honk_outbound::util::connect_marked(
                    &target.to_string(),
                    None,
                    _connect_timeout,
                )
                .await?;
                entered.notify_one();
                release.notified().await;
                stream
            }
            UdpTestMode::TcpCaptureTarget(captured) => {
                *captured.lock().expect("dial target") =
                    Some((target, target_domain.map(str::to_owned)));
                TcpStream::connect(target).await?
            }
            _ => anyhow::bail!("TCP dial is not used by the UDP lifecycle tests"),
        };
        Ok(honk_outbound::proxy::ProxyStream::new(
            Box::new(stream),
            target,
            target_domain,
        ))
    }
}

#[async_trait::async_trait]
impl honk_outbound::proxy::PacketOutbound for UdpTestHandler {
    async fn dial_udp_transport(
        &self,
        _node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn honk_outbound::proxy::PacketTransport>> {
        if let UdpTestMode::DnsResponseCaptureTarget(captured) = &self.mode {
            *captured.lock() = Some(target);
        }
        if let UdpTestMode::UdpCaptureTarget(captured) = &self.mode {
            *captured.lock().expect("UDP dial target") =
                Some((target, target_domain.map(str::to_owned)));
        }
        match &self.mode {
            UdpTestMode::Hold { entered, release } => {
                entered.notify_one();
                release.notified().await;
            }
            UdpTestMode::HoldAndCount {
                entered,
                release,
                dials,
            } => {
                dials.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                entered.notify_one();
                release.notified().await;
            }
            UdpTestMode::CountFirstSendError { dials, .. }
            | UdpTestMode::CountDialAndSend { dials, .. }
            | UdpTestMode::CountDialError { dials }
            | UdpTestMode::PreparedCommitError { dials, .. }
            | UdpTestMode::PreparedCommitHold { dials, .. } => {
                dials.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            UdpTestMode::HoldAndCountDialAndSend {
                entered,
                release,
                dials,
                ..
            } => {
                dials.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                entered.notify_one();
                release.notified().await;
            }
            UdpTestMode::DnsResponse { dials } => {
                dials.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            _ => {}
        }
        match &self.mode {
            UdpTestMode::DialError | UdpTestMode::CountDialError { .. } => {
                Err(anyhow::anyhow!("UDP dial failed"))
            }
            _ => Ok(Arc::new(UdpTestTransport {
                mode: self.mode.clone(),
                relay: target,
                sent: std::sync::Mutex::new(None),
            })),
        }
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<honk_outbound::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<honk_outbound::proxy::PreparedUdpTransport> {
        let transport = self
            .dial_udp_transport(
                runtime.node.as_ref(),
                target,
                target_domain,
                connect_timeout,
            )
            .await?;
        if let UdpTestMode::PreparedCommitError { commits, .. } = &self.mode {
            let commits = Arc::clone(commits);
            return Ok(honk_outbound::proxy::PreparedUdpTransport::new(
                async move {
                    let _transport = transport;
                    commits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Err(anyhow::anyhow!(
                        "scripted prepared transport commit failure"
                    ))
                },
            ));
        }
        if let UdpTestMode::PreparedCommitHold {
            commits,
            entered,
            release,
            ..
        } = &self.mode
        {
            let commits = Arc::clone(commits);
            let entered = Arc::clone(entered);
            let release = Arc::clone(release);
            return Ok(honk_outbound::proxy::PreparedUdpTransport::new(
                async move {
                    entered.notify_one();
                    release.notified().await;
                    commits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(transport)
                },
            ));
        }
        Ok(honk_outbound::proxy::PreparedUdpTransport::ready(transport))
    }
}

pub(in crate::control) fn udp_test_forwarder() -> Arc<crate::dns::DnsResources> {
    let router = Arc::new(honk_config::dns::DnsConfig {
        routing: honk_config::dns::DnsRouting::clone(&honk_config::dns::DnsRouting {
            rules: vec![],
            fallback: "default".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    {
        let mut dns = (*(router)).clone();
        dns.cache.enabled = false;
        dns.cache.max_size = 1;
        crate::dns::fixtures::bound(
            dns,
            Arc::new(crate::dns::upstream_pool::UpstreamPool::new(&[]).unwrap()),
        )
    }
}
pub(super) fn udp_test_config(
    default_outbound: &str,
    nodes: Vec<Node>,
    groups: Vec<Group>,
) -> Config {
    let mut config = Config {
        nodes,
        groups,
        ..Default::default()
    };
    config.routing.default_outbound = if let Some(node) = config
        .nodes
        .iter()
        .find(|node| node.name == default_outbound)
        && !matches!(default_outbound, "direct" | "block")
    {
        let name = format!("{default_outbound}-route");
        config.groups.push(Group {
            name: name.clone(),
            nodes: vec![node.id],
            ..Default::default()
        });
        name
    } else {
        default_outbound.into()
    };
    config
}

pub(in crate::control) fn udp_test_node() -> Node {
    let mut node = Node {
        name: "udp-test".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(
            honk_config::types::NodeProtocol::Socks5,
        ),
        address: "127.0.0.1".into(),
        port: 9,
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

pub(super) fn udp_test_handle(
    config: Config,
    mode: UdpTestMode,
    capacity: usize,
) -> ControlPlaneHandle {
    udp_test_handle_with_reply_factory(config, mode, capacity, Arc::new(UdpTestReplySocketFactory))
}

/// Uses ControlPlane's production endpoint pool unchanged. The blocked-dial
/// death test needs this so the callback installed during ControlPlane::new
/// owns the same pool that contains the real Initializing reservation.
pub(super) fn udp_test_handle_with_default_pool(
    config: Config,
    mode: UdpTestMode,
) -> ControlPlaneHandle {
    udp_test_plane(config, mode).spawn_handle()
}

pub(super) fn udp_test_plane(config: Config, mode: UdpTestMode) -> ControlPlane {
    let router = Router::new(&config.routing.rules, &config.routing.default_outbound).unwrap();
    let mut registry = honk_outbound::proxy::ProxyRegistry::new();
    let handler = Arc::new(UdpTestHandler { mode });
    registry.register(
        honk_outbound::proxy::ProtocolEntry::new(
            honk_config::types::NodeProtocol::Socks5,
            handler.clone(),
        )
        .with_packet(handler),
    );
    ControlPlane::new_with_dns(
        config,
        Box::new(crate::ebpf::mock::MockEbpfBackend::new()),
        router,
        Arc::new(registry),
        udp_test_forwarder(),
    )
    .unwrap()
}

pub(super) fn udp_test_handle_with_reply_factory(
    config: Config,
    mode: UdpTestMode,
    capacity: usize,
    reply_socket_factory: Arc<dyn crate::control::udp_endpoint::UdpReplySocketFactory>,
) -> ControlPlaneHandle {
    let mut control_plane = udp_test_plane(config, mode);
    control_plane.udp_pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
        capacity,
        reply_socket_factory,
    ));
    control_plane.spawn_handle()
}

pub(in crate::control) fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

pub(super) async fn serve_test_udp(handle: &ControlPlaneHandle) -> anyhow::Result<()> {
    serve_test_udp_to(
        handle,
        addr("10.0.0.2:53000"),
        addr("203.0.113.2:443"),
        b"UDP test packet",
    )
    .await
}

pub(in crate::control) async fn serve_test_udp_to(
    handle: &ControlPlaneHandle,
    client: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> anyhow::Result<()> {
    let slow_permit = Arc::new(tokio::sync::Semaphore::new(1))
        .try_acquire_owned()
        .expect("test slow permit");
    let reservation = handle.udp_pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        payload,
        slow_permit,
        &handle.stats,
    );
    match reservation {
        crate::control::udp_endpoint::EndpointReservation::Initializing(lease) => {
            handle.serve_udp_connection(lease).await
        }
        crate::control::udp_endpoint::EndpointReservation::Enqueued
        | crate::control::udp_endpoint::EndpointReservation::CapacityRejected
        | crate::control::udp_endpoint::EndpointReservation::QueueFull
        | crate::control::udp_endpoint::EndpointReservation::QueueClosed
        | crate::control::udp_endpoint::EndpointReservation::IdentityMismatch => Ok(()),
    }
}

pub(super) fn assert_udp_outbound(
    stats: &Arc<StatsManager>,
    outbound: &str,
    total_connections: u32,
    active_connections: u32,
    errors: u32,
) {
    let snapshot = stats.snapshot();
    let actual = snapshot
        .get(outbound)
        .unwrap_or_else(|| panic!("missing outbound stats for {outbound}"));
    assert_eq!(actual.total_conns, total_connections);
    assert_eq!(actual.active_conns, active_connections);
    assert_eq!(actual.errors, errors);
}

pub(in crate::control) fn canonical_socks5(
    name: &str,
    address: &str,
    port: u16,
    subscription_id: Option<uuid::Uuid>,
) -> Node {
    let mut node = Node {
        name: name.to_owned(),
        address: address.to_owned(),
        port,
        outbound: OutboundConfig::from_protocol(NodeProtocol::Socks5),
        subscription_id,
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

pub(crate) fn control_plane(config: Config) -> ControlPlane {
    ControlPlane::new(
        config,
        Box::new(MockEbpfBackend::new()),
        Router::new(&[], "direct").expect("test router"),
        Arc::new(ProxyRegistry::default_resolver().expect("test proxy registry")),
    )
    .expect("test control plane")
}

pub(crate) fn tcp_slots(plane: &ControlPlane) -> Arc<tokio::sync::Semaphore> {
    Arc::clone(&plane.concurrency_limit)
}

pub(in crate::control) fn test_dns_forwarder() -> Arc<dns::DnsResources> {
    let router = Arc::new(honk_config::dns::DnsConfig {
        routing: honk_config::dns::DnsRouting::clone(&honk_config::dns::DnsRouting {
            rules: vec![],
            fallback: "default".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    let upstream_pool = Arc::new(
        dns::upstream_pool::UpstreamPool::new(&[honk_config::dns::DnsUpstream {
            name: "default".into(),
            address: "8.8.8.8:53".into(),
            protocol: honk_config::types::DnsProtocol::Udp,
            tls_server_name: None,
            outbound: None,
        }])
        .unwrap(),
    );
    {
        let mut dns = (*(router)).clone();
        dns.cache.enabled = false;
        crate::dns::fixtures::bound(dns, upstream_pool)
    }
}

pub(in crate::control) fn changed_routing_config() -> Config {
    let mut config = Config::default();
    config
        .routing
        .rules
        .push(honk_config::routing::RoutingRule {
            name: "reload-change".into(),
            condition: honk_config::routing::RoutingCondition {
                domain: vec!["reload.example".into()],
                ..Default::default()
            },
            outbound: honk_config::routing::RoutingOutbound::Simple("direct".into()),
            priority: 0,
            must: false,
            mark: None,
        });
    config
}

pub(in crate::control) fn score_reload_config(revision: u64) -> Config {
    let nodes = [("score-a", 9), ("score-b", 10)].map(|(name, port)| {
        let mut node = Node {
            name: name.into(),
            outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
            address: format!("127.0.0.1:{port}"),
            host: "127.0.0.1".into(),
            port,
            ..Default::default()
        };
        node.id = node.derive_id();
        node
    });
    let mut config = Config::default();
    config
        .routing
        .rules
        .push(honk_config::routing::RoutingRule {
            name: format!("score-reload-{revision}"),
            condition: honk_config::routing::RoutingCondition {
                domain: vec![format!("score-{revision}.example")],
                ..Default::default()
            },
            outbound: honk_config::routing::RoutingOutbound::Simple("direct".into()),
            priority: 0,
            must: false,
            mark: None,
        });
    config.nodes = nodes.to_vec();
    config.groups = vec![Group {
        name: "score".into(),
        policy: GroupPolicy::Score,
        nodes: nodes.iter().map(|node| node.id).collect(),
        ..Default::default()
    }];
    config
}

mod quic;
pub(in crate::control) use quic::{QuicStreamHold, QuicUdpMode, QuicUdpPacket, QuicUdpPeer};

#[derive(Clone, Default)]
pub(in crate::control) struct UdpDecisionLog(Arc<parking_lot::Mutex<Vec<u8>>>);

impl std::io::Write for UdpDecisionLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl UdpDecisionLog {
    #[cfg(target_os = "linux")]
    pub(in crate::control) fn warnings(&self) -> impl tracing::Subscriber + use<> {
        let writer = self.clone();
        tracing_subscriber::fmt()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish()
    }
    #[cfg(target_os = "linux")]
    pub(in crate::control) fn text(&self) -> String {
        String::from_utf8(self.0.lock().clone()).unwrap()
    }

    pub(in crate::control) fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }
    pub(in crate::control) fn matching(&self, message: &str) -> Vec<serde_json::Value> {
        self.0
            .lock()
            .split(|b| *b == b'\n')
            .filter(|row| !row.is_empty())
            .map(|row| serde_json::from_slice::<serde_json::Value>(row).unwrap())
            .filter(|row| {
                row["level"] == "DEBUG"
                    && row["fields"]["message"]
                        .as_str()
                        .is_some_and(|m| m.starts_with(message))
            })
            .map(|row| row["fields"].clone())
            .collect()
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod tun {
    use super::*;
    use std::{ffi::OsStr, os::unix::net::UnixDatagram};

    pub(crate) fn test_tun_config() -> Config {
        let mut cfg = Config::default();
        cfg.ensure_builtin_nodes();
        cfg.global.tcp_check_url.clear();
        cfg.global.udp_check_dns = Some(vec!["127.0.0.1:9".into()]);
        cfg.global.preconnect_node_count = 0;
        cfg.global.udp_warm_node_count = 0;
        cfg
    }

    pub(crate) fn nonblocking_pair() -> (Arc<UnixDatagram>, UnixDatagram) {
        let (fd, peer) = UnixDatagram::pair().unwrap();
        fd.set_nonblocking(true).unwrap();
        (Arc::new(fd), peer)
    }

    pub(crate) fn run_backend_child(
        name: &str,
        guard: &str,
        case: &str,
        backend: Option<&OsStr>,
    ) -> String {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", name, "--test-threads=1", "--nocapture"])
            .env(guard, case)
            .env_remove("HONK_UDP_IO_BACKEND");
        if let Some(value) = backend {
            cmd.env("HONK_UDP_IO_BACKEND", value);
        }
        let result = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&result.stdout);
        print!("{stdout}");
        eprint!("{}", String::from_utf8_lossy(&result.stderr));
        assert!(
            result.status.success() && stdout.contains("1 passed"),
            "{name} child {case} failed"
        );
        stdout.into_owned()
    }

    pub(crate) fn count_io_uring_fds() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                std::fs::read_link(e.path())
                    .ok()
                    .and_then(|t| t.to_str().map(|s| s.contains("io_uring")))
                    .unwrap_or(false)
            })
            .count()
    }
}
