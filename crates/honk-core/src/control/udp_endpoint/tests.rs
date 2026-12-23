use super::*;
use honk_outbound::alive::HealthSignal::TrafficFailure;
pub(super) mod closure;

#[cfg(feature = "native-api")]
mod native_flow_tests;

mod reclamation;
mod scopes;
mod score;

#[cfg(target_os = "linux")]
pub(super) mod burst;

#[derive(Debug)]
pub(super) struct BoundReplies(
    pub(super) std::collections::HashMap<(ScopeId, SocketAddr), std::net::UdpSocket>,
);

impl BoundReplies {
    pub(super) fn bind(
        bind: SocketAddr,
        scopes: &[ScopeId],
        count: usize,
    ) -> (Self, Vec<UdpSocket>) {
        let mut bound = std::collections::HashMap::new();
        let targets = (0..count)
            .map(|_| {
                let socket = std::net::UdpSocket::bind(bind).unwrap();
                socket.set_nonblocking(true).unwrap();
                for &scope in scopes {
                    bound.insert(
                        (scope, socket.local_addr().unwrap()),
                        socket.try_clone().unwrap(),
                    );
                }
                UdpSocket::from_std(socket).unwrap()
            })
            .collect();
        (Self(bound), targets)
    }
}

impl UdpReplySocketFactory for BoundReplies {
    fn create(
        &self,
        scope: ScopeId,
        source: SocketAddr,
        _: Option<&SourceWork>,
    ) -> io::Result<ReplySocketFd> {
        let socket = self
            .0
            .get(&(scope, source))
            .ok_or_else(|| io::Error::other("unreserved reply source"))?
            .try_clone()?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket).map(ReplySocketFd::Kernel)
    }
}

pub(super) fn source_reporter(
    manager: &honk_outbound::group::GroupManager,
    node: uuid::Uuid,
    family: honk_outbound::alive::IpVersion,
    original: SocketAddr,
) -> CoreFlowMeter {
    use honk_outbound::{
        alive::ProbeDomain,
        group::{ScoreSelectionContext, SelectionNetwork},
    };
    let context = ScoreSelectionContext {
        target_family: Some(family),
        target: Some(original.into()),
        ..ScoreSelectionContext::aggregate(SelectionNetwork::Udp, ProbeDomain::DataUdp, family)
    };
    let meter = CoreFlowMeter::admit(
        &manager
            .score_route_for_group("score", node, context)
            .unwrap(),
    )
    .unwrap();
    meter.setup_succeeded();
    meter
}

fn transport(
    sock: Arc<UdpSocket>,
    relay: SocketAddr,
) -> Arc<dyn honk_outbound::proxy::PacketTransport> {
    Arc::new(honk_outbound::proxy::UdpSocketTransport::new(sock, relay))
}

#[tokio::test]
async fn first_reply_metric_and_alive_reporting_are_throttled() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay = "127.0.0.1:53".parse().unwrap();
    let endpoint = UdpEndpoint::new(transport(socket, relay), relay, uuid::Uuid::new_v4());

    assert!(endpoint.take_first_reply_metric().is_some());
    assert!(endpoint.take_first_reply_metric().is_none());
    let now = monotonic_nanos();
    assert!(endpoint.take_alive_report_slot_at(now));
    let next = now + nanos_from_dur(TRAFFIC_ALIVE_REPORT_INTERVAL);
    assert!(!endpoint.take_alive_report_slot_at(next - 1));
    assert!(endpoint.take_alive_report_slot_at(next));
}

#[tokio::test]
async fn explicit_retirement_is_neutral_until_a_reply_makes_it_useful() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay = "127.0.0.1:53".parse().unwrap();
    let endpoint = UdpEndpoint::new(transport(socket, relay), relay, uuid::Uuid::new_v4());
    let result = Err(io::Error::new(io::ErrorKind::BrokenPipe, "retired"));
    endpoint.kill(true);

    assert_eq!(
        score_driver_outcome(&endpoint, &result),
        ScoreOutcome::Cancelled
    );
    endpoint.has_reply.store(true, Ordering::Relaxed);
    assert_eq!(
        score_driver_outcome(&endpoint, &result),
        ScoreOutcome::Success
    );
}

#[tokio::test]
async fn send_timeout_after_reply_is_not_idle_success() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay = "127.0.0.1:53".parse().unwrap();
    let endpoint = UdpEndpoint::new(transport(socket, relay), relay, uuid::Uuid::new_v4());

    let idle_timeout = Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
    assert_eq!(
        score_driver_outcome(&endpoint, &idle_timeout),
        ScoreOutcome::Timeout
    );
    endpoint.has_reply.store(true, Ordering::Relaxed);

    let send_timeout = Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "UDP PacketTransport send timed out",
    ));
    assert_eq!(
        score_driver_outcome(&endpoint, &send_timeout),
        ScoreOutcome::Timeout
    );

    assert_eq!(
        score_driver_outcome(
            &endpoint,
            &Err(io::Error::new(io::ErrorKind::WouldBlock, "congested")),
        ),
        ScoreOutcome::Cancelled
    );
    assert_eq!(
        score_driver_outcome(
            &endpoint,
            &Err(io::Error::from(
                honk_outbound::proxy::PacketRejection::InvalidSize,
            )),
        ),
        ScoreOutcome::Rejected
    );
    assert_eq!(
        score_driver_outcome(
            &endpoint,
            &Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                honk_outbound::proxy::TargetFailure(anyhow::anyhow!("remote refused target")),
            ))
        ),
        ScoreOutcome::TargetFailure
    );
    assert_eq!(
        score_driver_outcome(&endpoint, &idle_timeout),
        ScoreOutcome::Success
    );
}

#[test]
fn quic_stall_is_node_failure_without_overriding_neutral_boundaries() {
    let relay = make_addr("127.0.0.1", 443);
    let transport = Arc::new(ScriptedPacketTransport::new(relay, []));
    let endpoint = driver_test_endpoint(Arc::clone(&transport), relay);
    let congestion = Err(io::Error::new(io::ErrorKind::WouldBlock, "congested"));
    let idle = Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
    assert_eq!(
        score_driver_outcome(&endpoint, &congestion),
        ScoreOutcome::Cancelled
    );
    assert_eq!(
        score_driver_outcome(&endpoint, &idle),
        ScoreOutcome::Timeout
    );

    transport.stall_episode.set(42).unwrap();
    assert_eq!(
        score_driver_outcome(&endpoint, &congestion),
        ScoreOutcome::SharedNodeFailure(42)
    );
    assert_eq!(
        score_driver_outcome(&endpoint, &idle),
        ScoreOutcome::SharedNodeFailure(42)
    );
    endpoint.has_reply.store(true, Ordering::Relaxed);
    assert_eq!(
        score_driver_outcome(&endpoint, &idle),
        ScoreOutcome::SharedNodeFailure(42)
    );
    assert_eq!(
        score_driver_outcome(
            &endpoint,
            &Err(io::Error::from(
                honk_outbound::proxy::PacketRejection::InvalidSize
            )),
        ),
        ScoreOutcome::Rejected,
    );
    endpoint.kill(true);
    assert_eq!(
        score_driver_outcome(&endpoint, &idle),
        ScoreOutcome::Success
    );
    endpoint.has_reply.store(false, Ordering::Relaxed);
    assert_eq!(
        score_driver_outcome(&endpoint, &idle),
        ScoreOutcome::Cancelled
    );
}

async fn recv_and_ack(
    pool: &UdpEndpointPool,
    rx: &mut mpsc::Receiver<EndpointRemoval>,
) -> Option<EndpointRemoval> {
    let removal = rx.recv().await?;
    assert!(pool.complete_removal(
        removal.scope,
        removal.client,
        removal.dst,
        removal.owner,
        removal.generation,
        removal.packet_lineage,
    ));
    Some(removal)
}

fn try_recv_and_ack(
    pool: &UdpEndpointPool,
    rx: &mut mpsc::Receiver<EndpointRemoval>,
) -> Result<EndpointRemoval, mpsc::error::TryRecvError> {
    let removal = rx.try_recv()?;
    assert!(pool.complete_removal(
        removal.scope,
        removal.client,
        removal.dst,
        removal.owner,
        removal.generation,
        removal.packet_lineage,
    ));
    Ok(removal)
}
#[test]
fn pool_constructors_use_max_or_explicit_capacity() {
    assert_eq!(
        UdpEndpointPool::new().endpoint_slots.available_permits(),
        MAX_ENDPOINTS
    );
    assert_eq!(
        UdpEndpointPool::with_capacity_limit(3)
            .endpoint_slots
            .available_permits(),
        3
    );
    assert_eq!(
        UdpEndpointPool::with_capacity_limit(usize::MAX)
            .endpoint_slots
            .available_permits(),
        MAX_ENDPOINTS
    );
}

#[allow(clippy::too_many_arguments)]
async fn run_endpoint_driver(
    endpoint: Arc<UdpEndpoint>,
    queue_rx: mpsc::Receiver<QueuedDatagram>,
    reply_socket: Arc<UdpSocket>,
    client_addr: SocketAddr,
    client_dst: SocketAddr,
    alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
    stats: Arc<StatsManager>,
    outbound_name: String,
    first: QueuedDatagram,
    first_ack: oneshot::Sender<io::Result<()>>,
) -> io::Result<()> {
    let outbound_tracker = stats.outbound_tracker(&outbound_name, crate::stats::OutboundKind::Node);
    super::run_endpoint_driver(
        UdpDriverContext {
            bare_idle: None,
            endpoint,
            queue_rx,
            reply_socket: Arc::new(ReplySocket::untracked(ScopeId::HOST, reply_socket)),
            pool: Arc::new(UdpEndpointPool::with_capacity_limit(1)),
            client_addr,
            client_dst,
            alive_set,
            stats,
            outbound_tracker,
            health_family: honk_outbound::alive::IpVersion::V4,
        },
        UdpDriverStart {
            first,
            followers: Vec::new(),
        },
        |result| drop(first_ack.send(result)),
    )
    .await
    .result
}

fn make_addr(ip: &str, port: u16) -> SocketAddr {
    format!("{}:{}", ip, port).parse().unwrap()
}

#[derive(Debug)]
enum DriverSendAction {
    Ok,
    Error,
    CarrierLost,
    Rejected,
    Congestion,
    Panic,
    Pending,
    WaitThenOk(Arc<tokio::sync::Notify>),
    WaitThenError(Arc<tokio::sync::Notify>),
}

#[derive(Debug)]
enum DriverReceiveAction {
    Pending,
    AfterSignal {
        source: oneshot::Receiver<SocketAddr>,
        received: oneshot::Sender<()>,
    },
    Error,
    CarrierLost,
    Packet {
        data: Vec<u8>,
        source: SocketAddr,
    },
    WaitThenError(Arc<tokio::sync::Notify>),
}

#[derive(Debug)]
struct ScriptedPacketTransport {
    relay: SocketAddr,
    actions: Mutex<std::collections::VecDeque<DriverSendAction>>,
    recv_actions: Mutex<std::collections::VecDeque<DriverReceiveAction>>,
    sent: Mutex<Vec<Vec<u8>>>,
    confirmed_sends: std::sync::atomic::AtomicUsize,
    send_progress: tokio::sync::Notify,
    allows_full_cone_replies: bool,
    packet_local_size: bool,
    stall_episode: std::sync::OnceLock<u64>,
}

impl ScriptedPacketTransport {
    fn new(relay: SocketAddr, actions: impl IntoIterator<Item = DriverSendAction>) -> Self {
        Self::with_receive_actions(relay, actions, [])
    }

    fn with_receive_actions(
        relay: SocketAddr,
        send_actions: impl IntoIterator<Item = DriverSendAction>,
        recv_actions: impl IntoIterator<Item = DriverReceiveAction>,
    ) -> Self {
        Self {
            relay,
            actions: Mutex::new(send_actions.into_iter().collect()),
            recv_actions: Mutex::new(recv_actions.into_iter().collect()),
            sent: Mutex::new(Vec::new()),
            confirmed_sends: std::sync::atomic::AtomicUsize::new(0),
            send_progress: tokio::sync::Notify::new(),
            allows_full_cone_replies: false,
            packet_local_size: false,
            stall_episode: Default::default(),
        }
    }

    fn allowing_full_cone_replies(mut self) -> Self {
        self.allows_full_cone_replies = true;
        self
    }

    fn sent_packets(&self) -> Vec<Vec<u8>> {
        self.sent.lock().clone()
    }

    fn confirmed_send_count(&self) -> usize {
        self.confirmed_sends
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn wait_for_send_count(&self, count: usize) {
        loop {
            if self.sent.lock().len() >= count {
                return;
            }
            self.send_progress.notified().await;
        }
    }
}

impl honk_outbound::proxy::PacketTransport for ScriptedPacketTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.relay
    }

    fn quic_stall_episode(&self) -> Option<u64> {
        self.stall_episode.get().copied()
    }

    fn allows_full_cone_replies(&self) -> bool {
        self.allows_full_cone_replies
    }

    fn size_rejection_is_packet_local(&self) -> bool {
        self.packet_local_size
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
            if send.confirmed {
                self.confirmed_sends
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let data = send.data;
            self.sent.lock().push(data.to_vec());
            self.send_progress.notify_waiters();
            let action = self
                .actions
                .lock()
                .pop_front()
                .unwrap_or(DriverSendAction::Ok);
            match action {
                DriverSendAction::Ok => Ok(()),
                DriverSendAction::Error => Err(io::Error::other("scripted UDP send failure")),
                DriverSendAction::CarrierLost => Err(io::Error::other(
                    honk_outbound::proxy::NodeFailure(anyhow::anyhow!("carrier lost")),
                )),
                DriverSendAction::Congestion => Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "scripted UDP send congestion",
                )),
                DriverSendAction::Rejected => Err(io::Error::from(
                    honk_outbound::proxy::PacketRejection::InvalidSize,
                )),
                DriverSendAction::Panic => panic!("scripted UDP send panic"),
                DriverSendAction::Pending => std::future::pending::<io::Result<()>>().await,
                DriverSendAction::WaitThenOk(release) => {
                    release.notified().await;
                    Ok(())
                }
                DriverSendAction::WaitThenError(release) => {
                    release.notified().await;
                    Err(io::Error::other("released scripted UDP send failure"))
                }
            }
        })
    }

    fn receive<'a>(
        &'a self,
        mut slots: honk_outbound::proxy::PacketSlots<'a>,
    ) -> honk_outbound::proxy::RecvUdpFuture<'a> {
        honk_outbound::proxy::RecvUdpFuture::new(async move {
            let buf = slots.first()?;
            let result: std::io::Result<(usize, std::net::SocketAddr)> = async {
                let action = self
                    .recv_actions
                    .lock()
                    .pop_front()
                    .unwrap_or(DriverReceiveAction::Pending);
                match action {
                    DriverReceiveAction::Pending => {
                        std::future::pending::<io::Result<(usize, SocketAddr)>>().await
                    }
                    DriverReceiveAction::AfterSignal { source, received } => {
                        let from = source.await.unwrap();
                        received.send(()).unwrap();
                        Ok((0, from))
                    }
                    DriverReceiveAction::Error => {
                        Err(io::Error::other("scripted UDP receive failure"))
                    }
                    DriverReceiveAction::CarrierLost => Err(io::Error::other(
                        honk_outbound::proxy::NodeFailure(anyhow::anyhow!("lost receive carrier")),
                    )),
                    DriverReceiveAction::Packet { data, source } => {
                        buf[..data.len()].copy_from_slice(&data);
                        Ok((data.len(), source))
                    }
                    DriverReceiveAction::WaitThenError(release) => {
                        release.notified().await;
                        Err(io::Error::other("released scripted UDP receive failure"))
                    }
                }
            }
            .await;
            Ok(slots.filled(result?))
        })
    }
}

pub(super) fn reserve_lease(
    pool: &Arc<UdpEndpointPool>,
    stats: &StatsManager,
    scope: ScopeId,
    client: SocketAddr,
    dst: SocketAddr,
    data: &[u8],
) -> UdpInitLease {
    let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let EndpointReservation::Initializing(lease) =
        pool.reserve_or_enqueue(scope, client, dst, data, permit, stats)
    else {
        panic!("expected a vacant endpoint")
    };
    lease
}

pub(super) async fn start_driver(
    pool: &Arc<UdpEndpointPool>,
    lease: &mut UdpInitLease,
    endpoint: Arc<UdpEndpoint>,
    reply: Arc<ReplySocket>,
    alive: Arc<honk_outbound::alive::AliveDialerSet>,
    stats: &Arc<StatsManager>,
    outbound: &str,
) -> super::driver::UdpDriverHandle {
    let queue = lease.take_queue_receiver().unwrap();
    let mut driver = pool.spawn_driver(
        lease.scope(),
        lease.client_addr(),
        lease.original_dst(),
        lease.generation(),
        lease.decision_token(),
        endpoint.clone(),
        queue,
        reply,
        alive,
        stats.clone(),
        stats.outbound_tracker(outbound, crate::stats::OutboundKind::Node),
    );
    driver.wait_ready().await.unwrap();
    assert!(lease.commit_ready(endpoint));
    driver.start(lease.take_first().unwrap()).unwrap();
    driver
}

fn reserve_driver_packets(
    pool: &Arc<UdpEndpointPool>,
    stats: &StatsManager,
    client: SocketAddr,
    dst: SocketAddr,
    first_data: &[u8],
    followers: &[&[u8]],
) -> (QueuedDatagram, mpsc::Receiver<QueuedDatagram>) {
    let mut lease = reserve_lease(pool, stats, ScopeId::HOST, client, dst, first_data);
    for follower in followers {
        let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        assert!(matches!(
            pool.reserve_or_enqueue(
                honk_datapath::ScopeId::HOST,
                client,
                dst,
                follower,
                slow_permit,
                stats
            ),
            EndpointReservation::Enqueued
        ));
    }
    let queue_rx = lease.take_queue_receiver().unwrap();
    let first = lease.take_first().unwrap();
    // The direct worker tests drive `run_endpoint_driver`; dropping the
    // uncommitted lease closes the producer while preserving queued FIFO
    // messages in the receiver.
    drop(lease);
    (first, queue_rx)
}

const TEST_NODE_ID: uuid::Uuid = uuid::Uuid::from_u128(0x7e57);
const DEAD_NODE_ID: uuid::Uuid = uuid::Uuid::from_u128(0xdead);
const OTHER_NODE_ID: uuid::Uuid = uuid::Uuid::from_u128(0x07e4);
const JANITOR_NODE_ID: uuid::Uuid = uuid::Uuid::from_u128(0x9a17);

fn driver_test_endpoint(
    transport: Arc<ScriptedPacketTransport>,
    relay: SocketAddr,
) -> Arc<UdpEndpoint> {
    let transport: Arc<dyn honk_outbound::proxy::PacketTransport> = transport;
    Arc::new(UdpEndpoint::new(transport, relay, TEST_NODE_ID))
}

#[test]
fn fixed_peer_validation_survives_establishment() {
    let expected = make_addr("192.0.2.1", 53);
    let unexpected = make_addr("192.0.2.2", 53);
    let transport = Arc::new(ScriptedPacketTransport::new(expected, []));
    let endpoint = driver_test_endpoint(transport, expected);
    endpoint.record_pending_reply_peer(expected);
    assert!(endpoint.validate_reply_peer(expected));
    endpoint.mark_reply();
    assert!(!endpoint.validate_reply_peer(unexpected));
}

async fn test_reply_socket() -> Arc<UdpSocket> {
    Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap())
}

#[derive(Debug)]
struct InjectedReplySocketFactory {
    sockets: Mutex<std::collections::HashMap<(ScopeId, SocketAddr), std::net::UdpSocket>>,
    created: Mutex<Vec<SocketAddr>>,
}

impl InjectedReplySocketFactory {
    fn new(scope: ScopeId, sockets: impl IntoIterator<Item = std::net::UdpSocket>) -> Self {
        Self::from_scoped_sockets(sockets.into_iter().map(|socket| (scope, socket)))
    }

    fn from_scoped_sockets(
        sockets: impl IntoIterator<Item = (ScopeId, std::net::UdpSocket)>,
    ) -> Self {
        Self {
            sockets: Mutex::new(
                sockets
                    .into_iter()
                    .map(|(scope, socket)| ((scope, socket.local_addr().unwrap()), socket))
                    .collect(),
            ),
            created: Mutex::new(Vec::new()),
        }
    }

    fn created(&self) -> Vec<SocketAddr> {
        self.created.lock().clone()
    }
}

impl UdpReplySocketFactory for InjectedReplySocketFactory {
    fn create(
        &self,
        scope: ScopeId,
        source: SocketAddr,
        _packet_source: Option<&SourceWork>,
    ) -> io::Result<ReplySocketFd> {
        let socket = self
            .sockets
            .lock()
            .remove(&(scope, source))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no injected reply socket for {source}"),
                )
            })?;
        socket.set_nonblocking(true)?;
        self.created.lock().push(source);
        UdpSocket::from_std(socket).map(ReplySocketFd::Kernel)
    }
}

#[tokio::test]
async fn local_reply_socket_failure_is_not_outbound() -> anyhow::Result<()> {
    let mut config = honk_config::Config::default();
    config.ensure_builtin_nodes();
    config.global.dial_mode = "ip".into();
    config.routing.default_outbound = "direct".into();
    let mut handle = crate::control::tests::support::control_plane(config).spawn_handle();
    let scope = ScopeId::allocate().unwrap();
    let target = test_reply_socket().await.local_addr()?;
    handle.udp_pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
        1,
        Arc::new(InjectedReplySocketFactory::new(scope, [])),
    ));
    let pool = &handle.udp_pool;
    let EndpointReservation::Initializing(mut lease) = pool.reserve_or_enqueue_at(
        scope,
        make_addr("127.0.0.1", 40001),
        target,
        b"request",
        None,
        UdpFlowOwner::packet(),
        pool.initialization_epoch(),
        Arc::new(Semaphore::new(1)).try_acquire_owned()?,
        queue_now(),
        &handle.stats,
    ) else {
        panic!("fresh packet lease")
    };
    lease.packet_dscp = Some(0);
    let error = handle.serve_udp_connection(lease).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::AddrNotAvailable
    );
    assert_eq!(handle.stats.udp_snapshot().reply_ready_latency.count, 1);
    assert_eq!(handle.stats.snapshot()["direct"].errors, 0);
    Ok(())
}

#[test]
fn kernel_reply_factory_rejects_non_host_scope_and_refunds_credit() {
    let slots = Arc::new(Semaphore::new(1));
    let Err(error) = ReplySocket::create(
        &SystemUdpReplySocketFactory,
        &slots,
        ScopeId::allocate().unwrap(),
        make_addr("127.0.0.1", 12345),
        None,
    ) else {
        panic!("kernel factory accepted a foreign scope");
    };
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test]
async fn foreign_reply_transports_isolate_scopes_under_one_global_cap() {
    let full = MAX_REPLY_SOCKETS_PER_ENDPOINT;
    let scopes: Vec<_> = (0..=full).map(|_| ScopeId::allocate().unwrap()).collect();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let source = socket.local_addr().unwrap();
    let factory = Arc::new(InjectedReplySocketFactory::from_scoped_sockets(
        scopes
            .iter()
            .map(|scope| (*scope, socket.try_clone().unwrap())),
    ));
    let pool = UdpEndpointPool::with_reply_socket_factory(1, factory.clone());
    let primary = pool.create_reply_socket(scopes[0], source, None).unwrap();
    let foreign = &pool.foreign_replies;
    let first = foreign.get(scopes[1], source, None).unwrap();
    let second = foreign.get(scopes[2], source, None).unwrap();
    assert!(Arc::ptr_eq(
        &first,
        &foreign.get(scopes[1], source, None).unwrap()
    ));
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!((first.scope(), second.scope()), (scopes[1], scopes[2]));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0; 16];
    for (reply, payload) in [
        (&first, b"first".as_slice()),
        (&second, b"second".as_slice()),
    ] {
        assert_eq!(
            reply
                .send_to(payload, client.local_addr().unwrap())
                .await
                .unwrap(),
            payload.len()
        );
        let (n, peer) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((&buf[..n], peer), (payload, source));
    }
    drop((first, second));
    for &scope in &scopes[3..full] {
        foreign.get(scope, source, None).unwrap();
    }
    assert_eq!(foreign.available_slots(), 0);
    foreign.get(scopes[full], source, None).unwrap();
    let mut expected: Vec<_> = scopes[1..full]
        .iter()
        .map(|scope| (*scope, source))
        .collect();
    expected.swap(0, 1);
    expected.remove(0);
    expected.push((scopes[full], source));
    assert_eq!(foreign.cached(), expected);
    assert_eq!(factory.created().len(), full + 1);
    assert_eq!(foreign.available_slots(), 0);
    drop(primary);
    foreign.clear();
    assert_eq!(foreign.available_slots(), full);
}

#[tokio::test]
async fn reply_socket_credits_cover_retained_teardown_sockets() {
    let sockets: Vec<_> = (0..=MAX_REPLY_SOCKETS_PER_ENDPOINT)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let sources: Vec<_> = sockets
        .iter()
        .map(|socket| socket.local_addr().unwrap())
        .collect();
    let factory = Arc::new(InjectedReplySocketFactory::new(ScopeId::HOST, sockets));
    let pool = UdpEndpointPool::with_reply_socket_factory(1, factory.clone());
    let mut retained: Vec<_> = sources[..MAX_REPLY_SOCKETS_PER_ENDPOINT]
        .iter()
        .map(|source| {
            pool.create_reply_socket(ScopeId::HOST, *source, None)
                .unwrap()
        })
        .collect();
    let Err(error) =
        pool.create_reply_socket(ScopeId::HOST, sources[MAX_REPLY_SOCKETS_PER_ENDPOINT], None)
    else {
        panic!("reply socket budget admitted a ninth retained descriptor");
    };
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(factory.created().len(), MAX_REPLY_SOCKETS_PER_ENDPOINT);
    retained.pop();
    pool.create_reply_socket(ScopeId::HOST, sources[MAX_REPLY_SOCKETS_PER_ENDPOINT], None)
        .unwrap();
}

#[tokio::test]
async fn foreign_reply_sockets_share_reuse_and_yield_to_primaries() {
    let full = MAX_REPLY_SOCKETS_PER_ENDPOINT;
    let sockets: Vec<_> = (0..=full + 1)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let sources: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    // Each injected socket is single-use: a cache hit or an eviction done in
    // the wrong order fails the lookup instead of quietly passing.
    let pool = UdpEndpointPool::with_reply_socket_factory(
        1,
        Arc::new(InjectedReplySocketFactory::new(ScopeId::HOST, sockets)),
    );
    let primary = pool
        .create_reply_socket(ScopeId::HOST, sources[0], None)
        .unwrap();
    let foreign = &pool.foreign_replies;
    assert_eq!(foreign.available_slots(), full - 1);

    let first = foreign.get(ScopeId::HOST, sources[1], None).unwrap();
    assert!(Arc::ptr_eq(
        &first,
        &foreign.get(ScopeId::HOST, sources[1], None).unwrap()
    ));
    for source in &sources[2..full] {
        foreign.get(ScopeId::HOST, *source, None).unwrap();
    }
    foreign.get(ScopeId::HOST, sources[1], None).unwrap();
    let mut expected: Vec<_> = sources[1..full]
        .iter()
        .map(|source| (ScopeId::HOST, *source))
        .collect();
    expected.rotate_left(1);
    assert_eq!(foreign.cached(), expected);

    // Primary + full cache use every permit: the new peer closes the oldest.
    foreign.get(ScopeId::HOST, sources[full], None).unwrap();
    expected.remove(0);
    expected.push((ScopeId::HOST, sources[full]));
    assert_eq!(foreign.cached(), expected);
    assert_eq!(foreign.available_slots(), 0);

    // A primary that finds no permit takes one from the least recent foreign socket.
    let second_primary = pool
        .create_reply_socket(ScopeId::HOST, sources[full + 1], None)
        .unwrap();
    expected.remove(0);
    assert_eq!(foreign.cached(), expected);
    drop((primary, second_primary));
    assert_eq!(foreign.available_slots(), 2);
    drop(first);
    foreign.clear();
    assert_eq!(foreign.available_slots(), full);
}

#[tokio::test]
async fn foreign_reply_sockets_reclaim_past_a_pinned_victim() {
    let full = MAX_REPLY_SOCKETS_PER_ENDPOINT;
    let sockets: Vec<_> = (0..=full)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let sources: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    let pool = UdpEndpointPool::with_reply_socket_factory(
        1,
        Arc::new(InjectedReplySocketFactory::new(ScopeId::HOST, sockets)),
    );
    let primary = pool
        .create_reply_socket(ScopeId::HOST, sources[0], None)
        .unwrap();
    let foreign = &pool.foreign_replies;
    // Holding this Arc keeps the least recently used socket's permit occupied
    // even after the cache evicts it, so one eviction cannot admit a primary.
    let pinned = foreign.get(ScopeId::HOST, sources[1], None).unwrap();
    for source in &sources[2..full] {
        foreign.get(ScopeId::HOST, *source, None).unwrap();
    }
    assert_eq!(foreign.available_slots(), 0);
    let second_primary = pool
        .create_reply_socket(ScopeId::HOST, sources[full], None)
        .unwrap();
    assert_eq!(
        foreign.cached(),
        sources[3..full]
            .iter()
            .map(|source| (ScopeId::HOST, *source))
            .collect::<Vec<_>>()
    );
    drop((primary, second_primary, pinned));
    foreign.clear();
    assert_eq!(foreign.available_slots(), full);
}

#[tokio::test(start_paused = true)]
async fn foreign_reply_sockets_expire_when_a_peer_stops_replying() {
    let sockets: Vec<_> = (0..3)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let sources: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    let pool = UdpEndpointPool::with_reply_socket_factory(
        2,
        Arc::new(InjectedReplySocketFactory::new(ScopeId::HOST, sockets)),
    );
    let foreign = &pool.foreign_replies;
    foreign.get(ScopeId::HOST, sources[0], None).unwrap();
    foreign.get(ScopeId::HOST, sources[1], None).unwrap();
    tokio::time::advance(DEFAULT_NAT_TIMEOUT).await;
    foreign.get(ScopeId::HOST, sources[1], None).unwrap();
    assert_eq!(pool.janitor_cycle(), 0);
    assert_eq!(foreign.cached(), vec![(ScopeId::HOST, sources[1])]);
    tokio::time::advance(DEFAULT_NAT_TIMEOUT).await;
    assert_eq!(pool.janitor_cycle(), 0);
    assert!(foreign.cached().is_empty());
    assert_eq!(
        foreign.available_slots(),
        MAX_REPLY_SOCKETS_PER_ENDPOINT * 2
    );
}

fn commit_ready(
    pool: &Arc<UdpEndpointPool>,
    client: SocketAddr,
    dst: SocketAddr,
    proxy_socket: Arc<dyn honk_outbound::proxy::PacketTransport>,
    relay: SocketAddr,
    node_id: uuid::Uuid,
) -> Arc<UdpEndpoint> {
    let stats = StatsManager::new();
    let slow_permit = Arc::new(Semaphore::new(1))
        .try_acquire_owned()
        .expect("test slow permit");
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"test",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("expected a new initializer lease"),
    };
    let endpoint = Arc::new(UdpEndpoint::new(proxy_socket, relay, node_id));
    assert!(lease.commit_ready(Arc::clone(&endpoint)));
    endpoint
}

#[test]
fn test_endpoint_key() {
    // Key is (client, dst) not (client, relay)
    let a = EndpointKey::new(
        honk_datapath::ScopeId::HOST,
        make_addr("1.2.3.4", 80),
        make_addr("5.6.7.8", 443),
        None,
    );
    let b = EndpointKey::new(
        honk_datapath::ScopeId::HOST,
        make_addr("1.2.3.4", 80),
        make_addr("5.6.7.8", 443),
        None,
    );
    let c = EndpointKey::new(
        honk_datapath::ScopeId::HOST,
        make_addr("1.2.3.5", 80),
        make_addr("5.6.7.8", 443),
        None,
    );
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn test_endpoint_key_ipv6() {
    let a = EndpointKey::new(
        honk_datapath::ScopeId::HOST,
        make_addr("[2001:db8::1]", 8080),
        make_addr("[2001:db8::2]", 9090),
        None,
    );
    let b = EndpointKey::new(
        honk_datapath::ScopeId::HOST,
        make_addr("[2001:db8::1]", 8080),
        make_addr("[2001:db8::2]", 9090),
        None,
    );
    assert_eq!(a, b);
}

#[test]
fn test_pool_empty_operations() {
    let pool = UdpEndpointPool::new();
    assert!(pool.is_empty());
    assert_eq!(pool.len(), 0);
    assert_eq!(pool.janitor_cycle(), 0);
}

#[test]
fn test_pool_get() {
    let pool = UdpEndpointPool::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    assert!(
        pool.get(honk_datapath::ScopeId::HOST, client, dst)
            .is_none()
    );
}

#[test]
fn udp_init_lease_reserves_one_initializing_incarnation_per_key() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let first_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let first = pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        first_permit,
        &stats,
    );
    assert!(matches!(first, EndpointReservation::Initializing(_)));

    let follower_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    assert!(matches!(
        pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"follower",
            follower_permit,
            &stats
        ),
        EndpointReservation::Enqueued
    ));
    assert_eq!(pool.len(), 1);
}

#[test]
fn initializing_raw_dns_owner_and_epoch_must_match_before_enqueue() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.20", 53000);
    let dst = make_addr("203.0.113.53", 53);
    let expected_epoch = pool.initialization_epoch();
    let permit = || Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let lease = match pool.reserve_or_enqueue_at(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        Some(RawDnsRoute::Group("alpha")),
        UdpFlowOwner::new(0, None).unwrap(),
        expected_epoch,
        permit(),
        queue_now(),
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("raw DNS packet must reserve a cold initializer"),
    };

    assert!(matches!(
        pool.reserve_or_enqueue_at(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"wrong group",
            Some(RawDnsRoute::Group("beta")),
            UdpFlowOwner::new(0, None).unwrap(),
            expected_epoch,
            permit(),
            queue_now(),
            &stats,
        ),
        EndpointReservation::IdentityMismatch
    ));
    assert!(matches!(
        pool.reserve_or_enqueue_at(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"ordinary",
            None,
            UdpFlowOwner::new(0, None).unwrap(),
            expected_epoch,
            permit(),
            queue_now(),
            &stats,
        ),
        EndpointReservation::IdentityMismatch
    ));
    assert!(matches!(
        pool.reserve_or_enqueue_at(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"same group",
            Some(RawDnsRoute::Group("alpha")),
            UdpFlowOwner::new(0, None).unwrap(),
            expected_epoch,
            permit(),
            queue_now(),
            &stats,
        ),
        EndpointReservation::Enqueued
    ));

    pool.advance_initialization_epoch(false);
    assert!(matches!(
        pool.reserve_or_enqueue_at(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"crossed reload",
            Some(RawDnsRoute::Group("alpha")),
            UdpFlowOwner::new(0, None).unwrap(),
            expected_epoch,
            permit(),
            queue_now(),
            &stats,
        ),
        EndpointReservation::QueueClosed
    ));
    drop(lease);
}

#[test]
fn ready_raw_dns_owner_survives_epoch_but_rejects_other_owners() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.21", 53000);
    let dst = make_addr("203.0.113.53", 53);
    let expected_epoch = pool.initialization_epoch();
    let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue_at(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        Some(RawDnsRoute::Group("alpha")),
        UdpFlowOwner::new(0, None).unwrap(),
        expected_epoch,
        permit,
        queue_now(),
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("raw DNS packet must reserve a cold initializer"),
    };
    let relay = make_addr("127.0.0.1", 9);
    let endpoint = driver_test_endpoint(Arc::new(ScriptedPacketTransport::new(relay, [])), relay);
    assert!(lease.commit_ready(endpoint));
    pool.advance_initialization_epoch(false);

    assert!(matches!(
        pool.fast_path_enqueue_at(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"same group",
            Some(RawDnsRoute::Group("alpha")),
            queue_now(),
            &stats,
        ),
        Some(EndpointReservation::Enqueued)
    ));
    for owner in [None, Some(RawDnsRoute::Group("beta"))] {
        assert!(matches!(
            pool.fast_path_enqueue_at(
                honk_datapath::ScopeId::HOST,
                client,
                dst,
                b"wrong owner",
                owner,
                queue_now(),
                &stats,
            ),
            Some(EndpointReservation::IdentityMismatch)
        ));
    }
    drop(lease);
}

#[test]
fn raw_direct_dns_mark_is_part_of_initializing_and_ready_identity() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.22", 53000);
    let dst = make_addr("203.0.113.53", 53);
    let permit = || Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue_at(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        Some(RawDnsRoute::Direct(0x200)),
        UdpFlowOwner::new(0, None).unwrap(),
        pool.initialization_epoch(),
        permit(),
        queue_now(),
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("first marked DNS packet must reserve its owner"),
    };
    for owner in [RawDnsRoute::Direct(0x300), RawDnsRoute::Group("direct")] {
        assert!(matches!(
            pool.reserve_or_enqueue_at(
                honk_datapath::ScopeId::HOST,
                client,
                dst,
                b"wrong mark",
                Some(owner),
                UdpFlowOwner::new(0, None).unwrap(),
                pool.initialization_epoch(),
                permit(),
                queue_now(),
                &stats,
            ),
            EndpointReservation::IdentityMismatch
        ));
    }
    assert_eq!(lease.raw_dns_route(), Some(RawDnsRoute::Direct(0x200)));
    let relay = make_addr("127.0.0.1", 9);
    let endpoint = driver_test_endpoint(Arc::new(ScriptedPacketTransport::new(relay, [])), relay);
    assert!(lease.commit_ready(endpoint));
    assert!(matches!(
        pool.fast_path_enqueue_at(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"wrong mark",
            Some(RawDnsRoute::Direct(0x300)),
            queue_now(),
            &stats,
        ),
        Some(EndpointReservation::IdentityMismatch)
    ));
    assert!(matches!(
        pool.fast_path_enqueue_at(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"same mark",
            Some(RawDnsRoute::Direct(0x200)),
            queue_now(),
            &stats,
        ),
        Some(EndpointReservation::Enqueued)
    ));
}

#[test]
fn udp_init_lease_old_generation_cannot_remove_replacement() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let first_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let first = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"old",
        first_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("first reservation must initialize"),
    };
    let key = first.key;
    let old_generation = first.generation();
    let old_token = first.decision_token();
    drop(first);

    let replacement_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let replacement = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"replacement",
        replacement_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("replacement reservation must initialize"),
    };
    pool.retire_if_same(key, old_token, old_generation);
    assert_eq!(pool.len(), 1, "old cleanup must not remove replacement");
    drop(replacement);
    assert!(pool.is_empty());
}

#[test]
fn udp_owned_admission_transfers_allocations_and_preserves_identity() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 443);
    let slow_slots = Arc::new(Semaphore::new(1));
    let payload = Bytes::from(vec![0x41; 37]);
    let payload_ptr = payload.as_ptr();
    let slow_permit = slow_slots.clone().try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_owned_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        payload,
        41,
        None,
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("owned first payload must initialize"),
    };
    assert_eq!(lease.first_payload().as_ptr(), payload_ptr);
    assert_eq!(lease.decision_token(), 41);
    assert_eq!(slow_slots.available_permits(), 0);
    assert_eq!(
        pool.global_payload_bytes.available_permits(),
        GLOBAL_PAYLOAD_CAPACITY - 37
    );

    let mut receiver = lease.take_queue_receiver().unwrap();
    let follower = Bytes::from(vec![0x42; 19]);
    let follower_ptr = follower.as_ptr();
    let follower_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    assert!(matches!(
        pool.reserve_owned_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            follower,
            41,
            Some(lease.generation()),
            follower_permit,
            &stats,
        ),
        EndpointReservation::Enqueued
    ));
    let queued = receiver.try_recv().unwrap();
    assert_eq!(queued.data.as_ptr(), follower_ptr);
    drop(queued);
    drop(lease.take_first());
    drop(lease);
    assert_eq!(slow_slots.available_permits(), 1);
    assert_eq!(
        pool.global_payload_bytes.available_permits(),
        GLOBAL_PAYLOAD_CAPACITY
    );
}

#[test]
fn udp_retiring_tombstone_requires_exact_ack_before_tuple_reuse() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 443);
    let (removed_tx, mut removed_rx) = mpsc::channel(4);
    pool.set_remove_sink(removed_tx);
    assert!(!pool.contains(honk_datapath::ScopeId::HOST, client, dst, None));
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let lease = match pool.reserve_owned_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        Bytes::from_static(b"held"),
        77,
        None,
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("staged payload must initialize"),
    };
    let generation = lease.generation();
    assert!(
        pool.contains(honk_datapath::ScopeId::HOST, client, dst, None),
        "Initializing already owns Endpoint execution"
    );
    assert!(pool.retire_staged_identity(honk_datapath::ScopeId::HOST, client, dst, 77, generation));
    assert!(!lease.still_initializing());
    assert!(
        pool.contains(honk_datapath::ScopeId::HOST, client, dst, None),
        "Retiring must not migrate to Core"
    );
    assert!(matches!(
        pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"too-early",
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            &stats,
        ),
        EndpointReservation::QueueClosed
    ));
    assert!(!pool.complete_removal(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        UdpFlowOwner::new(78, None).unwrap(),
        generation,
        None,
    ));
    assert!(!pool.complete_removal(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        UdpFlowOwner::new(77, None).unwrap(),
        generation + 1,
        None,
    ));
    let removal = removed_rx.try_recv().unwrap();
    assert_eq!(removal.owner.token, 77);
    assert_eq!(removal.generation, generation);
    assert!(pool.complete_removal(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        UdpFlowOwner::new(77, None).unwrap(),
        generation,
        None,
    ));
    assert!(!pool.contains(honk_datapath::ScopeId::HOST, client, dst, None));

    let replacement = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"replacement",
        Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("acknowledged tombstone must allow replacement"),
    };
    assert_ne!(replacement.generation(), generation);
    assert!(!pool.complete_removal(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        UdpFlowOwner::new(77, None).unwrap(),
        generation,
        None,
    ));
    assert!(replacement.still_initializing());
    drop(replacement);
    let replacement_removal = removed_rx.try_recv().unwrap();
    assert!(pool.complete_removal(
        replacement_removal.scope,
        replacement_removal.client,
        replacement_removal.dst,
        replacement_removal.owner,
        replacement_removal.generation,
        replacement_removal.packet_lineage,
    ));
}

#[test]
fn udp_kernel_incarnation_survives_ready_and_dirty_retirement() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let first_dst = make_addr("8.8.8.8", 443);
    let second_dst = make_addr("8.8.4.4", 443);
    let (tx, mut rx) = mpsc::channel(1);
    pool.set_remove_sink(tx);
    for (dst, incarnation, ready) in [(first_dst, 41, true), (second_dst, 42, false)] {
        let mut lease = match pool.reserve_or_enqueue_at(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"first",
            None,
            UdpFlowOwner::new(0, Some(incarnation)).unwrap(),
            pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &stats,
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("fresh ordinary incarnation must reserve"),
        };
        assert_eq!(lease.owner().incarnation(), Some(incarnation));
        if ready {
            let endpoint =
                driver_test_endpoint(Arc::new(ScriptedPacketTransport::new(dst, [])), dst);
            assert!(lease.commit_ready(endpoint));
            assert_eq!(
                pool.endpoints
                    .get(&lease.key)
                    .unwrap()
                    .owner()
                    .incarnation(),
                Some(incarnation)
            );
            pool.remove(honk_datapath::ScopeId::HOST, client, dst);
        }
        drop(lease);
    }
    let first = rx.try_recv().unwrap();
    assert_eq!(first.owner.incarnation(), Some(41));
    assert_eq!(first.owner.token, 0);
    assert!(!pool.complete_removal(
        honk_datapath::ScopeId::HOST,
        client,
        first_dst,
        UdpFlowOwner::new(0, Some(42)).unwrap(),
        first.generation,
        None,
    ));
    pool.finish_removal(&first, true);
    pool.flush_removal_dirty();
    let second = rx.try_recv().unwrap();
    assert_eq!(second.owner.incarnation(), Some(42));
    assert_eq!(second.owner.token, 0);
    pool.finish_removal(&second, true);
    assert!(pool.endpoints.is_empty());
}

#[test]
fn stateless_udp_retirement_has_no_kernel_flow_identity() {
    for (client_port, dst_port) in [(12345, 53), (53, 443)] {
        let pool = Arc::new(UdpEndpointPool::new());
        let stats = StatsManager::new();
        let client = make_addr("10.0.0.1", client_port);
        let dst = make_addr("8.8.8.8", dst_port);
        let (tx, mut rx) = mpsc::channel(1);
        pool.set_remove_sink(tx);
        assert!(matches!(
            pool.reserve_or_enqueue_at(
                honk_datapath::ScopeId::HOST,
                client,
                dst,
                b"malformed DNS",
                None,
                UdpFlowOwner::new(0, Some(41)).unwrap(),
                pool.initialization_epoch(),
                Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
                queue_now(),
                &stats,
            ),
            EndpointReservation::IdentityMismatch
        ));
        let lease = match pool.reserve_or_enqueue_at(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"malformed DNS",
            None,
            UdpFlowOwner::new(0, None).unwrap(),
            pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &stats,
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("stateless UDP must reserve without conn-state authority"),
        };
        assert_eq!(lease.owner().incarnation(), None);
        drop(lease);
        let removal = rx.try_recv().unwrap();
        assert_eq!(removal.owner.incarnation(), None);
        assert_eq!(removal.reason, RemovalReason::RawDnsEndpointRetired);
        pool.finish_removal(&removal, true);
    }
}

#[test]
fn source53_staged_udp_keeps_token_and_incarnation_proof() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 53);
    let dst = make_addr("8.8.8.8", 443);
    let (tx, mut rx) = mpsc::channel(1);
    pool.set_remove_sink(tx);
    let permit = || Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let lease = match pool.reserve_owned_or_enqueue_at(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        Bytes::from_static(b"first"),
        UdpFlowOwner::new(47, Some(41)).unwrap(),
        None,
        permit(),
        std::time::Instant::now(),
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("staged source53 must retain its proven ownership"),
    };
    for (token, incarnation) in [(48, Some(41)), (47, Some(42)), (47, None)] {
        assert!(matches!(
            pool.reserve_owned_or_enqueue_at(
                honk_datapath::ScopeId::HOST,
                client,
                dst,
                Bytes::from_static(b"foreign"),
                UdpFlowOwner::new(token, incarnation).unwrap(),
                Some(lease.generation()),
                permit(),
                std::time::Instant::now(),
                &stats,
            ),
            EndpointReservation::IdentityMismatch
        ));
    }
    drop(lease);
    let removal = rx.try_recv().unwrap();
    assert_eq!(removal.owner.token, 47);
    assert_eq!(removal.owner.incarnation(), Some(41));
    assert_eq!(removal.reason, RemovalReason::UserspaceEndpointRetired);
    pool.finish_removal(&removal, true);
}

#[test]
fn udp_kernel_handoff_preserves_terminal_identity_until_ack() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 443);
    let (removed_tx, mut removed_rx) = mpsc::channel(1);
    pool.set_remove_sink(removed_tx);
    let mut lease = match pool.reserve_owned_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        Bytes::from_static(b"held"),
        91,
        None,
        Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("staged payload must initialize"),
    };
    let generation = lease.generation();
    assert!(lease.commit_kernel_handoff());
    let removal = removed_rx.try_recv().unwrap();
    assert_eq!(removal.reason, RemovalReason::KernelHandoff);
    assert_eq!(removal.owner.token, 91);
    assert_eq!(removal.generation, generation);
    assert!(matches!(
        pool.reserve_owned_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            Bytes::from_static(b"late"),
            91,
            Some(generation),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            &stats,
        ),
        EndpointReservation::QueueClosed
    ));
    assert!(pool.complete_removal(
        removal.scope,
        client,
        dst,
        removal.owner,
        generation,
        removal.packet_lineage
    ));
}

#[tokio::test]
async fn udp_exact_retirement_cancels_matching_initializer() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 443);
    let (removed_tx, mut removed_rx) = mpsc::channel(1);
    pool.set_remove_sink(removed_tx);
    let lease = match pool.reserve_owned_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        Bytes::from_static(b"held"),
        97,
        None,
        Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("staged payload must initialize"),
    };
    let generation = lease.generation();
    let cancellation = lease.wait_cancellation();

    assert!(pool.retire_staged_identity(honk_datapath::ScopeId::HOST, client, dst, 97, generation));
    tokio::time::timeout(Duration::from_millis(100), cancellation)
        .await
        .expect("exact retirement must wake the initializer");
    let removal = removed_rx.try_recv().unwrap();
    assert!(pool.complete_removal(
        removal.scope,
        removal.client,
        removal.dst,
        removal.owner,
        removal.generation,
        removal.packet_lineage,
    ));
    drop(lease);
}

#[test]
fn udp_live_reconstruction_enqueues_owned_payload_by_token() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 443);
    let relay = make_addr("192.168.1.1", 1080);
    let mut lease = match pool.reserve_owned_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        Bytes::from_static(b"first"),
        101,
        None,
        Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("staged payload must initialize"),
    };
    let generation = lease.generation();
    let mut receiver = lease.take_queue_receiver().unwrap();
    let initializing_payload = Bytes::from(vec![0x44; 19]);
    let initializing_ptr = initializing_payload.as_ptr();
    assert!(matches!(
        pool.enqueue_owned_by_token(honk_datapath::ScopeId::HOST, client, dst, initializing_payload, 101, &stats),
        Ok(found) if found == generation
    ));
    let queued = receiver.try_recv().unwrap();
    assert_eq!(queued.data.as_ptr(), initializing_ptr);
    drop(queued);
    let endpoint = driver_test_endpoint(Arc::new(ScriptedPacketTransport::new(relay, [])), relay);
    assert!(lease.commit_ready(endpoint));

    let payload = Bytes::from(vec![0x55; 23]);
    let payload_ptr = payload.as_ptr();
    assert!(matches!(
        pool.enqueue_owned_by_token(honk_datapath::ScopeId::HOST, client, dst, payload, 101, &stats),
        Ok(found) if found == generation
    ));
    let queued = receiver.try_recv().unwrap();
    assert_eq!(queued.data.as_ptr(), payload_ptr);
    drop(queued);
    assert!(matches!(
        pool.reserve_owned_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            Bytes::from_static(b"stale"),
            101,
            Some(generation + 1),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            &stats,
        ),
        EndpointReservation::IdentityMismatch
    ));
    pool.remove(honk_datapath::ScopeId::HOST, client, dst);
}

#[cfg(target_os = "linux")]
impl UdpEndpointPool {
    pub(in crate::control) fn ready_queue_credits(
        &self,
        lease: &UdpInitLease,
    ) -> (mpsc::Sender<QueuedDatagram>, Arc<Semaphore>, Arc<Semaphore>) {
        let entry = self.endpoints.get(&lease.key).unwrap();
        let EndpointEntry::Ready(ready) = entry.value() else {
            panic!("expected Ready flow")
        };
        assert_eq!(ready.generation, lease.generation());
        (
            ready.queue_tx.clone(),
            ready.flow_slots.clone(),
            self.global_payload_bytes.clone(),
        )
    }
}

#[test]
fn ready_payload_keeps_the_exact_root_charge_until_the_last_bytes_clone() {
    let budget = honk_netstack::MemoryBudget::new(32 << 20);
    let pool = Arc::new(
        UdpEndpointPool::with_packet_reply_factory(
            (1, None),
            Arc::new(BoundReplies(Default::default())),
            budget.clone(),
        )
        .unwrap(),
    );
    let stats = StatsManager::new();
    let client = make_addr("192.0.2.10", 41000);
    let dst = make_addr("198.51.100.1", 443);
    let mut lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"first");
    let mut queue = lease.take_queue_receiver().unwrap();
    let transport = Arc::new(ScriptedPacketTransport::new(dst, []));
    assert!(lease.commit_ready(driver_test_endpoint(transport, dst)));
    drop(lease);
    let send = |data| {
        pool.bound_packet(ScopeId::HOST, client, dst, None).enqueue(
            data,
            None,
            queue_now(),
            &stats,
            None,
            None,
        )
    };
    let other = honk_netstack::MemoryBudget::new(budget.limit());
    let foreign = FundedDatagram::copy_from(b"wrong root", &other).unwrap();
    assert!(matches!(
        send(DatagramPayload::Funded(foreign)),
        Ok((EndpointReservation::CapacityRejected, true))
    ));
    assert!(queue.is_empty());
    assert_eq!(other.used(), 0);
    let before = FundedDatagram::clone_count();
    let funded = FundedDatagram::copy_from(b"paid", &budget).unwrap();
    let original = funded.as_ptr();
    let tight = budget.reserve(budget.limit() - budget.used()).unwrap();
    assert!(matches!(
        send(DatagramPayload::Funded(funded)),
        Ok((EndpointReservation::Enqueued, true))
    ));
    let paid = queue.try_recv().unwrap();
    assert_eq!(paid.payload().as_ptr(), original);
    drop((paid, tight));
    assert!(matches!(
        send(DatagramPayload::Borrowed(b"copied")),
        Ok((EndpointReservation::Enqueued, true))
    ));
    let ready = queue.try_recv().unwrap();
    let retained = ready.data.clone();
    assert_eq!(FundedDatagram::clone_count(), before);
    drop((ready, queue, pool));
    assert_eq!(&retained[..], b"copied");
    assert!(budget.used() >= retained.len());
    drop(retained);
    assert_eq!(budget.used(), 0);
}

#[test]
fn occupied_queue_moves_funded_payload_through_retry() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let budget = honk_netstack::MemoryBudget::new(4096);
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let mut lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"first");
    let owner = lease.owner();
    let mut queue = lease.take_queue_receiver().unwrap();
    let send = |bytes: &[u8]| {
        pool.reserve_payload_or_enqueue_at(
            ScopeId::HOST,
            client,
            dst,
            DatagramPayload::Funded(FundedDatagram::copy_from(bytes, &budget).unwrap()),
            None,
            owner,
            pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &stats,
            None,
        )
    };
    let before = FundedDatagram::clone_count();
    assert!(matches!(send(b"queued"), EndpointReservation::Enqueued));
    assert_eq!(&queue.try_recv().unwrap().data[..], b"queued");
    let transport = Arc::new(ScriptedPacketTransport::new(dst, []));
    assert!(lease.commit_ready(driver_test_endpoint(transport, dst)));
    assert!(matches!(send(b"ready"), EndpointReservation::Enqueued));
    assert_eq!(&queue.try_recv().unwrap().data[..], b"ready");
    drop(queue);
    let EndpointReservation::Initializing(mut replacement) = send(b"retry") else {
        panic!("closed queue must be replaced")
    };
    assert_ne!(replacement.generation(), lease.generation());
    assert_eq!(&replacement.take_first().unwrap().data[..], b"retry");
    assert_eq!(FundedDatagram::clone_count(), before);
}

#[test]
fn reserved_channel_slots_preserve_payload_rejection_priority() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"first");
    let sender = match pool.endpoints.get(&lease.key).unwrap().value() {
        EndpointEntry::Initializing(entry) => entry.queue_tx.clone(),
        _ => unreachable!(),
    };
    let _reserved = sender.try_reserve_many(FLOW_QUEUE_CAPACITY).unwrap();
    let payload = pool
        .global_payload_bytes
        .try_acquire_many(pool.global_payload_bytes.available_permits() as u32)
        .unwrap();
    let enqueue = || {
        pool.reserve_or_enqueue(
            ScopeId::HOST,
            client,
            dst,
            b"x",
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            &stats,
        )
    };
    assert!(matches!(enqueue(), EndpointReservation::QueueFull));
    drop(payload);
    assert!(matches!(enqueue(), EndpointReservation::QueueFull));
    let snapshot = stats.udp_snapshot();
    assert_eq!(
        (snapshot.global_payload_full, snapshot.flow_queue_full),
        (1, 1)
    );
}

#[test]
fn udp_fast_path_queue_has_exact_flow_bound_and_drops_newest() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let first_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        first_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("first reservation must initialize"),
    };
    for _ in 0..FLOW_QUEUE_CAPACITY - 1 {
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        assert!(matches!(
            pool.reserve_or_enqueue(
                honk_datapath::ScopeId::HOST,
                client,
                dst,
                b"follower",
                permit,
                &stats
            ),
            EndpointReservation::Enqueued
        ));
    }
    let overflow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    assert!(matches!(
        pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"newest",
            overflow_permit,
            &stats
        ),
        EndpointReservation::QueueFull
    ));
    let snapshot = stats.udp_snapshot();
    assert_eq!(snapshot.queue_accepted, (FLOW_QUEUE_CAPACITY - 1) as u64);
    assert_eq!(snapshot.flow_queue_full, 1);
    drop(lease);
}

#[test]
fn udp_fast_path_queue_has_exact_global_payload_bound() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let payload = vec![0x42; GLOBAL_PAYLOAD_CAPACITY];
    let first_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        &payload,
        first_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("global-capacity packet must reserve"),
    };
    let follower_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    assert!(matches!(
        pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"x",
            follower_permit,
            &stats
        ),
        EndpointReservation::QueueFull
    ));
    assert_eq!(stats.udp_snapshot().global_payload_full, 1);
    drop(lease);
}

#[test]
fn udp_fast_path_queue_closed_entry_retires_and_allows_recreation() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let first_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        first_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("closed queue fixture must initialize"),
    };
    drop(lease.take_queue_receiver().unwrap());

    // Initializing is a fast-path miss; closed-queue retirement happens on
    // the slow reserve_or_enqueue path, which then creates a replacement.
    assert!(
        pool.fast_path_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"after-close",
            &stats
        )
        .is_none(),
        "Initializing (even closed) is never a direct fast-path hit"
    );
    let next_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let replacement = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"replacement",
        next_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(next) => next,
        _ => panic!("closed queue must allow recreation as Initializing"),
    };
    // The closed Initializing generation was retired; only the replacement remains.
    // The old lease identity cannot retire the newer generation.
    drop(lease);
    assert_eq!(pool.len(), 1);
    assert!(replacement.still_initializing());
    drop(replacement);
    assert!(pool.is_empty());
}

#[tokio::test]
async fn udp_init_started_before_cancellation_cannot_publish_after_fence() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let hook = Arc::new(ReservationGateHook {
        entered: Arc::new(std::sync::Barrier::new(2)),
        resume: Arc::new(std::sync::Barrier::new(2)),
    });
    pool.set_reservation_gate_hook(Some(Arc::clone(&hook)));

    let (result_tx, result_rx) = std::sync::mpsc::sync_channel(1);
    let reserving_pool = Arc::clone(&pool);
    let reserving_stats = Arc::clone(&stats);
    let reserver = std::thread::spawn(move || {
        let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let result = reserving_pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"first",
            slow_permit,
            &reserving_stats,
        );
        result_tx.send(result).unwrap();
    });

    hook.entered.wait();
    let mut cancellation_sent = pool.cancel_epoch.subscribe();
    let cancelling_pool = Arc::clone(&pool);
    let cancelling =
        tokio::spawn(async move { cancelling_pool.cancel_initializers_and_wait().await });
    cancellation_sent
        .changed()
        .await
        .expect("cancellation sender must remain live");

    hook.resume.wait();
    let result = tokio::task::spawn_blocking(move || result_rx.recv().unwrap())
        .await
        .unwrap();
    assert!(matches!(result, EndpointReservation::QueueClosed));
    assert!(cancelling.await.unwrap());
    reserver.join().unwrap();
    pool.set_reservation_gate_hook(None);
    assert!(pool.is_empty());
}

#[tokio::test]
async fn udp_init_lease_registers_cancellation_before_publishing() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let hook = Arc::new(ReservationPublicationHook {
        published: Arc::new(std::sync::Barrier::new(2)),
        resume: Arc::new(std::sync::Barrier::new(2)),
    });
    pool.set_reservation_publication_hook(Some(Arc::clone(&hook)));

    let (lease_tx, lease_rx) = std::sync::mpsc::sync_channel(1);
    let reserving_pool = Arc::clone(&pool);
    let reserving_stats = Arc::clone(&stats);
    let reserver = std::thread::spawn(move || {
        let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let lease = match reserving_pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"first",
            slow_permit,
            &reserving_stats,
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("publication fixture must reserve an initializer"),
        };
        lease_tx.send(lease).unwrap();
    });

    hook.published.wait();
    let mut cancellation_sent = pool.cancel_epoch.subscribe();
    let cancelling_pool = Arc::clone(&pool);
    let cancelling =
        tokio::spawn(async move { cancelling_pool.cancel_initializers_and_wait().await });
    cancellation_sent
        .changed()
        .await
        .expect("cancellation sender must remain live");
    let active_at_publication = pool.active_initializers.load(Ordering::Acquire);

    hook.resume.wait();
    let lease = tokio::task::spawn_blocking(move || lease_rx.recv().unwrap())
        .await
        .unwrap();
    let lease_cancellation = lease.cancellation();
    let cancellation_was_observed = lease_cancellation.has_changed().unwrap();
    drop(lease);
    assert!(cancelling.await.unwrap());
    reserver.join().unwrap();
    pool.set_reservation_publication_hook(None);

    assert_eq!(
        active_at_publication, 1,
        "a published initializer must already keep cancellation waiters active"
    );
    assert!(
        cancellation_was_observed,
        "the lease must observe cancellation sent while publication was paused"
    );
    assert!(pool.is_empty());
}

#[tokio::test]
async fn udp_init_lease_reload_cancellation_drops_slot_before_returning() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let first_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        first_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("first reservation must initialize"),
    };
    let mut cancellation = lease.cancellation();
    let cancelling_pool = Arc::clone(&pool);
    let cancelled =
        tokio::spawn(async move { cancelling_pool.cancel_initializers_and_wait().await });
    tokio::time::timeout(Duration::from_secs(1), cancellation.changed())
        .await
        .expect("reload cancellation was not broadcast")
        .expect("reload cancellation sender closed");
    drop(lease);
    assert!(cancelled.await.unwrap());
    assert!(pool.is_empty());

    let next_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    assert!(matches!(
        pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"next",
            next_permit,
            &stats
        ),
        EndpointReservation::Initializing(_)
    ));
}

#[tokio::test]
async fn udp_init_lease_cancellation_before_commit_fences_ready_publication() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("fence fixture must reserve an initializer"),
    };
    let mut cancellation = lease.cancellation();
    let cancelling_pool = Arc::clone(&pool);
    let cancelling =
        tokio::spawn(async move { cancelling_pool.cancel_initializers_and_wait().await });
    tokio::time::timeout(Duration::from_secs(1), cancellation.changed())
        .await
        .expect("test barrier must observe cancellation")
        .expect("cancellation sender must remain live");

    let relay = make_addr("192.168.1.1", 1080);
    let endpoint = Arc::new(UdpEndpoint::new(
        Arc::new(ScriptedPacketTransport::new(relay, []))
            as Arc<dyn honk_outbound::proxy::PacketTransport>,
        relay,
        TEST_NODE_ID,
    ));
    assert!(
        !lease.commit_ready(endpoint),
        "cancellation that linearizes first must fence the old commit"
    );
    drop(lease);
    assert!(cancelling.await.unwrap());
    assert!(pool.is_empty());
}

#[tokio::test]
async fn udp_init_lease_commit_before_cancellation_keeps_ready_endpoint() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("fence fixture must reserve an initializer"),
    };
    let relay = make_addr("192.168.1.1", 1080);
    let endpoint = Arc::new(UdpEndpoint::new(
        Arc::new(ScriptedPacketTransport::new(relay, []))
            as Arc<dyn honk_outbound::proxy::PacketTransport>,
        relay,
        TEST_NODE_ID,
    ));
    assert!(lease.commit_ready(Arc::clone(&endpoint)));
    drop(lease);

    assert!(pool.cancel_initializers_and_wait().await);
    assert!(
        Arc::ptr_eq(
            &pool.get(honk_datapath::ScopeId::HOST, client, dst).unwrap(),
            &endpoint
        ),
        "an ordinary reload only cancels Initializing work"
    );
    pool.remove(honk_datapath::ScopeId::HOST, client, dst);
}

#[tokio::test]
async fn udp_init_lease_abort_and_panic_release_generation_for_reuse() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);

    let (reserved_tx, reserved_rx) = oneshot::channel();
    let abort_pool = Arc::clone(&pool);
    let abort_stats = Arc::clone(&stats);
    let aborted = tokio::spawn(async move {
        let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let lease = match abort_pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"abort",
            slow_permit,
            &abort_stats,
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("abort test must initialize"),
        };
        let _lease = lease;
        reserved_tx.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    reserved_rx.await.unwrap();
    aborted.abort();
    assert!(aborted.await.unwrap_err().is_cancelled());
    assert!(pool.is_empty(), "aborted initializer must drop its lease");

    let panic_pool = Arc::clone(&pool);
    let panic_stats = Arc::clone(&stats);
    let panicked = tokio::spawn(async move {
        let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let _lease = match panic_pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"panic",
            slow_permit,
            &panic_stats,
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("panic test must initialize"),
        };
        panic!("intentional initializer panic");
    });
    assert!(panicked.await.unwrap_err().is_panic());
    assert!(pool.is_empty(), "panicked initializer must drop its lease");

    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let next = pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"next",
        slow_permit,
        &stats,
    );
    assert!(matches!(next, EndpointReservation::Initializing(_)));
}

#[tokio::test]
async fn udp_ready_endpoint_survives_ordinary_reload_cancellation() {
    // Real driver: ready → commit → first/ack, leave receive pending,
    // production reload cancellation, then prove the mapping still
    // accepts and delivers traffic before deterministic cleanup.
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let transport = Arc::new(ScriptedPacketTransport::with_receive_actions(
        relay,
        [DriverSendAction::Ok, DriverSendAction::Ok],
        [DriverReceiveAction::Pending],
    ));
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("reload-ready fixture must initialize"),
    };
    let endpoint = Arc::new(UdpEndpoint::new(
        transport.clone() as Arc<dyn honk_outbound::proxy::PacketTransport>,
        relay,
        TEST_NODE_ID,
    ));
    let queue_rx = lease.take_queue_receiver().unwrap();
    let mut driver = pool.spawn_driver(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        lease.generation(),
        lease.decision_token(),
        Arc::clone(&endpoint),
        queue_rx,
        ReplySocket::loopback(ScopeId::HOST).await,
        Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        Arc::clone(&stats),
        stats.outbound_tracker("test-node", crate::stats::OutboundKind::Node),
    );
    driver.wait_ready().await.unwrap();
    assert!(lease.commit_ready(Arc::clone(&endpoint)));
    driver.start(lease.take_first().unwrap()).unwrap();
    driver.wait_first_ack().await.unwrap();
    drop(lease);

    assert!(pool.cancel_initializers_and_wait().await);
    assert!(
        Arc::ptr_eq(
            &pool.get(honk_datapath::ScopeId::HOST, client, dst).unwrap(),
            &endpoint
        ),
        "ordinary reload cancels Initializing work only"
    );

    // Post-reload: steady packet must still enqueue and reach transport.
    let follower_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    assert!(matches!(
        pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"after-reload",
            follower_permit,
            &stats
        ),
        EndpointReservation::Enqueued
    ));
    transport.wait_for_send_count(2).await;
    assert_eq!(
        transport.sent_packets(),
        vec![b"first".to_vec(), b"after-reload".to_vec()]
    );

    pool.remove(honk_datapath::ScopeId::HOST, client, dst);
    tokio::task::yield_now().await;
    assert!(pool.is_empty());
}

#[tokio::test]
async fn local_reply_failures_do_not_become_upstream_failures() {
    for client in ["[::1]:12345", "127.0.0.1:0"] {
        let client: SocketAddr = client.parse().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = peer.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let mut packet = [0; 8];
            let (len, source) = peer.recv_from(&mut packet).await.unwrap();
            peer.send_to(&packet[..len], source).await.unwrap();
        });
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let endpoint = Arc::new(UdpEndpoint::new(
            transport(socket, relay),
            relay,
            TEST_NODE_ID,
        ));
        let pool = Arc::new(UdpEndpointPool::new());
        let stats = Arc::new(StatsManager::new());
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let mut lease = match pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            relay,
            b"request",
            permit,
            &stats,
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("local reply fixture must initialize"),
        };
        let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
        let (first_ack, ack) = oneshot::channel();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            super::run_endpoint_driver(
                UdpDriverContext {
                    bare_idle: None,
                    endpoint: Arc::clone(&endpoint),
                    queue_rx: lease.take_queue_receiver().unwrap(),
                    reply_socket: ReplySocket::loopback(ScopeId::HOST).await,
                    pool: Arc::new(UdpEndpointPool::with_capacity_limit(1)),
                    client_addr: client,
                    client_dst: relay,
                    alive_set: Arc::clone(&alive),
                    stats: Arc::clone(&stats),
                    outbound_tracker: stats
                        .outbound_tracker("test-node", crate::stats::OutboundKind::Node),
                    health_family: honk_outbound::alive::IpVersion::V4,
                },
                UdpDriverStart {
                    first: lease.take_first().unwrap(),
                    followers: Vec::new(),
                },
                |result| drop(first_ack.send(result)),
            ),
        )
        .await
        .unwrap();
        ack.await.unwrap().unwrap();
        echo.await.unwrap();
        assert_eq!(result.outcome, ScoreOutcome::Cancelled);
        assert_eq!(
            result.result.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(endpoint.upload.load(Ordering::Relaxed), 7);
        assert_eq!(endpoint.download.load(Ordering::Relaxed), 0);
        assert!(!alive.store().has_probe_sample(
            TEST_NODE_ID,
            honk_outbound::alive::ProbeDomain::DataUdp,
            honk_outbound::alive::IpVersion::V4,
        ));
    }
}

#[tokio::test]
async fn udp_endpoint_reply_sources_follow_target_policy() {
    for target_is_domain in [false, true] {
        let source_socket_a = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
        let source_a = source_socket_a.local_addr().unwrap();
        let source_socket_b = std::net::UdpSocket::bind((
            "127.0.0.3",
            if target_is_domain { source_a.port() } else { 0 },
        ))
        .unwrap();
        let source_b = source_socket_b.local_addr().unwrap();
        let factory = Arc::new(InjectedReplySocketFactory::new(
            ScopeId::HOST,
            [source_socket_a, source_socket_b],
        ));
        let pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
            1,
            factory.clone(),
        ));
        let stats = Arc::new(StatsManager::new());
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        if target_is_domain {
            client_socket.connect(source_a).await.unwrap();
        }
        let client = client_socket.local_addr().unwrap();
        let replies: &[(&[u8], SocketAddr, SocketAddr)] = if target_is_domain {
            &[
                (b"resolved-v4", source_b, source_a),
                (
                    b"resolved-v6",
                    SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), source_a.port()),
                    source_a,
                ),
            ]
        } else {
            &[
                (b"from-b", source_b, source_b),
                (b"from-a", source_a, source_a),
                (b"from-b-again", source_b, source_b),
            ]
        };
        let transport = Arc::new(
            ScriptedPacketTransport::with_receive_actions(
                source_a,
                [DriverSendAction::Ok],
                replies
                    .iter()
                    .map(|(payload, source, _)| DriverReceiveAction::Packet {
                        data: payload.to_vec(),
                        source: *source,
                    })
                    .chain([DriverReceiveAction::Pending]),
            )
            .allowing_full_cone_replies(),
        );
        let endpoint = if target_is_domain {
            Arc::new(UdpEndpoint::new_scored(
                transport,
                source_a,
                true,
                TEST_NODE_ID,
                honk_outbound::alive::IpVersion::V4,
                None,
            ))
        } else {
            driver_test_endpoint(transport, source_a)
        };
        endpoint.record_pending_reply_peer(source_a);
        let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let mut lease = match pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            source_a,
            b"request",
            slow_permit,
            &stats,
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("reply-source fixture must initialize"),
        };
        let queue_rx = lease.take_queue_receiver().unwrap();
        let reply_socket = Arc::new(
            pool.create_reply_socket(lease.scope(), source_a, None)
                .unwrap(),
        );
        let mut driver = pool.spawn_driver(
            honk_datapath::ScopeId::HOST,
            client,
            source_a,
            lease.generation(),
            lease.decision_token(),
            Arc::clone(&endpoint),
            queue_rx,
            reply_socket,
            Arc::new(honk_outbound::alive::AliveDialerSet::new()),
            Arc::clone(&stats),
            stats.outbound_tracker("test-node", crate::stats::OutboundKind::Node),
        );
        driver.wait_ready().await.unwrap();
        assert!(lease.commit_ready(endpoint));
        driver.start(lease.take_first().unwrap()).unwrap();
        drop(lease);
        driver.wait_first_ack().await.unwrap();

        let mut buf = [0u8; 32];
        for &(expected_payload, _, expected_source) in replies {
            let (n, source) =
                tokio::time::timeout(Duration::from_secs(1), client_socket.recv_from(&mut buf))
                    .await
                    .unwrap_or_else(|_| {
                        panic!("UDP reply timed out (domain target: {target_is_domain})")
                    })
                    .unwrap();
            assert_eq!(&buf[..n], expected_payload);
            assert_eq!(source, expected_source);
        }
        if !target_is_domain {
            assert_eq!(factory.created(), vec![source_a, source_b]);
        }
        driver.abort();
        assert!(pool.shutdown().await.joined);
    }
}

#[tokio::test]
async fn udp_endpoint_serves_more_foreign_peers_than_it_caches_sockets_for() {
    let primary_socket = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
    let primary = primary_socket.local_addr().unwrap();
    // One more foreign peer than the shared pool holds for one endpoint of
    // capacity; the primary shares the same eight reply-socket permits.
    let foreign_sockets: Vec<_> = (0..MAX_REPLY_SOCKETS_PER_ENDPOINT)
        .map(|_| std::net::UdpSocket::bind("127.0.0.3:0").unwrap())
        .collect();
    let foreign: Vec<_> = foreign_sockets
        .iter()
        .map(|socket| socket.local_addr().unwrap())
        .collect();
    let factory = Arc::new(InjectedReplySocketFactory::new(
        ScopeId::HOST,
        std::iter::once(primary_socket).chain(foreign_sockets),
    ));
    let pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
        1,
        factory.clone(),
    ));
    let stats = Arc::new(StatsManager::new());
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = client_socket.local_addr().unwrap();
    let replies: Vec<_> = foreign
        .iter()
        .chain([&primary])
        .enumerate()
        .map(|(index, &source)| (format!("reply-{index}").into_bytes(), source))
        .collect();
    let driver = start_ordinary_flow(&pool, &stats, client, primary, &replies).await;

    let mut buf = [0u8; 32];
    for (expected, expected_source) in &replies {
        let (n, source) =
            tokio::time::timeout(Duration::from_secs(1), client_socket.recv_from(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("reply from {expected_source} timed out"))
                .unwrap();
        assert_eq!((&buf[..n], source), (expected.as_slice(), *expected_source));
    }
    let mut created = vec![primary];
    created.extend(&foreign);
    assert_eq!(factory.created(), created);
    driver.abort();
    assert!(pool.shutdown().await.joined);
}

/// One ordinary full-cone flow with `replies` scripted through the real receive loop.
async fn start_ordinary_flow(
    pool: &Arc<UdpEndpointPool>,
    stats: &Arc<StatsManager>,
    client: SocketAddr,
    primary: SocketAddr,
    replies: &[(Vec<u8>, SocketAddr)],
) -> super::driver::UdpDriverHandle {
    let transport = Arc::new(
        ScriptedPacketTransport::with_receive_actions(
            primary,
            [DriverSendAction::Ok],
            replies
                .iter()
                .map(|(data, source)| DriverReceiveAction::Packet {
                    data: data.clone(),
                    source: *source,
                })
                .chain([DriverReceiveAction::Pending]),
        )
        .allowing_full_cone_replies(),
    );
    let endpoint = driver_test_endpoint(transport, primary);
    endpoint.record_pending_reply_peer(primary);
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        primary,
        b"request",
        slow_permit,
        stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("reply-source fixture must initialize"),
    };
    let queue_rx = lease.take_queue_receiver().unwrap();
    let reply_socket = Arc::new(
        pool.create_reply_socket(lease.scope(), primary, None)
            .unwrap(),
    );
    let mut driver = pool.spawn_driver(
        honk_datapath::ScopeId::HOST,
        client,
        primary,
        lease.generation(),
        lease.decision_token(),
        Arc::clone(&endpoint),
        queue_rx,
        reply_socket,
        Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        Arc::clone(stats),
        stats.outbound_tracker("test-node", crate::stats::OutboundKind::Node),
    );
    driver.wait_ready().await.unwrap();
    assert!(lease.commit_ready(endpoint));
    driver.start(lease.take_first().unwrap()).unwrap();
    drop(lease);
    driver.wait_first_ack().await.unwrap();
    driver
}

#[tokio::test]
async fn udp_endpoints_share_one_reply_socket_per_foreign_peer() {
    let primary_sockets: Vec<_> = ["127.0.0.2", "127.0.0.3"]
        .iter()
        .map(|ip| std::net::UdpSocket::bind((*ip, 0)).unwrap())
        .collect();
    let primaries: Vec<_> = primary_sockets
        .iter()
        .map(|socket| socket.local_addr().unwrap())
        .collect();
    let foreign_socket = std::net::UdpSocket::bind("127.0.0.4:0").unwrap();
    let foreign = foreign_socket.local_addr().unwrap();
    let factory = Arc::new(InjectedReplySocketFactory::new(
        ScopeId::HOST,
        primary_sockets.into_iter().chain([foreign_socket]),
    ));
    let pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
        2,
        factory.clone(),
    ));
    let stats = Arc::new(StatsManager::new());
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = client_socket.local_addr().unwrap();
    let replies = [(b"foreign".to_vec(), foreign)];
    // Both endpoints receive from the same peer; the injected factory can only
    // hand out that peer's socket once, so the second one must reuse it.
    let mut drivers = Vec::new();
    for &primary in &primaries {
        drivers.push(start_ordinary_flow(&pool, &stats, client, primary, &replies).await);
    }
    let mut buf = [0u8; 32];
    for _ in &drivers {
        let (n, source) =
            tokio::time::timeout(Duration::from_secs(1), client_socket.recv_from(&mut buf))
                .await
                .expect("foreign reply timed out")
                .unwrap();
        assert_eq!((&buf[..n], source), (b"foreign".as_slice(), foreign));
    }
    let mut expected = primaries;
    expected.push(foreign);
    expected.sort();
    let mut created = factory.created();
    created.sort();
    assert_eq!(created, expected);
    for driver in &drivers {
        driver.abort();
    }
    assert!(pool.shutdown().await.joined);
}

struct WorkerRun {
    transport: Arc<ScriptedPacketTransport>,
    endpoint: Arc<UdpEndpoint>,
    stats: Arc<StatsManager>,
    alive: Arc<honk_outbound::alive::AliveDialerSet>,
    ack: oneshot::Receiver<io::Result<()>>,
    worker: tokio::task::JoinHandle<io::Result<()>>,
}

async fn scripted_worker(
    actions: impl IntoIterator<Item = DriverSendAction>,
    followers: &[&[u8]],
    age: Duration,
) -> WorkerRun {
    scripted_worker_with_size_policy(actions, followers, age, false).await
}

async fn scripted_worker_with_size_policy(
    actions: impl IntoIterator<Item = DriverSendAction>,
    followers: &[&[u8]],
    age: Duration,
    packet_local_size: bool,
) -> WorkerRun {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let (mut first, queue) =
        reserve_driver_packets(&pool, &stats, client, dst, b"first", followers);
    first.age_for_test(age);
    let transport = Arc::new(ScriptedPacketTransport {
        packet_local_size,
        ..ScriptedPacketTransport::new(relay, actions)
    });
    let endpoint = driver_test_endpoint(transport.clone(), relay);
    let (tx, ack) = oneshot::channel();
    let worker = tokio::spawn(run_endpoint_driver(
        endpoint.clone(),
        queue,
        test_reply_socket().await,
        client,
        dst,
        alive.clone(),
        stats.clone(),
        "test-node".into(),
        first,
        tx,
    ));
    WorkerRun {
        transport,
        endpoint,
        stats,
        alive,
        ack,
        worker,
    }
}

#[tokio::test]
async fn udp_endpoint_worker_sends_first_then_fifo_followers() {
    use DriverSendAction::Ok;
    let WorkerRun {
        transport,
        stats,
        ack: first_ack_rx,
        worker,
        ..
    } = scripted_worker([Ok, Ok, Ok], &[b"second", b"third"], Duration::ZERO).await;

    first_ack_rx.await.unwrap().unwrap();
    transport.wait_for_send_count(3).await;
    assert_eq!(
        transport.sent_packets(),
        vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
    );
    assert_eq!(transport.confirmed_send_count(), 1);
    assert_eq!(stats.udp_snapshot().first_send_latency.count, 1);
    worker.abort();
}

#[tokio::test]
async fn udp_endpoint_worker_rejects_stale_first_packet() {
    let WorkerRun {
        transport,
        endpoint,
        stats,
        ack: first_ack_rx,
        worker,
        ..
    } = scripted_worker([], &[], Duration::from_secs(6)).await;

    assert!(first_ack_rx.await.unwrap().is_err());
    assert!(transport.sent_packets().is_empty());
    assert_eq!(transport.confirmed_send_count(), 0);
    assert_eq!(stats.udp_snapshot().first_send_failures, 1);
    worker.await.unwrap().unwrap_err();
    assert_eq!(endpoint.upload.load(Ordering::Relaxed), 0);
    assert_eq!(endpoint.download.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn udp_endpoint_worker_treats_stream_send_timeout_as_connection_dead() {
    let WorkerRun {
        stats,
        ack: first_ack_rx,
        worker,
        ..
    } = scripted_worker([DriverSendAction::Pending], &[], Duration::ZERO).await;

    tokio::task::yield_now().await;
    tokio::time::advance(TRANSPORT_SEND_TIMEOUT).await;
    assert_eq!(
        first_ack_rx.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        worker.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );

    assert_eq!(stats.udp_snapshot().first_send_failures, 1);
}

#[tokio::test(start_paused = true)]
async fn udp_endpoint_worker_keeps_flow_alive_on_congested_steady_send() {
    let WorkerRun {
        transport,
        endpoint,
        stats,
        alive,
        ack: first_ack_rx,
        worker,
    } = scripted_worker(
        [DriverSendAction::Ok, DriverSendAction::Congestion],
        &[b"steady"],
        Duration::ZERO,
    )
    .await;

    assert!(first_ack_rx.await.unwrap().is_ok());
    transport.wait_for_send_count(2).await;
    assert_eq!(
        worker.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(stats.udp_snapshot().first_send_failures, 0);
    assert_eq!(
        endpoint.upload.load(Ordering::Relaxed),
        b"first".len() as u64
    );
    assert!(
        !alive.store().has_probe_sample(
            TEST_NODE_ID,
            honk_outbound::alive::ProbeDomain::DataUdp,
            honk_outbound::alive::IpVersion::V4,
        ),
        "send congestion must not report the node unavailable"
    );
}

#[tokio::test]
async fn udp_endpoint_worker_keeps_first_packet_rejection_health_neutral() {
    let WorkerRun {
        alive,
        ack: first_ack_rx,
        worker,
        ..
    } = scripted_worker([DriverSendAction::Rejected], &[], Duration::ZERO).await;

    assert_eq!(
        honk_outbound::proxy::packet_error_class(&first_ack_rx.await.unwrap().unwrap_err()),
        honk_outbound::proxy::PacketErrorClass::Rejected
    );
    let error = worker.await.unwrap().unwrap_err();
    assert_eq!(
        honk_outbound::proxy::packet_error_class(&error),
        honk_outbound::proxy::PacketErrorClass::Rejected
    );
    assert!(!alive.store().has_probe_sample(
        TEST_NODE_ID,
        honk_outbound::alive::ProbeDomain::DataUdp,
        honk_outbound::alive::IpVersion::V4,
    ));
}

#[tokio::test]
async fn udp_endpoint_worker_preserves_the_tail_after_packet_local_size_rejection() {
    use DriverSendAction::{Ok, Rejected};
    let run = scripted_worker_with_size_policy(
        [Ok, Rejected, Ok],
        &[b"oversize", b"tail"],
        Duration::ZERO,
        true,
    )
    .await;
    run.ack.await.unwrap().unwrap();
    run.transport.wait_for_send_count(3).await;
    assert_eq!(run.transport.sent_packets().last().unwrap(), b"tail");
    assert_eq!(run.endpoint.upload.load(Ordering::Acquire), 5 + 4);
    run.worker.abort();
}

#[tokio::test]
async fn udp_endpoint_worker_keeps_steady_packet_rejection_health_neutral() {
    let WorkerRun {
        transport,
        alive,
        ack: first_ack_rx,
        worker,
        ..
    } = scripted_worker(
        [DriverSendAction::Ok, DriverSendAction::Rejected],
        &[b"steady"],
        Duration::ZERO,
    )
    .await;

    first_ack_rx.await.unwrap().unwrap();
    transport.wait_for_send_count(2).await;
    let error = worker.await.unwrap().unwrap_err();
    assert_eq!(
        honk_outbound::proxy::packet_error_class(&error),
        honk_outbound::proxy::PacketErrorClass::Rejected
    );
    assert!(!alive.store().has_probe_sample(
        TEST_NODE_ID,
        honk_outbound::alive::ProbeDomain::DataUdp,
        honk_outbound::alive::IpVersion::V4,
    ));
}

#[tokio::test]
async fn udp_endpoint_worker_blocked_flow_does_not_block_another() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let relay = make_addr("192.168.1.1", 1080);
    let blocked_client = make_addr("10.0.0.1", 12345);
    let ready_client = make_addr("10.0.0.2", 12345);
    let dst = make_addr("8.8.8.8", 53);

    let (blocked_first, blocked_rx) =
        reserve_driver_packets(&pool, &stats, blocked_client, dst, b"blocked", &[]);
    let blocked_transport = Arc::new(ScriptedPacketTransport::new(
        relay,
        [DriverSendAction::Pending],
    ));
    let (blocked_ack_tx, _blocked_ack_rx) = oneshot::channel();
    let blocked_worker = tokio::spawn(run_endpoint_driver(
        driver_test_endpoint(Arc::clone(&blocked_transport), relay),
        blocked_rx,
        test_reply_socket().await,
        blocked_client,
        dst,
        Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        Arc::clone(&stats),
        "test-node".to_owned(),
        blocked_first,
        blocked_ack_tx,
    ));
    blocked_transport.wait_for_send_count(1).await;

    let (ready_first, ready_rx) =
        reserve_driver_packets(&pool, &stats, ready_client, dst, b"other-flow", &[]);
    let ready_transport = Arc::new(ScriptedPacketTransport::new(relay, [DriverSendAction::Ok]));
    let (ready_ack_tx, ready_ack_rx) = oneshot::channel();
    let ready_worker = tokio::spawn(run_endpoint_driver(
        driver_test_endpoint(Arc::clone(&ready_transport), relay),
        ready_rx,
        test_reply_socket().await,
        ready_client,
        dst,
        Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        stats,
        "test-node".to_owned(),
        ready_first,
        ready_ack_tx,
    ));

    tokio::time::timeout(Duration::from_secs(1), ready_ack_rx)
        .await
        .expect("blocked flow must not delay another endpoint driver")
        .unwrap()
        .unwrap();
    assert_eq!(ready_transport.sent_packets(), vec![b"other-flow".to_vec()]);
    blocked_worker.abort();
    ready_worker.abort();
}

#[tokio::test]
async fn udp_endpoint_node_death_stops_after_blocked_first_send() {
    let release = Arc::new(tokio::sync::Notify::new());
    let WorkerRun {
        transport,
        endpoint,
        ack: first_ack_rx,
        worker,
        ..
    } = scripted_worker(
        [
            DriverSendAction::WaitThenOk(release.clone()),
            DriverSendAction::Ok,
        ],
        &[b"follower"],
        Duration::ZERO,
    )
    .await;
    transport.wait_for_send_count(1).await;
    endpoint.kill(true);
    release.notify_waiters();
    assert_eq!(
        first_ack_rx.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert_eq!(
        worker.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert_eq!(transport.sent_packets(), vec![b"first".to_vec()]);
    assert_eq!(endpoint.upload.load(Ordering::Relaxed), 0);
    assert_eq!(endpoint.download.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn udp_endpoint_node_death_stops_after_blocked_steady_send() {
    let release = Arc::new(tokio::sync::Notify::new());
    let WorkerRun {
        transport,
        endpoint,
        ack: first_ack_rx,
        worker,
        ..
    } = scripted_worker(
        [
            DriverSendAction::Ok,
            DriverSendAction::WaitThenOk(release.clone()),
            DriverSendAction::Ok,
        ],
        &[b"steady", b"follower"],
        Duration::ZERO,
    )
    .await;
    first_ack_rx.await.unwrap().unwrap();
    transport.wait_for_send_count(2).await;
    endpoint.kill(true);
    release.notify_waiters();
    assert_eq!(
        worker.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert_eq!(
        transport.sent_packets(),
        vec![b"first".to_vec(), b"steady".to_vec()]
    );
}

#[tokio::test(start_paused = true)]
async fn udp_endpoint_driver_reply_idle_timeout_cleans_up_once() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("idle fixture must initialize"),
    };
    let (release, source) = oneshot::channel();
    let (received, seen) = oneshot::channel();
    let transport = Arc::new(ScriptedPacketTransport::with_receive_actions(
        relay,
        [DriverSendAction::Ok],
        [DriverReceiveAction::AfterSignal { source, received }],
    ));
    let endpoint = driver_test_endpoint(transport, relay);
    endpoint.set_tracker(uuid::Uuid::from_u128(1));
    let queue_rx = lease.take_queue_receiver().unwrap();
    let mut driver = pool.spawn_driver(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        lease.generation(),
        lease.decision_token(),
        Arc::clone(&endpoint),
        queue_rx,
        ReplySocket::loopback(ScopeId::HOST).await,
        Arc::clone(&alive),
        Arc::clone(&stats),
        stats.outbound_tracker("test-node", crate::stats::OutboundKind::Node),
    );
    driver.wait_ready().await.unwrap();
    assert!(lease.commit_ready(endpoint));
    driver.start(lease.take_first().unwrap()).unwrap();
    drop(lease);
    driver.wait_first_ack().await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(REPLY_IDLE_TIMEOUT - Duration::from_secs(1)).await;
    release.send(make_addr("192.0.2.9", 9876)).unwrap();
    seen.await.unwrap();
    tokio::time::advance(REPLY_IDLE_TIMEOUT - Duration::from_millis(10)).await;
    tokio::task::yield_now().await;
    assert!(
        matches!(removed_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "stale timer retired a private flow after a filtered reply"
    );
    tokio::time::advance(Duration::from_millis(12)).await;
    assert_eq!(
        tokio::time::timeout(
            Duration::from_millis(10),
            recv_and_ack(&pool, &mut removed_rx)
        )
        .await
        .unwrap(),
        Some(EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: Some(uuid::Uuid::from_u128(1)),
            reason: RemovalReason::RawDnsEndpointRetired,
        })
    );
    assert!(pool.is_empty());
    assert!(alive.store().has_probe_sample(
        TEST_NODE_ID,
        honk_outbound::alive::ProbeDomain::DataUdp,
        honk_outbound::alive::IpVersion::V4,
    ));
    assert_eq!(
        alive.store().failure_counts(
            TEST_NODE_ID,
            honk_outbound::alive::ProbeDomain::DataUdp,
            honk_outbound::alive::IpVersion::V4,
        ),
        (0, 1)
    );
    assert_eq!(
        pool.global_payload_bytes.available_permits(),
        GLOBAL_PAYLOAD_CAPACITY
    );
    assert!(matches!(
        removed_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn udp_endpoint_pool_shutdown_joins_blocked_ready_driver() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
    let client = make_addr("10.0.0.9", 43000);
    let dst = make_addr("8.8.4.4", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("shutdown fixture must initialize"),
    };
    lease.set_connection_guard(
        stats.track_connection("shutdown-node", crate::stats::OutboundKind::Node),
    );
    let transport = Arc::new(ScriptedPacketTransport::with_receive_actions(
        relay,
        [DriverSendAction::Ok],
        [DriverReceiveAction::Pending],
    ));
    let endpoint = driver_test_endpoint(transport, relay);
    endpoint.set_tracker(uuid::Uuid::from_u128(2));
    let queue_rx = lease.take_queue_receiver().unwrap();
    let mut driver = pool.spawn_driver(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        lease.generation(),
        lease.decision_token(),
        Arc::clone(&endpoint),
        queue_rx,
        ReplySocket::loopback(ScopeId::HOST).await,
        Arc::clone(&alive),
        Arc::clone(&stats),
        stats.outbound_tracker("shutdown-node", crate::stats::OutboundKind::Node),
    );
    driver.wait_ready().await.unwrap();
    assert!(lease.commit_ready(Arc::clone(&endpoint)));
    driver.start(lease.take_first().unwrap()).unwrap();
    drop(lease);
    driver.wait_first_ack().await.unwrap();
    assert_eq!(pool.driver_count(), 1);
    assert_eq!(stats.snapshot()["shutdown-node"].active_conns, 1);

    let ack_pool = Arc::clone(&pool);
    let removal_ack = tokio::spawn(async move {
        let removal = recv_and_ack(&ack_pool, &mut removed_rx).await;
        let closed = removed_rx.recv().await;
        (removal, closed)
    });
    let shutdown = pool.shutdown().await;
    assert!(shutdown.joined);
    assert!(shutdown.graceful);
    let (removal, removal_channel_closed) = removal_ack.await.unwrap();

    assert!(pool.is_terminal());
    assert!(pool.is_empty());
    assert_eq!(pool.driver_count(), 0);
    assert!(endpoint.dead.load(Ordering::Acquire));
    assert_eq!(stats.snapshot()["shutdown-node"].active_conns, 0);
    assert!(!alive.store().has_probe_sample(
        TEST_NODE_ID,
        honk_outbound::alive::ProbeDomain::DataUdp,
        honk_outbound::alive::IpVersion::V4,
    ));
    assert_eq!(
        removal,
        Some(EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: Some(uuid::Uuid::from_u128(2)),
            reason: RemovalReason::RawDnsEndpointRetired,
        })
    );
    assert_eq!(removal_channel_closed, None);
    assert_eq!(
        pool.global_payload_bytes.available_permits(),
        GLOBAL_PAYLOAD_CAPACITY
    );
    assert!(matches!(
        pool.fast_path_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"late-fast",
            &stats
        ),
        Some(EndpointReservation::QueueClosed)
    ));
    let rejected = pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"late",
        Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        &stats,
    );
    assert!(matches!(rejected, EndpointReservation::QueueClosed));
}

#[tokio::test(start_paused = true)]
async fn udp_endpoint_pool_shutdown_aborts_stuck_initializer_task() {
    let pool = Arc::new(UdpEndpointPool::new());
    let endpoint_capacity = pool.endpoint_slots.available_permits();
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.10", 43001);
    let dst = make_addr("1.1.1.1", 53);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"held",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("stuck initializer fixture must initialize"),
    };
    lease.set_connection_guard(
        stats.track_connection("stuck-initializer", crate::stats::OutboundKind::Node),
    );
    assert!(pool.spawn_slow_path(async move {
        std::future::pending::<()>().await;
        drop(lease);
    }));
    tokio::task::yield_now().await;
    assert_eq!(pool.slow_task_count(), 1);
    assert_eq!(stats.snapshot()["stuck-initializer"].active_conns, 1);

    let ack_pool = Arc::clone(&pool);
    let removal_ack = tokio::spawn(async move {
        let removal = recv_and_ack(&ack_pool, &mut removed_rx).await;
        let closed = removed_rx.recv().await;
        (removal, closed)
    });
    let shutdown = pool.shutdown().await;
    assert!(shutdown.joined);
    assert!(!shutdown.graceful);
    let (removal, removal_channel_closed) = removal_ack.await.unwrap();

    assert_eq!(pool.slow_task_count(), 0);
    assert!(!pool.spawn_slow_path(async {}));
    assert!(pool.is_empty());
    assert_eq!(stats.snapshot()["stuck-initializer"].active_conns, 0);
    assert_eq!(
        removal,
        Some(EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: None,
            reason: RemovalReason::RawDnsEndpointRetired,
        })
    );
    assert_eq!(removal_channel_closed, None);
    assert_eq!(
        pool.global_payload_bytes.available_permits(),
        GLOBAL_PAYLOAD_CAPACITY
    );
    assert_eq!(pool.endpoint_slots.available_permits(), endpoint_capacity);
}

#[tokio::test]
async fn udp_endpoint_driver_receive_and_reply_errors_clean_up() {
    let relay = make_addr("192.168.1.1", 1080);
    for (ip, action, upstream_failure) in [
        ("10.0.0.1", DriverReceiveAction::Error, false),
        ("10.0.0.1", DriverReceiveAction::CarrierLost, true),
        (
            "[::1]",
            DriverReceiveAction::Packet {
                data: b"reply".to_vec(),
                source: relay,
            },
            false,
        ),
    ] {
        let client = make_addr(ip, 12345);
        let transport = Arc::new(ScriptedPacketTransport::with_receive_actions(
            relay,
            [DriverSendAction::Ok],
            [action],
        ));
        let pool = Arc::new(UdpEndpointPool::new());
        let stats = Arc::new(StatsManager::new());
        let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
        let dst = make_addr("8.8.8.8", 53);
        let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
        pool.set_remove_sink(removed_tx);
        let mut lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"first");
        let endpoint = driver_test_endpoint(transport, relay);
        endpoint.record_pending_reply_peer(relay);
        endpoint.set_tracker(uuid::Uuid::from_u128(3));
        let mut driver = start_driver(
            &pool,
            &mut lease,
            endpoint,
            ReplySocket::loopback(ScopeId::HOST).await,
            alive.clone(),
            &stats,
            "test-node",
        )
        .await;
        drop(lease);
        driver.wait_first_ack().await.unwrap();
        assert_eq!(
            recv_and_ack(&pool, &mut removed_rx).await,
            Some(EndpointRemoval {
                scope: ScopeId::HOST,
                packet_lineage: None,
                client,
                dst,
                owner: UdpFlowOwner::new(0, None).unwrap(),
                generation: 1,
                conn_id: Some(uuid::Uuid::from_u128(3)),
                reason: RemovalReason::RawDnsEndpointRetired,
            })
        );
        assert!(pool.is_empty());
        let sampled = alive.store().has_probe_sample(
            TEST_NODE_ID,
            honk_outbound::alive::ProbeDomain::DataUdp,
            honk_outbound::alive::IpVersion::V4,
        );
        let failures = alive.store().failure_counts(
            TEST_NODE_ID,
            honk_outbound::alive::ProbeDomain::DataUdp,
            honk_outbound::alive::IpVersion::V4,
        );
        if upstream_failure {
            assert!(sampled);
            assert_eq!(failures, (0, 1));
        } else {
            assert!(
                !sampled,
                "local or unclassified I/O is not bare-node evidence"
            );
            assert_eq!(failures, (0, 0));
        }
        assert!(matches!(
            removed_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }
}

#[tokio::test]
async fn udp_endpoint_receive_failure_cancels_blocked_steady_send_and_releases_permits() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let receive_failure = Arc::new(tokio::sync::Notify::new());
    let mut lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"first");
    for data in [b"steady".as_slice(), b"queued".as_slice()] {
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        assert!(matches!(
            pool.reserve_or_enqueue(
                honk_datapath::ScopeId::HOST,
                client,
                dst,
                data,
                permit,
                &stats
            ),
            EndpointReservation::Enqueued
        ));
    }
    let transport = Arc::new(ScriptedPacketTransport::with_receive_actions(
        relay,
        [DriverSendAction::Ok, DriverSendAction::Pending],
        [DriverReceiveAction::WaitThenError(Arc::clone(
            &receive_failure,
        ))],
    ));
    let endpoint = driver_test_endpoint(Arc::clone(&transport), relay);
    endpoint.set_tracker(uuid::Uuid::from_u128(4));
    let mut driver = start_driver(
        &pool,
        &mut lease,
        endpoint,
        ReplySocket::loopback(ScopeId::HOST).await,
        Default::default(),
        &stats,
        "test-node",
    )
    .await;
    drop(lease);
    driver.wait_first_ack().await.unwrap();
    transport.wait_for_send_count(2).await;
    receive_failure.notify_waiters();
    assert_eq!(
        recv_and_ack(&pool, &mut removed_rx).await,
        Some(EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: Some(uuid::Uuid::from_u128(4)),
            reason: RemovalReason::RawDnsEndpointRetired,
        })
    );
    assert!(pool.is_empty());
    assert_eq!(
        pool.global_payload_bytes.available_permits(),
        GLOBAL_PAYLOAD_CAPACITY
    );
    assert!(matches!(
        removed_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn udp_driver_scores_transport_failure_before_synchronous_node_retirement() {
    for failure_at in ["first", "retained", "steady"] {
        let pool = Arc::new(UdpEndpointPool::new());
        let stats = Arc::new(StatsManager::new());
        let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
        let client = make_addr("10.0.0.1", 12345);
        let dst = make_addr("8.8.8.8", 53);
        let relay = make_addr("192.168.1.1", 1080);
        let nodes = [
            honk_config::node::Node {
                id: TEST_NODE_ID,
                name: "failed".into(),
                ..Default::default()
            },
            honk_config::node::Node {
                id: OTHER_NODE_ID,
                name: "survivor".into(),
                ..Default::default()
            },
        ];
        let group = honk_config::group::Group {
            name: "score".into(),
            policy: honk_config::group::GroupPolicy::Score,
            nodes: nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        };
        let manager = honk_outbound::group::GroupManager::new(&[group], &nodes);
        let score_context = honk_outbound::group::ScoreSelectionContext::aggregate(
            honk_outbound::group::SelectionNetwork::Udp,
            honk_outbound::alive::ProbeDomain::DataUdp,
            honk_outbound::alive::IpVersion::V4,
        );
        assert_eq!(
            manager
                .selection_plan_for_target("score", &score_context)
                .entries[0]
                .node
                .id,
            TEST_NODE_ID
        );
        for _ in 0..2 {
            let route = manager
                .score_route_for_node(TEST_NODE_ID, score_context.clone())
                .unwrap();
            crate::observe::meter::CoreFlowMeter::admit(&route)
                .unwrap()
                .finish(ScoreOutcome::NodeFailure);
        }
        let reporter = crate::observe::meter::CoreFlowMeter::admit(
            &(manager
                .score_route_for_node(TEST_NODE_ID, score_context.clone())
                .unwrap()),
        )
        .unwrap();
        let transport = Arc::new(ScriptedPacketTransport::new(
            relay,
            [
                if failure_at == "first" {
                    DriverSendAction::CarrierLost
                } else {
                    DriverSendAction::Ok
                },
                DriverSendAction::CarrierLost,
            ],
        ));
        let endpoint = Arc::new(UdpEndpoint::new_scored(
            transport,
            relay,
            false,
            TEST_NODE_ID,
            honk_outbound::alive::IpVersion::V4,
            Some(reporter),
        ));
        let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(4);
        pool.set_remove_sink(removed_tx);
        let callback_pool = Arc::clone(&pool);
        alive.set_death_callback(Some(Box::new(move |node_id, _name| {
            callback_pool.remove_by_node(node_id);
        })));
        // DataUdp retires on the 50th traffic failure; the driver supplies the last one.
        for _ in 0..49 {
            alive.apply_signal(TrafficFailure(
                TEST_NODE_ID,
                honk_outbound::alive::ProbeDomain::DataUdp,
                honk_outbound::alive::IpVersion::V4,
            ));
        }

        let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let mut lease = match pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            b"first",
            slow_permit,
            &stats,
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("score retirement fixture must initialize"),
        };
        if failure_at != "first" {
            let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
            assert!(matches!(
                pool.reserve_or_enqueue(
                    honk_datapath::ScopeId::HOST,
                    client,
                    dst,
                    b"follower",
                    permit,
                    &stats
                ),
                EndpointReservation::Enqueued
            ));
        }
        let mut queue_rx = lease.take_queue_receiver().unwrap();
        let followers = if failure_at == "retained" {
            vec![queue_rx.try_recv().unwrap()]
        } else {
            Vec::new()
        };
        let mut driver = pool.spawn_driver(
            honk_datapath::ScopeId::HOST,
            client,
            dst,
            lease.generation(),
            lease.decision_token(),
            Arc::clone(&endpoint),
            queue_rx,
            ReplySocket::loopback(ScopeId::HOST).await,
            Arc::clone(&alive),
            Arc::clone(&stats),
            stats.outbound_tracker("failed", crate::stats::OutboundKind::Node),
        );
        driver.wait_ready().await.unwrap();
        assert!(lease.commit_ready(Arc::clone(&endpoint)));
        driver
            .start_with_followers(lease.take_first().unwrap(), followers)
            .unwrap();
        drop(lease);

        assert_eq!(
            driver.wait_first_ack().await.is_ok(),
            failure_at == "steady"
        );
        assert_eq!(
            recv_and_ack(&pool, &mut removed_rx).await.unwrap().client,
            client
        );
        assert!(endpoint.dead.load(Ordering::Acquire));
        assert!(pool.is_empty());
        let selected = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let selected = manager.selection_plan_for_target("score", &score_context);
                if selected.entries[0].node.id == OTHER_NODE_ID {
                    break selected.entries[0].node.id;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(selected, OTHER_NODE_ID);
    }
}

#[tokio::test]
async fn udp_endpoint_worker_failure_removes_tracker_once() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let mut lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"first");
    let transport = Arc::new(ScriptedPacketTransport::new(
        relay,
        [DriverSendAction::Error],
    ));
    let endpoint = driver_test_endpoint(transport, relay);
    endpoint.set_tracker(uuid::Uuid::from_u128(5));
    let mut driver = start_driver(
        &pool,
        &mut lease,
        endpoint,
        ReplySocket::loopback(ScopeId::HOST).await,
        Default::default(),
        &stats,
        "test-node",
    )
    .await;
    assert!(driver.wait_first_ack().await.is_err());

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), recv_and_ack(&pool, &mut removed_rx))
            .await
            .unwrap(),
        Some(EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: Some(uuid::Uuid::from_u128(5)),
            reason: RemovalReason::RawDnsEndpointRetired,
        })
    );
    tokio::task::yield_now().await;
    assert!(matches!(
        removed_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    assert!(pool.is_empty());
}

#[tokio::test]
async fn udp_endpoint_driver_panic_releases_all_resources_exactly_once() {
    let pool = Arc::new(UdpEndpointPool::with_capacity_limit(1));
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let mut lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"panic");
    lease.set_connection_guard(
        stats.track_connection("driver-node", crate::stats::OutboundKind::Node),
    );
    let transport = Arc::new(ScriptedPacketTransport::new(
        relay,
        [DriverSendAction::Panic],
    ));
    let endpoint = driver_test_endpoint(transport, relay);
    endpoint.set_tracker(uuid::Uuid::from_u128(6));
    let mut driver = start_driver(
        &pool,
        &mut lease,
        endpoint.clone(),
        ReplySocket::loopback(ScopeId::HOST).await,
        Default::default(),
        &stats,
        "driver-node",
    )
    .await;
    drop(lease);

    assert!(driver.wait_first_ack().await.is_err());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), recv_and_ack(&pool, &mut removed_rx))
            .await
            .expect("panic cleanup must notify the removal sink"),
        Some(EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: Some(uuid::Uuid::from_u128(6)),
            reason: RemovalReason::RawDnsEndpointRetired,
        })
    );
    assert!(pool.is_empty());
    assert_eq!(endpoint.ref_count(), 0, "endpoint.release must run once");
    assert_eq!(pool.endpoint_slots.available_permits(), 1);
    assert_eq!(
        pool.global_payload_bytes.available_permits(),
        GLOBAL_PAYLOAD_CAPACITY
    );
    assert_eq!(
        stats.snapshot().get("driver-node").unwrap().active_conns,
        0,
        "the Ready guard must be dropped by panic cleanup"
    );
    assert!(matches!(
        removed_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn udp_endpoint_driver_abort_releases_ready_mapping_and_allows_reuse() {
    let pool = Arc::new(UdpEndpointPool::with_capacity_limit(1));
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let mut lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"abort");
    lease.set_connection_guard(
        stats.track_connection("driver-node", crate::stats::OutboundKind::Node),
    );
    let transport = Arc::new(ScriptedPacketTransport::new(relay, [DriverSendAction::Ok]));
    let endpoint = driver_test_endpoint(transport, relay);
    endpoint.set_tracker(uuid::Uuid::from_u128(7));
    let mut driver = start_driver(
        &pool,
        &mut lease,
        endpoint.clone(),
        ReplySocket::loopback(ScopeId::HOST).await,
        Default::default(),
        &stats,
        "driver-node",
    )
    .await;
    driver.wait_first_ack().await.unwrap();
    drop(lease);

    driver.abort();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), recv_and_ack(&pool, &mut removed_rx))
            .await
            .expect("aborted driver must notify the removal sink"),
        Some(EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: Some(uuid::Uuid::from_u128(7)),
            reason: RemovalReason::RawDnsEndpointRetired,
        })
    );
    assert!(pool.is_empty());
    assert_eq!(endpoint.ref_count(), 0, "endpoint.release must run once");
    assert_eq!(pool.endpoint_slots.available_permits(), 1);
    assert_eq!(
        stats.snapshot().get("driver-node").unwrap().active_conns,
        0,
        "the Ready guard must be dropped by abort cleanup"
    );

    let replacement = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"replacement");
    assert!(replacement.still_initializing());
    assert_eq!(
        pool.len(),
        1,
        "old abort cleanup must not touch replacement"
    );
    drop(replacement);
}

#[tokio::test]
async fn udp_endpoint_worker_old_generation_cannot_remove_replacement() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let release = Arc::new(tokio::sync::Notify::new());
    let mut old_lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"old");
    let old_transport = Arc::new(ScriptedPacketTransport::new(
        relay,
        [DriverSendAction::WaitThenError(Arc::clone(&release))],
    ));
    let old_endpoint = driver_test_endpoint(old_transport.clone(), relay);
    old_endpoint.set_tracker(uuid::Uuid::from_u128(8));
    let mut old_driver = start_driver(
        &pool,
        &mut old_lease,
        old_endpoint,
        ReplySocket::loopback(ScopeId::HOST).await,
        Default::default(),
        &stats,
        "test-node",
    )
    .await;
    old_transport.wait_for_send_count(1).await;

    pool.remove(honk_datapath::ScopeId::HOST, client, dst);
    assert_eq!(
        try_recv_and_ack(&pool, &mut removed_rx).unwrap(),
        EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: Some(uuid::Uuid::from_u128(8)),
            reason: RemovalReason::RawDnsEndpointRetired,
        }
    );
    let replacement = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"replacement");

    release.notify_waiters();
    assert!(old_driver.wait_first_ack().await.is_err());
    tokio::task::yield_now().await;
    assert_eq!(
        pool.len(),
        1,
        "old worker cleanup must not remove replacement"
    );
    assert!(matches!(
        removed_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    drop(replacement);
}

#[tokio::test]
async fn udp_endpoint_node_death_before_dial_sends_nothing() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("death-before-dial fixture must initialize"),
    };
    let generation = lease.generation();
    assert!(lease.bind_selected(DEAD_NODE_ID, None));
    // Simulate death winning immediately after bind, before dial await.
    pool.remove_by_node(DEAD_NODE_ID);
    assert!(
        !lease.still_initializing(),
        "bound Initializing entry must be generation-safely removed"
    );
    // No tracker was attached yet, so sink sees None conn_id.
    assert_eq!(
        try_recv_and_ack(&pool, &mut removed_rx).unwrap(),
        EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: None,
            reason: RemovalReason::RawDnsEndpointRetired,
        }
    );
    assert!(pool.is_empty());

    let relay = make_addr("192.168.1.1", 1080);
    let transport = Arc::new(ScriptedPacketTransport::new(relay, [DriverSendAction::Ok]));
    let endpoint = Arc::new(UdpEndpoint::new(
        transport.clone() as Arc<dyn honk_outbound::proxy::PacketTransport>,
        relay,
        DEAD_NODE_ID,
    ));
    assert!(
        !lease.commit_ready(endpoint),
        "commit after death-before-dial must fail"
    );
    drop(lease);
    assert!(transport.sent_packets().is_empty());

    // A newer generation must not be deleted by the old lease Drop.
    let replacement_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let replacement = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"next",
        replacement_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("replacement must initialize"),
    };
    assert_ne!(replacement.generation(), generation);
    assert!(replacement.still_initializing());
    drop(replacement);
}

#[tokio::test]
async fn udp_endpoint_node_death_during_dial_sends_nothing() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("death-during-dial fixture must initialize"),
    };
    assert!(lease.bind_selected(DEAD_NODE_ID, None));
    // Death arrives while dial would be in flight.
    pool.remove_by_node(DEAD_NODE_ID);
    assert!(!lease.still_initializing());
    assert_eq!(
        try_recv_and_ack(&pool, &mut removed_rx).unwrap(),
        EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: None,
            reason: RemovalReason::RawDnsEndpointRetired,
        }
    );

    let relay = make_addr("192.168.1.1", 1080);
    let transport = Arc::new(ScriptedPacketTransport::new(relay, [DriverSendAction::Ok]));
    let endpoint = Arc::new(UdpEndpoint::new(
        transport.clone() as Arc<dyn honk_outbound::proxy::PacketTransport>,
        relay,
        DEAD_NODE_ID,
    ));
    // Even if dial "succeeded", commit and start must not send.
    assert!(lease.take_queue_receiver().is_none());
    assert!(!lease.commit_ready(endpoint));
    assert!(lease.take_first().is_some());
    drop(lease);
    assert!(transport.sent_packets().is_empty());
    assert!(matches!(
        removed_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn udp_endpoint_node_death_before_commit_sends_nothing() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("death-before-commit fixture must initialize"),
    };
    assert!(lease.bind_selected(DEAD_NODE_ID, None));
    let transport = Arc::new(ScriptedPacketTransport::new(relay, [DriverSendAction::Ok]));
    let endpoint = Arc::new(UdpEndpoint::new(
        transport.clone() as Arc<dyn honk_outbound::proxy::PacketTransport>,
        relay,
        DEAD_NODE_ID,
    ));
    let queue_rx = lease.take_queue_receiver().unwrap();
    let mut driver = pool.spawn_driver(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        lease.generation(),
        lease.decision_token(),
        Arc::clone(&endpoint),
        queue_rx,
        ReplySocket::loopback(ScopeId::HOST).await,
        Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        Arc::clone(&stats),
        stats.outbound_tracker("dead-node", crate::stats::OutboundKind::Node),
    );
    driver.wait_ready().await.unwrap();

    // Death wins after driver-ready, before commit_ready.
    pool.remove_by_node(DEAD_NODE_ID);
    assert!(!lease.still_initializing());
    assert_eq!(
        try_recv_and_ack(&pool, &mut removed_rx).unwrap(),
        EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: None,
            reason: RemovalReason::RawDnsEndpointRetired,
        }
    );
    assert!(pool.is_empty());
    assert!(
        !lease.commit_ready(endpoint),
        "commit after death-before-commit must fail"
    );
    // Dropping the driver handle closes `start` without delivering the
    // first packet; the task exits with send_count=0.
    drop(driver);
    drop(lease);
    assert!(transport.sent_packets().is_empty());
    tokio::task::yield_now().await;
    assert!(matches!(
        removed_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn udp_endpoint_node_death_before_driver_start_sends_nothing() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let client = make_addr("10.0.0.1", 12345);
    let dst = make_addr("8.8.8.8", 53);
    let relay = make_addr("192.168.1.1", 1080);
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let slow_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"first",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("node-death fixture must initialize"),
    };
    let transport = Arc::new(ScriptedPacketTransport::new(relay, [DriverSendAction::Ok]));
    let proxy_socket: Arc<dyn honk_outbound::proxy::PacketTransport> = transport.clone();
    let endpoint = Arc::new(UdpEndpoint::new(proxy_socket, relay, DEAD_NODE_ID));
    endpoint.set_tracker(uuid::Uuid::from_u128(9));
    let queue_rx = lease.take_queue_receiver().unwrap();
    let mut driver = pool.spawn_driver(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        lease.generation(),
        lease.decision_token(),
        Arc::clone(&endpoint),
        queue_rx,
        ReplySocket::loopback(ScopeId::HOST).await,
        Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        Arc::clone(&stats),
        stats.outbound_tracker("dead-node", crate::stats::OutboundKind::Node),
    );
    driver.wait_ready().await.unwrap();
    assert!(lease.commit_ready(endpoint));

    pool.remove_by_node(DEAD_NODE_ID);
    assert_eq!(
        try_recv_and_ack(&pool, &mut removed_rx).unwrap(),
        EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: Some(uuid::Uuid::from_u128(9)),
            reason: RemovalReason::RawDnsEndpointRetired,
        }
    );
    assert!(pool.is_empty(), "acknowledged node death must remove Ready");
    let replacement_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let replacement = pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"replacement",
        replacement_permit,
        &stats,
    );
    assert!(matches!(replacement, EndpointReservation::Initializing(_)));

    driver.start(lease.take_first().unwrap()).unwrap();
    drop(lease);
    assert!(
        driver.wait_first_ack().await.is_err(),
        "a start after node death must not reach PacketTransport"
    );
    assert!(transport.sent_packets().is_empty());
    tokio::task::yield_now().await;
    assert_eq!(
        pool.len(),
        1,
        "old driver cleanup must preserve replacement"
    );
    assert!(matches!(
        removed_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    drop(replacement);
}

#[test]
fn test_remove_by_node() {
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = StatsManager::new();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let proxy = Arc::new(
        rt.block_on(tokio::net::UdpSocket::bind("127.0.0.1:0"))
            .unwrap(),
    );
    let relay = make_addr("192.168.1.1", 1080);
    let dst = make_addr("8.8.8.8", 53);
    commit_ready(
        &pool,
        make_addr("10.0.0.1", 12345),
        dst,
        transport(proxy.clone(), relay),
        relay,
        DEAD_NODE_ID,
    );
    commit_ready(
        &pool,
        make_addr("10.0.0.2", 12345),
        dst,
        transport(proxy.clone(), relay),
        relay,
        OTHER_NODE_ID,
    );
    let init_permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let initializing = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        make_addr("10.0.0.3", 12345),
        dst,
        b"init",
        init_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("unbound initializing fixture"),
    };
    // Unbound Initializing must not be attributed to the dead node yet.
    assert_eq!(pool.len(), 3);
    pool.remove_by_node(DEAD_NODE_ID);
    assert_eq!(pool.len(), 2);
    assert!(
        pool.get(
            honk_datapath::ScopeId::HOST,
            make_addr("10.0.0.1", 12345),
            dst
        )
        .is_none()
    );
    assert!(
        pool.get(
            honk_datapath::ScopeId::HOST,
            make_addr("10.0.0.2", 12345),
            dst
        )
        .is_some()
    );
    assert!(initializing.still_initializing());

    assert!(initializing.bind_selected(DEAD_NODE_ID, None));
    pool.remove_by_node(DEAD_NODE_ID);
    assert!(
        !initializing.still_initializing(),
        "bound Initializing must be removed generation-safely"
    );
    assert_eq!(pool.len(), 1);
    drop(initializing);
}

#[tokio::test]
async fn udp_endpoint_node_and_janitor_cleanup_notify_tracker_once() {
    let pool = Arc::new(UdpEndpointPool::new());
    let (removed_tx, mut removed_rx) = tokio::sync::mpsc::channel(16);
    pool.set_remove_sink(removed_tx);
    let proxy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay = make_addr("192.168.1.1", 1080);
    let dst = make_addr("8.8.8.8", 53);
    let node_client = make_addr("10.0.0.1", 12345);
    let node_endpoint = commit_ready(
        &pool,
        node_client,
        dst,
        transport(proxy.clone(), relay),
        relay,
        DEAD_NODE_ID,
    );
    node_endpoint.set_tracker(uuid::Uuid::from_u128(10));

    pool.remove_by_node(DEAD_NODE_ID);
    assert_eq!(
        try_recv_and_ack(&pool, &mut removed_rx).unwrap(),
        EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client: node_client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 1,
            conn_id: Some(uuid::Uuid::from_u128(10)),
            reason: RemovalReason::RawDnsEndpointRetired,
        }
    );

    let janitor_client = make_addr("10.0.0.2", 12345);
    let janitor_endpoint = commit_ready(
        &pool,
        janitor_client,
        dst,
        transport(proxy, relay),
        relay,
        JANITOR_NODE_ID,
    );
    janitor_endpoint.set_tracker(uuid::Uuid::from_u128(11));
    janitor_endpoint.release();
    janitor_endpoint
        .expires_at
        .store(monotonic_nanos() - 1, Ordering::Relaxed);

    assert_eq!(pool.janitor_cycle(), 1);
    assert_eq!(
        try_recv_and_ack(&pool, &mut removed_rx).unwrap(),
        EndpointRemoval {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client: janitor_client,
            dst,
            owner: UdpFlowOwner::new(0, None).unwrap(),
            generation: 2,
            conn_id: Some(uuid::Uuid::from_u128(11)),
            reason: RemovalReason::RawDnsEndpointRetired,
        }
    );
    assert!(matches!(
        removed_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}
