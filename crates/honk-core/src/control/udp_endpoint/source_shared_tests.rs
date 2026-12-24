//! `SharedSourceKey::Shared` over an in-memory `MultiTargetTransport` that reports
//! the real peer of every reply. Hy2/TUIC/VLESS keep their own suites.

use super::driver::UdpDriverHandle;
use super::source::{ReplyAdmissionHook, SourceScope};
use super::source_quic_tests::{TEST_TIMEOUT, no_reply, received};
use super::tests::{BoundReplies, reserve_lease, source_reporter, start_driver};
use super::*;
use honk_config::node::{Node, OutboundConfig};
use honk_outbound::alive::HealthSignal::{ForceDown, TrafficFailure};
use honk_outbound::alive::{AliveDialerSet, IpVersion, ProbeDomain};
use honk_outbound::group::{
    GroupManager, ScoreSelectionContext, ScoreVerificationState, SelectionNetwork,
};
use honk_outbound::proxy::{MultiTargetTransport, PacketTransport, PreparedUdpTransport};
use honk_outbound::runtime::{NodeRuntime, OutboundRuntimeRegistry};
use std::sync::Weak;

mod attribution;
mod composed;
mod native;

const TARGETS: usize = MAX_REPLY_SOCKETS_PER_ENDPOINT + 1;

type Reply = io::Result<(Vec<u8>, SocketAddr)>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Sent {
    target: SocketAddr,
    domain: Option<String>,
    data: Vec<u8>,
    confirmed: bool,
}

/// Records every `send_to`, and returns whatever the test injects from any peer.
#[derive(Debug)]
struct MemoryTransport {
    live: Arc<AtomicUsize>,
    sent: Mutex<Vec<Sent>>,
    fixed_target_sends: AtomicUsize,
    received_packets: AtomicUsize,
    first_send_credit: Semaphore,
    spent: AtomicBool,
    fail_send: AtomicBool,
    stall_before_admission: AtomicBool,
    cancelled_sends: AtomicUsize,
    stall_mid_frame: AtomicBool,
    torn: AtomicBool,
    inject: mpsc::UnboundedSender<Reply>,
    replies: tokio::sync::Mutex<mpsc::UnboundedReceiver<Reply>>,
}

impl MemoryTransport {
    fn new(live: &Arc<AtomicUsize>) -> Arc<Self> {
        live.fetch_add(1, Ordering::SeqCst);
        let (inject, replies) = mpsc::unbounded_channel();
        Arc::new(Self {
            live: Arc::clone(live),
            sent: Mutex::new(Vec::new()),
            fixed_target_sends: AtomicUsize::new(0),
            received_packets: AtomicUsize::new(0),
            first_send_credit: Semaphore::new(1),
            spent: AtomicBool::new(false),
            fail_send: AtomicBool::new(false),
            stall_before_admission: AtomicBool::new(false),
            cancelled_sends: AtomicUsize::new(0),
            stall_mid_frame: AtomicBool::new(false),
            torn: AtomicBool::new(false),
            inject,
            replies: tokio::sync::Mutex::new(replies),
        })
    }

    fn reply(&self, peer: SocketAddr, data: &[u8]) {
        self.inject.send(Ok((data.to_vec(), peer))).unwrap();
    }

    fn fail_recv(&self) {
        self.inject
            .send(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "memory transport closed",
            )))
            .unwrap();
    }

    fn sent(&self) -> Vec<Sent> {
        self.sent.lock().clone()
    }

    async fn wait_sent(&self, count: usize) -> Vec<Sent> {
        tokio::time::timeout(TEST_TIMEOUT, async {
            loop {
                let sent = self.sent();
                if sent.len() >= count {
                    return sent;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("transport did not receive the datagram")
    }
}

impl Drop for MemoryTransport {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl PacketTransport for MemoryTransport {
    fn frame_stream_torn(&self) -> bool {
        self.torn.load(Ordering::SeqCst)
    }

    fn relay_addr(&self) -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    /// Datagrams, like Hy2 and TUIC: an admitted write that times out is
    /// packet-local congestion, not a torn frame.
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }

    fn start_send<'a>(
        &'a self,
        send: honk_outbound::proxy::PacketSend<'a>,
    ) -> honk_outbound::proxy::SendUdpFuture<'a> {
        honk_outbound::proxy::SendUdpFuture::stateful(async move {
            let Some((target, domain)) = send
                .destination
                .or_else(|| send.current.map(|_| (self.relay_addr(), None)))
            else {
                self.fixed_target_sends.fetch_add(1, Ordering::SeqCst);
                return Err(io::Error::other("shared source must use send_to"));
            };
            let _credit = if let Some(current) = send.current {
                let credit = self.first_send_credit.acquire().await.unwrap();
                if !current() {
                    return Err(honk_outbound::proxy::PacketRejection::Cancelled.into());
                }
                Some(credit)
            } else {
                None
            };
            let (data, confirmed, admitted) = (send.data, send.confirmed, send.admitted);
            if self.torn.load(Ordering::SeqCst) {
                return Err(honk_outbound::proxy::FrameInterrupted.into());
            }
            if self.stall_mid_frame.load(Ordering::SeqCst) {
                self.torn.store(true, Ordering::SeqCst);
                std::future::pending::<()>().await;
            }
            if self.fail_send.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "memory transport closed",
                ));
            }
            if self.stall_before_admission.load(Ordering::SeqCst) {
                let _cancelled = CountOnDrop(&self.cancelled_sends);
                std::future::pending::<()>().await;
            }
            self.sent.lock().push(Sent {
                target,
                domain: domain.map(str::to_owned),
                data: data.to_vec(),
                confirmed,
            });
            if let Some(admitted) = admitted {
                admitted.store(true, Ordering::Release);
            }

            Ok(())
        })
    }

    fn receive<'a>(
        &'a self,
        mut slots: honk_outbound::proxy::PacketSlots<'a>,
    ) -> honk_outbound::proxy::RecvUdpFuture<'a> {
        honk_outbound::proxy::RecvUdpFuture::new(async move {
            let buf = slots.first()?;
            let result: std::io::Result<(usize, std::net::SocketAddr)> = async {
                let reply = self.replies.lock().await.recv().await;
                let (data, peer) =
                    reply.ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))??;
                self.received_packets.fetch_add(1, Ordering::Relaxed);
                buf[..data.len()].copy_from_slice(&data);
                Ok((data.len(), peer))
            }
            .await;
            Ok(slots.filled(result?))
        })
    }
}

impl MultiTargetTransport for MemoryTransport {
    fn enable_dialed_domain_reply_ports(&self) {}

    fn carrier_addr(&self) -> Option<SocketAddr> {
        Some("127.0.0.1:2".parse().unwrap())
    }

    fn budget_exhausted(&self) -> bool {
        self.spent.load(Ordering::Acquire)
    }
}

struct CountOnDrop<'a>(&'a AtomicUsize);

impl Drop for CountOnDrop<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Fixture {
    node: Node,
    generation: Arc<OutboundRuntimeRegistry>,
    runtime: Arc<NodeRuntime>,
    pool: Arc<UdpEndpointPool>,
    client: UdpSocket,
    targets: Vec<UdpSocket>,
    stats: Arc<StatsManager>,
    alive: Arc<AliveDialerSet>,
    score: GroupManager,
    family: IpVersion,
    live: Arc<AtomicUsize>,
    built: Mutex<Vec<Weak<MemoryTransport>>>,
}

#[tokio::test]
async fn source_owner_and_receiver_need_live_credit_before_publication() {
    let root = honk_netstack::MemoryBudget::new(384 << 20);
    let fixture = Fixture::at(false, 2, "127.0.0.1:1080".parse().unwrap(), Some(&root)).await;
    let pool = &fixture.pool;
    let cap = pool.live_cap.as_ref().unwrap();
    let before = root.used();
    for free in [0, super::budget::RECEIVE_BYTES] {
        let hold = cap.reserve(cap.limit() - free).unwrap();
        assert!(
            fixture
                .fresh(fixture.client(), None)
                .commit(pool)
                .await
                .is_err()
        );
        assert!(pool.sources.is_empty() && pool.source_tasks.lock().is_empty());
        assert_eq!(pool.source_slots.available_permits(), 2);
        assert_eq!(root.used(), before);
        assert_eq!(cap.used(), hold.bytes());
        drop(hold);
    }
    let attachment = fixture
        .fresh(fixture.client(), None)
        .commit(pool)
        .await
        .unwrap();
    assert!(cap.used() > super::budget::RECEIVE_BYTES);
    assert_eq!(root.used() - before, cap.used());
    drop(attachment);
    assert!(pool.shutdown().await.joined);
    assert_eq!(cap.used(), 0);
}

impl Fixture {
    async fn new(ipv6: bool, capacity: usize) -> Self {
        Self::at(ipv6, capacity, "127.0.0.1:1080".parse().unwrap(), None).await
    }
    async fn at(
        ipv6: bool,
        capacity: usize,
        server: SocketAddr,
        budget: Option<&Arc<honk_netstack::MemoryBudget>>,
    ) -> Self {
        let bind: SocketAddr = if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }
            .parse()
            .unwrap();
        let mut node = Node {
            name: "shared-source".into(),
            address: server.to_string(),
            host: server.ip().to_string(),
            port: server.port(),
            outbound: OutboundConfig::Socks5(Default::default()),
            ..Default::default()
        };
        node.id = node.derive_id();
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap());
        let runtime = generation.get(&node.id).unwrap();
        let (bound, targets) = BoundReplies::bind(bind, &[ScopeId::HOST], TARGETS);
        let score = GroupManager::new(
            &[honk_config::node::Group {
                name: "score".into(),
                policy: honk_config::node::GroupPolicy::Score,
                nodes: vec![node.id],
                ..Default::default()
            }],
            std::slice::from_ref(&node),
        );
        Self {
            node,
            generation,
            runtime,
            pool: Arc::new(UdpEndpointPool::build_pool(
                (capacity, None),
                Arc::new(bound),
                budget.map(|b| budget::PoolMemory::new(capacity, Arc::clone(b)).unwrap()),
            )),
            client: UdpSocket::bind(bind).await.unwrap(),
            targets,
            stats: Arc::new(StatsManager::new()),
            alive: Arc::new(AliveDialerSet::new()),
            score,
            family: if ipv6 { IpVersion::V6 } else { IpVersion::V4 },
            live: Arc::new(AtomicUsize::new(0)),
            built: Mutex::new(Vec::new()),
        }
    }

    fn target(&self, index: usize) -> SocketAddr {
        self.targets[index].local_addr().unwrap()
    }

    fn client(&self) -> SocketAddr {
        self.client.local_addr().unwrap()
    }

    /// The one transport still alive.
    fn transport(&self) -> Arc<MemoryTransport> {
        let alive: Vec<_> = self.built.lock().iter().filter_map(Weak::upgrade).collect();
        assert_eq!(alive.len(), 1, "expected exactly one live transport");
        alive.into_iter().next().unwrap()
    }

    /// A fresh preparation around its own in-memory transport, as a protocol's
    /// the registered shared-source capability would return.
    fn fresh(&self, client: SocketAddr, rewrite: Option<SocketAddr>) -> SourcePreparation {
        let transport = MemoryTransport::new(&self.live);
        self.built.lock().push(Arc::downgrade(&transport));
        SourcePreparation::Fresh {
            scope: SourceScope::new(
                honk_datapath::ScopeId::HOST,
                &self.runtime,
                client,
                SharedSourceKey::Shared,
                rewrite,
                None,
            ),
            prepared: PreparedUdpTransport::ready(transport),
            source_permit: self.pool.source_slots.clone().try_acquire_owned().unwrap(),
            packet_source: None,
            runtime: Arc::clone(&self.runtime),
            alive_set: Arc::clone(&self.alive),
            stats: Arc::clone(&self.stats),
            node_id: self.node.id,
            health_family: self.family,
            evidence: None,
        }
    }

    /// Attach to a live source through the production `prepare_source`, or
    /// publish a fresh one when the scope has no owner.
    async fn attach(
        &self,
        client: SocketAddr,
        target: SocketAddr,
        rewrite: Option<SocketAddr>,
    ) -> SourceAttachment {
        let scope = SourceScope::new(
            honk_datapath::ScopeId::HOST,
            &self.runtime,
            client,
            SharedSourceKey::Shared,
            rewrite,
            None,
        );
        let preparation = if self.pool.sources.contains_key(&scope) {
            self.pool
                .prepare_source(
                    honk_datapath::ScopeId::HOST,
                    &honk_outbound::proxy::ProxyRegistry::new(),
                    Arc::clone(&self.generation),
                    Arc::clone(&self.runtime),
                    client,
                    SharedSourceKey::Shared,
                    rewrite,
                    target,
                    None,
                    TEST_TIMEOUT,
                    Arc::clone(&self.alive),
                    Arc::clone(&self.stats),
                    self.family,
                    false,
                    None,
                )
                .await
                .unwrap()
        } else {
            self.fresh(client, rewrite)
        };
        preparation.commit(&self.pool).await.unwrap()
    }

    fn reserve(&self, client: SocketAddr, target: SocketAddr, payload: &[u8]) -> UdpInitLease {
        let lease = reserve_lease(
            &self.pool,
            &self.stats,
            ScopeId::HOST,
            client,
            target,
            payload,
        );
        assert!(lease.bind_selected(self.node.id, None));
        lease
    }

    fn enqueue(&self, client: SocketAddr, target: SocketAddr, payload: &[u8]) {
        let slow = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        assert!(matches!(
            self.pool.reserve_or_enqueue(
                honk_datapath::ScopeId::HOST,
                client,
                target,
                payload,
                slow,
                &self.stats
            ),
            EndpointReservation::Enqueued
        ));
    }

    async fn install(
        &self,
        mut lease: UdpInitLease,
        attachment: SourceAttachment,
        client: SocketAddr,
        target: SocketAddr,
        original: SocketAddr,
    ) -> (Arc<UdpEndpoint>, UdpDriverHandle) {
        let reporter = source_reporter(&self.score, self.node.id, self.family, original);
        let reply = Arc::new(
            self.pool
                .create_reply_socket(lease.scope(), original, None)
                .unwrap(),
        );
        let endpoint = Arc::new(UdpEndpoint::new_source_scored(
            attachment,
            target,
            None,
            reply,
            self.stats
                .outbound_tracker(&self.node.name, crate::stats::OutboundKind::Node),
            self.node.id,
            self.family,
            Some(reporter),
        ));
        assert_eq!(
            (lease.client_addr(), lease.original_dst()),
            (client, original)
        );
        let driver = start_driver(
            &self.pool,
            &mut lease,
            endpoint.clone(),
            endpoint.source_reply_socket().clone(),
            self.alive.clone(),
            &self.stats,
            &self.node.name,
        )
        .await;
        (endpoint, driver)
    }

    async fn flow(&self, index: usize, payload: &[u8]) -> Arc<UdpEndpoint> {
        let target = self.target(index);
        let lease = self.reserve(self.client(), target, payload);
        let attachment = self.attach(self.client(), target, None).await;
        let (endpoint, mut driver) = self
            .install(lease, attachment, self.client(), target, target)
            .await;
        driver.wait_first_ack().await.unwrap();
        endpoint
    }

    async fn wait_until(&self, what: &str, mut done: impl FnMut() -> bool) {
        tokio::time::timeout(TEST_TIMEOUT, async {
            while !done() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    fn timed_source(&self) -> Arc<super::source::SourceOwner> {
        let owner = self.pool.sources.iter().next().unwrap().value().clone();
        owner.set_send_timeout_for_test(Duration::from_millis(20));
        owner
    }

    fn prime_failure_threshold(&self) {
        for _ in 0..49 {
            self.alive.apply_signal(TrafficFailure(
                self.node.id,
                ProbeDomain::DataUdp,
                self.family,
            ));
        }
        assert!(self.node_alive());
    }

    fn node_alive(&self) -> bool {
        self.alive
            .store()
            .is_alive_for(self.node.id, ProbeDomain::DataUdp, self.family)
    }

    async fn shutdown(self) {
        assert!(self.pool.shutdown().await.joined);
        self.generation.shutdown().await;
        assert!(!self.generation.tasks_failed());
        assert_eq!(self.live.load(Ordering::SeqCst), 0, "transport leaked");
    }
}

pub(super) async fn with_queued_source_packet(check: impl FnOnce(&UdpEndpoint, QueuedDatagram)) {
    let f = Fixture::new(false, 4).await;
    let view = f.flow(0, b"first").await;
    let mut lease = f.reserve(f.client(), f.target(1), b"queued");
    check(&view, lease.take_first().unwrap());
    drop((lease, view));
    f.shutdown().await;
}

#[tokio::test]
async fn fragmented_batch_head_is_sent_once_before_its_tail() {
    use honk_outbound::proxy::{AtomicDatagrams, BatchSendError};
    use std::task::{Context, Poll};

    struct Prefix(Mutex<Vec<Vec<u8>>>);
    impl AtomicDatagrams for Prefix {
        fn poll_send_batch(
            &self,
            _: &mut Context<'_>,
            _: SocketAddr,
            _: Option<&str>,
            data: &[&[u8]],
        ) -> Poll<Result<usize, BatchSendError>> {
            let n = data.iter().take_while(|&&p| p != b"fragmented").count();
            self.0.lock().extend(data[..n].iter().map(|p| p.to_vec()));
            Poll::Ready(if n == 0 {
                Err(BatchSendError::Fragmented)
            } else {
                Ok(n)
            })
        }
    }
    let f = Fixture::new(false, 4).await;
    let endpoint = f.flow(0, b"prime").await;
    let transport = f.transport();
    let io = Prefix(Mutex::default());
    let mut first = f.reserve(f.client(), f.target(1), b"first");
    let (tx, mut queue) = mpsc::channel(2);
    for (i, data) in [b"fragmented".as_slice(), b"last"].into_iter().enumerate() {
        tx.try_send(
            f.reserve(f.client(), f.target(i + 2), data)
                .take_first()
                .unwrap(),
        )
        .unwrap();
    }
    let tracker = f
        .stats
        .outbound_tracker(&f.node.name, crate::stats::OutboundKind::Node);
    let mut timer = std::pin::pin!(tokio::time::sleep(TEST_TIMEOUT));
    source::SourceBurst::new(&endpoint, &io)
        .unwrap()
        .send(
            &endpoint,
            first.take_first().unwrap(),
            &mut queue,
            &f.stats,
            &tracker,
            timer.as_mut(),
        )
        .await
        .unwrap();
    assert_eq!(*io.0.lock(), [b"first".to_vec(), b"last".to_vec()]);
    let sent = transport.sent();
    assert_eq!(
        sent.iter().map(|s| s.data.as_slice()).collect::<Vec<_>>(),
        [b"prime".as_slice(), b"fragmented"]
    );
    assert!(!sent[1].confirmed);
    assert_eq!(endpoint.upload.load(Ordering::Acquire), 5 + 5 + 10 + 4);
    drop((endpoint, first, transport));
    f.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn idle_deadlines_are_local_to_each_source_view() {
    let f = Fixture::new(false, 4).await;
    let a = f.flow(0, b"a").await;
    let b = f.flow(1, b"b").await;
    let t = f.transport();
    let mapped = |i| f.pool.get(ScopeId::HOST, f.client(), f.target(i)).is_some();
    tokio::time::advance(Duration::from_secs(119)).await;
    t.reply(f.target(0), b"alive");
    f.wait_until("first view delivered", || a.has_reply()).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(1010)).await;
    f.wait_until("silent sibling expiry", || !mapped(1)).await;
    assert!(mapped(0) && !b.has_reply());
    // Keep only the carrier alive; this reply does not belong to view A.
    tokio::time::advance(Duration::from_secs(117)).await;
    t.reply(f.target(2), b"foreign");
    f.wait_until("foreign reply", || {
        t.received_packets.load(Ordering::Relaxed) == 2
    })
    .await;
    assert!(mapped(0));
    tokio::time::advance(Duration::from_secs(2)).await;
    f.wait_until("active view expiry", || !mapped(0)).await;
    assert_eq!(a.byte_counters().1.load(Ordering::Relaxed), 5);
    drop((t, a, b));
    f.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn carrier_idle_renews_for_delivered_and_observed_but_not_dropped() {
    for mode in ["delivered", "observed", "drop"] {
        let f = Fixture::new(false, 4).await;
        let dst = f.target(0);
        let client = f.client();
        let mut lease = f.reserve(client, dst, b"first");
        let attachment = f.attach(client, dst, None).await;
        let endpoint = Arc::new(UdpEndpoint::new_source_scored(
            attachment,
            dst,
            None,
            Arc::new(
                f.pool
                    .create_reply_socket(lease.scope(), dst, None)
                    .unwrap(),
            ),
            f.stats
                .outbound_tracker(&f.node.name, crate::stats::OutboundKind::Node),
            f.node.id,
            f.family,
            None,
        ));
        assert!(lease.commit_ready(endpoint.clone()));
        drop(lease);
        endpoint.send_packet(b"start", true).await.unwrap();
        tokio::task::yield_now().await;
        let t = f.transport();
        tokio::time::advance(Duration::from_secs(119)).await;
        t.reply(
            match mode {
                "delivered" => dst,
                "observed" => "127.0.0.1:1".parse().unwrap(),
                _ => "[::1]:1".parse().unwrap(),
            },
            b"r",
        );
        f.wait_until("carrier received", || {
            t.received_packets.load(Ordering::Relaxed) == 1
        })
        .await;
        if mode == "delivered" {
            f.wait_until("bound delivery", || endpoint.has_reply())
                .await;
        } else {
            assert!(!endpoint.has_reply());
        }
        tokio::time::advance(Duration::from_millis(1010)).await;
        tokio::task::yield_now().await;
        if mode != "drop" {
            assert_eq!(
                f.pool.sources.len(),
                1,
                "old timer retired a renewed carrier"
            );
            tokio::time::advance(Duration::from_millis(118_000)).await;
            assert_eq!(f.pool.sources.len(), 1);
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        f.wait_until("carrier idle removal", || f.pool.sources.is_empty())
            .await;
        drop((t, endpoint));
        f.shutdown().await;
    }
}

#[tokio::test]
async fn bare_source_reply_does_not_reset_a_later_terminal_failure() {
    let fixture = Fixture::new(false, 4).await;
    let node = fixture.node.id;
    let domain = ProbeDomain::DataUdp;
    let family = IpVersion::V4;
    let manager = Arc::new(GroupManager::with_alive_set(
        &[honk_config::group::Group {
            name: "collapsed".into(),
            nodes: vec![node],
            exit: Some(fixture.node.name.clone()),
            ..Default::default()
        }],
        std::slice::from_ref(&fixture.node),
        Some(Arc::clone(&fixture.alive)),
    ));
    manager.publish_route_health();
    let evidence = UdpTrafficEvidence::capture_bare(&manager, &fixture.generation, node, family)
        .expect("the physical exit also carries standalone UDP");
    let client = fixture.client();
    let target = fixture.target(0);
    let attachment = fixture
        .fresh(client, None)
        .with_evidence(Some(Arc::new(evidence)))
        .commit(&fixture.pool)
        .await
        .unwrap();
    let owner = attachment.owner();
    let lease = fixture.reserve(client, target, b"request");
    let (endpoint, mut driver) = fixture
        .install(lease, attachment, client, target, target)
        .await;
    tokio::time::timeout(TEST_TIMEOUT, driver.wait_first_ack())
        .await
        .unwrap()
        .unwrap();

    fixture.alive.apply_signal(ForceDown(node, domain, family));
    assert!(!fixture.alive.store().is_alive_for(node, domain, family));
    let (published, notification) = oneshot::channel();
    let published = Mutex::new(Some(published));
    let weak_alive = Arc::downgrade(&fixture.alive);
    let weak_owner = Arc::downgrade(&owner);
    fixture.alive.set_routed_udp_connectivity_callback(
        move |id, observed_domain, observed_family| {
            assert_eq!(
                (id, observed_domain, observed_family),
                (node, domain, family)
            );
            let alive = weak_alive.upgrade().unwrap();
            assert!(alive.routed_udp_node_proven(node, domain, family));
            assert!(alive.store().is_alive_for(node, domain, family));

            // Force retirement before returning to the reply path. A bounded
            // wait detects a callback that still holds the source lock.
            let owner = weak_owner.upgrade().unwrap();
            let (done, completed) = std::sync::mpsc::channel();
            let reporter = std::thread::spawn(move || {
                let error = io::Error::from(io::ErrorKind::ConnectionReset);
                owner.fail(&error);
                let _ = done.send(());
            });
            completed
                .recv_timeout(TEST_TIMEOUT)
                .expect("retirement blocked behind the reply callback");
            reporter.join().unwrap();
            published
                .lock()
                .take()
                .expect("one scoped reply notification")
                .send(())
                .unwrap();
        },
    );
    fixture.transport().reply(target, b"answer");
    assert_eq!(
        received(&fixture.client).await,
        (b"answer".to_vec(), target)
    );
    tokio::time::timeout(TEST_TIMEOUT, notification)
        .await
        .unwrap()
        .unwrap();
    assert!(endpoint.has_reply());
    assert!(
        fixture
            .pool
            .get(honk_datapath::ScopeId::HOST, client, target)
            .is_none()
    );

    for _ in 0..48 {
        fixture
            .alive
            .apply_signal(TrafficFailure(node, domain, family));
    }
    assert!(fixture.alive.store().is_alive_for(node, domain, family));
    fixture
        .alive
        .apply_signal(TrafficFailure(node, domain, family));
    assert!(!fixture.alive.store().is_alive_for(node, domain, family));
    drop(owner);
    drop(endpoint);
    fixture.shutdown().await;
}

#[tokio::test]
async fn shared_source_serves_every_destination_through_one_transport() {
    for ipv6 in [false, true] {
        let f = Fixture::new(ipv6, 16).await;
        let (client, a, b, c) = (f.client(), f.target(0), f.target(1), f.target(2));
        let lease_a = f.reserve(client, a, b"to-a");
        let lease_b = f.reserve(client, b, b"to-b");
        // Two preparations race to publish; one transport must survive.
        let (pa, pb) = (f.fresh(client, None), f.fresh(client, None));
        assert_eq!(f.live.load(Ordering::SeqCst), 2);
        let (aa, ab) = tokio::join!(pa.commit(&f.pool), pb.commit(&f.pool));
        let (ea, mut da) = f.install(lease_a, aa.unwrap(), client, a, a).await;
        let (eb, mut db) = f.install(lease_b, ab.unwrap(), client, b, b).await;
        da.wait_first_ack().await.unwrap();
        db.wait_first_ack().await.unwrap();
        assert_eq!(
            f.live.load(Ordering::SeqCst),
            1,
            "losing preparation leaked"
        );
        let transport = f.transport();

        // Each view's first datagram is confirmed, steady ones are not.
        let mut sent = transport.wait_sent(2).await;
        sent.sort_by_key(|sent| sent.target);
        let mut expected = vec![
            Sent {
                target: a,
                domain: None,
                data: b"to-a".to_vec(),
                confirmed: true,
            },
            Sent {
                target: b,
                domain: None,
                data: b"to-b".to_vec(),
                confirmed: true,
            },
        ];
        expected.sort_by_key(|sent| sent.target);
        assert_eq!(sent, expected);
        f.enqueue(client, a, b"a-steady");
        f.enqueue(client, b, b"b-steady");
        let sent = transport.wait_sent(4).await;
        for (target, payload) in [(a, b"a-steady"), (b, b"b-steady")] {
            assert!(
                sent[2..].contains(&Sent {
                    target,
                    domain: None,
                    data: payload.to_vec(),
                    confirmed: false,
                }),
                "steady send must not be confirmed"
            );
        }
        assert_eq!(transport.fixed_target_sends.load(Ordering::SeqCst), 0);

        // A never-contacted peer reaches the client with its own source and
        // creates neither endpoint nor Score credit.
        transport.reply(c, b"never-contacted-c");
        assert_eq!(
            received(&f.client).await,
            (b"never-contacted-c".to_vec(), c)
        );
        assert!(!ea.has_reply() && !eb.has_reply());
        assert_eq!(ea.download.load(Ordering::Relaxed), 0);
        assert_eq!(eb.download.load(Ordering::Relaxed), 0);
        assert_eq!(
            f.score
                .score_verification_for_network("score", SelectionNetwork::Udp)
                .unwrap()
                .1
                .state,
            ScoreVerificationState::Provisional
        );
        assert!(
            !f.pool.endpoints.contains_key(&EndpointKey::new(
                honk_datapath::ScopeId::HOST,
                client,
                c,
                None,
            )),
            "foreign replies cannot create flow authority"
        );

        for (peer, payload) in [(a, b"reply-a".as_slice()), (b, b"reply-b".as_slice())] {
            transport.reply(peer, payload);
            assert_eq!(received(&f.client).await, (payload.to_vec(), peer));
        }
        assert!(ea.has_reply() && eb.has_reply());
        assert_eq!(ea.download.load(Ordering::Relaxed), 7);
        drop((ea, eb, transport));
        f.shutdown().await;
    }
}

#[tokio::test]
async fn shared_source_domain_target_keeps_its_name_and_projects_replies() {
    let f = Fixture::new(false, 16).await;
    let (client, original, other) = (f.client(), f.target(0), f.target(1));
    let lease = f.reserve(client, original, b"to-domain");
    let attachment = f.attach(client, original, Some(original)).await;
    let (endpoint, mut driver) = f
        .install(lease, attachment, client, original, original)
        .await;
    driver.wait_first_ack().await.unwrap();
    let transport = f.transport();
    assert_eq!(transport.sent()[0].target, original);
    // RewriteTo scopes project every reply to the original destination and
    // never fall back to foreign delivery once the endpoint is gone. A pending
    // attachment keeps the source alive past its only view.
    let pending = f.attach(client, original, Some(original)).await;
    transport.reply(other, b"projected");
    assert_eq!(received(&f.client).await, (b"projected".to_vec(), original));
    f.pool
        .remove(honk_datapath::ScopeId::HOST, client, original);
    drop((endpoint, driver));
    f.wait_until("projected endpoint to leave the pool", || f.pool.is_empty())
        .await;
    transport.reply(other, b"no-foreign-rewrite");
    no_reply(&f.client).await;
    drop((pending, transport));
    f.shutdown().await;
}

#[tokio::test]
async fn shared_source_foreign_reply_requires_vacant_live_owner() {
    let f = Fixture::new(false, 16).await;
    let (client, a, b, c, d) = (
        f.client(),
        f.target(0),
        f.target(1),
        f.target(2),
        f.target(3),
    );
    let ea = f.flow(0, b"a").await;
    let eb = f.flow(1, b"b").await;
    let transport = f.transport();

    // Initializing tuple: not foreign.
    let initializing = f.reserve(client, c, b"initializing");
    transport.reply(c, b"blocked-initializing");
    no_reply(&f.client).await;
    drop(initializing);

    // A tuple owned by another source scope: not foreign.
    let lease = f.reserve(client, d, b"other-owner");
    let attachment = f.attach(client, d, Some(d)).await;
    let (other, mut driver) = f.install(lease, attachment, client, d, d).await;
    driver.wait_first_ack().await.unwrap();
    transport.reply(d, b"wrong-owner");
    no_reply(&f.client).await;

    // Retiring tuple: not foreign, sibling views keep working.
    f.pool.remove(honk_datapath::ScopeId::HOST, client, a);
    transport.reply(a, b"retiring");
    no_reply(&f.client).await;
    drop(ea);
    transport.reply(a, b"retired");
    no_reply(&f.client).await;
    transport.reply(b, b"sibling-lives");
    assert_eq!(received(&f.client).await, (b"sibling-lives".to_vec(), b));
    assert!(eb.has_reply());
    drop((eb, other, transport));
    f.shutdown().await;
}

#[tokio::test]
async fn shared_source_delivers_replies_of_a_view_whose_driver_ended() {
    let f = Fixture::new(false, 16).await;
    let (client, b) = (f.client(), f.target(1));
    let bound = f.flow(0, b"bound").await;
    let lease = f.reserve(client, b, b"ending");
    let attachment = f.attach(client, b, None).await;
    let (ending, mut driver) = f.install(lease, attachment, client, b, b).await;
    driver.wait_first_ack().await.unwrap();
    let transport = f.transport();
    // Idle expiry and transport errors leave through this same driver exit.
    driver.abort();
    f.wait_until("ended view to leave the pool", || {
        !f.pool.endpoints.contains_key(&EndpointKey::new(
            honk_datapath::ScopeId::HOST,
            client,
            b,
            None,
        ))
    })
    .await;
    transport.reply(b, b"after-end");
    assert_eq!(received(&f.client).await, (b"after-end".to_vec(), b));
    drop((bound, ending, transport));
    f.shutdown().await;
}

#[tokio::test]
async fn shared_source_serves_more_foreign_peers_than_it_caches_sockets_for() {
    // One endpoint of capacity leaves seven foreign sockets, so the eighth peer
    // evicts the first, which then needs a fresh socket.
    let f = Fixture::new(false, 1).await;
    let endpoint = f.flow(0, b"bound").await;
    let transport = f.transport();
    for index in (1..=MAX_REPLY_SOCKETS_PER_ENDPOINT).chain([1]) {
        let peer = f.target(index);
        transport.reply(peer, b"foreign");
        assert_eq!(received(&f.client).await, (b"foreign".to_vec(), peer));
    }
    drop((endpoint, transport));
    f.shutdown().await;
}

#[tokio::test]
async fn shared_source_forgets_the_oldest_retired_peer() {
    use super::source::SourceEndpoint;

    let f = Fixture::new(false, 16).await;
    let (client, bound, oldest, recent) = (f.client(), f.target(0), f.target(1), f.target(2));
    let endpoint = f.flow(0, b"bound").await;
    let transport = f.transport();
    let reply_socket = Arc::new(
        f.pool
            .create_reply_socket(ScopeId::HOST, bound, None)
            .unwrap(),
    );
    let retire = async |target| {
        let view = SourceEndpoint::new(
            f.attach(client, target, None).await,
            target,
            None,
            Arc::clone(&reply_socket),
            f.stats
                .outbound_tracker(&f.node.name, crate::stats::OutboundKind::Node),
        );
        view.retire(&AtomicBool::new(false), true);
    };
    // `oldest` and 63 later retirements fill the 64-peer fence.
    retire(oldest).await;
    for index in 0..63 {
        retire(SocketAddr::from(([192, 0, 2, 1], 10000 + index))).await;
    }
    transport.reply(oldest, b"fenced");
    no_reply(&f.client).await;
    retire(recent).await;
    transport.reply(recent, b"late");
    no_reply(&f.client).await;
    transport.reply(oldest, b"foreign");
    assert_eq!(received(&f.client).await, (b"foreign".to_vec(), oldest));
    transport.reply(bound, b"still-bound");
    assert_eq!(received(&f.client).await, (b"still-bound".to_vec(), bound));
    drop((endpoint, transport, reply_socket));
    f.shutdown().await;
}

#[tokio::test]
async fn shared_source_terminal_error_retires_every_view() {
    for fail_send in [false, true] {
        let f = Fixture::new(false, 16).await;
        let (client, a) = (f.client(), f.target(0));
        let ea = f.flow(0, b"a").await;
        let eb = f.flow(1, b"b").await;
        let transport = f.transport();
        if fail_send {
            transport.fail_send.store(true, Ordering::SeqCst);
            f.enqueue(client, a, b"fails");
        } else {
            transport.fail_recv();
        }
        f.wait_until("every sibling view to retire", || {
            ea.dead.load(Ordering::Acquire)
                && eb.dead.load(Ordering::Acquire)
                && f.pool.sources.is_empty()
        })
        .await;
        drop((ea, eb, transport));
        f.wait_until("endpoint removal", || f.pool.is_empty()).await;
        f.shutdown().await;
    }
}

/// A send still waiting before the transport admits its datagram is
/// packet-local, whatever the carrier: it cannot tear down sibling views, even
/// though a non-QUIC transport also gets an (inactive) QUIC attempt.
#[tokio::test]
async fn shared_source_unadmitted_send_timeout_keeps_sibling_views() {
    let f = Fixture::new(false, 16).await;
    let (client, a, b) = (f.client(), f.target(0), f.target(1));
    let ea = f.flow(0, b"a").await;
    let eb = f.flow(1, b"b").await;
    let transport = f.transport();
    f.timed_source();

    transport
        .stall_before_admission
        .store(true, Ordering::SeqCst);
    f.enqueue(client, a, b"stalls");
    f.wait_until("stalled send to hit its deadline", || {
        transport.cancelled_sends.load(Ordering::SeqCst) == 1
    })
    .await;
    transport
        .stall_before_admission
        .store(false, Ordering::SeqCst);
    f.enqueue(client, b, b"after");
    f.wait_until("sibling send or retirement", || {
        transport.sent().len() == 3 || eb.dead.load(Ordering::Acquire)
    })
    .await;
    assert!(!ea.dead.load(Ordering::Acquire) && !eb.dead.load(Ordering::Acquire));
    assert_eq!(transport.sent()[2].data, b"after");
    drop((ea, eb, transport));
    f.shutdown().await;
}

/// Unadmitted deadlines stay packet-local only while the uplink still admits
/// datagrams: once a run of them has lasted the stall limit, the next one fails
/// the source and charges the node, so replies cannot keep it alive.
#[tokio::test]
async fn shared_source_uplink_stalled_past_the_limit_fails_the_node() {
    let f = Fixture::new(false, 16).await;
    let (client, a) = (f.client(), f.target(0));
    let ea = f.flow(0, b"a").await;
    let transport = f.transport();
    let owner = f.timed_source();
    f.prime_failure_threshold();

    transport
        .stall_before_admission
        .store(true, Ordering::SeqCst);
    owner.uplink_stall.backdate_for_test();
    drop(owner);
    f.enqueue(client, a, b"stalls");
    f.wait_until("source to retire", || f.pool.sources.is_empty())
        .await;
    assert!(
        !f.node_alive(),
        "an uplink that admits nothing is evidence against the node"
    );
    drop((ea, transport));
    f.shutdown().await;
}

/// An admitted datagram ends the stall run, so the deadline after it starts a
/// new run instead of failing the source.
#[tokio::test]
async fn shared_source_uplink_stall_restarts_after_progress() {
    let f = Fixture::new(false, 16).await;
    let (client, a) = (f.client(), f.target(0));
    let ea = f.flow(0, b"a").await;
    let transport = f.transport();
    let owner = f.timed_source();
    f.prime_failure_threshold();

    owner.uplink_stall.backdate_for_test();
    f.enqueue(client, a, b"progress");
    transport.wait_sent(2).await;
    transport
        .stall_before_admission
        .store(true, Ordering::SeqCst);
    f.enqueue(client, a, b"after progress");
    f.wait_until("deadline after progress", || {
        transport.cancelled_sends.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(!ea.dead.load(Ordering::Acquire) && !f.pool.sources.is_empty());
    assert!(f.node_alive());
    drop((ea, transport, owner));
    f.shutdown().await;
}

/// The stall run only counts deadlines the transport never admitted: a
/// datagram the driver admitted is progress, so a deadline past the limit
/// that follows an admitted send leaves the source and its node alive.
#[tokio::test]
async fn shared_source_admitted_progress_clears_the_stall_run() {
    let f = Fixture::new(false, 16).await;
    let (client, a) = (f.client(), f.target(0));
    let ea = f.flow(0, b"a").await;
    let transport = f.transport();
    let owner = f.timed_source();
    f.prime_failure_threshold();

    // A run is already due; the admitted send lands in it before the next
    // deadline is charged.
    owner.uplink_stall.backdate_for_test();
    f.enqueue(client, a, b"admitted");
    transport.wait_sent(2).await;
    transport
        .stall_before_admission
        .store(true, Ordering::SeqCst);
    f.enqueue(client, a, b"stalls");
    f.wait_until("the unadmitted deadline", || {
        transport.cancelled_sends.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(
        !ea.dead.load(Ordering::Acquire) && !f.pool.sources.is_empty(),
        "the admitted send cleared the run, so this one is a fresh start"
    );
    assert!(f.node_alive(), "a fresh run does not charge the node");
    drop((ea, transport, owner));
    f.shutdown().await;
}

/// A view retired while its frame write is in flight tears the stream its
/// siblings share. The sibling's refusal echoes that local cancellation, so
/// the source retires without charging the node.
#[tokio::test]
async fn shared_source_view_cancelled_mid_frame_does_not_blame_the_node() {
    let f = Fixture::new(false, 16).await;
    let (client, a, b) = (f.client(), f.target(0), f.target(1));
    let ea = f.flow(0, b"a").await;
    let eb = f.flow(1, b"b").await;
    let transport = f.transport();
    f.prime_failure_threshold();

    transport.stall_mid_frame.store(true, Ordering::SeqCst);
    let mut torn = Box::pin(eb.send_packet(b"torn", false));
    let stuck = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(Future::poll(torn.as_mut(), cx).is_pending())
    })
    .await;
    assert!(stuck, "the frame write must stop mid-frame");
    f.pool.remove(honk_datapath::ScopeId::HOST, client, b);
    drop(torn);
    transport.stall_mid_frame.store(false, Ordering::SeqCst);

    f.enqueue(client, a, b"sibling");
    f.wait_until("source to retire", || f.pool.sources.is_empty())
        .await;
    assert!(
        f.node_alive(),
        "a locally cancelled write is not evidence against the node"
    );
    drop((ea, eb, transport));
    f.shutdown().await;
}

#[tokio::test]
async fn shared_source_dropped_preparation_releases_everything() {
    let f = Fixture::new(false, 1).await;
    let preparation = f.fresh(f.client(), None);
    assert_eq!(f.live.load(Ordering::SeqCst), 1);
    assert_eq!(f.pool.source_slots.available_permits(), 0);
    drop(preparation);
    assert_eq!(f.live.load(Ordering::SeqCst), 0);
    assert_eq!(f.pool.source_slots.available_permits(), 1);
    assert!(f.pool.sources.is_empty());
    f.shutdown().await;
}

#[tokio::test]
async fn shared_source_keeps_last_endpoint_slot_until_receiver_exits() {
    let f = Fixture::new(false, 1).await;
    let (client, a, c) = (f.client(), f.target(0), f.target(2));
    let endpoint = f.flow(0, b"a").await;
    let transport = f.transport();
    let owner = f
        .pool
        .sources
        .iter()
        .next()
        .map(|entry| Arc::clone(entry.value()))
        .unwrap();
    // Park the receiver inside a foreign delivery, past the view's retirement.
    let hook = Arc::new(ReplyAdmissionHook::default());
    *owner.foreign_reply_hook.lock() = Some(Arc::clone(&hook));
    drop(owner);
    transport.reply(c, b"foreign");
    hook.entered.notified().await;
    assert!(f.pool.retains_udp_flow(ScopeId::HOST, client, a));
    assert!(f.pool.retains_udp_flow(ScopeId::HOST, client, c));
    assert!(!f.pool.retains_udp_flow(ScopeId::HOST, client, f.target(1)));

    f.pool.remove(honk_datapath::ScopeId::HOST, client, a);
    drop(endpoint);
    f.wait_until("retired view to leave the pool", || f.pool.is_empty())
        .await;
    assert!(!f.pool.retains_udp_flow(ScopeId::HOST, client, a));
    assert!(
        f.pool
            .retains_source(honk_datapath::ScopeId::HOST, client.ip())
    );
    assert_eq!(f.pool.endpoint_slots.available_permits(), 0);
    let slow = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    assert!(matches!(
        f.pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            f.target(1),
            b"new",
            slow,
            &f.stats
        ),
        EndpointReservation::CapacityRejected
    ));

    hook.release.notify_one();
    drop(transport);
    f.wait_until("receiver to release the endpoint slot", || {
        f.pool.endpoint_slots.available_permits() == 1
    })
    .await;
    assert_eq!(
        f.live.load(Ordering::SeqCst),
        0,
        "slot outlived the transport"
    );
    assert_eq!(received(&f.client).await, (b"foreign".to_vec(), c));
    assert!(!f.pool.retains_udp_flow(ScopeId::HOST, client, c));
    assert!(
        !f.pool
            .retains_source(honk_datapath::ScopeId::HOST, client.ip())
    );
    let slow = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    assert!(matches!(
        f.pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client,
            f.target(1),
            b"new",
            slow,
            &f.stats
        ),
        EndpointReservation::Initializing(_)
    ));
    f.shutdown().await;
}

/// A pending attachment keeps the source alive past its last bound view, so the
/// view's endpoint slot must stay held until that attachment is gone and the
/// receiver has exited.
#[tokio::test]
async fn shared_source_keeps_endpoint_slot_while_an_attachment_outlives_the_last_view() {
    let f = Fixture::new(false, 1).await;
    let (client, a) = (f.client(), f.target(0));
    let endpoint = f.flow(0, b"a").await;
    let transport = f.transport();
    let pending = f.attach(client, f.target(1), None).await;

    f.pool.remove(honk_datapath::ScopeId::HOST, client, a);
    drop(endpoint);
    f.wait_until("retired view to leave the pool", || f.pool.is_empty())
        .await;
    assert_eq!(
        f.pool.endpoint_slots.available_permits(),
        0,
        "the source I/O outlives the view while an attachment is pending"
    );

    drop(pending);
    drop(transport);
    f.wait_until("receiver to release the endpoint slot", || {
        f.pool.endpoint_slots.available_permits() == 1
    })
    .await;
    assert_eq!(f.live.load(Ordering::SeqCst), 0);
    f.shutdown().await;
}

#[tokio::test]
async fn shared_sources_reuse_only_original_host_snapshots() {
    let f = Fixture::new(false, 4).await;
    let (scope, _scope_owner) = host_packet_scope();
    let first = scope.hold_host_source(&host_facts(41, 7)).unwrap();
    let changed = scope.hold_host_source(&host_facts(41, 8)).unwrap();
    let other = scope.hold_host_source(&host_facts(42, 7)).unwrap();
    let client = f.client();
    let fresh = |source: SourceWork| {
        let mut preparation = f.fresh(client, None);
        if let SourcePreparation::Fresh {
            scope: source_scope,
            packet_source,
            ..
        } = &mut preparation
        {
            *source_scope = SourceScope::new(
                scope.scope(),
                &f.runtime,
                client,
                SharedSourceKey::Shared,
                None,
                Some(source.context()),
            );
            *packet_source = Some(source);
        }
        preparation
    };
    let first_attachment = fresh(first.clone()).commit(&f.pool).await.unwrap();
    let reused = f
        .pool
        .prepare_source(
            scope.scope(),
            &honk_outbound::proxy::ProxyRegistry::new(),
            Arc::clone(&f.generation),
            Arc::clone(&f.runtime),
            client,
            SharedSourceKey::Shared,
            None,
            f.target(0),
            None,
            TEST_TIMEOUT,
            Arc::clone(&f.alive),
            Arc::clone(&f.stats),
            f.family,
            false,
            Some(first.clone()),
        )
        .await
        .unwrap()
        .commit(&f.pool)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&first_attachment.owner(), &reused.owner()));
    let changed_attachment = fresh(changed.clone()).commit(&f.pool).await.unwrap();
    let other_attachment = fresh(other.clone()).commit(&f.pool).await.unwrap();
    assert!(!Arc::ptr_eq(
        &first_attachment.owner(),
        &changed_attachment.owner()
    ));
    assert!(!Arc::ptr_eq(
        &first_attachment.owner(),
        &other_attachment.owner()
    ));
    assert_eq!(f.pool.sources.len(), 3);
    let reply = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let view = |attachment| {
        UdpEndpoint::new_source_scored(
            attachment,
            f.target(0),
            None,
            Arc::new(ReplySocket::untracked(scope.scope(), Arc::clone(&reply))),
            f.stats
                .outbound_tracker(&f.node.name, crate::stats::OutboundKind::Node),
            f.node.id,
            f.family,
            None,
        )
    };
    let mut first_view = view(first_attachment);
    assert!(
        first_view
            .bind_packet_source(Some(changed.clone()))
            .is_err()
    );
    first_view.bind_packet_source(Some(first.clone())).unwrap();
    let changed_view = view(changed_attachment);
    let other_view = view(other_attachment);
    let original = first.context();
    drop((first, changed, other, reused));
    assert_eq!(first_view.packet_source().unwrap().context(), original);
    assert_eq!(first_view.packet_source().unwrap().facts().skb_mark, 7);
    assert_eq!(
        changed_view.packet_source().unwrap().context().lineage,
        original.lineage
    );
    assert_eq!(changed_view.packet_source().unwrap().facts().skb_mark, 8);
    assert_ne!(
        other_view.packet_source().unwrap().context().lineage,
        original.lineage
    );
    drop((first_view, changed_view, other_view));
    f.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn native_burst_unattempted_tail_does_not_arm_source_stall() {
    use honk_outbound::proxy::BatchSendError;
    use std::task::{Context, Poll};
    struct Head(AtomicBool);
    impl AtomicDatagrams for Head {
        fn poll_send_batch(
            &self,
            _: &mut Context<'_>,
            _: SocketAddr,
            _: Option<&str>,
            data: &[&[u8]],
        ) -> Poll<Result<usize, BatchSendError>> {
            assert_eq!(data[0], b"head", "expired tail was retried");
            if self.0.load(Ordering::Relaxed) {
                Poll::Ready(Ok(1))
            } else {
                Poll::Pending
            }
        }
    }
    let f = Fixture::new(false, 4).await;
    let view = f.flow(0, b"prime").await;
    let owner = f.timed_source();
    let credits = f.pool.global_payload_bytes.available_permits();
    let first = f
        .reserve(f.client(), f.target(1), b"head")
        .take_first()
        .unwrap();
    let (tx, mut queue) = mpsc::channel(1);
    tx.try_send(
        f.reserve(f.client(), f.target(2), b"tail")
            .take_first()
            .unwrap(),
    )
    .unwrap();
    let tracker = f
        .stats
        .outbound_tracker(&f.node.name, crate::stats::OutboundKind::Node);
    let io = Head(false.into());
    {
        let mut burst = source::SourceBurst::new(&view, &io).unwrap();
        let timer = std::pin::pin!(tokio::time::sleep(TEST_TIMEOUT));
        let mut send =
            std::pin::pin!(burst.send(&view, first, &mut queue, &f.stats, &tracker, timer));
        assert!(futures::poll!(&mut send).is_pending());
        tokio::time::advance(Duration::from_millis(25)).await;
        io.0.store(true, Ordering::Relaxed);
        send.await.unwrap();
    }
    assert!(
        !owner.uplink_stall.is_armed(),
        "unsubmitted tail armed uplink stall"
    );
    assert!(queue.is_empty());
    assert_eq!(view.upload.load(Ordering::Relaxed), 9);
    assert_eq!(f.pool.global_payload_bytes.available_permits(), credits);
    drop((view, owner));
    f.shutdown().await;
}

#[tokio::test]
async fn first_empty_burst_reconciles_only_a_reply_after_submission_started() {
    use honk_outbound::proxy::BatchSendError;
    use std::task::{Context, Poll};
    struct ImmediateReply<'a>(&'a UdpEndpoint);
    impl AtomicDatagrams for ImmediateReply<'_> {
        fn poll_send_batch(
            &self,
            _: &mut Context<'_>,
            _: SocketAddr,
            _: Option<&str>,
            data: &[&[u8]],
        ) -> Poll<Result<usize, BatchSendError>> {
            assert_eq!(data, [b"".as_slice()]);
            self.0.record_source_reply(0);
            assert!(!self.0.score_reporter.as_ref().unwrap().confirmed_reply());
            Poll::Ready(Ok(1))
        }
    }
    let f = Fixture::new(false, 4).await;
    let target = f.target(0);
    let mut lease = f.reserve(f.client(), target, b"");
    let tracker = f
        .stats
        .outbound_tracker(&f.node.name, crate::stats::OutboundKind::Node);
    let reporter = source_reporter(&f.score, f.node.id, f.family, target);
    let view = Arc::new(UdpEndpoint::new_source_scored(
        f.attach(f.client(), target, None).await,
        target,
        None,
        Arc::new(
            f.pool
                .create_reply_socket(lease.scope(), target, None)
                .unwrap(),
        ),
        tracker.clone(),
        f.node.id,
        f.family,
        Some(reporter.clone()),
    ));
    let first = lease.take_first().unwrap();
    let mut queue = lease.take_queue_receiver().unwrap();
    assert!(lease.commit_ready(view.clone()));
    assert!(view.record_send_start());
    source::SourceBurst::new(&view, &ImmediateReply(&view))
        .unwrap()
        .send(
            &view,
            first,
            &mut queue,
            &f.stats,
            &tracker,
            std::pin::pin!(tokio::time::sleep(TEST_TIMEOUT)),
        )
        .await
        .unwrap();
    assert!(
        reporter.confirmed_reply(),
        "lost the empty head's serialized send start"
    );
    assert!(!view.record_send_start());
    drop((view, lease));
    f.shutdown().await;
}

#[tokio::test]
async fn spent_source_rotates_without_blame() {
    for path in ["send", "receive", "attach", "idle"] {
        let f = Fixture::new(false, 16).await;
        let a = f.flow(0, b"first").await;
        let b = f.flow(1, b"sibling").await;
        let old = f.transport();
        f.prime_failure_threshold();
        if path == "receive" {
            old.inject
                .send(Err(honk_outbound::proxy::source_drained()))
                .unwrap();
        } else {
            old.spent.store(true, Ordering::Release);
            match path {
                "attach" => {
                    let next = tokio::time::timeout(
                        TEST_TIMEOUT,
                        f.fresh(f.client(), None).commit(&f.pool),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    assert_eq!(f.live.load(Ordering::SeqCst), 2);
                    drop(next);
                }
                "idle" => {
                    if let EndpointTransport::Source(view) = &a.transport {
                        view.flow_idle_expired();
                    }
                }
                _ => f.enqueue(f.client(), f.target(0), b"not admitted"),
            }
        }
        f.wait_until("spent receiver lease", || {
            f.pool.sources.is_empty() && f.pool.is_empty()
        })
        .await;
        assert!(f.node_alive());
        assert_eq!(old.sent().len(), 2);
        for ep in [a, b] {
            let EndpointTransport::Source(view) = &ep.transport else {
                unreachable!()
            };
            assert!(matches!(
                view.score_retirement(),
                Some(SourceRetirement::Neutral(ScoreOutcome::Cancelled))
            ));
        }
        drop(f.flow(0, b"fresh").await);
        assert_eq!(old.sent().len(), 2);
        drop(old);
        f.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn bare_udp_source_windows_preserve_younger_silent_siblings() {
    for after in [30, 3] {
        let root = honk_netstack::MemoryBudget::new(24 << 20);
        let mut f = Fixture::at(false, 2, "127.0.0.1:1080".parse().unwrap(), Some(&root)).await;
        let replied = Duration::from_secs(after);
        Arc::get_mut(&mut f.pool).unwrap().bare_idle = Some(ReplyIdle {
            unreplied: Duration::from_secs(10),
            replied,
        });
        let cap = f.pool.live_cap.clone().unwrap();
        let mapped = |i| f.pool.get(ScopeId::HOST, f.client(), f.target(i)).is_some();
        f.prime_failure_threshold();
        let first = f.flow(0, b"a").await;
        tokio::time::advance(Duration::from_secs(8)).await;
        let second = f.flow(1, b"b").await;
        let transport = f.transport();
        f.enqueue(f.client(), f.target(0), b"upload");
        transport.wait_sent(3).await;
        assert!(mapped(0) && mapped(1));
        assert!(cap.used() > 3 * budget::RECEIVE_BYTES && cap.used() <= cap.limit());
        eprintln!(
            "source views=2 carriers=1 live={} root={}",
            cap.used(),
            root.used()
        );
        tokio::time::advance(Duration::from_millis(2010)).await;
        f.wait_until("silent view expiry", || !mapped(0)).await;
        assert!(
            mapped(1) && f.node_alive(),
            "expiry killed a younger view or its source"
        );
        transport.reply(f.target(1), b"delivered");
        f.wait_until("sibling delivery", || second.has_reply())
            .await;
        tokio::task::yield_now().await;
        tokio::time::advance(replied - Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        assert!(mapped(1));
        tokio::time::advance(Duration::from_millis(20)).await;
        f.wait_until("last view and carrier expiry", || {
            !mapped(1) && f.pool.sources.is_empty()
        })
        .await;
        drop((first, second, transport));
        f.shutdown().await;
        assert_eq!((root.used(), cap.used()), (0, 0));
    }
}

#[tokio::test]
async fn bare_udp_eviction_fences_late_source_reply_without_penalty() {
    let mut f = Fixture::new(false, 2).await;
    Arc::get_mut(&mut f.pool).unwrap().bare_idle = Some(ReplyIdle {
        unreplied: Duration::from_secs(10),
        replied: Duration::from_secs(30),
    });
    f.prime_failure_threshold();
    let a = f.flow(0, b"a").await;
    let b = f.flow(1, b"b").await;
    let t = f.transport();
    a.expire_for_test();
    let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    assert!(matches!(
        f.pool.reserve_or_enqueue(
            ScopeId::HOST,
            f.client(),
            f.target(2),
            b"new",
            permit,
            &f.stats
        ),
        EndpointReservation::CapacityRejected
    ));
    f.wait_until("old driver exit", || a.ref_count() == 0).await;
    assert!(a.retired() && !b.retired() && f.node_alive());
    assert_eq!(
        f.score
            .score_verification_for_network("score", SelectionNetwork::Udp)
            .unwrap()
            .1
            .state,
        ScoreVerificationState::Provisional
    );
    t.reply(f.target(0), b"late");
    t.reply(f.target(1), b"live");
    assert_eq!(received(&f.client).await, (b"live".to_vec(), f.target(1)));
    drop((a, b, t));
    f.shutdown().await;
}
