use super::super::source::SourceOwner;
use super::*;
use std::sync::atomic::Ordering::Acquire;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

async fn within<T>(future: impl Future<Output = T>) -> T {
    timeout(TEST_TIMEOUT, future).await.unwrap()
}

pub(in crate::control::udp_endpoint) async fn accept_udp(
    listener: &TcpListener,
    port: [u8; 2],
) -> TcpStream {
    let (mut conn, _) = listener.accept().await.unwrap();
    let mut hello = [0; 3];
    conn.read_exact(&mut hello).await.unwrap();
    assert_eq!(hello, [5, 1, 0]);
    conn.write_all(&[5, 0]).await.unwrap();
    let mut req = [0; 10];
    conn.read_exact(&mut req).await.unwrap();
    assert_eq!(req, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])
        .await
        .unwrap();
    conn
}

struct Wire {
    f: Fixture,
    relay: UdpSocket,
    control: TcpStream,
    source: SocketAddr,
    owner: Arc<SourceOwner>,
    a: Arc<UdpEndpoint>,
    b: Arc<UdpEndpoint>,
}
impl Wire {
    async fn association(
        budget: Option<&Arc<honk_quota::MemoryBudget>>,
        domain: ScopeId,
        bare: Option<(&crate::control::netstack::PacketScope, ReplyIdle)>,
    ) -> (Fixture, UdpSocket, TcpStream, SourceAttachment) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port().to_be_bytes();
        let mut f = Fixture::at(false, 8, listener.local_addr().unwrap(), budget).await;
        if domain != ScopeId::HOST {
            let sockets = f
                .targets
                .iter()
                .map(|s| {
                    let socket = socket2::SockRef::from(s).try_clone().unwrap();
                    ((domain, s.local_addr().unwrap()), socket.into())
                })
                .collect();
            f.pool = Arc::new(UdpEndpointPool::build_pool(
                (8, bare.map(|(_, idle)| idle)),
                Arc::new(BoundReplies(sockets)),
                budget.map(|b| budget::PoolMemory::new(8, b.clone()).unwrap()),
            ));
        }
        let registry = honk_outbound::proxy::ProxyRegistry::default_resolver().unwrap();
        let prepare = f.pool.prepare_source(
            domain,
            &registry,
            f.generation.clone(),
            f.runtime.clone(),
            f.client(),
            SharedSourceKey::Shared,
            None,
            f.target(0),
            None,
            TEST_TIMEOUT,
            f.alive.clone(),
            f.stats.clone(),
            f.family,
            false,
            bare.map(|(scope, _)| scope.hold_udp_source(f.client()).unwrap()),
        );
        let (prep, control) = tokio::join!(prepare, accept_udp(&listener, port));
        let attachment = prep.unwrap().commit(&f.pool).await.unwrap();
        (f, relay, control, attachment)
    }
    async fn new(budget: Option<&Arc<honk_quota::MemoryBudget>>) -> Self {
        let (f, relay, control, attachment) = Self::association(budget, ScopeId::HOST, None).await;
        let owner = attachment.owner();
        let lease = f.reserve(f.client(), f.target(0), b"first");
        let (a, mut d) = f
            .install(lease, attachment, f.client(), f.target(0), f.target(0))
            .await;
        d.wait_first_ack().await.unwrap();
        let b = f.flow(1, b"second").await;
        let mut buf = [0; 64];
        let (n, source) = relay.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[10..n], b"first");
        let (n, from) = relay.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[10..n], b"second");
        assert_eq!(from, source);
        Self {
            f,
            relay,
            control,
            source,
            owner,
            a,
            b,
        }
    }
    async fn next(&self) -> (u16, Vec<u8>) {
        let mut buf = [0; 128];
        let (n, from) = within(self.relay.recv_from(&mut buf)).await.unwrap();
        assert_eq!(from, self.source);
        (u16::from_be_bytes([buf[8], buf[9]]), buf[10..n].to_vec())
    }
}

#[tokio::test]
async fn last_sender_includes_native_batch() {
    let w = Wire::new(None).await;
    let (c, group) = w.f.install_group(2, "group-c").await;
    assert_eq!(w.next().await.1, b"first");
    let node = &w.f.node.name;
    let foreign = w.f.target(3);
    w.f.enqueue(w.f.client(), w.f.target(0), b"native");
    assert_eq!(w.next().await.1, b"native");
    w.return_packets(&[(foreign, 1)]);
    assert_eq!(received(&w.f.client).await, (vec![1], foreign));
    assert_eq!(group.snapshot().rx_bytes, 0);
    assert_eq!(w.f.stats.snapshot()[node].rx_bytes, 1);
    w.f.enqueue(w.f.client(), w.f.target(2), b"next");
    assert_eq!(w.next().await.1, b"next");
    w.return_packets(&[(foreign, 2)]);
    assert_eq!(received(&w.f.client).await, (vec![2], foreign));
    assert_eq!(group.snapshot().rx_bytes, 1);
    assert_eq!(w.f.stats.snapshot()[node].rx_bytes, 1);
    drop((w.a, w.b, w.owner, w.control, c));
    w.f.shutdown().await;
}

#[tokio::test]
async fn native_ready_prefix_has_no_replay_and_keeps_the_unsubmitted_tail() {
    let w = Wire::new(None).await;
    let port = w.f.target(0).port();
    let big = vec![0x55; 65_498];
    for data in [b"one".as_slice(), b"", &big, b"tail"] {
        w.f.enqueue(w.f.client(), w.f.target(0), data);
    }
    for data in [b"one".as_slice(), b"", b"tail"] {
        assert_eq!(w.next().await, (port, data.to_vec()));
    }
    w.f.enqueue(w.f.client(), w.f.target(1), b"sibling");
    assert_eq!(w.next().await, (w.f.target(1).port(), b"sibling".to_vec()));
    assert_eq!(w.a.upload.load(Acquire), 5 + 3 + 4);
    assert!(w.a.atomic_datagrams().is_some());
    drop((w.a, w.b, w.owner, w.control));
    w.f.shutdown().await;
}

#[tokio::test]
async fn native_follower_size_refusal_preserves_view_with_or_without_burst_credit() {
    let burst_bytes = honk_outbound::proxy::MAX_NATIVE_DATAGRAMS * size_of::<QueuedDatagram>();
    for grant in [burst_bytes, 0] {
        let budget = honk_quota::MemoryBudget::new(16 << 20);
        let w = Wire::new(Some(&budget)).await;
        let (client, target) = (w.f.client(), w.f.target(2));
        let mut lease = w.f.reserve(client, target, b"prime");
        let reply = Arc::new(
            w.f.pool
                .create_reply_socket(ScopeId::HOST, target, None)
                .unwrap(),
        );
        let tracker =
            w.f.stats
                .outbound_tracker(&w.f.node.name, crate::stats::OutboundKind::Node);
        let endpoint = UdpEndpoint::new_source_scored(
            w.f.attach(client, target, None).await,
            target,
            None,
            reply.clone(),
            tracker.clone(),
            w.f.node.id,
            w.f.family,
            None,
        );
        let (endpoint, observation, id) = {
            let observation =
                crate::observe::test_support::observation(&honk_config::Config::default());
            let flows = &observation.flows;
            flows.set_recording(true);
            let flow = Arc::new(
                flows
                    .begin(crate::observe::vocab::Network::Udp, client, target)
                    .unwrap(),
            );
            let id = flow.id().to_owned();
            let mut endpoint = endpoint;
            let terminal = lease.set_native_flow(Some(flow)).unwrap();
            terminal.initializer().complete();
            endpoint.native = EndpointObservation::new(Some(terminal), None);
            (endpoint, observation, id)
        };
        let endpoint = Arc::new(endpoint);
        let mut driver = w.f.pool.spawn_driver(
            ScopeId::HOST,
            client,
            target,
            lease.generation(),
            lease.decision_token(),
            endpoint.clone(),
            lease.take_queue_receiver().unwrap(),
            reply,
            w.f.alive.clone(),
            w.f.stats.clone(),
            tracker,
        );
        driver.wait_ready().await.unwrap();
        assert!(lease.commit_ready(endpoint.clone()));
        let first = lease.take_first().unwrap();
        // Keep the first payload's backing alive: only the burst can consume the remaining grant.
        let backing = first.data.clone();
        let hold = budget
            .reserve(budget.limit() - budget.used() - grant)
            .unwrap();
        let before = budget.used();
        driver.start(first).unwrap();
        driver.wait_first_ack().await.unwrap();
        assert_eq!(w.next().await, (target.port(), b"prime".to_vec()));
        assert_eq!(budget.used() - before, grant, "actual TX burst grant");
        drop((hold, backing));

        let permits = w.f.pool.global_payload_bytes.available_permits();
        for data in [b"one".as_slice(), &vec![0x55; 65_498], b"tail"] {
            w.f.enqueue(client, target, data);
        }
        w.f.wait_until("all three follower permits", || {
            w.f.pool.global_payload_bytes.available_permits() == permits
        })
        .await;
        assert!(
            w.f.pool
                .get(ScopeId::HOST, client, target)
                .is_some_and(|view| Arc::ptr_eq(&view, &endpoint)),
            "oversize retired the Ready native view (burst grant {grant})"
        );
        for data in [b"one".as_slice(), b"tail"] {
            assert_eq!(w.next().await, (target.port(), data.to_vec()));
        }
        let kind = w.relay.try_recv(&mut [0; 128]).unwrap_err().kind();
        assert_eq!(kind, io::ErrorKind::WouldBlock);
        assert_eq!(endpoint.upload.load(Acquire), 5 + 3 + 4);
        {
            let detail = observation.flows.test_detail(&id);
            let drops: Vec<_> = detail["trace"]["steps"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|step| step["data"]["action"] == "drop")
                .map(|step| &step["data"])
                .collect();
            assert_eq!(drops.len(), 1);
            assert_eq!(drops[0]["reason"], "send_failed");
            assert_eq!(drops[0]["error"], "packet_rejected");
        }
        drop((lease, endpoint, w.a, w.b, w.owner, w.control));
        w.f.shutdown().await;
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn native_view_gate_waits_share_deadlines_and_only_admission_clears_stall() {
    let w = Wire::new(None).await;
    w.owner.set_send_timeout_for_test(Duration::from_millis(25));
    tokio::time::pause();
    for terminal in [false, true] {
        let gate = w.owner.hold_send_gate_for_test().await;
        if terminal {
            w.owner.uplink_stall.backdate_for_test();
        }
        let arms = driver::SEND_TIMER_ARMS.get();
        let available = w.f.pool.global_payload_bytes.available_permits();
        for i in 0..2 {
            w.f.enqueue(w.f.client(), w.f.target(i), b"timed out");
            w.f.enqueue(w.f.client(), w.f.target(i), b"same deadline");
        }
        w.f.wait_until("both native views to wait on the same source gate", || {
            driver::SEND_TIMER_ARMS.get() >= arms + 2
        })
        .await;
        tokio::time::advance(Duration::from_millis(24)).await;
        assert_eq!(
            w.f.pool.global_payload_bytes.available_permits(),
            available - 2 * (b"timed out".len() + b"same deadline".len()),
            "a gate waiter expired before its deadline"
        );
        // The timer wheel rounds up to a millisecond. All four original credits, not a yield count, prove settlement.
        tokio::time::advance(Duration::from_millis(2)).await;
        let all = timeout(
            Duration::from_millis(2),
            w.f.pool.global_payload_bytes.acquire_many(available as u32),
        )
        .await
        .expect("a tail restarted its deadline")
        .unwrap();
        drop(all);
        if terminal {
            assert!(w.a.dead.load(Acquire) && w.b.dead.load(Acquire));
            drop(gate);
            break;
        }
        assert!(!w.a.dead.load(Acquire) && !w.b.dead.load(Acquire));
        assert_eq!((w.a.upload.load(Acquire), w.b.upload.load(Acquire)), (5, 6));
        w.owner.uplink_stall.backdate_for_test();
        drop(gate);
        w.f.enqueue(w.f.client(), w.f.target(1), b"progress");
        tokio::time::resume();
        assert_eq!(w.next().await, (w.f.target(1).port(), b"progress".to_vec()));
        assert!(!w.owner.uplink_stall.unadmitted_deadline());
        tokio::time::pause();
    }
    tokio::time::resume();
    drop((w.a, w.b, w.owner, w.control));
    w.f.shutdown().await;
}

impl Wire {
    fn return_packets(&self, items: &[(SocketAddr, u8)]) {
        Self::return_to(&self.relay, self.source, items);
    }
    fn return_to(relay: &UdpSocket, source: SocketAddr, items: &[(SocketAddr, u8)]) {
        let socket = socket2::SockRef::from(relay);
        let dst = socket2::SockAddr::from(source);
        for &(target, byte) in items {
            let SocketAddr::V4(t) = target else {
                panic!("IPv4 fixture")
            };
            let [a, b, c, d] = t.ip().octets();
            let [hi, lo] = t.port().to_be_bytes();
            let observed = socket
                .send_to(&[0, 0, 0, 1, a, b, c, d, hi, lo, byte], &dst)
                .unwrap();
            assert_eq!(observed, 11);
        }
    }
    async fn delivered(&self, target: SocketAddr, n: usize) {
        for i in 0..n {
            assert_eq!(received(&self.f.client).await, (vec![i as u8], target));
        }
    }
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn native_receive_slots_grow_only_under_funded_backlog_and_refund_on_close() {
    for tight in [false, true] {
        let budget = honk_quota::MemoryBudget::new(16 << 20);
        let w = Wire::new(Some(&budget)).await;
        let target = w.f.target(0);
        let baseline = budget.used();
        w.return_packets(&[(target, 0)]);
        w.delivered(target, 1).await;
        assert_eq!(budget.used(), baseline, "isolated reply grew the receiver");
        let pinned = if tight {
            budget.reserve(budget.limit() - budget.used() - 1024)
        } else {
            None
        };
        let base = budget.used();
        let stride = budget::RECEIVE_BYTES + size_of::<honk_outbound::proxy::DatagramSlot>();
        for (count, extra) in [(2, 3), (5, 15)] {
            w.return_packets(&(0..count).map(|i| (target, i as u8)).collect::<Vec<_>>());
            w.delivered(target, count).await;
            assert_eq!(budget.used() - base, if tight { 0 } else { extra * stride });
        }
        drop((pinned, w.a, w.b, w.owner, w.control));
        w.f.shutdown().await;
        assert_eq!(budget.used(), 0, "receiver retained a grant after join");
    }
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn native_batch_rechecks_view_after_a_pending_receipt_and_tuple_reuse() {
    let budget = honk_quota::MemoryBudget::new(16 << 20);
    let w = Wire::new(Some(&budget)).await;
    let a = w.f.target(0);
    let b = w.f.target(1);
    w.return_packets(&[(b, 0), (b, 1)]);
    w.delivered(b, 2).await;
    let hook = Arc::new(ReplyAdmissionHook::default());
    *w.a.source_reply_hook.lock() = Some(hook.clone());
    w.return_packets(&[(a, 10), (a, 11), (b, 12)]);
    within(hook.entered.notified()).await;
    assert!(!w.a.has_reply());
    let observed = w.a.download.load(Acquire);
    assert_eq!(observed, 0, "queued reply credited before delivery");
    w.f.pool.remove(ScopeId::HOST, w.f.client(), a);
    w.f.wait_until("first generation off map", || {
        w.f.pool.get(ScopeId::HOST, w.f.client(), a).is_none()
    })
    .await;
    let lease = w.f.reserve(w.f.client(), a, b"replace");
    let other = w.f.attach(w.f.client(), a, Some(a)).await;
    let (replacement, mut d) = w.f.install(lease, other, w.f.client(), a, a).await;
    d.wait_first_ack().await.unwrap();
    *w.a.source_reply_hook.lock() = None;
    hook.release.notify_one();
    assert_eq!(received(&w.f.client).await, (vec![10], a));
    let actual = received(&w.f.client).await;
    assert_eq!(
        actual,
        (vec![12], b),
        "stale or wrong-owner reply escaped the batch fence"
    );
    assert_eq!(w.a.download.load(Acquire), 1);
    assert!(!replacement.has_reply());
    assert_eq!(replacement.download.load(Acquire), 0);
    drop((replacement, w.a, w.b, w.owner, w.control));
    w.f.shutdown().await;
    assert_eq!(budget.used(), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn one_admitted_run_delivers_consecutive_peers_but_not_foreign_views() {
    let budget = honk_quota::MemoryBudget::new(16 << 20);
    let w = Wire::new(Some(&budget)).await;
    let (a, b, foreign) = (w.f.target(0), w.f.target(1), w.f.target(2));
    for n in [2, 5] {
        w.return_packets(&(0..n).map(|i| (b, i as u8)).collect::<Vec<_>>());
        w.delivered(b, n).await;
    }
    let hook = Arc::new(ReplyAdmissionHook::default());
    *w.a.source_reply_hook.lock() = Some(hook.clone());
    w.return_packets(&[(a, 10), (a, 11), (foreign, 12), (b, 13), (a, 14)]);
    within(hook.entered.notified()).await;
    hook.release.notify_one();
    for (peer, byte) in [(a, 10), (a, 11), (foreign, 12), (b, 13)] {
        assert_eq!(received(&w.f.client).await, (vec![byte], peer));
    }
    within(hook.entered.notified()).await;
    hook.release.notify_one();
    assert_eq!(received(&w.f.client).await, (vec![14], a));
    assert_eq!(w.a.reply_epoch.load(Acquire), 3);
    assert_eq!(w.a.download.load(Acquire), 3);
    assert_eq!(w.b.download.load(Acquire), 8);
    drop((w.a, w.b, w.owner, w.control));
    w.f.shutdown().await;
    assert_eq!(budget.used(), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tun_accounts_same_peer_prefix_before_tail_credit() {
    let budget = honk_quota::MemoryBudget::new(32 << 20);
    let (scope, tun_owner) = crate::control::netstack::capture_scope(1500, 1, 1, &budget).unwrap();
    let domain = scope.scope();
    let (f, relay, control, attachment) = Wire::association(Some(&budget), domain, None).await;
    let (client, target) = (f.client(), f.target(0));
    let EndpointReservation::Initializing(mut lease) = f.pool.reserve_or_enqueue(
        domain,
        client,
        target,
        b"prime",
        Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        &f.stats,
    ) else {
        panic!("expected a vacant packet tuple")
    };
    let endpoint = Arc::new(UdpEndpoint::new_source_scored(
        attachment,
        target,
        None,
        Arc::new(ReplySocket {
            scope: domain,
            packet_source: None,
            socket: ReplySocketFd::Packet(scope.datagram_sender(target)),
            _permit: None,
        }),
        f.stats
            .outbound_tracker(&f.node.name, crate::stats::OutboundKind::Node),
        f.node.id,
        f.family,
        None,
    ));
    assert!(lease.bind_selected(f.node.id, None));
    assert!(lease.commit_ready(endpoint.clone()));
    drop(lease);
    endpoint.send_packet(b"prime", true).await.unwrap();
    let (_, source) = within(relay.recv_from(&mut [0; 64])).await.unwrap();
    // The foreign packet fills the scalar slot; the two bound replies enter the next receive together.
    Wire::return_to(
        &relay,
        source,
        &[(f.target(1), 0), (target, 10), (target, 11)],
    );
    for (epoch, byte) in [(1, 10), (2, 11)] {
        let frame = within(scope.next_output()).await.unwrap();
        assert_eq!(&frame.packet()[28..], &[byte]);
        assert!(endpoint.has_reply());
        assert_eq!(endpoint.reply_epoch.load(Acquire), epoch);
        assert_eq!(endpoint.download.load(Acquire), epoch);
        frame.release();
    }
    drop(endpoint);
    f.shutdown().await;
    drop((control, tun_owner, scope));
    assert_eq!(budget.used(), 0);
}

#[cfg(target_os = "linux")]
mod physical {
    use super::*;
    use crate::control::netstack::{PacketDriver, PacketOwner, PacketScope, capture_realm};
    use honk_datapath::buffer::TxClass;
    use honk_quota::MemoryBudget;
    use std::task::{Context, Poll, Waker};

    struct PhysicalWire {
        f: Fixture,
        scope: PacketScope,
        device: PacketOwner,
        driver: PacketDriver,
        endpoint: Arc<UdpEndpoint>,
        relay: UdpSocket,
        _control: TcpStream,
        source: SocketAddr,
        budget: Arc<MemoryBudget>,
    }

    async fn attach(
        f: &Fixture,
        scope: &PacketScope,
        attachment: SourceAttachment,
        target: SocketAddr,
    ) -> Arc<UdpEndpoint> {
        let domain = scope.scope();
        let EndpointReservation::Initializing(mut lease) = f.pool.reserve_or_enqueue_at(
            domain,
            f.client(),
            target,
            b"prime",
            None,
            UdpFlowOwner::packet(),
            f.pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &f.stats,
        ) else {
            panic!("expected vacant packet view")
        };
        let mut ctx =
            ScoreSelectionContext::aggregate(SelectionNetwork::Udp, ProbeDomain::DataUdp, f.family);
        ctx.target_family = Some(f.family);
        ctx.target = Some(target.into());
        let reporter = f
            .score
            .score_route_for_node(f.node.id, ctx)
            .map(|feedback| {
                let meter = crate::observe::meter::CoreFlowMeter::admit(&feedback).unwrap();
                meter.setup_succeeded();
                meter
            });
        let endpoint = Arc::new(UdpEndpoint::new_source_scored(
            attachment,
            target,
            None,
            Arc::new(ReplySocket {
                scope: domain,
                packet_source: None,
                socket: ReplySocketFd::Packet(scope.datagram_sender(target)),
                _permit: None,
            }),
            f.stats
                .outbound_tracker(&f.node.name, crate::stats::OutboundKind::Node),
            f.node.id,
            f.family,
            reporter,
        ));
        assert!(lease.bind_selected(f.node.id, None));
        assert!(lease.commit_ready(endpoint.clone()));
        drop(lease);
        let prime = b"prime";
        endpoint.send_packet(prime, true).await.unwrap();
        endpoint.with_score(|r| r.tx(prime.len() as u64));
        endpoint
    }

    fn device(bulk: usize) -> (Arc<MemoryBudget>, PacketScope, PacketOwner, PacketDriver) {
        let budget = MemoryBudget::new(64 << 20);
        let (realm, mut owners) = capture_realm(1500, 64, bulk, 1, 1, &budget).unwrap();
        let scope = realm.owner(0).unwrap().clone();
        let owner = owners.pop().unwrap();
        let mut driver = owner.hand_off();
        driver.make_local(1).unwrap();
        (budget, scope, owner, driver)
    }

    fn complete_frame(driver: &mut PacketDriver, byte: u8) {
        let mut cx = Context::from_waker(Waker::noop());
        let mut output = [None];
        let observed = driver.poll_outputs_class(&mut cx, TxClass::Bulk, &mut output);
        assert_eq!(observed, Poll::Ready(Some(1)));
        let out = output[0].take().unwrap();
        assert_eq!(&out.packet()[28..], &[byte]);
        assert!(driver.complete_local(&mut out.into_owner()));
    }
    fn service(driver: &mut PacketDriver, expected: &[u8]) {
        driver.service(&mut Context::from_waker(Waker::noop()), Instant::now());
        for &byte in expected {
            complete_frame(driver, byte);
        }
    }

    impl PhysicalWire {
        async fn new(bulk: usize) -> Self {
            let (budget, scope, device, driver) = device(bulk);
            let (f, relay, control, attachment) =
                Wire::association(Some(&budget), scope.scope(), None).await;
            let endpoint = attach(&f, &scope, attachment, f.target(0)).await;
            let (_, source) = within(relay.recv_from(&mut [0; 64])).await.unwrap();
            Self {
                f,
                scope,
                device,
                driver,
                endpoint,
                relay,
                _control: control,
                source,
                budget,
            }
        }
        fn send(&self, count: usize) {
            self.send_at(self.f.target(0), count);
        }
        async fn sibling_attachment(&self, target: SocketAddr) -> SourceAttachment {
            self.f
                .pool
                .prepare_source(
                    self.scope.scope(),
                    &honk_outbound::proxy::ProxyRegistry::new(),
                    self.f.generation.clone(),
                    self.f.runtime.clone(),
                    self.f.client(),
                    SharedSourceKey::Shared,
                    None,
                    target,
                    None,
                    TEST_TIMEOUT,
                    self.f.alive.clone(),
                    self.f.stats.clone(),
                    self.f.family,
                    false,
                    None,
                )
                .await
                .unwrap()
                .commit(&self.f.pool)
                .await
                .unwrap()
        }
        async fn sibling(&self, target: SocketAddr) -> Arc<UdpEndpoint> {
            let attachment = self.sibling_attachment(target).await;
            let endpoint = attach(&self.f, &self.scope, attachment, target).await;
            let (_, from) = within(self.relay.recv_from(&mut [0; 64])).await.unwrap();
            assert_eq!(from, self.source);
            endpoint
        }
        fn send_at(&self, target: SocketAddr, count: usize) {
            Wire::return_to(
                &self.relay,
                self.source,
                &(0..count).map(|i| (target, i as u8)).collect::<Vec<_>>(),
            );
        }
        async fn queued(&self, n: usize) {
            let _ = timeout(TEST_TIMEOUT, async {
                while self.scope.reply_queue_usage().0 != n {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            let observed = self.scope.reply_queue_usage().0;
            assert_eq!(observed, n, "physical FIFO depth before any receipt");
        }
        fn assert_accounted(&self, n: u64) {
            assert_eq!(
                (
                    self.endpoint.download.load(Acquire),
                    self.endpoint.reply_epoch.load(Acquire),
                    self.endpoint.has_reply()
                ),
                (n, n, n != 0)
            );
        }
        async fn decoded(&self, peers: &[Option<SocketAddr>], widths: &[usize]) {
            // Submit without yielding. SOCKS FRAG decodes to None; the hook observes
            // read boundaries, independent of view ownership and RX publication.
            let (tx, mut rx) = mpsc::unbounded_channel();
            ReceiptStep::watch(move |step| {
                if let ReceiptStep::Decoded(n) = step {
                    tx.send(n).unwrap();
                }
            });
            for &peer in peers {
                if let Some(peer) = peer {
                    self.send_at(peer, 1);
                } else {
                    socket2::SockRef::from(&self.relay)
                        .send_to(&[0, 0, 1, 1], &self.source.into())
                        .unwrap();
                }
            }
            for &n in widths {
                assert_eq!(within(rx.recv()).await, Some(n));
            }
            ReceiptStep::clear();
        }
        async fn finish(self) {
            drop(self.endpoint);
            self.f.shutdown().await;
            self.scope.shutdown(true);
            drop(self.driver);
            self.device.run().await;
            drop(self.scope);
            let actual = self.budget.used();
            assert_eq!(actual, 0, "physical and task reservations survived join");
        }
    }

    #[tokio::test]
    async fn r1_concurrent_physical_receipts_settle_before_first_publish() {
        use ReceiptStep::*;
        use futures::FutureExt;
        use std::sync::mpsc::channel;

        #[derive(Debug, PartialEq)]
        enum Device {
            Emitting,
            Waiting,
            Published,
        }

        for stop in [Publish, Latency, Health] {
            let mut w = PhysicalWire::new(16).await;
            tokio::time::pause();
            w.send(2);
            w.queued(2).await;
            w.assert_accounted(0);
            let owner = w.f.pool.sources.iter().next().unwrap().value().clone();
            let (alive, stats, node, family) = (
                w.f.alive.clone(),
                w.f.stats.clone(),
                w.f.node.id,
                w.f.family,
            );
            alive.apply_signal(ForceDown(node, ProbeDomain::DataUdp, family));
            assert!(!w.f.node_alive());
            let (go, command) = channel();
            let (report, events) = channel();
            let (done, completed) = oneshot::channel();
            let mut driver = w.driver;
            let scope = w.scope.clone();
            let view = w.endpoint.clone();
            let device = std::thread::spawn(move || {
                let mut notified = std::pin::pin!(view.reply_notify.notified());
                assert!(!notified.as_mut().enable());
                let waiting = report.clone();
                ReceiptStep::watch(move |step| {
                    if matches!((stop, step), (Latency, WaitLatency) | (Health, WaitHealth)) {
                        waiting.send(Device::Waiting).unwrap();
                    }
                });
                command.recv_timeout(TEST_TIMEOUT).unwrap();
                for byte in [0, 1] {
                    scope.with_udp_replies(1, |batch| {
                        assert!(
                            batch
                                .emit(&mut driver, None, |_, _| unreachable!())
                                .unwrap()
                        );
                        complete_frame(&mut driver, byte);
                        if byte == 1 {
                            // The first batch is Done. Keep the tail Emitting until cancellation detaches it.
                            report.send(Device::Emitting).unwrap();
                            command.recv_timeout(TEST_TIMEOUT).unwrap();
                        }
                    });
                }
                let stamp = view.reply_stamp.load(Acquire);
                let epoch = view.reply_epoch.load(Acquire);
                let woke = notified.now_or_never().is_some();
                let latency = stats.udp_snapshot().first_reply_latency.count;
                let replied = owner.reply_state_for_test();
                let confirmed = view.score_reporter.as_ref().unwrap().confirmed_reply();
                let healthy = alive
                    .store()
                    .is_alive_for(node, ProbeDomain::DataUdp, family);
                done.send(()).unwrap();
                report.send(Device::Published).unwrap();
                (
                    driver,
                    (stamp, epoch, woke, latency, replied, confirmed, healthy),
                )
            });

            // A contending tail lets the prefix finish the protected write, never its stamp.
            // A tail that skipped synchronization takes its snapshot before the write resumes.
            let mut published = false;
            ReceiptStep::watch(move |step| {
                let event = || events.recv_timeout(TEST_TIMEOUT).unwrap();
                match step {
                    Cancel => {
                        go.send(()).unwrap();
                        assert_eq!(event(), Device::Emitting);
                    }
                    Collected(split) => assert_eq!(split, [2, 1, 1, 1]),
                    _ => (),
                }
                if step == stop {
                    go.send(()).unwrap();
                    published = event() == Device::Published;
                }
                if step == Publish && !published {
                    assert_eq!(event(), Device::Published);
                }
            });
            tokio::time::advance(TRANSPORT_SEND_TIMEOUT + Duration::from_millis(1)).await;
            completed.await.unwrap();
            let (returned, first) = device.join().unwrap();
            ReceiptStep::clear();
            w.driver = returned;
            tokio::time::resume();
            w.assert_accounted(2);
            w.endpoint.reply_stamp.store(u64::MAX, Ordering::Release);
            w.endpoint
                .mark_reply_at(monotonic_nanos(), 2, w.endpoint.delivery_stamp());
            assert_eq!(w.endpoint.reply_stamp.load(Acquire), u64::MAX);
            assert_eq!(w.endpoint.reply_epoch.load(Acquire), 4);
            assert_eq!(w.f.stats.udp_snapshot().first_reply_latency.count, 1);
            assert!(w.f.node_alive());
            w.finish().await;
            let (stamp, epoch, woke, latency, (replied, due), confirmed, healthy) = first;
            assert_ne!(stamp, 0);
            assert_eq!(epoch, 1);
            assert!(woke && confirmed);
            assert_eq!(latency, 1, "first publication preceded latency settlement");
            assert!(healthy, "first publication preceded DataUdp recovery");
            assert!(replied && due > 0);
        }
    }

    #[tokio::test]
    async fn physical_proxy_pipelines_three_batches_before_publication() {
        let mut w = PhysicalWire::new(64).await;
        // Grow the initially scalar receiver on a different peer; the next three runs are full batches.
        w.send_at(w.f.target(1), 5);
        w.send(48);
        w.queued(48).await;
        w.assert_accounted(0);
        service(&mut w.driver, &(0..48).collect::<Vec<_>>());
        w.f.wait_until("published replies", || {
            w.endpoint.reply_epoch.load(Acquire) == 48
        })
        .await;
        w.assert_accounted(48);
        assert_eq!(w.scope.reply_queue_usage(), (0, 256, 0));
        w.finish().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retirement_between_output_publication_and_receipt_keeps_the_delivery() {
        for retire_first in [false, true] {
            let mut w = PhysicalWire::new(16).await;
            // Sibling deliveries must not credit the primary view.
            for index in 1..=3 {
                let target = w.f.target(index);
                let sibling = w.sibling(target).await;
                w.send_at(target, 1);
                w.queued(1).await;
                service(&mut w.driver, &[0]);
                w.f.wait_until("sibling response evidence", || {
                    sibling.has_reply()
                        && sibling.score_reporter.as_ref().unwrap().confirmed_reply()
                })
                .await;
            }
            w.f.alive
                .apply_signal(ForceDown(w.f.node.id, ProbeDomain::DataUdp, w.f.family));
            assert!(!w.f.node_alive());
            let score = || {
                w.endpoint
                    .score_reporter
                    .as_ref()
                    .unwrap()
                    .confirmed_reply()
            };
            assert!(!score());
            let source = w.f.pool.sources.iter().next().unwrap().value().clone();
            w.send(2);
            w.queued(2).await;
            w.scope.with_udp_replies(2, |batch| {
                assert!(
                    batch
                        .emit(&mut w.driver, None, |_, _| unreachable!("CPU output"))
                        .unwrap()
                );
                complete_frame(&mut w.driver, 0);
                // The funded packet was consumed; the batch has not dropped and posted its receipts.
                if retire_first {
                    w.f.pool
                        .retire_source_neutral(&source, ScoreOutcome::Cancelled);
                    tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current().block_on(w.f.wait_until(
                            "source receiver dropped inside the publication window",
                            || w.f.pool.sources.is_empty(),
                        ))
                    });
                    assert!(!score());
                }
            });
            if !retire_first {
                w.f.wait_until(
                    "published first response and positive Score RX before finish",
                    score,
                )
                .await;
                w.f.pool
                    .retire_source_neutral(&source, ScoreOutcome::Cancelled);
                w.f.wait_until("settled source receiver", || w.f.pool.sources.is_empty())
                    .await;
            }
            assert_eq!(score(), !retire_first);
            if retire_first {
                assert!(
                    !w.f.node_alive(),
                    "retired receipt must not revive the node"
                );
            }
            assert_ne!(w.endpoint.reply_stamp.load(Acquire), 0);
            drop(source);
            let accounting = (
                w.endpoint.download.load(Acquire),
                w.endpoint.reply_epoch.load(Acquire),
                w.endpoint.has_reply(),
            );
            assert_eq!(w.scope.reply_queue_usage(), (0, 256, 0));
            w.finish().await;
            assert_eq!(accounting, (1, 1, true));
        }
    }

    #[tokio::test]
    async fn physical_retirement_and_abort_settle_published_prefix_only() {
        for abort in [false, true] {
            let mut w = PhysicalWire::new(16).await;
            w.send(32);
            w.queued(32).await;
            w.assert_accounted(0);
            service(&mut w.driver, &(0..16).collect::<Vec<_>>());
            if abort {
                w.f.pool.source_tasks.lock().abort_all();
            } else {
                w.f.pool.retire_scope_sources(w.scope.scope());
            }
            w.f.wait_until("receiver teardown", || w.f.pool.sources.is_empty())
                .await;
            w.assert_accounted(16);
            assert_eq!(w.scope.reply_queue_usage(), (0, 256, 0));
            w.finish().await;
        }
    }

    #[tokio::test]
    async fn isolated_physical_reply_releases_view_without_further_traffic() {
        let mut w = PhysicalWire::new(16).await;
        let baseline = Arc::strong_count(&w.endpoint);
        w.send(1);
        w.queued(1).await;
        assert!(Arc::strong_count(&w.endpoint) > baseline);
        w.assert_accounted(0);
        service(&mut w.driver, &[0]);
        w.f.wait_until("idle receipt and view release", || {
            Arc::strong_count(&w.endpoint) == baseline && w.endpoint.has_reply()
        })
        .await;
        w.assert_accounted(1);
        w.finish().await;
    }

    #[tokio::test]
    async fn classified_sibling_precedes_physical_receipt() {
        for accepted in [false, true] {
            let mut w = PhysicalWire::new(16).await;
            let target = w.f.target(1);
            let sibling = w.sibling(target).await;
            w.f.pool
                .assert_foreign_rejected(&w.f.timed_source(), target);
            w.send(1);
            w.queued(1).await;
            // Hold A's receipt while B is classified; a fragmented datagram is not evidence.
            w.decoded(&[accepted.then_some(target)], &[1]).await;
            assert_eq!(sibling.has_valid_rx(), accepted);
            assert!(!sibling.has_reply());
            assert!(w.endpoint.has_valid_rx());
            service(&mut w.driver, &[0]);
            w.f.wait_until("receipt", || w.endpoint.has_reply()).await;
            if accepted {
                w.queued(1).await;
                service(&mut w.driver, &[0]);
                w.f.wait_until("sibling delivery", || sibling.has_reply())
                    .await;
            }
            assert_eq!(sibling.download.load(Acquire), u64::from(accepted));
            drop(sibling);
            w.finish().await;
        }
    }

    #[tokio::test]
    async fn physical_view_switch_drains_before_next_endpoint() {
        let mut w = PhysicalWire::new(16).await;
        let target = w.f.target(1);
        let sibling = w.sibling(target).await;
        w.send(1);
        w.send_at(target, 2);
        w.queued(1).await;
        service(&mut w.driver, &[0]);
        w.queued(2).await;
        w.assert_accounted(1);
        assert!(!sibling.has_reply());
        service(&mut w.driver, &[0, 1]);
        w.f.wait_until("sibling receipts", || {
            sibling.reply_epoch.load(Acquire) == 2
        })
        .await;
        assert_eq!(sibling.download.load(Acquire), 2);
        drop(sibling);
        w.finish().await;
    }

    #[tokio::test]
    async fn foreign_delivery_waits_for_physical_publication() {
        let mut w = PhysicalWire::new(16).await;
        let foreign = w.f.target(1);
        let owner = w.f.pool.sources.iter().next().unwrap().value().clone();
        let hook = Arc::new(ReplyAdmissionHook::default());
        *owner.foreign_reply_hook.lock() = Some(hook.clone());
        let mut entered = Box::pin(hook.entered.notified());
        w.send(1);
        w.send_at(foreign, 1);
        w.queued(1).await;
        assert!(futures::poll!(&mut entered).is_pending());
        service(&mut w.driver, &[0]);
        within(entered).await;
        w.assert_accounted(1);
        hook.release.notify_one();
        assert_eq!(received(&w.f.client).await, (vec![0], foreign));
        w.assert_accounted(1);
        drop(owner);
        w.finish().await;
    }

    #[tokio::test]
    async fn older_failed_run_does_not_cancel_a_successful_split_runs_tail() {
        let mut w = PhysicalWire::new(16).await;
        w.send_at(w.f.target(2), 5);
        w.send(1);
        w.queued(1).await;
        let busy = w.scope.datagram_sender(w.f.target(2));
        let mut blockers = Vec::new();
        for _ in 0..254 {
            let mut send = Box::pin(busy.send_to(b"busy", w.f.client()));
            assert!(futures::poll!(&mut send).is_pending());
            blockers.push(send);
        }
        w.send(3);
        w.queued(256).await;
        w.scope
            .with_udp_replies(1, |b| b.reject(io::ErrorKind::InvalidData.into()));
        drop(blockers);
        drop(busy);
        service(&mut w.driver, &[0]);
        w.queued(2).await;
        w.assert_accounted(1);
        service(&mut w.driver, &[1, 2]);
        w.f.wait_until("split run tail", || {
            w.endpoint.reply_epoch.load(Acquire) == 3
        })
        .await;
        w.assert_accounted(3);
        w.finish().await;
    }

    #[tokio::test]
    async fn physical_pressure_rechecks_the_view_before_submitting_its_suffix() {
        let mut w = PhysicalWire::new(16).await;
        let sibling = w.sibling(w.f.target(1)).await;
        let busy = w.scope.datagram_sender(w.f.target(2));
        let mut blockers = Vec::new();
        for _ in 0..255 {
            let mut send = Box::pin(busy.send_to(b"busy", w.f.client()));
            assert!(futures::poll!(&mut send).is_pending());
            blockers.push(send);
        }
        w.send_at(w.f.target(2), 5);
        w.send(3);
        w.queued(256).await;
        w.assert_accounted(0);
        w.endpoint.kill(true);
        drop(blockers);
        drop(busy);
        service(&mut w.driver, &[0]);
        w.send_at(w.f.target(1), 1);
        w.f.wait_until("sibling after stale suffix", || {
            w.endpoint.has_reply() && w.scope.reply_queue_usage().0 != 0
        })
        .await;
        let observed = w.scope.reply_queue_usage().0;
        assert_eq!(observed, 1, "stale physical suffix survived a credit wait");
        service(&mut w.driver, &[0]);
        w.f.wait_until("live sibling", || sibling.has_reply()).await;
        w.assert_accounted(1);
        drop(sibling);
        w.finish().await;
    }

    #[tokio::test]
    async fn physical_timeout_refunds_stalled_replies_without_positive_evidence() {
        let mut w = PhysicalWire::new(16).await;
        w.send(1);
        w.queued(1).await;
        tokio::time::pause();
        tokio::time::advance(TRANSPORT_SEND_TIMEOUT + Duration::from_millis(1)).await;
        w.queued(0).await;
        w.assert_accounted(0);
        assert_eq!(w.scope.reply_queue_usage(), (0, 256, 0));
        tokio::time::resume();
        w.send(1);
        w.queued(1).await;
        service(&mut w.driver, &[0]);
        w.f.wait_until("new run delivered", || w.endpoint.has_reply())
            .await;
        w.assert_accounted(1);
        w.finish().await;
    }

    #[tokio::test]
    async fn physical_receipt_preserves_partial_trojan_reply() {
        use honk_outbound::proxy::{
            SharedSourceOutbound, TunnelDialOptions, trojan::TrojanHandler,
        };

        let (budget, scope, device, mut driver) = device(16);
        let mut f = Fixture::at(false, 8, "127.0.0.1:1080".parse().unwrap(), Some(&budget)).await;
        f.node.outbound = OutboundConfig::Trojan(honk_config::node::TrojanConfig {
            password: Some("test".into()),
            ..Default::default()
        });
        f.node.id = f.node.derive_id();
        f.generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&f.node)).unwrap());
        f.runtime = f.generation.get(&f.node.id).unwrap();
        let target = f.target(0);
        let (input, mut peer) = tokio::io::duplex(1);
        let transport = TrojanHandler::new()
            .prepare_shared_source_over(
                f.runtime.clone(),
                Box::new(tokio::io::join(input, tokio::io::sink())),
                target,
                None,
                TunnelDialOptions::new(TEST_TIMEOUT),
            )
            .await
            .unwrap();
        let mut prep = f.fresh(f.client(), None);
        let SourcePreparation::Fresh {
            scope: key,
            prepared,
            ..
        } = &mut prep
        else {
            unreachable!()
        };
        *key = SourceScope::new(
            scope.scope(),
            &f.runtime,
            f.client(),
            SharedSourceKey::Shared,
            None,
            None,
        );
        *prepared = source::SourceCarrier::Tokio(PreparedUdpTransport::ready(transport));
        let endpoint = attach(&f, &scope, prep.commit(&f.pool).await.unwrap(), target).await;

        let [hi, lo] = target.port().to_be_bytes();
        let mut header = [1, 127, 0, 0, 1, hi, lo, 0, 1, b'\r', b'\n'];
        timeout(TEST_TIMEOUT, async {
            peer.write_all(&header).await.unwrap();
            peer.write_all(b"a").await.unwrap();
            header[8] = 2;
            peer.write_all(&header).await.unwrap();
            // With one byte of capacity, this write proves the decoder took the entire header.
            peer.write_all(&[0xe1]).await.unwrap();
        })
        .await
        .expect("second Trojan header consumed before first publication");
        assert_eq!(scope.reply_queue_usage().0, 1);
        assert!(!endpoint.has_reply());
        service(&mut driver, b"a");
        f.wait_until("first receipt while second frame is incomplete", || {
            endpoint.has_reply()
        })
        .await;
        assert_eq!(endpoint.download.load(Acquire), 1);

        timeout(TEST_TIMEOUT, peer.write_all(&[0xa7]))
            .await
            .expect("resuming partial Trojan payload")
            .unwrap();
        peer.shutdown().await.unwrap();
        f.wait_until("second frame or carrier closure", || {
            scope.reply_queue_usage().0 != 0 || f.pool.sources.is_empty()
        })
        .await;
        let observed = scope.reply_queue_usage().0;
        assert_eq!(observed, 1, "receipt wake lost the partial Trojan reply");
        let mut cx = Context::from_waker(Waker::noop());
        driver.service(&mut cx, Instant::now());
        let mut packets = [None];
        let observed = driver.poll_outputs_class(&mut cx, TxClass::Bulk, &mut packets);
        assert_eq!(observed, Poll::Ready(Some(1)));
        let out = packets[0].take().unwrap();
        assert_eq!(&out.packet()[12..16], &[127, 0, 0, 1]);
        assert_eq!(&out.packet()[20..22], &[hi, lo]);
        assert_eq!(&out.packet()[28..], &[0xe1, 0xa7]);
        assert!(driver.complete_local(&mut out.into_owner()));
        f.wait_until("Trojan EOF after both receipts", || {
            f.pool.sources.is_empty()
        })
        .await;
        let observed = (
            endpoint.reply_epoch.load(Acquire),
            endpoint.download.load(Acquire),
        );
        assert_eq!(observed, (2, 3));
        assert_eq!(scope.reply_queue_usage(), (0, 256, 0));
        drop(endpoint);
        f.shutdown().await;
        scope.shutdown(true);
        drop(driver);
        device.run().await;
        drop(scope);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn upstream_eof_flushes_queued_physical_replies() {
        let (budget, scope, owner, mut driver) = device(16);
        let f = Fixture::at(false, 8, "127.0.0.1:1080".parse().unwrap(), Some(&budget)).await;
        let mut prep = f.fresh(f.client(), None);
        let SourcePreparation::Fresh { scope: key, .. } = &mut prep else {
            unreachable!()
        };
        *key = SourceScope::new(
            scope.scope(),
            &f.runtime,
            f.client(),
            SharedSourceKey::Shared,
            None,
            None,
        );
        let target = f.target(0);
        let transport = f.transport();
        let endpoint = attach(&f, &scope, prep.commit(&f.pool).await.unwrap(), target).await;
        for i in 0..16 {
            transport.reply(target, &[i]);
        }
        transport.fail_recv();
        f.wait_until("EOF consumed by the real source receiver", || {
            transport.replies.try_lock().is_ok_and(|r| r.is_empty())
        })
        .await;
        assert_eq!(scope.reply_queue_usage().0, 16);
        assert!(!endpoint.has_reply());
        service(&mut driver, &(0..16).collect::<Vec<_>>());
        f.wait_until("EOF teardown", || f.pool.sources.is_empty())
            .await;
        let observed = (
            endpoint.reply_epoch.load(Acquire),
            endpoint.download.load(Acquire),
        );
        assert_eq!(observed, (16, 16));
        assert_eq!(scope.reply_queue_usage(), (0, 256, 0));
        drop((endpoint, transport));
        f.shutdown().await;
        scope.shutdown(true);
        drop(driver);
        owner.run().await;
        drop(scope);
        assert_eq!(budget.used(), 0);
    }
}
