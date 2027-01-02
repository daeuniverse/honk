use super::super::source::SourceOwner;
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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
            Arc::clone(&f.generation),
            Arc::clone(&f.runtime),
            f.client(),
            SharedSourceKey::Shared,
            None,
            f.target(0),
            None,
            TEST_TIMEOUT,
            Arc::clone(&f.alive),
            Arc::clone(&f.stats),
            f.family,
            false,
            bare.map(|(scope, _)| scope.hold_udp_source(f.client()).unwrap()),
        );
        let accept = async {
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
        };
        let (prep, control) = tokio::join!(prepare, accept);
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
        let (n, from) = tokio::time::timeout(TEST_TIMEOUT, self.relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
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
        assert_eq!(
            w.next().await,
            (port, data.to_vec()),
            "submitted prefix replayed or unsubmitted tail lost"
        );
    }
    w.f.enqueue(w.f.client(), w.f.target(1), b"sibling");
    assert_eq!(w.next().await, (w.f.target(1).port(), b"sibling".to_vec()));
    assert_eq!(w.a.upload.load(Ordering::Acquire), 5 + 3 + 4);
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
        assert_eq!(
            w.relay.try_recv(&mut [0; 128]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(endpoint.upload.load(Ordering::Acquire), 5 + 3 + 4);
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
        let all = tokio::time::timeout(
            Duration::from_millis(2),
            w.f.pool.global_payload_bytes.acquire_many(available as u32),
        )
        .await
        .expect("a tail restarted its deadline")
        .unwrap();
        drop(all);
        if terminal {
            assert!(
                w.a.dead.load(Ordering::Acquire) && w.b.dead.load(Ordering::Acquire),
                "unbroken 30s stall must retire both views"
            );
            drop(gate);
            break;
        }
        assert!(!w.a.dead.load(Ordering::Acquire) && !w.b.dead.load(Ordering::Acquire));
        assert_eq!(
            (
                w.a.upload.load(Ordering::Acquire),
                w.b.upload.load(Ordering::Acquire)
            ),
            (5, 6)
        );
        w.owner.uplink_stall.backdate_for_test();
        drop(gate);
        w.f.enqueue(w.f.client(), w.f.target(1), b"progress");
        tokio::time::resume();
        assert_eq!(
            w.next().await,
            (w.f.target(1).port(), b"progress".to_vec()),
            "expired tail got a new deadline"
        );
        assert!(
            !w.owner.uplink_stall.unadmitted_deadline(),
            "admission did not clear the previous run"
        );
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
            assert_eq!(
                socket
                    .send_to(&[0, 0, 0, 1, a, b, c, d, hi, lo, byte], &dst)
                    .unwrap(),
                11
            );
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
            assert_eq!(
                budget.used() - base,
                if tight { 0 } else { extra * stride },
                "wrong funded RX tier"
            );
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
    tokio::time::timeout(TEST_TIMEOUT, hook.entered.notified())
        .await
        .unwrap();
    assert!(!w.a.has_reply());
    assert_eq!(
        w.a.download.load(Ordering::Acquire),
        0,
        "queued reply credited before delivery"
    );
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
    assert_eq!(
        received(&w.f.client).await,
        (vec![12], b),
        "stale or wrong-owner reply escaped the batch fence"
    );
    assert_eq!(w.a.download.load(Ordering::Acquire), 1);
    assert!(!replacement.has_reply());
    assert_eq!(replacement.download.load(Ordering::Acquire), 0);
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
    tokio::time::timeout(TEST_TIMEOUT, hook.entered.notified())
        .await
        .unwrap();
    hook.release.notify_one();
    for (peer, byte) in [(a, 10), (a, 11), (foreign, 12), (b, 13)] {
        assert_eq!(received(&w.f.client).await, (vec![byte], peer));
    }
    tokio::time::timeout(TEST_TIMEOUT, hook.entered.notified())
        .await
        .unwrap();
    hook.release.notify_one();
    assert_eq!(received(&w.f.client).await, (vec![14], a));
    assert_eq!(w.a.reply_epoch.load(Ordering::Acquire), 3);
    assert_eq!(w.a.download.load(Ordering::Acquire), 3);
    assert_eq!(w.b.download.load(Ordering::Acquire), 8);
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
    let (_, source) = tokio::time::timeout(TEST_TIMEOUT, relay.recv_from(&mut [0; 64]))
        .await
        .unwrap()
        .unwrap();
    // The foreign packet fills the scalar slot; the two bound replies enter the next receive together.
    Wire::return_to(
        &relay,
        source,
        &[(f.target(1), 0), (target, 10), (target, 11)],
    );
    for (epoch, byte) in [(1, 10), (2, 11)] {
        let frame = tokio::time::timeout(TEST_TIMEOUT, scope.next_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&frame.packet()[28..], &[byte]);
        assert!(
            endpoint.has_reply(),
            "published TUN prefix waited for tail credit"
        );
        assert_eq!(endpoint.reply_epoch.load(Ordering::Acquire), epoch);
        assert_eq!(endpoint.download.load(Ordering::Acquire), epoch);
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
        let reporter = f
            .score
            .score_route_for_node(
                f.node.id,
                ScoreSelectionContext {
                    network: SelectionNetwork::Udp,
                    probe_domain: ProbeDomain::DataUdp,
                    target_family: Some(f.family),
                    health_family: f.family,
                    target: Some(target.into()),
                },
            )
            .map(|feedback| {
                let reporter = crate::observe::meter::CoreFlowMeter::admit(&(feedback)).unwrap();
                reporter.setup_succeeded();
                reporter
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

    fn service(driver: &mut PacketDriver, expected: &[u8]) {
        let mut cx = Context::from_waker(Waker::noop());
        driver.service(&mut cx, Instant::now());
        for &byte in expected {
            let mut output = [None];
            assert_eq!(
                driver.poll_outputs_class(&mut cx, TxClass::Bulk, &mut output),
                Poll::Ready(Some(1))
            );
            let out = output[0].take().unwrap();
            assert_eq!(&out.packet()[28..], &[byte]);
            assert!(driver.complete_local(&mut out.into_owner()));
        }
    }

    impl PhysicalWire {
        async fn new(bulk: usize) -> Self {
            let (budget, scope, device, driver) = device(bulk);
            let (f, relay, control, attachment) =
                Wire::association(Some(&budget), scope.scope(), None).await;
            let endpoint = attach(&f, &scope, attachment, f.target(0)).await;
            let (_, source) = tokio::time::timeout(TEST_TIMEOUT, relay.recv_from(&mut [0; 64]))
                .await
                .unwrap()
                .unwrap();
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
            let (_, from) = tokio::time::timeout(TEST_TIMEOUT, self.relay.recv_from(&mut [0; 64]))
                .await
                .unwrap()
                .unwrap();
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
            let _ = tokio::time::timeout(TEST_TIMEOUT, async {
                while self.scope.reply_queue_usage().0 != n {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            assert_eq!(
                self.scope.reply_queue_usage().0,
                n,
                "physical FIFO depth before any receipt"
            );
        }
        fn assert_accounted(&self, n: u64) {
            assert_eq!(
                (
                    self.endpoint.download.load(Ordering::Acquire),
                    self.endpoint.reply_epoch.load(Ordering::Acquire),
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
                assert_eq!(
                    tokio::time::timeout(TEST_TIMEOUT, rx.recv()).await.unwrap(),
                    Some(n)
                );
            }
            ReceiptStep::clear();
        }
        async fn finish(self) {
            self.finish_with_worker(None).await;
        }
        async fn finish_with_worker(
            self,
            worker: Option<crate::control::retirement_worker::RetirementWorker>,
        ) {
            drop(self.endpoint);
            self.f.shutdown().await;
            if let Some(worker) = worker {
                worker.await.unwrap();
            }
            self.scope.shutdown(true);
            drop(self.driver);
            self.device.run().await;
            drop(self.scope);
            assert_eq!(
                self.budget.used(),
                0,
                "physical and task reservations survived join"
            );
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
                        let mut cx = Context::from_waker(Waker::noop());
                        let mut frames = [None];
                        assert_eq!(
                            driver.poll_outputs_class(&mut cx, TxClass::Bulk, &mut frames),
                            Poll::Ready(Some(1))
                        );
                        let out = frames[0].take().unwrap();
                        assert_eq!(&out.packet()[28..], &[byte]);
                        assert!(driver.complete_local(&mut out.into_owner()));
                        if byte == 1 {
                            // The first batch is Done. Keep the tail Emitting until cancellation detaches it.
                            report.send(Device::Emitting).unwrap();
                            command.recv_timeout(TEST_TIMEOUT).unwrap();
                        }
                    });
                }
                let stamp = view.reply_stamp.load(Ordering::Acquire);
                let epoch = view.reply_epoch.load(Ordering::Acquire);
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
            assert_eq!(w.f.stats.udp_snapshot().first_reply_latency.count, 1);
            assert!(w.f.node_alive());
            w.finish().await;
            let (stamp, epoch, woke, latency, (replied, due), confirmed, healthy) = first;
            eprintln!(
                "stop={stop:?} first: stamp={stamp} epoch={epoch} woke={woke} latency={latency} replied={replied} due={due} confirmed={confirmed} alive={healthy}; final: epoch=2 bytes=2 latency=1 alive=true budget=0"
            );
            assert_ne!(stamp, 0);
            assert_eq!(epoch, 1);
            assert!(woke && confirmed);
            assert_eq!(latency, 1, "first publication preceded latency settlement");
            assert!(healthy, "first publication preceded DataUdp recovery");
            assert!(replied && due > 0);
        }
    }

    #[tokio::test]
    async fn r1_reply_stamp_orders_physical_drop_and_prefix() {
        let mut w = PhysicalWire::new(16).await;
        tokio::time::pause();
        w.send(2);
        w.queued(2).await;
        service(&mut w.driver, &[0, 1]);
        w.f.wait_until("published prefix", || {
            w.endpoint.reply_epoch.load(Ordering::Acquire) == 2
        })
        .await;
        w.assert_accounted(2);
        let before = w.endpoint.reply_stamp.load(Ordering::Acquire);
        w.send(1);
        w.queued(1).await;
        let mut driver = w.driver;
        let scope = w.scope.clone();
        let (done, emitted) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            assert!(tokio::runtime::Handle::try_current().is_err());
            scope.with_udp_replies(1, |batch| {
                assert!(
                    batch
                        .emit(&mut driver, None, |_, _| unreachable!())
                        .unwrap()
                );
                service(&mut driver, &[0]);
                done.send(()).unwrap();
                wait.recv_timeout(TEST_TIMEOUT).unwrap();
            });
            driver
        });
        emitted.recv_timeout(TEST_TIMEOUT).unwrap();
        let source = w.f.pool.sources.iter().next().unwrap().value().clone();
        w.f.pool
            .retire_source_neutral(&source, ScoreOutcome::Cancelled);
        drop(source);
        w.f.wait_until("detached", || w.f.pool.sources.is_empty())
            .await;
        let delay = Duration::from_secs(7);
        tokio::time::advance(delay).await;
        release.send(()).unwrap();
        w.driver = thread.join().unwrap();
        w.assert_accounted(3);
        assert_eq!(
            w.endpoint.reply_stamp.load(Ordering::Acquire) - before,
            delay.as_nanos() as u64,
            "detached receipt used a foreign clock"
        );
        // A later sample won publication while another writer was still committing.
        w.endpoint.reply_stamp.store(u64::MAX, Ordering::Release);
        w.endpoint
            .mark_reply_at(monotonic_nanos(), 2, w.endpoint.delivery_stamp());
        assert_eq!(w.endpoint.reply_stamp.load(Ordering::Acquire), u64::MAX);
        assert_eq!(w.endpoint.reply_epoch.load(Ordering::Acquire), 5);
        w.finish().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r1_retired_source_first_receipt_cannot_restore_health() {
        let mut w = PhysicalWire::new(16).await;
        let source = w.f.pool.sources.iter().next().unwrap().value().clone();
        w.f.alive
            .apply_signal(ForceDown(w.f.node.id, ProbeDomain::DataUdp, w.f.family));
        assert!(!w.f.node_alive());
        w.send(1);
        w.queued(1).await;
        w.scope.with_udp_replies(1, |batch| {
            assert!(
                batch
                    .emit(&mut w.driver, None, |_, _| unreachable!())
                    .unwrap()
            );
            service(&mut w.driver, &[0]);
            // Retire before batch drop posts the first receipt, with no prior throttle slot.
            assert!(!w.endpoint.has_reply());
            w.f.pool
                .retire_source_neutral(&source, ScoreOutcome::Cancelled);
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(
                    w.f.wait_until("detached first receipt", || w.f.pool.sources.is_empty()),
                )
            });
        });
        assert_eq!(w.endpoint.reply_epoch.load(Ordering::Acquire), 1);
        assert_eq!(w.endpoint.download.load(Ordering::Acquire), 1);
        assert!(
            !w.f.node_alive(),
            "late first receipt revived a retired source"
        );
        assert_eq!(source.reply_state_for_test(), (false, 0));
        drop(source);
        w.finish().await;
    }

    #[cfg(feature = "embedded")]
    #[tokio::test]
    async fn r1_first_reply_settlement_precedes_sender_wake() {
        use futures::{FutureExt, future::BoxFuture};
        use std::task::Wake;

        // Poll the actual follower inside notify_waiters, or after the receipt returns (control).
        struct FirstWake {
            preempt: bool,
            threaded: bool,
            woke: AtomicBool,
            sender: Mutex<Option<BoxFuture<'static, ()>>>,
        }
        impl FirstWake {
            fn expire(&self) {
                let sender = self.sender.lock().take().unwrap();
                if self.threaded {
                    let runtime = tokio::runtime::Handle::current();
                    let (done, completed) = std::sync::mpsc::channel();
                    let poller = std::thread::spawn(move || {
                        let _enter = runtime.enter();
                        std::thread::sleep(Duration::from_millis(5));
                        done.send(sender.now_or_never()).unwrap();
                    });
                    completed
                        .recv_timeout(TEST_TIMEOUT)
                        .expect("cleanup blocked by publication")
                        .expect("first reply did not shorten the deadline");
                    poller.join().unwrap();
                    return;
                }
                tokio::time::pause();
                let _ = tokio::time::advance(Duration::from_millis(5)).now_or_never();
                sender
                    .now_or_never()
                    .expect("first reply did not shorten the deadline");
                tokio::time::resume();
            }
        }
        impl Wake for FirstWake {
            fn wake(self: Arc<Self>) {
                if !self.woke.swap(true, Ordering::SeqCst) && self.preempt {
                    self.expire();
                }
            }
        }

        for (threaded, preempt) in [(true, false), (true, true), (false, false), (false, true)] {
            let budget = MemoryBudget::new(24 << 20);
            let (scope, owner) = PacketScope::bare_tun(1500, &budget).unwrap();
            let mut tun = owner.hand_off();
            let poll = tun.bind_bare(&budget);
            let idle = ReplyIdle {
                unreplied: Duration::from_secs(10),
                replied: Duration::from_millis(1),
            };
            let domain = scope.scope();
            let (f, relay, control, attachment) =
                Wire::association(Some(&budget), domain, Some((&scope, idle))).await;
            let (client, target) = (f.client(), f.target(0));
            let work = scope.hold_udp_source(client).unwrap();
            let EndpointReservation::Initializing(mut lease) =
                f.pool.reserve_payload_or_enqueue_at(
                    domain,
                    client,
                    target,
                    DatagramPayload::Borrowed(b"ping"),
                    None,
                    UdpFlowOwner::new(0, None).unwrap(),
                    f.pool.initialization_epoch(),
                    Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
                    queue_now(),
                    &f.stats,
                    Some(work.clone()),
                )
            else {
                panic!("expected a vacant bare view")
            };
            let reply_socket = Arc::new(ReplySocket {
                scope: domain,
                packet_source: work.optional_context(),
                socket: ReplySocketFd::Packet(scope.datagram_sender_for(target, work).unwrap()),
                _permit: None,
            });
            let reporter = source_reporter(&f.score, f.node.id, f.family, target);
            let tracker = f
                .stats
                .outbound_tracker(&f.node.name, crate::stats::OutboundKind::Node);
            let mut view = UdpEndpoint::new_source_scored(
                attachment,
                target,
                None,
                reply_socket.clone(),
                tracker.clone(),
                f.node.id,
                f.family,
                Some(reporter.clone()),
            );
            let observation =
                crate::observe::test_support::observation(&honk_config::Config::default());
            observation.flows.set_recording(true);
            let flow = Arc::new(
                observation
                    .flows
                    .begin(crate::observe::vocab::Network::Udp, client, target)
                    .unwrap(),
            );
            let id = flow.id().to_owned();
            let terminal = lease.set_native_flow(Some(flow)).unwrap();
            terminal.initializer().complete();
            view.native = EndpointObservation::new(Some(terminal), None);
            let view = Arc::new(view);
            assert!(lease.bind_selected(f.node.id, None));
            let ctx = driver::UdpDriverContext {
                bare_idle: f.pool.bare_idle,
                endpoint: view.clone(),
                queue_rx: lease.take_queue_receiver().unwrap(),
                reply_socket,
                pool: f.pool.clone(),
                client_addr: client,
                client_dst: target,
                alive_set: f.alive.clone(),
                stats: f.stats.clone(),
                outbound_tracker: tracker,
                health_family: f.family,
            };
            assert!(lease.commit_ready(view.clone()));
            let (ack, sent) = oneshot::channel();
            let launch = driver::DriverLaunch::run_for_test(lease, ctx, ack);
            let (done, mut cleanup) = oneshot::channel();
            let endpoint = view.clone();
            let stats = f.stats.clone();
            let mut sender = Box::pin(async move {
                launch.await;
                let bytes = endpoint.download.load(Ordering::Acquire);
                let latency = stats.udp_snapshot().first_reply_latency.count;
                done.send((bytes, latency)).unwrap();
            });
            tokio::select! {
                _ = &mut sender => panic!("sender exited before reply"),
                ack = tokio::time::timeout(TEST_TIMEOUT, sent) => ack.unwrap().unwrap().unwrap(),
            }
            let mut buf = [0; 64];
            let (n, peer) = tokio::time::timeout(TEST_TIMEOUT, relay.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[10..n], b"ping");
            f.alive
                .apply_signal(ForceDown(f.node.id, ProbeDomain::DataUdp, f.family));
            assert!(!f.node_alive());
            let wake = Arc::new(FirstWake {
                preempt,
                threaded,
                woke: AtomicBool::new(false),
                sender: Mutex::new(None),
            });
            let waker = Waker::from(wake.clone());
            assert!(
                sender
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            *wake.sender.lock() = Some(sender);
            Wire::return_to(&relay, peer, &[(target, 42)]);
            f.wait_until("bare reply queued", || scope.reply_queue_usage().0 == 1)
                .await;
            let mut cx = Context::from_waker(Waker::noop());
            tun.begin_local_turn(&cx, Instant::now());
            let _ = tun.finish_tun_turn(&mut cx, Instant::now(), false, false);
            f.wait_until("first reply wake", || wake.woke.load(Ordering::SeqCst))
                .await;
            if !preempt {
                wake.expire();
            }
            let (bytes, latency) = cleanup.try_recv().unwrap();
            assert!(view.dead.load(Ordering::Acquire));
            assert_eq!(view.ref_count(), 0);
            let detail = observation.flows.test_detail(&id);
            let steps = detail["trace"]["steps"].as_array().unwrap();
            let exit = steps
                .iter()
                .find(|step| step["data"]["milestone"] == "terminal")
                .unwrap();
            assert_eq!(exit["data"]["reason"], "reply_idle");
            assert_eq!(view.reply_epoch.load(Ordering::Acquire), 1);
            assert_eq!(view.download.load(Ordering::Acquire), 1);
            let EndpointTransport::Source(source) = &view.transport else {
                unreachable!()
            };
            let failure = match source.score_retirement() {
                Some(SourceRetirement::Failure(outcome, _)) => Some(outcome),
                _ => None,
            };
            let confirmed = reporter.confirmed_reply();
            let alive = f.node_alive();
            eprintln!(
                "full cleanup: threaded={threaded}, preempt={preempt}, dead=true, refs=0, exit=reply_idle, failure={failure:?}, confirmed={confirmed}, bytes_at_exit={bytes}, latency_samples={latency}, alive={alive}"
            );
            assert!(
                failure.is_none() && confirmed,
                "delivered first reply settled as unanswered: preempt={preempt}, failure={failure:?}, confirmed={confirmed}, bytes_at_exit={bytes}"
            );
            assert_eq!((bytes, latency), (1, 1));
            drop(view);
            f.shutdown().await;
            drop((control, tun, poll, owner, scope));
            assert_eq!(budget.used(), 0);
            assert!(
                alive,
                "full cleanup lost delivered DataUdp health: threaded={threaded}, preempt={preempt}"
            );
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
            w.endpoint.reply_epoch.load(Ordering::Acquire) == 48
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
                let mut cx = Context::from_waker(Waker::noop());
                let mut frames = [None];
                assert_eq!(
                    w.driver
                        .poll_outputs_class(&mut cx, TxClass::Bulk, &mut frames),
                    Poll::Ready(Some(1))
                );
                let frame = frames[0].take().unwrap();
                assert_eq!(&frame.packet()[28..], &[0]);
                assert!(w.driver.complete_local(&mut frame.into_owner()));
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
            drop(source);
            let accounting = (
                w.endpoint.download.load(Ordering::Acquire),
                w.endpoint.reply_epoch.load(Ordering::Acquire),
                w.endpoint.has_reply(),
            );
            assert_eq!(w.scope.reply_queue_usage(), (0, 256, 0));
            w.finish().await;
            assert_eq!(
                accounting,
                (1, 1, true),
                "retirement lost a consumed physical output before receipt registration"
            );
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
            assert_eq!(
                w.scope.reply_queue_usage(),
                (0, 256, 0),
                "cancelled physical tail retained slots or bytes"
            );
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

    impl PhysicalWire {
        async fn timed_sibling(
            &self,
            bare_idle: Option<ReplyIdle>,
        ) -> (
            Arc<UdpEndpoint>,
            Arc<SourceOwner>,
            impl Future<Output = driver::UdpDriverResult> + Unpin + use<>,
        ) {
            let f = &self.f;
            let client = f.client();
            let target = f.target(1);
            let domain = self.scope.scope();
            let mut lease = reserve_lease(&f.pool, &f.stats, domain, client, target, b"request");
            let attachment = self.sibling_attachment(target).await;
            let owner = attachment.owner();
            let reporter = source_reporter(&f.score, f.node.id, f.family, target);
            let tracker = f
                .stats
                .outbound_tracker(&f.node.name, crate::stats::OutboundKind::Node);
            let reply_socket = Arc::new(ReplySocket {
                scope: domain,
                packet_source: None,
                socket: ReplySocketFd::Packet(self.scope.datagram_sender(target)),
                _permit: None,
            });
            let view = Arc::new(UdpEndpoint::new_source_scored(
                attachment,
                target,
                None,
                reply_socket.clone(),
                tracker.clone(),
                f.node.id,
                f.family,
                Some(reporter),
            ));
            assert!(lease.bind_selected(f.node.id, None));
            let ctx = driver::UdpDriverContext {
                bare_idle,
                endpoint: view.clone(),
                queue_rx: lease.take_queue_receiver().unwrap(),
                reply_socket,
                pool: f.pool.clone(),
                client_addr: client,
                client_dst: target,
                alive_set: f.alive.clone(),
                stats: f.stats.clone(),
                outbound_tracker: tracker,
                health_family: f.family,
            };
            let initial = driver::UdpDriverStart {
                first: lease.take_first().unwrap(),
                followers: vec![],
            };
            assert!(lease.commit_ready(view.clone()));
            drop(lease);
            let (ack, sent) = oneshot::channel();
            let mut sender = Box::pin(driver::run_endpoint_driver(ctx, initial, move |result| {
                ack.send(result).unwrap()
            }));
            tokio::select! {
                _ = &mut sender => panic!("sibling exited before sending"),
                result = tokio::time::timeout(TEST_TIMEOUT, sent) => result.unwrap().unwrap().unwrap(),
            }
            let mut buf = [0; 64];
            let (n, from) = tokio::time::timeout(TEST_TIMEOUT, self.relay.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, self.source);
            assert_eq!(&buf[10..n], b"request");
            assert_eq!(view.upload.load(Ordering::Acquire), 7);
            drop(f.pool.classify_source_reply(&owner, target));
            assert!(!view.has_valid_rx(), "lookup manufactured a receive");
            (view, owner, sender)
        }
    }

    #[tokio::test]
    async fn inflight_sibling_prevents_silent_source_failure() {
        for received in [false, true] {
            let mut w = PhysicalWire::new(16).await;
            let f = &w.f;
            assert!(f.pool.bare_idle.is_none());
            let (silent, owner, mut sender) = w.timed_sibling(None).await;
            f.prime_failure_threshold();
            tokio::time::pause();
            assert!(futures::poll!(&mut sender).is_pending());
            tokio::time::advance(REPLY_IDLE_TIMEOUT - Duration::from_secs(1)).await;
            if received {
                w.send(1);
                w.queued(1).await;
            }
            assert!(!silent.has_valid_rx());
            assert_eq!(w.endpoint.has_valid_rx(), received);
            assert_eq!(owner.reply_state_for_test(), (false, 0));
            w.assert_accounted(0);
            tokio::time::advance(Duration::from_millis(1100)).await;
            let result = tokio::time::timeout(Duration::from_millis(100), sender)
                .await
                .unwrap();
            assert_eq!(result.result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert_eq!(
                f.node_alive(),
                received,
                "silent view blamed the shared source"
            );
            assert_eq!(w.endpoint.retired(), !received);
            assert_eq!(owner.reply_state_for_test(), (false, 0));
            w.assert_accounted(0);
            if received {
                assert_eq!(w.scope.reply_queue_usage().0, 1);
                service(&mut w.driver, &[0]);
                f.wait_until("sibling still delivers", || w.endpoint.has_reply())
                    .await;
                w.assert_accounted(1);
            }
            tokio::time::resume();
            drop((silent, owner));
            w.finish().await;
        }
    }

    #[derive(Clone, Copy)]
    enum Arrival {
        Single,
        FragmentFirst,
        OtherPeerFirst,
    }

    #[tokio::test]
    async fn classified_sibling_rx_precedes_local_flush_and_idle_score() {
        for received in [false, true] {
            sibling_deadline(Arrival::Single, received).await;
        }
    }

    #[tokio::test]
    async fn decoded_batch_precedes_local_flush_and_tuple_reuse() {
        for arrival in [Arrival::FragmentFirst, Arrival::OtherPeerFirst] {
            for received in [false, true] {
                sibling_deadline(arrival, received).await;
            }
        }
    }

    async fn sibling_deadline(arrival: Arrival, received: bool) {
        let batch = !matches!(arrival, Arrival::Single);
        let mut w = PhysicalWire::new(16).await;
        w.send(1);
        w.queued(1).await;
        service(&mut w.driver, &[0]);
        w.f.wait_until("first view delivery", || w.endpoint.has_reply())
            .await;
        let f = &w.f;
        let client = f.client();
        let target = f.target(1);
        let domain = w.scope.scope();
        let other = if matches!(arrival, Arrival::OtherPeerFirst) {
            Some(w.sibling(f.target(2)).await)
        } else {
            None
        };
        let (view, owner, mut sender) = w
            .timed_sibling(Some(ReplyIdle {
                unreplied: Duration::from_secs(1),
                replied: Duration::from_secs(10),
            }))
            .await;
        let reporter = view.score_reporter.as_ref().unwrap();
        let before = f.score.score_cache_snapshot().exact_cells;
        tokio::time::pause();
        if batch {
            w.decoded(
                &[
                    Some(f.target(0)),
                    other.as_ref().map(|_| f.target(2)),
                    received.then_some(target),
                ],
                &[1, 2],
            )
            .await;
            assert_eq!(owner.receive_slots(), 4);
            assert_eq!(w.scope.reply_queue_usage().0, 1);
        } else {
            w.send(1);
            w.queued(1).await;
            if received {
                w.decoded(&[Some(target)], &[1]).await;
            }
        }
        assert!(futures::poll!(&mut sender).is_pending());
        tokio::time::advance(Duration::from_millis(1100)).await;
        let result = tokio::time::timeout(Duration::from_millis(100), sender)
            .await
            .unwrap();
        assert_eq!(result.result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        view.finish_score(result.outcome);
        assert_eq!(w.scope.reply_queue_usage().0, 1);
        w.assert_accounted(1);
        assert_eq!(
            f.score.score_cache_snapshot().exact_cells,
            before + usize::from(!received),
            "unanswered Score target while waiting for another view: received={received}"
        );
        assert_eq!(view.has_valid_rx(), received);
        assert!(!view.has_reply() && !reporter.confirmed_reply());
        assert_eq!(view.download.load(Ordering::Acquire), 0);
        assert_eq!(
            result.outcome,
            if received {
                ScoreOutcome::Cancelled
            } else {
                ScoreOutcome::Timeout
            }
        );
        f.pool.remove(domain, client, target);
        let replacement = if batch {
            Some(w.sibling(target).await)
        } else {
            None
        };
        tokio::time::resume();
        service(&mut w.driver, &[0]);
        f.wait_until("delayed receipt", || {
            w.endpoint.reply_epoch.load(Ordering::Acquire) == 2
        })
        .await;
        if let Some(other) = other {
            w.queued(1).await;
            service(&mut w.driver, &[0]);
            f.wait_until("third view receipt", || other.has_reply())
                .await;
        }
        if let Some(replacement) = replacement {
            // A later read proves the receiver has drained the entire old batch.
            Wire::return_to(&w.relay, w.source, &[(f.target(0), 77)]);
            w.queued(1).await;
            service(&mut w.driver, &[77]);
            f.wait_until("next read", || {
                w.endpoint.reply_epoch.load(Ordering::Acquire) == 3
            })
            .await;
            assert!(!replacement.has_valid_rx() && !replacement.has_reply());
            assert_eq!(replacement.download.load(Ordering::Acquire), 0);
        }
        assert!(!view.has_reply());
        drop((view, owner));
        w.finish().await;
    }

    #[tokio::test]
    async fn decoded_runs_release_idle_view_before_sibling_receipts() {
        use crate::connection_tracker::{CloseOutcome, ConnectionTracker};
        use crate::control::retirement_worker::spawn_packet_retirement_worker;
        use tokio::time::{advance, timeout};

        let mut w = PhysicalWire::new(16).await;
        let f = &w.f;
        let (a, b, c) = (f.target(0), f.target(1), f.target(2));
        let idle = w.sibling(b).await;
        let next = w.sibling(c).await;
        let refs = Arc::strong_count(&next);
        let (fatal, mut errors) = mpsc::unbounded_channel();
        let worker = spawn_packet_retirement_worker(
            f.pool.clone(),
            Arc::new(ConnectionTracker::new()),
            fatal,
        );
        tokio::time::pause();
        // The first FRAG grows the receive tier. C waits on A, then the second FRAG waits on C.
        w.decoded(&[None, Some(a), Some(c), None, Some(b)], &[1, 4])
            .await;
        assert_eq!(w.scope.reply_queue_usage().0, 1);
        assert!(idle.has_valid_rx() && next.has_valid_rx());
        let close = idle.retirement.0.close.clone();
        drop(idle);
        f.pool.remove(w.scope.scope(), f.client(), b);
        let prompt = timeout(Duration::from_millis(100), close.completed()).await;
        let step = Duration::from_millis(3500);
        assert!(step < TRANSPORT_SEND_TIMEOUT && step * 2 > DRIVER_SHUTDOWN_TIMEOUT);
        advance(step).await;
        let waiting_refs = Arc::strong_count(&next);
        service(&mut w.driver, &[0]);
        w.queued(1).await;
        w.assert_accounted(1);
        assert!(!next.has_reply());
        advance(step).await;
        // Synchronize with the worker even on failure, without depending on its scheduling.
        let outcome = timeout(Duration::from_millis(100), close.completed()).await;
        assert!(
            errors.is_empty(),
            "idle view blocked retirement: {:?}",
            errors.try_recv()
        );
        assert_eq!(outcome.unwrap(), CloseOutcome::Closed);
        assert_eq!(prompt.unwrap(), CloseOutcome::Closed);
        assert_eq!(waiting_refs, refs, "C held across A's receipt");
        let replacement = w.sibling(b).await;
        service(&mut w.driver, &[0]);
        f.wait_until("C receipt", || next.has_reply()).await;
        // A subsequent read fences the old suffix. An old B cannot be reclassified as foreign.
        w.send(1);
        w.queued(1).await;
        assert!(!replacement.has_valid_rx() && !replacement.has_reply());
        assert_eq!(replacement.download.load(Ordering::Acquire), 0);
        assert!(f.pool.foreign_replies.is_empty());

        // Retire the immediate next view while its single-slot run waits on A.
        // Keep our Arc so upgrade succeeds and the post-flush identity check must reject it.
        w.decoded(&[Some(c)], &[1]).await;
        f.pool.remove(w.scope.scope(), f.client(), c);
        service(&mut w.driver, &[0]);
        f.wait_until("second A receipt", || {
            w.endpoint.reply_epoch.load(Ordering::Acquire) == 2
        })
        .await;
        assert_eq!(w.scope.reply_queue_usage().0, 0);
        assert_eq!(next.download.load(Ordering::Acquire), 1);
        drop((next, replacement));
        tokio::time::resume();
        w.finish_with_worker(Some(worker)).await;
        assert!(errors.is_empty());
    }

    #[tokio::test]
    async fn admitted_foreign_rx_prevents_silent_source_failure() {
        for has_rx in [false, true] {
            let w = PhysicalWire::new(16).await;
            let f = &w.f;
            assert!(f.pool.bare_idle.is_none());
            let (silent, owner, mut sender) = w.timed_sibling(None).await;
            let foreign = f.target(2);
            let fenced = f.target(3);
            drop(w.sibling(fenced).await);
            f.pool.remove(w.scope.scope(), f.client(), fenced);
            f.pool.assert_foreign_rejected(&owner, fenced);
            f.pool.assert_foreign_rejected(&owner, f.target(0));
            // Same key with a different owner id must not admit a stale receiver.
            let key = f.pool.sources.iter().next().unwrap().key().clone();
            let different = f.fresh(f.client(), None).commit(&f.pool).await.unwrap();
            let wrong = UdpEndpointPool::new();
            wrong.sources.insert(key, different.owner());
            wrong.assert_foreign_rejected(&owner, foreign);
            drop((wrong, different));

            let hook = Arc::new(ReplyAdmissionHook::default());
            *owner.foreign_reply_hook.lock() = Some(hook.clone());
            f.prime_failure_threshold();
            tokio::time::pause();
            assert!(futures::poll!(&mut sender).is_pending());
            tokio::time::advance(REPLY_IDLE_TIMEOUT - Duration::from_secs(1)).await;
            if has_rx {
                w.send_at(foreign, 1);
                tokio::time::timeout(TEST_TIMEOUT, hook.entered.notified())
                    .await
                    .unwrap();
                assert!(owner.delivering_foreign_reply(w.scope.scope(), f.client(), foreign));
            }
            assert_eq!(owner.reply_state_for_test(), (false, 0));
            tokio::time::advance(Duration::from_millis(1100)).await;
            let result = tokio::time::timeout(Duration::from_millis(100), sender)
                .await
                .unwrap();
            assert_eq!(result.result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert_eq!(
                f.node_alive(),
                has_rx,
                "foreign admission lost to silent sibling"
            );
            assert_eq!(w.endpoint.retired(), !has_rx);
            assert_eq!(owner.reply_state_for_test(), (false, 0));
            assert!(!silent.has_valid_rx() && !silent.has_reply());
            assert!(!silent.score_reporter.as_ref().unwrap().confirmed_reply());
            assert!(!w.endpoint.has_valid_rx());
            w.assert_accounted(0);
            if has_rx {
                hook.release.notify_one();
                assert_eq!(received(&f.client).await, (vec![0], foreign));
                assert!(owner.reply_state_for_test().0);
                w.assert_accounted(0);
            }
            tokio::time::resume();
            drop((silent, owner));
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
            sibling.reply_epoch.load(Ordering::Acquire) == 2
        })
        .await;
        assert_eq!(sibling.download.load(Ordering::Acquire), 2);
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
        assert!(
            futures::poll!(&mut entered).is_pending(),
            "foreign reply overtook the physical receipt"
        );
        service(&mut w.driver, &[0]);
        tokio::time::timeout(TEST_TIMEOUT, entered).await.unwrap();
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
            w.endpoint.reply_epoch.load(Ordering::Acquire) == 3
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
        assert_eq!(
            w.scope.reply_queue_usage().0,
            1,
            "stale physical suffix survived a credit wait"
        );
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
        *prepared = PreparedUdpTransport::ready(transport);
        let endpoint = attach(&f, &scope, prep.commit(&f.pool).await.unwrap(), target).await;

        let [hi, lo] = target.port().to_be_bytes();
        let mut header = [1, 127, 0, 0, 1, hi, lo, 0, 1, b'\r', b'\n'];
        tokio::time::timeout(TEST_TIMEOUT, async {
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
        assert_eq!(endpoint.download.load(Ordering::Acquire), 1);

        tokio::time::timeout(TEST_TIMEOUT, peer.write_all(&[0xa7]))
            .await
            .expect("resuming partial Trojan payload")
            .unwrap();
        peer.shutdown().await.unwrap();
        f.wait_until("second frame or carrier closure", || {
            scope.reply_queue_usage().0 != 0 || f.pool.sources.is_empty()
        })
        .await;
        assert_eq!(
            scope.reply_queue_usage().0,
            1,
            "receipt wake lost the partial Trojan reply"
        );
        let mut cx = Context::from_waker(Waker::noop());
        driver.service(&mut cx, Instant::now());
        let mut packets = [None];
        assert_eq!(
            driver.poll_outputs_class(&mut cx, TxClass::Bulk, &mut packets),
            Poll::Ready(Some(1))
        );
        let out = packets[0].take().unwrap();
        assert_eq!(&out.packet()[12..16], &[127, 0, 0, 1]);
        assert_eq!(&out.packet()[20..22], &[hi, lo]);
        assert_eq!(&out.packet()[28..], &[0xe1, 0xa7]);
        assert!(driver.complete_local(&mut out.into_owner()));
        f.wait_until("Trojan EOF after both receipts", || {
            f.pool.sources.is_empty()
        })
        .await;
        assert_eq!(
            (
                endpoint.reply_epoch.load(Ordering::Acquire),
                endpoint.download.load(Ordering::Acquire)
            ),
            (2, 3)
        );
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
        assert_eq!(
            scope.reply_queue_usage().0,
            16,
            "transport failure discarded enrolled replies before publication"
        );
        assert!(!endpoint.has_reply());
        service(&mut driver, &(0..16).collect::<Vec<_>>());
        f.wait_until("EOF teardown", || f.pool.sources.is_empty())
            .await;
        assert_eq!(
            (
                endpoint.reply_epoch.load(Ordering::Acquire),
                endpoint.download.load(Ordering::Acquire)
            ),
            (16, 16)
        );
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
