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
        budget: Option<&Arc<honk_netstack::MemoryBudget>>,
        domain: ScopeId,
    ) -> (Fixture, UdpSocket, TcpStream, SourceAttachment) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port().to_be_bytes();
        let f = Fixture::at(false, 8, listener.local_addr().unwrap(), budget).await;
        let registry = honk_outbound::proxy::ProxyRegistry::default_resolver().unwrap();
        let prepare = f.pool.prepare_source(
            domain,
            &registry,
            Arc::clone(&f.generation),
            Arc::clone(&f.runtime),
            f.client(),
            SourcePath::Shared,
            None,
            f.target(0),
            None,
            TEST_TIMEOUT,
            Arc::clone(&f.alive),
            Arc::clone(&f.stats),
            f.family,
            false,
            None,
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
    async fn new(budget: Option<&Arc<honk_netstack::MemoryBudget>>) -> Self {
        let (f, relay, control, attachment) = Self::association(budget, ScopeId::HOST).await;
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
    assert!(w.a.native_datagrams().is_some());
    drop((w.a, w.b, w.owner, w.control));
    w.f.shutdown().await;
}

#[tokio::test]
async fn native_follower_size_refusal_preserves_view_with_or_without_burst_credit() {
    let burst_bytes = honk_outbound::proxy::MAX_NATIVE_DATAGRAMS * size_of::<QueuedDatagram>();
    for grant in [burst_bytes, 0] {
        let budget = honk_netstack::MemoryBudget::new(16 << 20);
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
        #[cfg(feature = "native-api")]
        let (endpoint, observation, id) = {
            let observation = crate::native_api::observation::NativeObservation::new(
                &honk_config::Config::default(),
            );
            let flows = &observation.core.flows;
            flows.set_recording(true);
            let flow = Arc::new(
                flows
                    .begin(crate::observe::vocab::Network::Udp, client, target)
                    .unwrap(),
            );
            let id = flow.id().to_owned();
            let mut endpoint = endpoint;
            endpoint
                .native
                .set_flow(Some(flow), &w.f.pool, None)
                .unwrap();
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
        #[cfg(feature = "native-api")]
        {
            let detail = observation.core.flows.test_detail(&id);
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
        let budget = honk_netstack::MemoryBudget::new(16 << 20);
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
    let budget = honk_netstack::MemoryBudget::new(16 << 20);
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
    let budget = honk_netstack::MemoryBudget::new(16 << 20);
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
    let budget = honk_netstack::MemoryBudget::new(32 << 20);
    let (scope, tun_owner) = crate::control::netstack::capture_scope(1500, 1, 1, &budget).unwrap();
    let domain = scope.scope();
    let (f, relay, control, attachment) = Wire::association(Some(&budget), domain).await;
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
