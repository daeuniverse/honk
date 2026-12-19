use super::*;
use crate::control::connection::build_tuples_key;
use crate::ebpf::UdpFlowOwner;
use honk_ebpf_common::TuplesKey;

fn flow(client: SocketAddr, destination: SocketAddr, proto: u8) -> TuplesKey {
    build_tuples_key(
        destination.ip(),
        destination.port(),
        client.ip(),
        client.port(),
        proto,
    )
}

#[test]
fn reclaimed_flow_retires_only_the_endpoint_of_that_incarnation() {
    let (client, destination): (SocketAddr, SocketAddr) = (
        "192.0.2.10:40000".parse().unwrap(),
        "198.51.100.20:443".parse().unwrap(),
    );
    for (ready, incarnation) in [(false, Some(7)), (true, Some(7)), (false, None)] {
        let pool = Arc::new(UdpEndpointPool::new());
        let mut lease = match pool.reserve_owned_or_enqueue_at(
            honk_datapath::ScopeId::HOST,
            client,
            destination,
            Bytes::from_static(b"first"),
            UdpFlowOwner::new(22, incarnation).unwrap(),
            None,
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            Instant::now(),
            &StatsManager::new(),
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("fresh owned endpoint"),
        };
        if ready {
            let endpoint = driver_test_endpoint(
                Arc::new(ScriptedPacketTransport::new(destination, [])),
                destination,
            );
            assert!(lease.commit_ready(endpoint));
        }
        let udp = flow(client, destination, 17);
        assert!(!pool.retire_reclaimed(&udp, 6), "older incarnation");
        assert!(!pool.retire_reclaimed(&udp, 8), "newer incarnation");
        assert!(
            !pool.retire_reclaimed(&flow(client, destination, 6), 7),
            "TCP tuple with the same addresses"
        );
        let other = "192.0.2.11:40000".parse().unwrap();
        assert!(!pool.retire_reclaimed(&flow(other, destination, 17), 7));
        assert!(pool.contains(honk_datapath::ScopeId::HOST, client, destination, None));

        assert_eq!(pool.retire_reclaimed(&udp, 7), incarnation.is_some());
        assert_eq!(pool.is_empty(), incarnation.is_some());
        assert!(!pool.retire_reclaimed(&udp, 7));
    }
}

fn accounted_pool(capacity: usize, idle: Option<ReplyIdle>) -> Arc<UdpEndpointPool> {
    let pool = UdpEndpointPool::with_packet_reply_factory(
        (capacity, idle),
        Arc::new(SystemUdpReplySocketFactory),
        honk_netstack::MemoryBudget::new(24 << 20),
    )
    .unwrap();
    Arc::new(pool)
}

fn windows(before: u64, after: u64) -> ReplyIdle {
    ReplyIdle {
        unreplied: Duration::from_secs(before),
        replied: Duration::from_secs(after),
    }
}

#[tokio::test(start_paused = true)]
async fn bare_udp_private_reply_windows_and_one_way_uploads() {
    for idle in [windows(10, 30), windows(40, 3)] {
        let pool = accounted_pool(2, Some(idle));
        let root = pool.memory_budget.clone().unwrap();
        let cap = pool.live_cap.clone().unwrap();
        let stats = Arc::new(StatsManager::new());
        let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
        let receiver = test_reply_socket().await;
        let client = receiver.local_addr().unwrap();
        let a = make_addr("192.0.2.7", 1111);
        let b = make_addr("192.0.2.7", 2222);
        let mut replies = Vec::new();
        for dst in [a, b] {
            let mut lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"hello");
            let (release, source) = oneshot::channel();
            let (received, seen) = oneshot::channel();
            let transport = Arc::new(ScriptedPacketTransport::with_receive_actions(
                dst,
                [],
                [DriverReceiveAction::AfterSignal { source, received }],
            ));
            let endpoint = driver_test_endpoint(transport.clone(), dst);
            let reply = ReplySocket::loopback(ScopeId::HOST).await;
            let mut driver = start_driver(
                &pool,
                &mut lease,
                endpoint,
                reply,
                alive.clone(),
                &stats,
                "bare",
            )
            .await;
            driver.wait_first_ack().await.unwrap();
            replies.push((release, seen, transport));
        }
        assert_eq!(pool.len(), 2);
        assert!(cap.used() > 2 * budget::RECEIVE_BYTES && cap.used() < cap.limit());
        eprintln!("private drivers=2 live={} root={}", cap.used(), root.used());
        let present = |dst| pool.get(ScopeId::HOST, client, dst).is_some();
        tokio::time::advance(Duration::from_secs(2)).await;
        for (release, seen, transport) in replies {
            // A filtered reply and steady uplink do not renew the silent view.
            release.send(b).unwrap();
            seen.await.unwrap();
            if transport.relay == a {
                assert!(matches!(
                    pool.fast_path_enqueue(ScopeId::HOST, client, a, b"upload", &stats),
                    Some(EndpointReservation::Enqueued)
                ));
                transport.wait_for_send_count(2).await;
            }
        }
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        assert!(!pool.get(ScopeId::HOST, client, a).unwrap().has_reply());
        assert!(pool.get(ScopeId::HOST, client, b).unwrap().has_reply());
        let mut times = [
            (idle.unreplied - Duration::from_secs(2), a),
            (idle.replied, b),
        ];
        times.sort();
        let mut elapsed = Duration::ZERO;
        for (due, dst) in times {
            tokio::time::advance(due - elapsed - Duration::from_millis(10)).await;
            tokio::task::yield_now().await;
            assert!(present(dst), "private view expired early");
            tokio::time::advance(Duration::from_millis(20)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                !present(dst),
                "private view missed its reply window: {due:?}"
            );
            elapsed = due + Duration::from_millis(10);
        }
        assert!(pool.shutdown().await.joined);
        drop(pool);
        assert_eq!((cap.used(), root.used()), (0, 0));
    }
}

#[cfg(packet_datapath)]
#[tokio::test(start_paused = true)]
async fn bare_udp_private_tun_credit_wait_expires_without_replay() {
    use crate::control::netstack::capture_scope_with_output;
    use std::task::{Context, Poll, Waker};
    for replied in [false, true] {
        let pool = accounted_pool(1, Some(windows(10, 30)));
        let budget = pool.memory_budget.clone().unwrap();
        let (scope, owner) =
            capture_scope_with_output(1500, 1, 1, 1500, honk_netstack::TxCaps::NONE, &budget)
                .unwrap();
        let client = make_addr("192.0.2.7", 41111);
        let dst = make_addr("198.51.100.1", 123);
        let sender = scope.datagram_sender(dst);
        let reply = Arc::new(ReplySocket {
            scope: scope.scope(),
            packet_source: None,
            socket: ReplySocketFd::Packet(sender.clone()),
            _permit: None,
        });
        let stats = Arc::new(StatsManager::new());
        let mut lease = reserve_lease(&pool, &stats, scope.scope(), client, dst, b"hello");
        let packet = |data: &[u8]| DriverReceiveAction::Packet {
            data: data.to_vec(),
            source: dst,
        };
        let mut packets = Vec::new();
        if replied {
            packets.push(packet(b"committed"));
        } else {
            sender.send_to(b"committed", client).await.unwrap();
        }
        packets.push(packet(b"blocked"));
        let endpoint = driver_test_endpoint(
            Arc::new(ScriptedPacketTransport::with_receive_actions(
                dst,
                [],
                packets,
            )),
            dst,
        );
        let mut driver = start_driver(
            &pool,
            &mut lease,
            endpoint.clone(),
            reply,
            Arc::new(honk_outbound::alive::AliveDialerSet::new()),
            &stats,
            "bare",
        )
        .await;
        driver.wait_first_ack().await.unwrap();
        tokio::task::yield_now().await;
        assert!(*endpoint.send_gate.lock() == DeliveryState::Delivering);
        assert_eq!(endpoint.has_reply(), replied);
        let window = Duration::from_secs(if replied { 30 } else { 10 });
        tokio::time::advance(window - Duration::from_millis(5)).await;
        tokio::task::yield_now().await;
        assert!(!endpoint.retired());
        tokio::time::advance(Duration::from_millis(10)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            pool.is_empty() && endpoint.retired(),
            "private reply retained across {window:?}"
        );
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Some(out)) = scope.poll_output(&mut cx) else {
            panic!("lost committed reply")
        };
        assert!(out.packet().ends_with(b"committed"));
        out.release();
        tokio::task::yield_now().await;
        assert!(scope.poll_output(&mut cx).is_pending());
        assert_eq!(endpoint.has_reply(), replied);
        drop((driver, lease, endpoint, sender, scope));
        assert!(pool.shutdown().await.joined);
        drop(pool);
        owner.shutdown().await;
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn bare_udp_lru_fences_io_and_waits_for_real_removal_credit() {
    let pool = accounted_pool(3, Some(windows(10, 30)));
    let root = pool.memory_budget.clone().unwrap();
    let cap = pool.live_cap.clone().unwrap();
    let fixed = root.used();
    let stats = Arc::new(StatsManager::new());
    let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
    let client = make_addr("192.0.2.9", 4040);
    let [a, b, c, d] = [1, 2, 3, 4].map(|i| make_addr("198.51.100.5", 8000 + i));
    let reserve = |dst| {
        pool.reserve_or_enqueue_at(
            ScopeId::HOST,
            client,
            dst,
            b"x",
            None,
            UdpFlowOwner::packet(),
            pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &stats,
        )
    };
    let (tx, mut rx) = mpsc::channel(1);
    // Hold the only channel cell, forcing real dirty-sink compensation.
    let held = tx.clone().try_reserve_owned().unwrap();
    pool.set_remove_sink(tx);
    let release = Arc::new(Notify::new());
    let mut views = Vec::new();
    for dst in [a, b, c] {
        let EndpointReservation::Initializing(mut lease) = reserve(dst) else {
            panic!("new key")
        };
        let transport = Arc::new(ScriptedPacketTransport::new(
            dst,
            [
                DriverSendAction::Ok,
                DriverSendAction::WaitThenOk(release.clone()),
            ],
        ));
        let endpoint = driver_test_endpoint(transport.clone(), dst);
        let reply = ReplySocket::loopback(ScopeId::HOST).await;
        let mut driver = start_driver(
            &pool,
            &mut lease,
            endpoint.clone(),
            reply,
            alive.clone(),
            &stats,
            "bare",
        )
        .await;
        driver.wait_first_ack().await.unwrap();
        views.push((endpoint, transport));
    }
    let miss = || {
        let before = stats.udp_snapshot().capacity_rejections;
        assert!(matches!(reserve(d), EndpointReservation::CapacityRejected));
        assert_eq!(stats.udp_snapshot().capacity_rejections, before + 1);
    };
    let [(ea, ta), (eb, tb), (ec, tc)] = <[_; 3]>::try_from(views).ok().unwrap();
    let age = |ep: &UdpEndpoint, secs| {
        ep.expires_at.store(
            monotonic_nanos() + nanos_from_dur(DEFAULT_NAT_TIMEOUT)
                - nanos_from_dur(Duration::from_secs(secs)),
            Ordering::Relaxed,
        )
    };
    ea.mark_reply();
    eb.mark_reply();
    age(&ea, 4);
    age(&eb, 4);
    age(&ec, 1);
    miss();
    assert_eq!(
        pool.active_retirements.load(Ordering::Acquire),
        0,
        "protected replies (<5s) and young unreplied (<1.5s) must survive"
    );
    age(&ea, 20);
    age(&eb, 14);
    assert!(matches!(reserve(a), EndpointReservation::Enqueued));
    ta.wait_for_send_count(2).await;
    let receipt = eb.begin_delivery().unwrap();
    miss();
    assert!(
        pool.removal_dirty.lock().is_empty(),
        "in-flight send, receipt and young unreplied must survive"
    );
    drop(receipt);
    release.notify_one();
    while ea.upload.load(Ordering::Relaxed) != 2 {
        tokio::task::yield_now().await;
    }
    // Keep C protected (<1.5s) and renew A via reply so B is the oldest evictable replied victim.
    ea.mark_reply();
    let payload = pool
        .global_payload_bytes
        .try_acquire_many(GLOBAL_PAYLOAD_CAPACITY as u32)
        .unwrap();
    miss();
    assert!(pool.removal_dirty.lock().is_empty());
    drop(payload);
    miss();
    assert!(
        eb.retired() && !ea.retired() && !ec.retired(),
        "LRU must retire B only"
    );
    assert_eq!(pool.removal_dirty.lock().len(), 1);
    miss();
    assert!(!ec.retired(), "do not cascade during a delayed ack");
    assert_eq!(pool.metadata_slots.as_ref().unwrap().available_permits(), 0);
    drop(held);
    pool.flush_removal_dirty();
    let removal = rx.try_recv().unwrap();
    assert_eq!(removal.dst, b);
    assert_eq!(
        score_driver_outcome(&eb, &Err(io::ErrorKind::Interrupted.into())),
        ScoreOutcome::Success
    );
    drop((eb, tb));
    assert!(pool.wait_removal_io(&removal).await);
    pool.finish_removal(&removal, true);
    assert_eq!(pool.metadata_slots.as_ref().unwrap().available_permits(), 1);
    let EndpointReservation::Initializing(new) = reserve(d) else {
        panic!("released credit not usable")
    };
    assert_eq!(
        alive.store().failure_counts(
            TEST_NODE_ID,
            honk_outbound::alive::ProbeDomain::DataUdp,
            honk_outbound::alive::IpVersion::V4
        ),
        (0, 0)
    );
    drop((ea, ta, ec, tc));
    let (fatal, mut errors) = mpsc::unbounded_channel();
    let worker = crate::control::retirement_worker::spawn_packet_retirement_worker(
        pool.clone(),
        Arc::new(crate::connection_tracker::ConnectionTracker::new()),
        fatal,
    );
    drop(new);
    assert!(pool.shutdown().await.graceful);
    worker.await.unwrap();
    assert!(errors.try_recv().is_err());
    assert_eq!(pool.endpoint_slots.available_permits(), 3);
    assert_eq!(
        pool.global_payload_bytes.available_permits(),
        GLOBAL_PAYLOAD_CAPACITY
    );
    assert!(root.used() <= fixed);
    assert_eq!(cap.used(), 0);
    drop(pool);
    assert_eq!(root.used(), 0);
}

#[cfg(packet_datapath)]
#[tokio::test(start_paused = true)]
async fn bare_udp_partial_batch_refreshes_replied_deadline_before_credit_wait() {
    use crate::control::netstack::capture_scope_with_output;
    use honk_outbound::proxy::{
        PacketSend, PacketSlots, PacketTransport, RecvUdpFuture, SendUdpFuture,
    };
    use std::collections::VecDeque;
    use std::task::{Context, Poll, Waker};

    #[derive(Debug)]
    struct BatchPeer {
        relay: SocketAddr,
        batches: Mutex<VecDeque<(Vec<Vec<u8>>, bool)>>,
        notify: Notify,
        backlog: AtomicBool,
    }
    impl BatchPeer {
        fn push(&self, packets: Vec<Vec<u8>>, more: bool) {
            self.batches.lock().push_back((packets, more));
            self.notify.notify_one();
        }
    }
    impl PacketTransport for BatchPeer {
        fn relay_addr(&self) -> SocketAddr {
            self.relay
        }
        fn receive_backlog(&self) -> bool {
            self.backlog.load(Ordering::Acquire)
        }
        fn start_send<'a>(&'a self, _: PacketSend<'a>) -> SendUdpFuture<'a> {
            SendUdpFuture::stateful(async { Ok(()) })
        }
        fn receive<'a>(&'a self, slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
            RecvUdpFuture::new(async move {
                let PacketSlots::Batch(slots) = slots else {
                    panic!("expected batch")
                };
                loop {
                    let notified = self.notify.notified();
                    if let Some((packets, more)) = self.batches.lock().pop_front() {
                        assert!(
                            packets.len() <= slots.len(),
                            "batch {} exceeds slot width {}",
                            packets.len(),
                            slots.len()
                        );
                        self.backlog.store(more, Ordering::Release);
                        for (i, payload) in packets.iter().enumerate() {
                            slots[i].wire[..payload.len()].copy_from_slice(payload);
                            slots[i].packet = Ok(Some((0..payload.len(), self.relay)));
                        }
                        return Ok((packets.len(), None));
                    }
                    notified.await;
                }
            })
        }
    }

    // Configure replied timeout = 3s (< BARE_SHRINK_IDLE 10s) so poll_shrink cannot interfere.
    let pool = accounted_pool(1, Some(windows(10, 3)));
    let budget = pool.memory_budget.clone().unwrap();
    let (scope, owner) =
        capture_scope_with_output(1500, 1, 1, 1500, honk_netstack::TxCaps::NONE, &budget).unwrap();
    let client = make_addr("192.0.2.7", 41222);
    let dst = make_addr("198.51.100.1", 443);
    let sender = scope.datagram_sender(dst);
    let reply = Arc::new(ReplySocket {
        scope: scope.scope(),
        packet_source: None,
        socket: ReplySocketFd::Packet(sender.clone()),
        _permit: None,
    });
    let stats = Arc::new(StatsManager::new());
    let mut lease = reserve_lease(&pool, &stats, scope.scope(), client, dst, b"init");
    let peer = Arc::new(BatchPeer {
        relay: dst,
        batches: Mutex::new(VecDeque::new()),
        notify: Notify::new(),
        backlog: AtomicBool::new(false),
    });
    let transport: Arc<dyn honk_outbound::proxy::PacketTransport> = peer.clone();
    let endpoint = Arc::new(UdpEndpoint::new(transport, dst, TEST_NODE_ID));
    let mut driver = start_driver(
        &pool,
        &mut lease,
        endpoint.clone(),
        reply,
        Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        &stats,
        "bare",
    )
    .await;
    driver.wait_first_ack().await.unwrap();

    let mut cx = Context::from_waker(Waker::noop());
    let mut drain_one = |scope: &crate::control::netstack::PacketScope, expected: &[u8]| {
        let Poll::Ready(Some(out)) = scope.poll_output(&mut cx) else {
            panic!("expected reply {expected:?}")
        };
        assert!(out.packet().ends_with(expected));
        out.release();
    };

    // Two consecutive backlogged 1-pkt reads satisfy BARE_GROW_STREAK=2 and grow slots 1 -> 4.
    for msg in [&b"grow1"[..], &b"grow2"[..]] {
        peer.push(vec![msg.to_vec()], true);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        drain_one(&scope, msg);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        endpoint.receive_slots(),
        4,
        "bare ReceiveSlots must grow to 4"
    );
    assert!(endpoint.has_reply());

    // Advance to t = last_reply + 2.95s, then deliver a 2-pkt batch into 1-slot TUN credit.
    tokio::time::advance(Duration::from_millis(2_950)).await;
    peer.push(vec![b"pkt1".to_vec(), b"pkt2".to_vec()], false);
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(*endpoint.send_gate.lock() == DeliveryState::Delivering);
    // Hold pkt1 output credit for 200ms across the stale 3.0s deadline (t + 3.15s).
    tokio::time::advance(Duration::from_millis(200)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(
        !endpoint.retired() && !pool.is_empty(),
        "committed pkt1 must refresh replied deadline before waiting on pkt2 credit"
    );
    // Release pkt1 -> pkt2 commits cleanly.
    drain_one(&scope, b"pkt1");
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    drain_one(&scope, b"pkt2");
    assert!(!endpoint.retired());

    drop((driver, lease, endpoint, sender, scope));
    assert!(pool.shutdown().await.joined);
    drop(pool);
    owner.shutdown().await;
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn bare_udp_live_cap_oom_evicts_idle_flow() {
    // 256-slot pool with plenty of free slots (>250 free), so only live_cap OOM triggers eviction.
    let pool = accounted_pool(256, Some(windows(10, 30)));
    let cap = pool.live_cap.clone().unwrap();
    let stats = Arc::new(StatsManager::new());
    let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
    let client = make_addr("192.0.2.20", 4040);
    let dst_1slot = make_addr("198.51.100.20", 8001);
    let dst_4slot = make_addr("198.51.100.20", 8002);
    let dst_new = make_addr("198.51.100.20", 8003);

    let reserve = |dst| {
        pool.reserve_or_enqueue_at(
            ScopeId::HOST,
            client,
            dst,
            b"x",
            None,
            UdpFlowOwner::packet(),
            pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &stats,
        )
    };
    let mut eps = Vec::new();
    for (dst, slots_n) in [(dst_1slot, 1u8), (dst_4slot, 4u8)] {
        let EndpointReservation::Initializing(mut lease) = reserve(dst) else {
            panic!("new key")
        };
        let transport = Arc::new(ScriptedPacketTransport::new(dst, [DriverSendAction::Ok]));
        let ep = driver_test_endpoint(transport, dst);
        let reply = ReplySocket::loopback(ScopeId::HOST).await;
        let mut driver = start_driver(
            &pool,
            &mut lease,
            ep.clone(),
            reply,
            alive.clone(),
            &stats,
            "bare",
        )
        .await;
        driver.wait_first_ack().await.unwrap();
        ep.mark_reply();
        ep.set_receive_slots(slots_n);
        // Age both > 5s replied protection; make 1-slot older to prove Reverse(receive_slots) wins!
        let age = if slots_n == 1 { 15 } else { 8 };
        ep.expires_at.store(
            monotonic_nanos() + nanos_from_dur(DEFAULT_NAT_TIMEOUT)
                - nanos_from_dur(Duration::from_secs(age)),
            Ordering::Relaxed,
        );
        eps.push(ep);
    }
    let [ep1, ep4] = <[_; 2]>::try_from(eps).ok().unwrap();
    assert!(pool.endpoint_slots.available_permits() > 220);

    // Saturate live_cap so reserve_entry_memory returns OutOfMemory (not WouldBlock).
    let fill = cap.reserve(cap.limit() - cap.used()).unwrap();
    assert!(matches!(
        reserve(dst_new),
        EndpointReservation::CapacityRejected
    ));
    assert!(
        ep4.retired() && !ep1.retired(),
        "OOM eviction must run with free slots and prioritize 4-slot holder over older 1-slot flow"
    );
    drop((fill, ep1, ep4));
    assert!(pool.shutdown().await.joined);
}

#[tokio::test]
async fn bare_udp_unreplied_upload_spam_evicted_before_replied_flows() {
    let pool = accounted_pool(3, Some(windows(10, 30)));
    let stats = Arc::new(StatsManager::new());
    let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
    let client = make_addr("192.0.2.30", 4040);
    let [spammer, young, replied] = [1, 2, 3].map(|i| make_addr("198.51.100.30", 9000 + i));
    let newcomer = make_addr("198.51.100.30", 9004);

    let reserve = |dst| {
        pool.reserve_or_enqueue_at(
            ScopeId::HOST,
            client,
            dst,
            b"x",
            None,
            UdpFlowOwner::packet(),
            pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &stats,
        )
    };
    let mut views = Vec::new();
    for dst in [spammer, young, replied] {
        let EndpointReservation::Initializing(mut lease) = reserve(dst) else {
            panic!("new key")
        };
        let transport = Arc::new(ScriptedPacketTransport::new(
            dst,
            [
                DriverSendAction::Ok,
                DriverSendAction::Ok,
                DriverSendAction::Ok,
            ],
        ));
        let ep = driver_test_endpoint(transport.clone(), dst);
        let reply = ReplySocket::loopback(ScopeId::HOST).await;
        let mut driver = start_driver(
            &pool,
            &mut lease,
            ep.clone(),
            reply,
            alive.clone(),
            &stats,
            "bare",
        )
        .await;
        driver.wait_first_ack().await.unwrap();
        views.push((ep, transport));
    }
    let [(e_spam, t_spam), (e_young, _), (e_replied, _)] = <[_; 3]>::try_from(views).ok().unwrap();
    let set_age = |ep: &UdpEndpoint, dur: Duration| {
        ep.expires_at.store(
            monotonic_nanos() + nanos_from_dur(DEFAULT_NAT_TIMEOUT) - nanos_from_dur(dur),
            Ordering::Relaxed,
        );
    };

    // Part (b): young unreplied (< 1.5s) and replied idle 3s (< 5.0s) suffer 0 evictions.
    e_replied.mark_reply();
    set_age(&e_spam, Duration::from_millis(900));
    set_age(&e_young, Duration::from_millis(900));
    set_age(&e_replied, Duration::from_secs(3));
    assert!(matches!(
        reserve(newcomer),
        EndpointReservation::CapacityRejected
    ));
    assert!(
        !e_spam.retired() && !e_young.retired() && !e_replied.retired(),
        "flows inside 1.5s unreplied / 5.0s replied protection must suffer 0 evictions"
    );

    // Part (a): age spammer to 4s, then send active uploads (H7: uploads must NOT renew expires_at!).
    set_age(&e_spam, Duration::from_secs(4));
    for expected in 2..=3 {
        assert!(matches!(reserve(spammer), EndpointReservation::Enqueued));
        t_spam.wait_for_send_count(expected).await;
        while e_spam.upload.load(Ordering::Relaxed) < expected as u64 {
            tokio::task::yield_now().await;
        }
    }
    assert!(matches!(
        reserve(newcomer),
        EndpointReservation::CapacityRejected
    ));
    assert!(
        e_spam.retired() && !e_young.retired() && !e_replied.retired(),
        "unreplied upload-spammer aged 4s must be evicted while young (<1.5s) and replied (<5s) survive"
    );

    drop((e_spam, e_young, e_replied));
    assert!(pool.shutdown().await.joined);
}
