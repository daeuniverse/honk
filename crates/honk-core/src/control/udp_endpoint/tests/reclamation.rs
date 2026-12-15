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
    age(&ec, 8);
    miss();
    assert_eq!(
        pool.active_retirements.load(Ordering::Acquire),
        0,
        "protected replies and first flight"
    );
    age(&ea, 20);
    age(&eb, 14);
    assert!(matches!(reserve(a), EndpointReservation::Enqueued));
    ta.wait_for_send_count(2).await;
    let receipt = eb.begin_delivery().unwrap();
    miss();
    assert!(
        pool.removal_dirty.lock().is_empty(),
        "in-flight send and receipt must survive"
    );
    drop(receipt);
    release.notify_one();
    while ea.upload.load(Ordering::Relaxed) != 2 {
        tokio::task::yield_now().await;
    }
    // C would expire first by deadline. B has the oldest successful activity.
    age(&ec, 11);
    for limit in [&root, &cap] {
        let full = limit.reserve(limit.limit() - limit.used()).unwrap();
        miss();
        assert!(pool.removal_dirty.lock().is_empty());
        drop(full);
    }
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
