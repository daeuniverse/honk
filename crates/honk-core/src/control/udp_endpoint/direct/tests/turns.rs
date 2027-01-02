use super::*;
use std::sync::atomic::Ordering::Acquire;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::Ordering::SeqCst;

#[derive(Default)]
struct DeviceWakes(AtomicUsize);

impl Wake for DeviceWakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, SeqCst);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::control) enum Check {
    Gro,
    Idle,
    Followup,
    Allocations,
}

pub(super) async fn exercise(
    mut tun: crate::control::netstack::TunReplyCtx<'_>,
    check: Check,
    socket: &Socket,
    endpoint: &UdpEndpoint,
    peer: &UdpSocket,
    addr: SocketAddr,
    enqueue: impl Fn(&[u8]),
) {
    let q = &socket.watch.queue;
    let mut counts = DirectUdpCounters::default();
    let count = if check == Check::Gro { 3 } else { 2 };
    let (mut cells, _credit) = BatchGrant::reserve(
        |n| reserve_with_cap(&q.budget, None, n),
        count,
        budget::RECEIVE_BYTES,
        0,
    )
    .unwrap()
    .allocate();
    if check == Check::Allocations {
        let mut reactor = DirectUdpReactor {
            native: None,
            queue: q.clone(),
            buffers: Some(Buffers {
                free: cells,
                waiting: Vec::new(),
            }),
            deadline: None,
        };
        let mut cx = Context::from_waker(Waker::noop());
        let (up, down) = endpoint.byte_counters();
        let first = up.load(Relaxed);
        for seq in 0..5u8 {
            enqueue(&[seq]);
            peer.send_to(&[seq], addr).await.unwrap();
            socket.watch.signal.interest.fetch_or(READ | WRITE, Relaxed);
            socket.watch.wake();
            let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
            reactor.service(&mut cx, Instant::now(), &mut counts, Some(tun.reborrow()));
            let delta = region.change();
            if seq != 0 {
                assert_eq!((delta.allocations, delta.reallocations), (0, 0));
            }
            let mut b = [0; 1];
            assert_eq!(peer.try_recv_from(&mut b).unwrap(), (1, addr));
            assert_eq!(b, [seq]);
            let observed = (up.load(Relaxed), down.load(Relaxed));
            assert_eq!(observed, (first + u64::from(seq) + 1, u64::from(seq) + 1));
        }
        assert_eq!(counts.submitted_packets, 5);
        assert_eq!(counts.send_batches, 5);
        assert_eq!(counts.gso_batches, 0);
        // Two prefixes with identical batch size but only one UDP_SEGMENT syscall.
        for batch in [[b"x".as_slice(), b"yy"], [b"aa", b"b"]] {
            for payload in batch {
                enqueue(payload);
            }
            socket.watch.wake();
            reactor.service(&mut cx, Instant::now(), &mut counts, Some(tun.reborrow()));
            for payload in batch {
                let mut b = [0; 2];
                let (n, source) = peer.try_recv_from(&mut b).unwrap();
                assert_eq!((&b[..n], source), (payload, addr));
            }
        }
        assert_eq!((counts.send_batches, counts.submitted_packets), (7, 9));
        assert_eq!((counts.gso_batches, counts.gso_packets), (1, 2));
        honk_io::udp::test_reject_gso(socket);
        enqueue(b"aa");
        enqueue(b"b");
        socket.watch.wake();
        reactor.service(&mut cx, Instant::now(), &mut counts, Some(tun.reborrow()));
        assert_eq!((counts.send_batches, counts.submitted_packets), (8, 11));
        assert_eq!((counts.gso_batches, counts.gso_packets), (1, 2));
        return;
    }
    if check == Check::Gro {
        use std::os::fd::AsFd;
        let sender = std::net::UdpSocket::from(peer.as_fd().try_clone_to_owned().unwrap());
        let target = addr.into();
        let mut gso = true;
        for cell in &mut cells {
            assert_eq!(
                q.backend
                    .send(&sender, &target, &[b"x".as_slice(); 32], &mut gso)
                    .unwrap(),
                32
            );
            assert!(gso);
            assert_eq!(socket.receive_batch(std::slice::from_mut(cell)).unwrap(), 1);
            assert_eq!(cell.gro_stride().unwrap().get(), 1);
        }
    } else {
        for data in [&b"one"[..], &b"two"[..]] {
            peer.send_to(data, addr).await.unwrap();
        }
        if check == Check::Followup {
            peer.send_to(b"three", addr).await.unwrap();
            peer.send_to(b"", addr).await.unwrap();
        }
        assert_eq!(socket.receive_batch(&mut cells).unwrap(), 2);
        assert_eq!(cells[0].segments().next(), Some(b"one".as_slice()));
        // Exercise the post-classification queue without depending on a malformed wire input.
        cells[1].invalid = Some("test_discard");
    }
    let mut reactor = DirectUdpReactor {
        native: None,
        queue: q.clone(),
        buffers: Some(Buffers {
            free: Vec::with_capacity(count),
            waiting: vec![],
        }),
        deadline: None,
    };
    q.table.lock().slots[socket.watch.signal.index]
        .flow
        .as_mut()
        .unwrap()
        .as_mut()
        .direct_mut()
        .stage_received(cells);
    // Exactly one readiness notification. Subsequent turns can run only if the flow requeues itself.
    socket.watch.signal.interest.fetch_or(READ | WRITE, Relaxed);
    socket.watch.wake();
    let wakes = Arc::new(DeviceWakes::default());
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let now = Instant::now();
    let (up, down) = endpoint.byte_counters();
    let epoch = endpoint.reply_epoch.load(Acquire);
    if check == Check::Gro {
        let mut byte = [0; 1];
        let initial = up.load(Relaxed);
        for i in 1..=4u8 {
            enqueue(&[i]);
            let before = wakes.0.load(SeqCst);
            reactor.service(&mut cx, now, &mut counts, Some(tun.reborrow()));
            assert_eq!(wakes.0.load(SeqCst), before, "same-turn self-wake");
            assert_eq!(up.load(Relaxed), initial + u64::from(i));
            assert_eq!(peer.try_recv_from(&mut byte).unwrap(), (1, addr));
            assert_eq!(byte, [i]);
        }
        assert_eq!(down.load(Relaxed), 64);
        reactor.service(&mut cx, now, &mut counts, Some(tun.reborrow()));
        assert_eq!(down.load(Relaxed), 96);
        assert_eq!(endpoint.reply_epoch.load(Acquire) - epoch, 96);
    } else {
        assert!(!reactor.service(&mut cx, now, &mut counts, Some(tun.reborrow())));
        assert_eq!(reactor.deadline(), Some(now + REPLY_IDLE_TIMEOUT));
        assert!(!socket.watch.interested(READ));
        if check == Check::Followup {
            let observed = down.load(Relaxed);
            assert_eq!(observed, 8, "already-readable reply waited for a new edge");
            assert_eq!(endpoint.reply_epoch.load(Acquire) - epoch, 3);
        } else {
            assert_eq!(down.load(Relaxed), 3);
            assert_eq!(endpoint.reply_epoch.load(Acquire) - epoch, 1);
        }
    }
    assert!(!reactor.service(&mut cx, now, &mut counts, Some(tun.reborrow())));
    assert!(!socket.watch.interested(READ));
    let before = wakes.0.load(SeqCst);
    std::thread::scope(|s| {
        s.spawn(|| socket.watch.wake());
    });
    let observed = wakes.0.load(SeqCst);
    assert_eq!(observed, before + 1, "lost external wake after idle");
    assert!(!reactor.service(&mut cx, now, &mut counts, Some(tun.reborrow())));
    let deadline = now + REPLY_IDLE_TIMEOUT;
    assert_eq!(reactor.deadline(), Some(deadline));
    reactor.service(
        &mut cx,
        deadline - Duration::from_nanos(1),
        &mut counts,
        Some(tun.reborrow()),
    );
    assert!(
        q.table.lock().slots[socket.watch.signal.index]
            .flow
            .is_some()
    );
    reactor.service(&mut cx, deadline, &mut counts, Some(tun.reborrow()));
    assert!(
        q.table.lock().slots[socket.watch.signal.index]
            .flow
            .is_none()
    );
}

#[tokio::test]
async fn gro_receive_leaves_transmit_credit_every_turn() {
    exchange(1, true, Some(Check::Gro)).await;
}

#[tokio::test]
async fn discarded_tail_retires_at_reply_idle_deadline() {
    exchange(1, false, Some(Check::Idle)).await;
}

#[tokio::test]
async fn discarded_tail_delivers_queued_reply_without_new_edge() {
    exchange(1, false, Some(Check::Followup)).await;
}

#[tokio::test]
async fn warmed_direct_udp_socket_turns_allocate_nothing() {
    let name = "control::udp_endpoint::direct::tests::turns::warmed_direct_udp_socket_turns_allocate_nothing";
    if !crate::test_support::run_exact_in_child("HONK_DIRECT_UDP_ALLOC_CHILD", name) {
        exchange(1, false, Some(Check::Allocations)).await;
    }
}

use super::super::super::source_quic_tests::{Fixture, bridge::session};
use crate::control::tests::support::{QuicUdpMode::*, QuicUdpPeer};
use honk_outbound::proxy::QuicSendAttempt;
use std::cell::Cell;
thread_local! {
    pub(in crate::control::udp_endpoint) static WORK:Cell<(usize,usize)>=const{Cell::new((0,0))};
    static BELLS:Cell<(usize,usize)>=const{Cell::new((0,0))};
}
pub(in crate::control::udp_endpoint) fn record_bells(
    batch: &[Option<Arc<ReactorWake>>],
    kicks: usize,
) {
    BELLS.set((batch.iter().flatten().count(), kicks));
}
#[derive(PartialEq, Clone, Copy, Debug)]
enum Case {
    Relay,
    Drain,
    Pressure,
}
#[tokio::test]
async fn qb2_bridge_turns() -> anyhow::Result<()> {
    for case in [Case::Relay, Case::Drain, Case::Pressure] {
        exercise_bridge(case).await?;
    }
    Ok(())
}
async fn exercise_bridge(case: Case) -> anyhow::Result<()> {
    let client: SocketAddr = "192.0.2.1:41000".parse()?;
    let target = UdpSocket::bind("127.0.0.1:0").await?;
    let dst = target.local_addr()?;
    let timeout = Duration::from_secs(4);
    for mode in [TuicDatagram, Hysteria2, TuicStream] {
        let (mut dev, sender) = Device::new(1, client, dst, false);
        let scope = dev.scopes[0].clone();
        let q = scope.direct_udp_queue().unwrap();
        let root = scope.budget();
        let pool = Arc::new(UdpEndpointPool::with_packet_reply_factory(
            (8, None),
            Arc::new(Reply::Tun(scope.clone())),
            root.clone(),
        )?);
        let pressure = case == Case::Pressure;
        if !pressure {
            *pool.source_tasks.lock() = TaskRegistry::accounted(1, &root)?;
        }
        let bind = "127.0.0.1:0".parse()?;
        let (peer, mut capture) = if pressure {
            let (p, w) = QuicUdpPeer::capture_datagrams(mode, bind).await?;
            (p, Some(w))
        } else {
            (QuicUdpPeer::start(mode, bind).await?, None)
        };
        let mut f = Fixture::with_peer(bind, peer, &[ScopeId::HOST]).await;
        f.pool = pool.clone();
        f.tun = Some(scope.clone());
        let stats = f.stats.clone();
        let enqueue = |client, dst, data: &[u8], age| {
            pool.reserve_payload_or_enqueue_at(
                scope.scope(),
                client,
                dst,
                DatagramPayload::Borrowed(data),
                None,
                UdpFlowOwner::packet(),
                pool.initialization_epoch(),
                Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
                queue_now().wrapping_sub(age),
                &stats,
                Some(scope.hold_udp_source(client).unwrap()),
            )
        };
        let (b, c) = (
            SocketAddr::new(dst.ip(), 4530),
            SocketAddr::new(client.ip(), 41001),
        );
        let mut views = vec![];
        for (client, dst) in [(client, dst), (client, b), (c, dst)]
            .into_iter()
            .take(if pressure { 3 } else { 1 })
        {
            let EndpointReservation::Initializing(lease) = enqueue(client, dst, b"ping", 0) else {
                panic!()
            };
            let prep = f.prepare(scope.scope(), client, dst, None, false).await;
            let attachment = prep.commit(&pool).await?;
            let bridge =
                pressure || case == Case::Drain || case == Case::Relay && mode != TuicStream;
            assert_eq!(attachment.owner().inbox().is_some(), bridge);
            if !pressure {
                assert_eq!(pool.source_tasks.lock().len(), 1);
            }
            assert!(lease.bind_selected(f.peer.node.id, None));
            let (ep, mut driver) = f.install(lease, attachment, client, dst, dst).await;
            if bridge {
                assert!(pool.drivers.lock().is_empty());
                assert!(q.table.lock().buffer_credit.is_none());
                dev.tick();
            }
            tokio::time::timeout(timeout, driver.wait_first_ack()).await??;
            views.push(ep);
        }
        let ep = &views[0];
        let owner = &ep.source_view().owner;
        let push = |client, dst, data: &[u8], age| {
            assert!(matches!(
                enqueue(client, dst, data, age),
                EndpointReservation::Enqueued
            ))
        };
        let up = |i: usize| views[i].upload.load(Acquire);
        if pressure {
            let wire = capture.as_mut().unwrap();
            for _ in 0..3 {
                tokio::time::timeout(timeout, wire.recv()).await?.unwrap();
            }
            for (src, dst) in [(client, dst), (client, b), (c, dst)] {
                push(src, dst, b"x", 0);
            }
            BELLS.set((0, 0));
            dev.tick();
            let (tickets, kicks) = BELLS.get();
            assert!(tickets == 2 && kicks <= 1);
            assert_eq!([up(0), up(1), up(2)], [5; 3]);
            for _ in 0..3 {
                tokio::time::timeout(timeout, wire.recv()).await?.unwrap();
            }
            let path = ep.packet_transport().unwrap().quic_path().unwrap();
            let size = path.datagram_credit(Some(1)).max_frame;
            let failures = QuicSendAttempt::cancellations();
            owner.uplink_stall.backdate_for_test();
            push(client, dst, &vec![42; size + 1], 0);
            dev.tick();
            assert_eq!(WORK.get(), (TURN - 1, TURN_BYTES - size));
            assert_eq!(up(0), 5);
            assert_eq!(path.datagram_credit(Some(0)).session_waiters, 1);
            ep.kill(true);
            dev.tick();
            assert_eq!(QuicSendAttempt::cancellations(), failures + 1);
            assert_eq!(path.datagram_credit(None).session_waiters, 0);
        } else {
            let packet = f.packet().await;
            assert_eq!(packet.payload, b"ping");
            if owner.inbox().is_some() {
                let other = session(&f).await;
                other.send_to(dst, None, b"mixed", true, None).await?;
                let sibling = f.packet().await;
                assert_eq!(packet.connection, sibling.connection);
                assert_ne!(packet.session, sibling.session);
                f.peer.reply(&packet, dst, b"pong").await?;
                if case == Case::Drain {
                    f.peer.reply(&packet, dst, b"two").await?;
                }
                f.peer.reply(&sibling, dst, b"legacy").await?;
                let mut buf = [0; 32];
                let rx = other.recv_packet(&mut buf);
                assert_eq!(tokio::time::timeout(timeout, rx).await??, (6, dst));
                let down = || ep.download.load(Acquire);
                if case == Case::Drain {
                    let path = other.quic_path().unwrap();
                    packet.carrier.close(0, b"done");
                    tokio::time::timeout(timeout, path.wait_closed()).await?;
                    assert_eq!(owner.receive_slots(), 1);
                    push(client, dst, b"late", 0);
                    dev.tick();
                    assert!(owner.is_ready() && down() == 4);
                    dev.until(|| !owner.is_ready()).await;
                    assert_eq!((down(), up(0)), (7, 4));
                } else {
                    dev.until(|| down() == 4).await;
                    let mut cx = Context::from_waker(Waker::noop());
                    assert!(dev.drivers[0].take_output(&mut cx).is_some());
                }
            }
        }
        drop((views, q, scope, sender));
        tokio::time::timeout(timeout, async { tokio::join!(dev.stop(), f.shutdown()) }).await?;
        if case != Case::Relay {
            break;
        }
    }
    Ok(())
}
