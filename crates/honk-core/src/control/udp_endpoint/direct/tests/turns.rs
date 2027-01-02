use super::*;

#[derive(Default)]
struct DeviceWakes(AtomicUsize);

impl Wake for DeviceWakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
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
        let first = up.load(Ordering::Relaxed);
        for seq in 0..5u8 {
            enqueue(&[seq]);
            peer.send_to(&[seq], addr).await.unwrap();
            socket
                .watch
                .signal
                .interest
                .fetch_or(READ | WRITE, Ordering::Relaxed);
            socket.watch.wake();
            let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
            reactor.service(&mut cx, Instant::now(), &mut counts, Some(tun.reborrow()));
            let delta = region.change();
            if seq != 0 {
                assert_eq!(
                    (delta.allocations, delta.reallocations),
                    (0, 0),
                    "warmed Direct UDP send and receive allocated"
                );
            }
            let mut b = [0; 1];
            assert_eq!(peer.try_recv_from(&mut b).unwrap(), (1, addr));
            assert_eq!(b, [seq]);
            assert_eq!(
                (up.load(Ordering::Relaxed), down.load(Ordering::Relaxed)),
                (first + u64::from(seq) + 1, u64::from(seq) + 1)
            );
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
    socket
        .watch
        .signal
        .interest
        .fetch_or(READ | WRITE, Ordering::Relaxed);
    socket.watch.wake();
    let wakes = Arc::new(DeviceWakes::default());
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let now = Instant::now();
    let (up, down) = endpoint.byte_counters();
    let epoch = endpoint.reply_epoch.load(Ordering::Acquire);
    if check == Check::Gro {
        let mut byte = [0; 1];
        let initial = up.load(Ordering::Relaxed);
        for i in 1..=4u8 {
            enqueue(&[i]);
            let before = wakes.0.load(Ordering::SeqCst);
            reactor.service(&mut cx, now, &mut counts, Some(tun.reborrow()));
            assert_eq!(
                wakes.0.load(Ordering::SeqCst),
                before,
                "same-turn self-wake"
            );
            assert_eq!(
                up.load(Ordering::Relaxed),
                initial + u64::from(i),
                "GRO receive starved the same flow's send"
            );
            assert_eq!(peer.try_recv_from(&mut byte).unwrap(), (1, addr));
            assert_eq!(byte, [i]);
        }
        assert_eq!(down.load(Ordering::Relaxed), 64);
        reactor.service(&mut cx, now, &mut counts, Some(tun.reborrow()));
        assert_eq!(down.load(Ordering::Relaxed), 96);
        assert_eq!(endpoint.reply_epoch.load(Ordering::Acquire) - epoch, 96);
    } else {
        assert!(
            !reactor.service(&mut cx, now, &mut counts, Some(tun.reborrow())),
            "read through the actual EAGAIN"
        );
        assert_eq!(
            reactor.deadline(),
            Some(now + REPLY_IDLE_TIMEOUT),
            "discarded tail lost the reply idle deadline"
        );
        assert!(!socket.watch.interested(READ));
        if check == Check::Followup {
            assert_eq!(
                down.load(Ordering::Relaxed),
                8,
                "already-readable reply waited for a new edge"
            );
            assert_eq!(endpoint.reply_epoch.load(Ordering::Acquire) - epoch, 3);
        } else {
            assert_eq!(down.load(Ordering::Relaxed), 3);
            assert_eq!(endpoint.reply_epoch.load(Ordering::Acquire) - epoch, 1);
        }
    }
    assert!(!reactor.service(&mut cx, now, &mut counts, Some(tun.reborrow())));
    assert!(!socket.watch.interested(READ));
    let before = wakes.0.load(Ordering::SeqCst);
    std::thread::scope(|s| {
        s.spawn(|| socket.watch.wake());
    });
    assert_eq!(
        wakes.0.load(Ordering::SeqCst),
        before + 1,
        "lost external wake after idle"
    );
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
