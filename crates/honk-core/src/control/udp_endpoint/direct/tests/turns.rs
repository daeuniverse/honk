use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Check {
    Gro,
    Idle,
    Followup,
}

pub(super) async fn exercise(
    check: Check,
    socket: &Socket,
    endpoint: &UdpEndpoint,
    peer: &UdpSocket,
    addr: SocketAddr,
    enqueue: impl Fn(&[u8]),
) {
    let q = &socket.watch.queue;
    let _credit = q
        .budget
        .reserve(2 * (budget::RECEIVE_BYTES + size_of::<Buffer>()))
        .unwrap();
    let mut cells = vec![Buffer::new(), Buffer::new()];
    if check == Check::Gro {
        cells.truncate(1);
        cells[0].len = 96;
        cells[0].stride = std::num::NonZeroU16::new(1);
    } else {
        for data in [&b"one"[..], &b"two"[..]] {
            peer.send_to(data, addr).await.unwrap();
        }
        if check == Check::Followup {
            peer.send_to(b"three", addr).await.unwrap();
        }
        assert_eq!(batch::receive(socket.fd(), &mut cells).unwrap(), 2);
        assert_eq!(&cells[0].data[..cells[0].len], b"one");
        // Exercise the post-classification queue without depending on a malformed wire input.
        cells[1].invalid = Some("test_discard");
    }
    let mut reactor = DirectUdpReactor {
        queue: q.clone(),
        buffers: Some(Buffers {
            free: Vec::with_capacity(2),
            waiting: vec![],
        }),
        deadline: None,
    };
    q.table.lock().slots[socket.watch.signal.index]
        .flow
        .as_mut()
        .unwrap()
        .as_mut()
        .borrow_mut()
        .stage_received(cells);
    // Exactly one readiness notification. Subsequent turns can run only if the flow requeues itself.
    socket
        .watch
        .signal
        .interest
        .fetch_or(READ | WRITE, Ordering::Relaxed);
    socket.wake();
    let mut cx = Context::from_waker(Waker::noop());
    let now = Instant::now();
    let (up, down) = endpoint.byte_counters();
    if check == Check::Gro {
        let mut byte = [0; 1];
        let initial = up.load(Ordering::Relaxed);
        for i in 1..=4u8 {
            enqueue(&[i]);
            reactor.service(&mut cx, now);
            assert_eq!(
                up.load(Ordering::Relaxed),
                initial + u64::from(i),
                "GRO receive starved the same flow's send"
            );
            assert_eq!(peer.try_recv_from(&mut byte).unwrap(), (1, addr));
            assert_eq!(byte, [i]);
        }
        assert_eq!(down.load(Ordering::Relaxed), 64);
        reactor.service(&mut cx, now);
        assert_eq!(down.load(Ordering::Relaxed), 96);
    } else {
        assert!(reactor.service(&mut cx, now));
        assert_eq!(down.load(Ordering::Relaxed), 3);
        assert!(
            reactor.service(&mut cx, now),
            "discarded tail must requeue without an epoll edge"
        );
        assert_eq!(
            reactor.deadline(),
            Some(now + REPLY_IDLE_TIMEOUT),
            "discarded tail lost the reply idle deadline"
        );
        reactor.service(&mut cx, now);
        if check == Check::Followup {
            assert_eq!(
                down.load(Ordering::Relaxed),
                8,
                "already-readable reply waited for a new edge"
            );
        }
    }
    assert!(!reactor.service(&mut cx, now));
    assert!(!socket.interested(READ));
    let deadline = now + REPLY_IDLE_TIMEOUT;
    assert_eq!(reactor.deadline(), Some(deadline));
    reactor.service(&mut cx, deadline - Duration::from_nanos(1));
    assert!(
        q.table.lock().slots[socket.watch.signal.index]
            .flow
            .is_some()
    );
    reactor.service(&mut cx, deadline);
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
