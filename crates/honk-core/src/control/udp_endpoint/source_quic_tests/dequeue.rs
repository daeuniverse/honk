use super::*;
use std::task::Poll;

#[tokio::test(flavor = "current_thread")]
async fn hy2_production_dequeue() {
    check_dequeue(QuicUdpMode::Hysteria2).await;
}

#[tokio::test(flavor = "current_thread")]
async fn tuic_production_dequeue() {
    check_dequeue(QuicUdpMode::TuicDatagram).await;
}

async fn check_dequeue(mode: QuicUdpMode) {
    let bind = "127.0.0.1:0".parse().unwrap();
    let (peer, mut wire) = QuicUdpPeer::capture_datagrams(mode, bind).await.unwrap();
    let f = Fixture::with_peer(bind, peer, &[ScopeId::HOST]).await;
    let (client, target) = (f.client(), f.target(0));
    let mut lease = f.reserve(ScopeId::HOST, client, target, b"P");
    let attachment = f.attach_host(target).await;
    attachment.owner().set_send_timeout_for_test(TEST_TIMEOUT);
    let endpoint = f.endpoint(&lease, attachment, target, target);
    let queue_rx = lease.take_queue_receiver().unwrap();
    assert!(lease.commit_ready(endpoint.clone()));
    let producer = match f.pool.endpoints.get(&lease.key).unwrap().value() {
        EndpointEntry::Ready(ready) => ready.queue_tx.clone(),
        _ => panic!("missing published queue"),
    };
    let tracker = f
        .stats
        .outbound_tracker(&f.peer.node.name, crate::stats::OutboundKind::Node);
    let (ack, first) = oneshot::channel();
    {
        let mut driver = std::pin::pin!(driver::run_endpoint_driver(
            driver::UdpDriverContext {
                bare_idle: None,
                endpoint: endpoint.clone(),
                queue_rx,
                reply_socket: endpoint.source_reply_socket().clone(),
                foreign_replies: f.pool.foreign_replies.clone(),
                client_addr: client,
                client_dst: target,
                alive_set: f.alive.clone(),
                stats: f.stats.clone(),
                outbound_tracker: tracker.clone(),
                health_family: f.family,
            },
            driver::UdpDriverStart {
                first: lease.take_first().unwrap(),
                followers: Vec::new()
            },
            |r| {
                ack.send(r).unwrap();
            },
        ));
        tokio::select! {
            result = &mut driver => panic!("driver exited during setup: {:?}", result.result),
            result = first => result.unwrap().unwrap(),
            _ = tokio::time::sleep(TEST_TIMEOUT) => panic!("{mode:?} first send did not settle"),
        }
        let prime = tokio::time::timeout(TEST_TIMEOUT, wire.recv())
            .await
            .unwrap()
            .unwrap();
        let session = &prime[..4];
        assert_eq!(decode(mode, target, &prime).1, b"P");
        let path = endpoint.packet_transport().unwrap().quic_path().unwrap();
        let start = path.datagram_credit(Some(1));
        assert_eq!(start.frames, 0);
        let fragment = (0..start.max_frame + 32)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let app = [b"A".as_slice(), b"BB", &fragment, b"CCCC"];
        let total = app.iter().map(|p| p.len()).sum::<usize>();
        let credits = f.pool.global_payload_bytes.available_permits();
        let enqueue = |payload: &[u8]| {
            assert!(matches!(
                f.pool
                    .fast_path_enqueue(ScopeId::HOST, client, target, payload, &f.stats),
                Some(EndpointReservation::Enqueued)
            ))
        };
        for packet in app {
            enqueue(packet);
        }
        assert_eq!(producer.max_capacity() - producer.capacity(), 4);

        // Do not yield the carrier TX task here. Each poll drives the whole production FIFO;
        // the grant changes only quiche's remaining DATAGRAM slots, not a transport result.
        std::future::poll_fn(|cx| {
            for (free, accepted, frames, sessions, frame_wait) in [
                (Some(2), 1, 1, 1, false), // A admitted, B is the blocked head.
                (Some(0), 3, 3, 0, true),  // B and fragment 0 reached quiche, F is not settled.
                (Some(1), 3, 3, 0, true),  // Repoll with no credit must not replay fragment 0.
                (None, 3 + fragment.len(), 4, 1, false), // F completed; C is now the blocked head.
                (None, total, 5, 0, false),
            ] {
                if let Poll::Ready(result) = driver.as_mut().poll(cx) {
                    panic!(
                        "{mode:?} driver exited before settling {accepted} application bytes: {:?}",
                        result.result
                    );
                }
                let state = path.datagram_credit(free);
                assert_eq!(
                    (state.frames, state.session_waiters, state.frame_waiter),
                    (frames, sessions, frame_wait),
                    "{mode:?} {state:?}"
                );
                if frames != 5 {
                    assert_eq!(state.free_before, 0);
                }
                assert_eq!(
                    producer.capacity(),
                    producer.max_capacity(),
                    "the burst, not the input channel, must retain the tail"
                );
                assert_eq!(
                    credits - f.pool.global_payload_bytes.available_permits(),
                    total - accepted
                );
                assert_eq!(endpoint.upload.load(Ordering::Acquire), 1 + accepted as u64);
                assert_eq!(
                    tracker.tx_bytes.load(Ordering::Acquire),
                    1 + accepted as u64
                );
            }
            Poll::Ready(())
        })
        .await;

        enqueue(b"barrier");
        assert!(futures::poll!(driver.as_mut()).is_pending());
        let received = tokio::time::timeout(TEST_TIMEOUT, async {
            let mut frames = Vec::new();
            loop {
                let raw = wire.recv().await.unwrap();
                assert_eq!(&raw[..4], session);
                let (header, data) = decode(mode, target, &raw);
                if data == b"barrier" {
                    assert_eq!((header.1, header.2), (0, 1));
                    break;
                }
                frames.push((header, data.to_vec()));
            }
            frames
        })
        .await
        .unwrap();
        assert_eq!(
            received.len(),
            5,
            "unexpected wire datagram before the barrier"
        );
        for (i, expected) in [(0, app[0]), (1, app[1]), (4, app[3])] {
            let ((_, index, count), data) = &received[i];
            assert_eq!((*index, *count, data.as_slice()), (0, 1, expected));
        }
        let ((id, index, count), first) = &received[2];
        assert_eq!((*index, *count), (0, 2));
        assert_eq!(received[3].0, (*id, 1, 2));
        assert!(!first.is_empty() && !received[3].1.is_empty());
        assert_eq!([first.as_slice(), &received[3].1].concat(), fragment);
    }
    drop((producer, endpoint, lease));
    f.shutdown().await;
}

fn decode(mode: QuicUdpMode, target: SocketAddr, raw: &[u8]) -> ((u16, u8, u8), &[u8]) {
    let id = u16::from_be_bytes(raw[4..6].try_into().unwrap());
    if mode == QuicUdpMode::Hysteria2 {
        let address = target.to_string();
        assert_eq!(usize::from(raw[8]), address.len());
        let (addr, data) = raw[9..].split_at(address.len());
        assert_eq!(addr, address.as_bytes());
        return ((id, raw[6], raw[7]), data);
    }
    assert_eq!(&raw[..2], &[5, 2]);
    let size = u16::from_be_bytes(raw[8..10].try_into().unwrap()) as usize;
    let (header, data) = raw.split_at(raw.len() - size);
    if raw[7] == 0 {
        let SocketAddr::V4(addr) = target else {
            unreachable!()
        };
        assert_eq!(header[10], 1);
        assert_eq!(&header[11..15], &addr.ip().octets());
        assert_eq!(&header[15..], &addr.port().to_be_bytes());
    } else {
        assert_eq!(&header[10..], &[0xff]);
    }
    ((id, raw[7], raw[6]), data)
}
