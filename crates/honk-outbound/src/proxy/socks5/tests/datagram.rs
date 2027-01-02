use super::*;
use crate::proxy::DatagramSlot;
use shared_source::prepare_shared_test_transport;
use std::future::poll_fn;
use std::time::Duration;

async fn association(
    domain: Option<&str>,
) -> (
    UdpAssociateTestServer,
    Arc<dyn MultiTargetTransport>,
    SocketAddr,
) {
    let server =
        run_udp_associate_test_server(socks5_udp_associate_reply("127.0.0.1:0".parse().unwrap()))
            .await;
    let target = "192.0.2.7:5335".parse().unwrap();
    let t = prepare_shared_test_transport(server.proxy_addr, target, domain).await;
    (server, t, target)
}
async fn receive(io: &dyn PacketTransport, slots: &mut [DatagramSlot]) -> io::Result<usize> {
    tokio::time::timeout(Duration::from_secs(1), io.recv_packets(slots))
        .await
        .expect("idle UDP receiver missed control readiness")
}

#[tokio::test]
async fn warm_shared_datagrams_allocate_nothing() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::socks5::tests::datagram::warm_shared_datagrams_allocate_nothing",
    ) {
        return;
    }
    let (server, t, target) = association(None).await;
    let mut slot = [DatagramSlot::new(1 << 16)];
    let mut wire = [0; 64];
    for i in 0..17 {
        let warm = i == 0;
        {
            let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
            let mut send = std::pin::pin!(t.send_to(target, None, b"hello", false, None));
            if !warm {
                let observed = region.change().allocations;
                assert_eq!(observed, 0, "constructing packet send allocated");
            }
            poll_fn(|cx| {
                let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
                let result = send.as_mut().poll(cx);
                let delta = region.change();
                if !warm {
                    assert_eq!((delta.allocations, delta.reallocations), (0, 0));
                }
                result
            })
            .await
            .unwrap()
        };
        let (n, client) = server.relay.recv_from(&mut wire).await.unwrap();
        assert_eq!(
            &wire[..n],
            expected_socks5_udp_datagram(target, None, 0, b"hello")
        );
        server.relay.send_to(&wire[..n], client).await.unwrap();
        let n = {
            let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
            let mut receive = std::pin::pin!(t.recv_packets(&mut slot));
            if !warm {
                let observed = region.change().allocations;
                assert_eq!(observed, 0, "constructing batch receive allocated");
            }
            poll_fn(|cx| {
                let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
                let result = receive.as_mut().poll(cx);
                let delta = region.change();
                if !warm {
                    assert_eq!((delta.allocations, delta.reallocations), (0, 0));
                }
                result
            })
            .await
            .unwrap()
        };
        assert_eq!(n, 1);
        let actual = slot[0].take_packet().unwrap();
        assert_eq!(actual, Some((b"hello".as_slice(), target)));
    }
}

#[tokio::test]
async fn native_datagrams_preserve_wire_names_size_and_cancelled_read() {
    let (server, t, target) = association(Some("Exact.test")).await;
    let io = t.atomic_datagrams().unwrap();
    let v6 = "[2001:db8::7]:7000".parse().unwrap();
    let mut slot = [DatagramSlot::new(1 << 16)];
    let mut wire = vec![0; 1 << 16];
    let admitted = AtomicBool::new(false);
    for (addr, name, wire_name, data) in [
        (
            target,
            Some("Exact.test"),
            Some("Exact.test"),
            b"".as_slice(),
        ),
        (target, Some("exact.test"), None, b"ip"),
        (v6, None, None, b"six"),
    ] {
        io.send_one(addr, name, data, Some(&admitted), None)
            .await
            .unwrap();
        assert!(admitted.swap(false, Ordering::AcqRel));
        let (n, client) = server.relay.recv_from(&mut wire).await.unwrap();
        assert_eq!(
            &wire[..n],
            expected_socks5_udp_datagram(addr, wire_name, 0, data)
        );
        {
            let mut waiting = std::pin::pin!(t.recv_packets(&mut slot));
            assert!(futures_util::poll!(&mut waiting).is_pending());
        }
        let reply_name = wire_name.map(|_| "EXACT.TEST");
        let reply = expected_socks5_udp_datagram(addr, reply_name, 0, data);
        server.relay.send_to(&reply, client).await.unwrap();
        assert_eq!(receive(t.as_ref(), &mut slot).await.unwrap(), 1);
        assert_eq!(slot[0].take_packet().unwrap(), Some((data, addr)));
    }
    let largest = vec![0x55; 65_507 - 10];
    io.send_one(target, None, &largest, None, None)
        .await
        .unwrap();
    let (n, client) = server.relay.recv_from(&mut wire).await.unwrap();
    assert_eq!(&wire[10..n], largest);
    server.relay.send_to(&wire[..n], client).await.unwrap();
    receive(t.as_ref(), &mut slot).await.unwrap();
    let observed = slot[0].take_packet().unwrap();
    assert_eq!(observed, Some((largest.as_slice(), target)));
    let bad = vec![0; largest.len() + 1];
    let error = io
        .send_one(target, None, &bad, Some(&admitted), None)
        .await
        .unwrap_err();
    assert_eq!(
        crate::proxy::io_packet_rejection(&error),
        Some(crate::proxy::PacketRejection::InvalidSize),
        "native EMSGSIZE lost its type"
    );
    assert!(!admitted.load(Ordering::Acquire));
    let mapped = "[::ffff:192.0.2.7]:5335".parse().unwrap();
    server
        .relay
        .send_to(
            &expected_socks5_udp_datagram(mapped, None, 0, b"mapped"),
            client,
        )
        .await
        .unwrap();
    receive(t.as_ref(), &mut slot).await.unwrap();
    let actual = slot[0].take_packet().unwrap();
    assert_eq!(actual, Some((b"mapped".as_slice(), target)));
}

async fn native_association() -> (UdpAssociateTestServer, Socks5UdpTransport, SocketAddr) {
    let server =
        run_udp_associate_test_server(socks5_udp_associate_reply("127.0.0.1:0".parse().unwrap()))
            .await;
    let target = "192.0.2.7:5335".parse().unwrap();
    let t = Socks5Handler::open_udp(
        &socks5_test_node(server.proxy_addr),
        target,
        None,
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    (server, t, target)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn socks5_continue_burst_no_peek() -> io::Result<()> {
    let (server, t, _) = native_association().await;
    let relay = server.relay;
    let socket = t.socket.get_ref();
    let local = socket.local_addr()?;
    let mut slots = [(); 2].map(|_| DatagramSlot::new(256));
    let packet = [0, 0, 0, 1, 192, 0, 2, 1, 0, 53, 42];
    relay.send_to(&packet, local).await?;
    assert_eq!(t.recv_packets(&mut slots).await?, 1);
    relay.send_to(&packet, local).await?;
    let late = t.continue_receive_burst();
    assert_eq!(t.recv_packets(&mut slots).await?, 1);
    assert!(!t.continue_receive_burst());
    assert!(!late, "late packet changed a short SOCKS5 batch");
    let ready = t.socket.try_io(tokio::io::Interest::READABLE, |_| Ok(()));
    assert_eq!(ready.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    for _ in 0..2 {
        relay.send_to(&packet, local).await?;
    }
    assert_eq!(t.recv_packets(&mut slots).await?, 2);
    assert!(t.continue_receive_burst());
    assert!(!t.continue_receive_burst());
    // A real ICMP error is independent of the cached READABLE event.
    drop(relay);
    socket.send(&packet)?;
    let error = t.socket.ready(tokio::io::Interest::ERROR);
    let _error = tokio::time::timeout(Duration::from_secs(2), error).await??;
    wire::readable!(t.socket, |_| Ok(()), || Ok(((), true)));
    t.socket.try_io(tokio::io::Interest::ERROR, |_| Ok(()))?;
    let error = socket.take_error()?.unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    Ok(())
}

#[tokio::test]
async fn native_control_wakes_idle_and_preempts_readable_udp() {
    for (busy, byte, kind) in [
        (false, None, io::ErrorKind::ConnectionAborted),
        (true, None, io::ErrorKind::ConnectionAborted),
        (true, Some(7u8), io::ErrorKind::InvalidData),
    ] {
        let (mut server, t, target) = native_association().await;
        let mut slot = [DatagramSlot::new(1 << 16)];
        let mut pending = std::pin::pin!(t.recv_packets(&mut slot));
        assert!(futures_util::poll!(&mut pending).is_pending());
        if busy {
            let wire = expected_socks5_udp_datagram(target, None, 0, b"busy");
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let socket = t.socket.get_ref();
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let socket = &t.socket;
            for _ in 0..16 {
                server
                    .relay
                    .send_to(&wire, socket.local_addr().unwrap())
                    .await
                    .unwrap();
            }
            let _ready = t.socket.readable().await.unwrap();
        }
        server.close_control.take().unwrap().send(byte).unwrap();
        server.control_closed.await.unwrap();
        if busy {
            t.control.readable().await.unwrap();
        }
        let error = tokio::time::timeout(Duration::from_secs(1), pending)
            .await
            .expect("idle UDP receiver missed control readiness")
            .unwrap_err();
        assert_eq!(error.kind(), kind);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sendmmsg_reports_only_the_wire_prefix() {
    let (server, t, target) = association(None).await;
    let io = t.atomic_datagrams().unwrap();
    let big = vec![0; 65_498];
    let data: [&[u8]; 4] = [b"first", b"", &big, b"last"];
    let n = poll_fn(|cx| io.poll_send_batch(cx, target, None, &data))
        .await
        .unwrap();
    assert_eq!(n, 2, "sendmmsg did not submit two datagrams in one call");
    let crate::proxy::BatchSendError::Io(e) =
        poll_fn(|cx| io.poll_send_batch(cx, target, None, &data[n..]))
            .await
            .unwrap_err()
    else {
        panic!("SOCKS5 cannot request QUIC fragmentation")
    };
    let observed = crate::proxy::io_packet_rejection(&e);
    assert_eq!(observed, Some(crate::proxy::PacketRejection::InvalidSize));
    assert_eq!(
        poll_fn(|cx| io.poll_send_batch(cx, target, None, &data[n + 1..]))
            .await
            .unwrap(),
        1
    );
    let mut wire = [0; 64];
    for want in [data[0], data[1], data[3]] {
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(1), server.relay.recv_from(&mut wire))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(
            &wire[..n],
            expected_socks5_udp_datagram(target, None, 0, want)
        );
    }
    let kind = server.relay.try_recv_from(&mut wire).unwrap_err().kind();
    assert_eq!(kind, io::ErrorKind::WouldBlock);
    const CAP: usize = honk_io::udp::MAX_GSO_SEGMENTS;
    let burst = [b"x".as_slice(); CAP + 1];
    let sent = poll_fn(|cx| io.poll_send_batch(cx, target, None, &burst))
        .await
        .unwrap();
    assert!((1..=CAP).contains(&sent));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn recvmmsg_preserves_wire_slots_order_and_each_decode_outcome() {
    let (server, t, target) = association(Some("Exact.test")).await;
    let io = t.atomic_datagrams().unwrap();
    io.send_one(target, None, b"start", None, None)
        .await
        .unwrap();
    let mut buf = [0; 64];
    let (_, client) = server.relay.recv_from(&mut buf).await.unwrap();
    let mut slots: Vec<_> = (0..8).map(|_| DatagramSlot::new(80)).collect();
    let frames = [
        expected_socks5_udp_datagram(target, None, 0, b"first"),
        vec![1, 0, 0, 1],
        expected_socks5_udp_datagram(target, Some("other.test"), 0, b"wrong"),
        vec![0; 128],
        expected_socks5_udp_datagram(target, None, 0, b"last"),
        vec![0, 0, 0, 42],
    ];
    for f in &frames {
        server.relay.send_to(f, client).await.unwrap();
    }
    let n = receive(t.as_ref(), &mut slots).await.unwrap();
    assert_eq!(n, 6, "recvmmsg did not consume the ready wire prefix");
    let observed = slots[0].take_packet().unwrap();
    assert_eq!(observed, Some((b"first".as_slice(), target)));
    for slot in &mut slots[1..4] {
        assert!(slot.take_packet().unwrap().is_none());
    }
    let actual = slots[4].take_packet().unwrap();
    assert_eq!(actual, Some((b"last".as_slice(), target)));
    let kind = slots[5].take_packet().unwrap_err().kind();
    assert_eq!(kind, io::ErrorKind::InvalidData);
}
