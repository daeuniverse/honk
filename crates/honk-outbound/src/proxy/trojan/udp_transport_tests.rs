use super::*;
use crate::proxy::DatagramSlot;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};

/// Independent peer-side codec: addresses are spelled out byte by byte so
/// the production encoder and decoder are not what verifies each other.
fn wire_addr(peer: SocketAddr) -> Vec<u8> {
    let mut out = Vec::new();
    match peer {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    out.extend_from_slice(&peer.port().to_be_bytes());
    out
}

fn wire_domain(domain: &str, port: u16) -> Vec<u8> {
    let mut out = vec![0x03, domain.len() as u8];
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

fn frame(address: Vec<u8>, payload: &[u8]) -> Vec<u8> {
    let mut out = address;
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    out
}

/// Read one frame as the server would: SOCKS5 address, length, CRLF, payload.
async fn read_frame<R: AsyncReadExt + Unpin>(server: &mut R) -> (SocketAddr, Vec<u8>) {
    let mut atyp = [0u8; 1];
    server.read_exact(&mut atyp).await.unwrap();
    let peer = match atyp[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            server.read_exact(&mut ip).await.unwrap();
            let mut port = [0u8; 2];
            server.read_exact(&mut port).await.unwrap();
            SocketAddr::new(Ipv4Addr::from(ip).into(), u16::from_be_bytes(port))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            server.read_exact(&mut ip).await.unwrap();
            let mut port = [0u8; 2];
            server.read_exact(&mut port).await.unwrap();
            SocketAddr::new(Ipv6Addr::from(ip).into(), u16::from_be_bytes(port))
        }
        other => panic!("unexpected ATYP {other:#x}"),
    };
    let mut head = [0u8; 4];
    server.read_exact(&mut head).await.unwrap();
    assert_eq!(&head[2..], b"\r\n");
    let mut payload = vec![0u8; u16::from_be_bytes([head[0], head[1]]) as usize];
    server.read_exact(&mut payload).await.unwrap();
    (peer, payload)
}

fn transport_over<S: AsyncReadWrite + 'static>(
    stream: S,
    target: SocketAddr,
    domain: Option<&str>,
) -> TrojanUdpTransport {
    TrojanUdpTransport::new(
        Box::new(stream),
        addr::encode_address(target, domain).unwrap(),
        target,
        domain,
        None,
        Some(false),
    )
}

impl TrojanHandler {
    pub(crate) async fn relay_udp(mut stream: tokio::io::DuplexStream, server: SocketAddr) {
        let mut header = [0; 56 + 2 + 1 + 7 + 2];
        stream.read_exact(&mut header).await.unwrap();
        assert_eq!(header[58], CMD_UDP);
        assert_eq!(&header[59..66], wire_addr(server));
        let io = transport_over(stream, server, None);
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.connect(server).await.unwrap();
        let mut up = vec![0; 65536];
        let mut down = vec![0; 65536];
        tokio::select! {
            _ = async {
                while let Ok((n, addr)) = io.recv_packet(&mut up).await {
                    assert_eq!(addr, server);
                    udp.send(&up[..n]).await.unwrap();
                }
            } => {}
            _ = async {
                while let Ok(n) = udp.recv(&mut down).await {
                    if io.send_packet(&down[..n]).await.is_err() { break; }
                }
            } => {}
        }
    }
}

#[tokio::test]
async fn warm_frame_io() {
    use crate::test_support::stream_frame::measure;
    if crate::bootstrap::run_global_test_in_child(
        "proxy::trojan::udp_transport_tests::warm_frame_io",
    ) {
        return;
    }
    let (stream, mut peer) = tokio::io::duplex(2048);
    let target = "192.0.2.7:53".parse().unwrap();
    let sibling = "[2001:db8::2]:5353".parse().unwrap();
    let t = transport_over(stream, target, Some("Exact.test"));
    for round in 0..17 {
        let (sent, tx) = measure(async {
            t.send_to(sibling, Some("Exact.test"), b"hello", false, None)
                .await
        })
        .await;
        sent.unwrap();
        let expected = frame(wire_domain("Exact.test", 5353), b"hello");
        let mut wire = vec![0; expected.len()];
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(wire, expected);
        peer.write_all(&frame(wire_domain("EXACT.test", 53), b"ok"))
            .await
            .unwrap();
        let mut out = [0; 2];
        let (got, rx) = measure(async { t.recv_packet(&mut out).await }).await;
        assert_eq!(got.unwrap(), (2, target));
        assert_eq!(out, *b"ok");
        if round != 0 {
            assert_eq!(
                (tx, rx),
                ((0, 0), (0, 0)),
                "warm Trojan stream framing allocated"
            );
        }
    }
}

#[tokio::test]
async fn prefetched_frames_keep_tail_and_reduce_inner_reads() {
    let target = "192.0.2.7:53".parse().unwrap();
    let mut input = Vec::new();
    for id in 0..16 {
        input.extend(frame(wire_addr(target), &[id; 7]));
    }
    let (reader, reads) =
        crate::test_support::stream_frame::observed_read(std::io::Cursor::new(input));
    let t = transport_over(tokio::io::join(reader, tokio::io::sink()), target, None);
    for id in 0..16 {
        let mut buf = [0; 7];
        assert_eq!(t.recv_packet(&mut buf).await.unwrap(), (7, target));
        assert_eq!(buf, [id; 7]);
    }
    let polls = reads.polls.load(Ordering::Relaxed);
    let bytes = reads.largest_offer.load(Ordering::Relaxed);
    eprintln!("TROJAN_PREFETCH frames=16 polls={polls} refill_bytes={bytes}");
    assert_eq!(polls, 1, "Trojan burst inner reads");
    assert_eq!(bytes, 32 * 1024, "bounded Trojan read-ahead");
}

#[tokio::test]
async fn buffered_receive_returns_valid_prefix_before_framing_errors() {
    let a = "192.0.2.7:53".parse().unwrap();
    let b = "[2001:db8::3]:41".parse().unwrap();
    let mut delimiter = frame(wire_addr(b), b"x");
    let last = delimiter.len() - 2;
    delimiter[last] = b'!';
    for bad in [vec![0xff], delimiter, frame(wire_addr(a), b"oversize")] {
        let mut bytes = frame(wire_addr(a), b"one");
        bytes.extend(frame(
            wire_domain("not-mine.test", 7),
            b"long discarded payload",
        ));
        bytes.extend(frame(wire_addr(b), b""));
        bytes.extend_from_slice(&bad);
        let t = transport_over(
            tokio::io::join(std::io::Cursor::new(bytes), tokio::io::sink()),
            a,
            None,
        );
        let mut slots = std::array::from_fn::<_, 4, _>(|_| DatagramSlot::new(3));
        assert_eq!(t.recv_packets(&mut slots).await.unwrap(), 2);
        assert_eq!(
            slots[0].take_packet().unwrap(),
            Some((b"one".as_slice(), a))
        );
        assert_eq!(slots[1].take_packet().unwrap(), Some((b"".as_slice(), b)));
        assert!(t.receive_backlog());
        let error = t.recv_packets(&mut slots).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        if bad[0] == 0xff {
            assert!(
                error
                    .get_ref()
                    .unwrap()
                    .is::<addr::UnknownReplyAddressType>()
            );
        }
    }
}

#[tokio::test]
async fn buffered_receive_does_not_wait_for_an_incomplete_tail() {
    let peer = "192.0.2.7:53".parse().unwrap();
    let (stream, mut writer) = tokio::io::duplex(1024);
    let t = transport_over(stream, peer, None);
    let tail = frame(wire_addr(peer), b"b");
    let mut first = frame(wire_addr(peer), b"a");
    first.extend_from_slice(&tail[..3]);
    writer.write_all(&first).await.unwrap();
    let mut slots = [DatagramSlot::new(2), DatagramSlot::new(2)];
    assert_eq!(
        t.recv_packets(&mut slots).now_or_never().unwrap().unwrap(),
        1
    );
    assert!(t.receive_backlog());
    writer.write_all(&tail[3..]).await.unwrap();
    assert_eq!(t.recv_packets(&mut slots).await.unwrap(), 1);
    assert_eq!(
        slots[0].take_packet().unwrap(),
        Some((b"b".as_slice(), peer))
    );
    assert!(!t.receive_backlog());
}

#[tokio::test]
async fn cancelled_partial_batch_resumes_at_the_original_frame() {
    let target = "192.0.2.7:53".parse().unwrap();
    let (carrier, mut peer) = tokio::io::duplex(128);
    let transport = transport_over(carrier, target, None);
    let bytes = frame(wire_addr(target), b"first");
    let mut slots = [DatagramSlot::new(8), DatagramSlot::new(8)];
    for byte in &bytes[..bytes.len() - 1] {
        peer.write_all(std::slice::from_ref(byte)).await.unwrap();
        assert!(transport.recv_packets(&mut slots).now_or_never().is_none());
    }
    peer.write_all(&bytes[bytes.len() - 1..]).await.unwrap();
    peer.write_all(&frame(wire_addr(target), b"second"))
        .await
        .unwrap();
    assert_eq!(transport.recv_packets(&mut slots).await.unwrap(), 2);
    assert_eq!(
        slots[0].take_packet().unwrap(),
        Some((b"first".as_slice(), target))
    );
    assert_eq!(
        slots[1].take_packet().unwrap(),
        Some((b"second".as_slice(), target))
    );
}

#[tokio::test]
async fn single_datagram_waits_for_flush() {
    let target = "192.0.2.7:53".parse().unwrap();
    let (stream, peer) = tokio::io::duplex(1);
    let t = transport_over(
        tokio::io::BufWriter::with_capacity(128, stream),
        target,
        None,
    );
    crate::test_support::stream_frame::assert_flush(
        t.send_packet_confirmed(b"dns"),
        peer,
        &frame(wire_addr(target), b"dns"),
    )
    .await;
}

#[tokio::test]
async fn partial_frames_and_short_output_keep_their_error_kinds() {
    let target = "192.0.2.7:53".parse().unwrap();
    for header in [
        wire_addr(target),
        wire_addr("[2001:db8::1]:53".parse().unwrap()),
        wire_domain("dns", 53),
        wire_domain("unknown", 53),
    ] {
        let wire = frame(header, b"abc");
        for n in 0..wire.len() {
            let stream =
                tokio::io::join(std::io::Cursor::new(wire[..n].to_vec()), tokio::io::sink());
            let t = transport_over(stream, target, Some("dns"));
            assert_eq!(
                t.recv_packet(&mut [0; 3]).await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof,
                "partial frame at byte {n}"
            );
        }
    }
    let stream = tokio::io::join(
        std::io::Cursor::new(frame(wire_addr(target), b"abc")),
        tokio::io::sink(),
    );
    let t = transport_over(stream, target, None);
    assert_eq!(
        t.recv_packet(&mut [0; 2]).await.unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
}

/// send_packet frames `addr|len|CRLF|payload`; recv_packet unframes the
/// same shape back. Round-tripped over a duplex pair.
#[tokio::test]
async fn trojan_udp_transport_frame_roundtrip() {
    let (client, mut server) = tokio::io::duplex(8192);
    let target: SocketAddr = "93.184.216.34:53".parse().unwrap();
    let transport = transport_over(client, target, None);

    transport.send_packet(b"hello-trojan-udp").await.unwrap();
    assert_eq!(
        read_frame(&mut server).await,
        (target, b"hello-trojan-udp".to_vec())
    );

    server
        .write_all(&frame(wire_addr(target), b"pong!"))
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, src) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"pong!");
    assert_eq!(src, target);
}

/// Two destinations share one stream; a never-contacted peer may answer
/// first; every reply keeps its own real source.
#[tokio::test]
async fn shared_stream_carries_each_destination_and_returns_real_sources() {
    let (client, mut server) = tokio::io::duplex(1 << 17);
    let a: SocketAddr = "93.184.216.34:53".parse().unwrap();
    let b: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
    let c: SocketAddr = "198.51.100.9:3478".parse().unwrap();
    let mapped_c: SocketAddr = "[::ffff:198.51.100.9]:3478".parse().unwrap();
    let transport = transport_over(client, a, None);

    transport
        .send_to(a, None, b"to-a", false, None)
        .await
        .unwrap();
    transport
        .send_to(b, None, b"to-b", true, None)
        .await
        .unwrap();
    transport.send_to(b, None, b"", false, None).await.unwrap();
    let max = vec![0x5a; u16::MAX as usize];
    transport.send_to(a, None, &max, false, None).await.unwrap();
    assert_eq!(read_frame(&mut server).await, (a, b"to-a".to_vec()));
    assert_eq!(read_frame(&mut server).await, (b, b"to-b".to_vec()));
    assert_eq!(read_frame(&mut server).await, (b, Vec::new()));
    assert_eq!(read_frame(&mut server).await, (a, max));
    let too_big = vec![0u8; u16::MAX as usize + 1];
    let error = transport
        .send_to(a, None, &too_big, false, None)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    let mut buf = vec![0u8; 65536];
    for (source, wire, payload) in [
        (c, wire_addr(c), &b"unsolicited"[..]),
        (c, wire_addr(mapped_c), &b"mapped"[..]),
        (a, wire_addr(a), &b"from-a"[..]),
        (b, wire_addr(b), &b""[..]),
    ] {
        server.write_all(&frame(wire, payload)).await.unwrap();
        let (n, peer) = transport.recv_packet(&mut buf).await.unwrap();
        assert_eq!((peer, &buf[..n]), (source, payload));
    }
}

/// Only the dialed name goes on the wire: a real server pins its outbound
/// form by the first destination, so any other name is sent numerically.
#[tokio::test]
async fn per_packet_domain_is_only_the_dialed_one() {
    let (client, mut server) = tokio::io::duplex(8192);
    let a: SocketAddr = "93.184.216.34:53".parse().unwrap();
    let transport = transport_over(client, a, Some("example.com"));

    transport
        .send_to(a, Some("example.com"), b"dialed", false, None)
        .await
        .unwrap();
    let expected = frame(wire_domain("example.com", 53), b"dialed");
    let mut wire = vec![0u8; expected.len()];
    server.read_exact(&mut wire).await.unwrap();
    assert_eq!(wire, expected);

    transport
        .send_to(a, Some("other.example"), b"other", false, None)
        .await
        .unwrap();
    assert_eq!(read_frame(&mut server).await, (a, b"other".to_vec()));
    transport
        .send_to(a, None, b"numeric", false, None)
        .await
        .unwrap();
    assert_eq!(read_frame(&mut server).await, (a, b"numeric".to_vec()));
}

/// A frame named by a domain other than the captured one is consumed whole
/// (even when its payload exceeds the receive buffer) and the stream stays
/// aligned for the next frame.
#[tokio::test]
async fn unrecognised_domain_frames_are_consumed_and_the_next_decodes() {
    let (client, mut server) = tokio::io::duplex(1 << 16);
    let target: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let transport = transport_over(client, target, Some("Example.com"));
    let numeric: SocketAddr = "203.0.113.5:9".parse().unwrap();

    let big = vec![0xee; 16 * 1024 + 23];
    let mut wire = frame(wire_domain("other.example", 443), &big);
    wire.extend(frame(wire_domain("example.com", 444), b"wrong-port"));
    wire.extend(frame(wire_domain("EXAMPLE.COM", 443), b"mine"));
    wire.extend(frame(wire_domain("other.example", 443), b""));
    wire.extend(frame(wire_addr(numeric), b"next"));
    server.write_all(&wire).await.unwrap();

    // Dropped payloads may exceed both the output buffer and discard scratch.
    let mut buf = [0u8; 8];
    let (n, peer) = transport
        .recv_packet(&mut buf)
        .await
        .expect("unmapped jumbo must drain before the next frame");
    assert_eq!((peer, &buf[..n]), (target, &b"mine"[..]));
    let (n, peer) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!((peer, &buf[..n]), (numeric, &b"next"[..]));

    for payload in [&b"mine"[..], &b""[..]] {
        for address in [
            vec![0x03, 0, 0x01, 0xbb],
            vec![0x03, 2, 0xff, 0xfe, 0x01, 0xbb],
        ] {
            let mut wire = frame(address, b"dropped");
            wire.extend(frame(wire_domain("example.com", 443), payload));
            server.write_all(&wire).await.unwrap();

            let mut buf = [0u8; 16];
            let (n, peer) = transport
                .recv_packet(&mut buf[..payload.len()])
                .await
                .unwrap();
            assert_eq!((peer, &buf[..n]), (target, payload));
        }
    }
}

/// Without a captured domain no domain-named frame can be projected.
#[tokio::test]
async fn domain_frame_without_captured_domain_is_dropped() {
    let (client, mut server) = tokio::io::duplex(4096);
    let target: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let transport = transport_over(client, target, None);
    let mut wire = frame(wire_domain("example.com", 443), b"dropped");
    wire.extend(frame(wire_addr(target), b"kept"));
    server.write_all(&wire).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, peer) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!((peer, &buf[..n]), (target, &b"kept"[..]));
}

/// An unknown ATYP has no derivable length: the stream cannot be realigned.
#[tokio::test]
async fn unknown_atyp_is_terminal() {
    let (client, mut server) = tokio::io::duplex(4096);
    let target: SocketAddr = "93.184.216.34:53".parse().unwrap();
    let transport = transport_over(client, target, None);
    server
        .write_all(&frame(vec![0x09, 1, 2, 3, 4, 0, 53], b"x"))
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let error = transport.recv_packet(&mut buf).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn trojan_udp_requires_complete_crlf_delimiter() {
    use std::io::ErrorKind;

    let target: SocketAddr = "93.184.216.34:53".parse().unwrap();
    for (delimiter, expected) in [
        (&b"\r"[..], ErrorKind::UnexpectedEof),
        (&b"\r!"[..], ErrorKind::InvalidData),
    ] {
        let (client, mut server) = tokio::io::duplex(64);
        let transport = transport_over(client, target, None);
        let mut wire = wire_addr(target);
        wire.extend_from_slice(&[0, 0]);
        wire.extend_from_slice(delimiter);
        server.write_all(&wire).await.unwrap();
        drop(server);

        let error = transport.recv_packet(&mut []).await.unwrap_err();
        assert_eq!(error.kind(), expected);
        assert_eq!(crate::proxy::error::hop_io_failure(&error), None);
    }
}

#[tokio::test]
async fn checked_first_frame_rechecks_zero_progress_but_finishes_after_custody() {
    let target = "192.0.2.1:53".parse().unwrap();
    let sibling = "192.0.2.2:443".parse().unwrap();
    let payload = b"first";
    for (security, carrier, free, handed_off) in [
        ("none", "tcp", 0, false),
        ("none", "tcp", 1, true),
        ("tls", "tcp", 0, true),
        ("reality", "tcp", 0, true),
        ("tls", "ws", 0, false),
        ("tls", "grpc", 0, false),
        ("tls", "grpc", 1, true),
    ] {
        let mut node = Node {
            outbound: honk_config::node::OutboundConfig::Trojan(Default::default()),
            ..Default::default()
        };
        let tls = node.tls_mut().unwrap();
        tls.enabled = security == "tls";
        tls.reality_public_key = (security == "reality").then(|| "AAA".into());
        node.transport_mut().unwrap().transport = carrier.into();
        let (mut client, mut server) = tokio::io::duplex(64);
        let prior = vec![0xee; 64 - free];
        client.write_all(&prior).await.unwrap();
        let mut transport = transport_over(client, target, None);
        transport.tls_handoff = crate::proxy::chain::native_udp_writer_handoff(&node);
        let current = AtomicBool::new(true);
        let allowed = || current.load(Ordering::Acquire);
        let admitted = AtomicBool::new(false);
        let mut send = std::pin::pin!(transport.send_to_checked(
            target,
            None,
            payload,
            Some(&admitted),
            &allowed,
        ));
        assert!(futures_util::poll!(send.as_mut()).is_pending());
        assert_eq!(admitted.load(Ordering::Acquire), handed_off);
        current.store(false, Ordering::Release);
        let mut drained = vec![0; prior.len()];
        server.read_exact(&mut drained).await.unwrap();
        assert_eq!(drained, prior);
        if handed_off {
            send.await.unwrap();
            assert_eq!(read_frame(&mut server).await, (target, payload.to_vec()));
        } else {
            let error = send.await.unwrap_err();
            assert_eq!(
                crate::proxy::io_packet_rejection(&error),
                Some(crate::proxy::PacketRejection::Cancelled)
            );
            assert!(!admitted.load(Ordering::Acquire));
        }
        assert!(!transport.frame_stream_torn());
        transport
            .send_to(sibling, None, b"sibling", false, None)
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut server).await,
            (sibling, b"sibling".to_vec())
        );
    }
}

/// Writes that stall mid-frame are never packet-local: the datagram is
/// admitted before the first byte is written and a deadline is not
/// congestion.
#[tokio::test]
async fn stalled_partial_write_is_admitted_and_not_congestion() {
    let (client, server) = tokio::io::duplex(16);
    let a: SocketAddr = "93.184.216.34:53".parse().unwrap();
    let transport = transport_over(client, a, None);
    assert!(!transport.send_timeout_is_congestion());

    let admitted = AtomicBool::new(false);
    let payload = vec![7u8; 4096];
    let stalled = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        transport.send_to(a, None, &payload, false, Some(&admitted)),
    )
    .await;
    assert!(stalled.is_err(), "the unread stream must stall the write");
    assert!(admitted.load(Ordering::Acquire));
    drop(server);
}

/// A concurrent sender is refused instead of interleaving: the frame
/// boundary belongs to whoever holds the writer lock.
#[tokio::test]
async fn concurrent_sender_is_refused_while_a_frame_is_mid_write() {
    let (client, server) = tokio::io::duplex(16);
    let a: SocketAddr = "93.184.216.34:53".parse().unwrap();
    let b: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
    let transport = transport_over(client, a, None);

    let payload = vec![7u8; 4096];
    let mut first = std::pin::pin!(transport.send_to(a, None, &payload, false, None));
    assert!(
        futures_util::poll!(first.as_mut()).is_pending(),
        "writer must be pending on the full stream"
    );
    let busy_admitted = AtomicBool::new(false);
    let mut second = std::pin::pin!(transport.send_to(b, None, b"b", false, Some(&busy_admitted)));
    let std::task::Poll::Ready(result) = futures_util::poll!(second.as_mut()) else {
        panic!("busy Trojan writer did not refuse immediately");
    };
    let error = result.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert!(!busy_admitted.load(Ordering::Acquire));
    drop(server);
}

/// A write cancelled halfway leaves a torn frame on the shared stream;
/// a sibling destination must fail rather than append to it, even when
/// the peer is draining again.
#[tokio::test]
async fn cancelled_partial_write_poisons_the_shared_stream() {
    let (client, mut server) = tokio::io::duplex(16);
    let a: SocketAddr = "93.184.216.34:53".parse().unwrap();
    let b: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
    let transport = transport_over(client, a, None);
    let payload = vec![7u8; 4096];
    let stalled = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        transport.send_to(a, None, &payload, false, None),
    )
    .await;
    assert!(stalled.is_err(), "the unread stream must stall the write");
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut server, &mut tokio::io::sink()).await;
    });
    let error = transport
        .send_to(b, None, b"b", false, None)
        .await
        .unwrap_err();
    assert!(crate::proxy::is_frame_interrupted(&error));
}

/// Dropping the transport closes the logical stream.
#[tokio::test]
async fn drop_releases_the_stream() {
    let (client, mut server) = tokio::io::duplex(4096);
    let target: SocketAddr = "93.184.216.34:53".parse().unwrap();
    let transport = Arc::new(transport_over(client, target, None));
    drop(transport);
    let mut byte = [0u8; 1];
    assert_eq!(server.read(&mut byte).await.unwrap(), 0);
}

fn assert_no_opener(events: &crate::proxy::request_observation_support::Events) {
    use crate::proxy::request_observation_support::milestones;
    use crate::runtime::flow_observation::Milestone::TargetRequestSent;
    assert_eq!(
        milestones(&events.lock(), TargetRequestSent),
        0,
        "shared association is not an opener request"
    );
}

async fn send_pair(transport: &dyn MultiTargetTransport, first: SocketAddr, second: SocketAddr) {
    transport
        .send_to_checked(first, None, b"one", None, &|| true)
        .await
        .unwrap();
    transport
        .send_to(second, None, b"two", false, None)
        .await
        .unwrap();
}

/// Real loopback TCP through the production preparation: the associate
/// request names the first destination, later frames name their own, and
/// a third peer can answer first.
#[tokio::test]
async fn plain_tcp_association_serves_every_destination() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let first: SocketAddr = "93.184.216.34:53".parse().unwrap();
    let second: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
    let stranger: SocketAddr = "198.51.100.9:3478".parse().unwrap();
    let password = "udp-secret";
    let server = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 56 + 2 + 1 + 7 + 2];
        tcp.read_exact(&mut request).await.unwrap();
        let mut expected = hex_sha224(password).into_bytes();
        expected.extend_from_slice(b"\r\n\x03");
        expected.extend(wire_addr(first));
        expected.extend_from_slice(b"\r\n");
        assert_eq!(request, expected);
        assert_eq!(read_frame(&mut tcp).await, (first, b"one".to_vec()));
        assert_eq!(read_frame(&mut tcp).await, (second, b"two".to_vec()));
        let mut replies = frame(wire_addr(stranger), b"hi");
        replies.extend(frame(wire_addr(second), b"re-two"));
        tcp.write_all(&replies).await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(tcp.read(&mut eof).await.unwrap(), 0);
    });

    let mut node = Node {
        name: "trojan-udp".into(),
        address: server_addr.ip().to_string(),
        host: server_addr.ip().to_string(),
        port: server_addr.port(),
        outbound: honk_config::node::OutboundConfig::Trojan(honk_config::node::TrojanConfig {
            password: Some(password.into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    node.tls_mut().unwrap().enabled = false;
    node.id = node.derive_id();
    let runtime = crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap();
    let (opener, events) = crate::proxy::request_observation_support::observed();
    let prepared = opener
        .scope(TrojanHandler::prepare_udp_source(
            &runtime,
            first,
            None,
            std::time::Duration::from_secs(3),
        ))
        .await
        .unwrap();
    let transport = prepared.commit().await.unwrap();
    assert_no_opener(&events);
    send_pair(&*transport, first, second).await;
    let mut buf = [0u8; 64];
    let (n, peer) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!((peer, &buf[..n]), (stranger, &b"hi"[..]));
    let (n, peer) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!((peer, &buf[..n]), (second, &b"re-two"[..]));
    drop(transport);
    server.await.unwrap();
}

#[tokio::test]
async fn tunneled_associate_carries_every_destination_on_the_carrier() {
    use crate::proxy::chain::UdpExit;

    let first: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let second: SocketAddr = "192.0.2.2:443".parse().unwrap();
    let mut node = Node {
        name: "trojan-exit".into(),
        host: "must-not-resolve.invalid".into(),
        port: 443,
        outbound: honk_config::node::OutboundConfig::Trojan(honk_config::node::TrojanConfig {
            password: Some("tunnel-secret".into()),
            tls: honk_config::node::TlsOptions {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    node.id = node.derive_id();
    let runtime = crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap();
    let (carrier, mut server) = tokio::io::duplex(4096);
    let handler = crate::proxy::RegisteredProtocol::Trojan;
    let (opener, events) = crate::proxy::request_observation_support::observed();
    let transport = opener
        .scope(handler.prepare_chain_source(
            runtime,
            Box::new(carrier),
            first,
            None,
            TunnelDialOptions::new(std::time::Duration::from_secs(3)),
            UdpExit {
                index: 1,
                tls_handoff: false,
            },
        ))
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    assert_no_opener(&events);
    let (carrier, _peer) = tokio::io::duplex(4096);
    let runtime = crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap();
    let _standalone = opener
        .scope(TrojanHandler::new().prepare_shared_source_over(
            runtime,
            Box::new(carrier),
            first,
            None,
            TunnelDialOptions::new(std::time::Duration::from_secs(3)),
        ))
        .await
        .unwrap();
    assert_no_opener(&events);

    // hex(sha224("tunnel-secret")) | CRLF | UDP ASSOCIATE | first | CRLF.
    let mut expected = b"e18a99df762a533a40db57010c34dde76778a0ca43091577bf581b2b\r\n\x03".to_vec();
    expected.extend(wire_addr(first));
    expected.extend_from_slice(b"\r\n");
    let mut request = vec![0; expected.len()];
    server.read_exact(&mut request).await.unwrap();
    assert_eq!(request, expected);

    send_pair(&*transport, first, second).await;
    assert_eq!(read_frame(&mut server).await, (first, b"one".to_vec()));
    assert_eq!(read_frame(&mut server).await, (second, b"two".to_vec()));

    server
        .write_all(&frame(wire_addr(second), b"reply"))
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let (len, peer) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!((&buf[..len], peer), (&b"reply"[..], second));

    let mut malformed = wire_addr(second);
    malformed.extend_from_slice(b"\0\0\r!");
    server.write_all(&malformed).await.unwrap();
    let error = transport.recv_packet(&mut buf).await.unwrap_err();
    assert_eq!(crate::proxy::error::hop_io_failure(&error), Some(1));
}
