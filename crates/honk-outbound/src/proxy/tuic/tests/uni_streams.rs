use super::*;
use crate::quic::{QuicConnection, QuicSendStream};

const WAIT: Duration = Duration::from_secs(4);
const SHORT: Duration = Duration::from_millis(50);

async fn peers() -> (QuicConnection, QuicConnection) {
    let cfg = testutil::server_config(&[b"tuic"], false).unwrap();
    let client_cfg = cfg.trusted_client("localhost", 443).unwrap();
    let ep = testutil::ServerEndpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let (client, server) = tokio::join!(
        QuicConnection::connect_marked(ep.local_addr().unwrap(), client_cfg, None, None),
        async { ep.accept().await.unwrap().await.unwrap() }
    );
    (client.unwrap(), server)
}

fn readers(
    conn: &QuicConnection,
    timeout: Duration,
) -> (impl Future<Output = ()> + use<>, mpsc::Receiver<UdpInbound>) {
    let (tx, rx) = mpsc::channel(256);
    let sessions = Arc::new(parking_lot::Mutex::new(HashMap::from([(
        1,
        crate::quic::defrag::slot(tx),
    )])));
    (
        TuicConnState::uni_stream_loop_with_timeout(
            conn.clone(),
            sessions,
            crate::quic::QuicPathHealth::new(conn),
            timeout,
        ),
        rx,
    )
}

fn frame(id: u16, data: &[u8]) -> Vec<u8> {
    encode_udp_packet(
        1,
        id,
        1,
        0,
        &TuicAddr::new("127.0.0.1:1234".parse().unwrap(), None).unwrap(),
        data,
    )
}

async fn send(conn: &QuicConnection, id: u16, data: &[u8]) -> QuicSendStream {
    let mut s = conn.open_uni().await.unwrap();
    s.write_all(&frame(id, data)).await.unwrap();
    s.finish().unwrap();
    s
}

#[tokio::test]
async fn ready_streams_keep_order_and_concurrent_completions_keep_every_id() {
    tokio::time::timeout(WAIT, async {
        let (client, peer) = peers().await;
        let mut acknowledgements = Vec::new();
        for id in 0..64 {
            let packet = send(&peer, id, if id == 0 { b"" } else { b"x" }).await;
            acknowledgements.push(packet.stopped());
        }
        for ack in acknowledgements {
            assert_eq!(ack.await.unwrap(), None);
        }
        let (run, mut rx) = readers(&client, WAIT);
        let task = tokio::spawn(run);
        for id in 0..64 {
            let msg = rx.recv().await.unwrap();
            assert_eq!(msg.packet_id, id);
            assert_eq!(msg.data.as_ref(), if id == 0 { &b""[..] } else { b"x" });
        }
        let mut delayed = Vec::new();
        for id in 64..80 {
            let data = frame(id, b"body");
            let mut s = peer.open_uni().await.unwrap();
            s.write_all(&data[..2]).await.unwrap();
            delayed.push((s, data));
        }
        let _ = send(&peer, 80, b"ready").await;
        assert_eq!(rx.recv().await.unwrap().packet_id, 80);
        for (mut s, data) in delayed.into_iter().rev() {
            s.write_all(&data[2..]).await.unwrap();
            s.finish().unwrap();
        }
        let mut ids = Vec::new();
        for _ in 64..80 {
            ids.push(rx.recv().await.unwrap().packet_id);
        }
        ids.sort_unstable();
        assert_eq!(ids, (64..80).collect::<Vec<_>>());
        client.close(0, b"done");
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn materialized_reader_timeout_stops_peer_and_releases_slot() {
    tokio::time::timeout(WAIT, async {
        let (client, peer) = peers().await;
        let mut partial = peer.open_uni().await.unwrap();
        partial.write_all(&[TUIC_VERSION]).await.unwrap();
        let stopped = partial.stopped();
        let mut gaps = Vec::new();
        for _ in 1..128 {
            gaps.push(peer.open_uni().await.unwrap());
        }
        let complete = send(&peer, 128, b"next").await;
        assert_eq!(complete.stopped().await.unwrap(), None);
        let (run, mut rx) = readers(&client, SHORT);
        let task = tokio::spawn(run);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), stopped)
                .await
                .expect("timed-out materialized reader must send STOP")
                .unwrap(),
            Some(0)
        );
        let msg = rx.recv().await.unwrap();
        assert_eq!((msg.packet_id, msg.data.as_ref()), (128, &b"next"[..]));
        client.close(0, b"done");
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn implicit_gaps_limit_admission_and_connection_close_drops_readers() {
    tokio::time::timeout(WAIT, async {
        for expire in [true, false] {
            let (client, peer) = peers().await;
            let mut gaps = Vec::new();
            for _ in 0..128 {
                gaps.push(peer.open_uni().await.unwrap());
            }
            let complete = send(&peer, 128, b"after gaps").await;
            assert_eq!(
                complete.stopped().await.unwrap(),
                None,
                "complete frame reached client before starting readers"
            );
            let timeout = if expire {
                SHORT
            } else {
                Duration::from_secs(30)
            };
            let (run, mut rx) = readers(&client, timeout);
            let task = tokio::spawn(run);
            if expire {
                assert_eq!(rx.recv().await.unwrap().packet_id, 128);
            } else {
                assert!(
                    tokio::time::timeout(SHORT, rx.recv()).await.is_err(),
                    "129th ready stream bypassed occupied slots"
                );
            }
            client.close(0, b"done");
            task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

fn packet_prefix(size: u16) -> [u8; 17] {
    let [hi, lo] = size.to_be_bytes();
    [5, 2, 0, 1, 0, 19, 1, 0, hi, lo, 1, 127, 0, 0, 1, 4, 210]
}

#[test]
fn stalled_payload_reservations_are_bounded() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::tuic::tests::uni_streams::stalled_payload_reservations_are_bounded",
    ) {
        return;
    }
    let prefix = packet_prefix(u16::MAX);
    let (mut streams, _peers): (Vec<_>, Vec<_>) = (0..128)
        .map(|_| {
            let (body, peer) = tokio::io::duplex(1);
            (AsyncReadExt::chain(prefix.as_slice(), body), peer)
        })
        .unzip();
    let mut reads: Vec<_> = streams
        .iter_mut()
        .map(|s| Box::pin(read_uni_packet(s)))
        .collect();
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
    for read in &mut reads {
        assert!(read.as_mut().poll(&mut cx).is_pending());
    }
    let bytes = region.change().bytes_allocated;
    eprintln!("128 pending payload reservations: {bytes} bytes");
    assert!(bytes <= 512 * 1024, "pending payload allocations: {bytes}");
    drop(reads);
    assert!(streams.iter().all(|s| s.get_ref().0.is_empty()));

    let empty_wire = [packet_prefix(0).as_slice(), b"next"].concat();
    let mut empty = empty_wire.as_slice();
    let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
    let outcome = futures_util::FutureExt::now_or_never(read_uni_packet(&mut empty))
        .unwrap()
        .unwrap();
    let bytes = region.change().bytes_allocated;
    assert_eq!((outcome.session_id, outcome.packet_id), (1, 19));
    assert_eq!(
        outcome.addr,
        TuicAddr::new("127.0.0.1:1234".parse().unwrap(), None).unwrap()
    );
    assert!(outcome.data.is_empty());
    assert_eq!((bytes, empty), (0, &b"next"[..]));
}

#[tokio::test]
async fn payload_preserves_full_size_and_rejects_short_eof() {
    let expected = vec![0x5a; usize::from(u16::MAX)];
    let mut wire = packet_prefix(u16::MAX).to_vec();
    wire.extend_from_slice(&expected);
    let msg = read_uni_packet(wire.as_slice()).await.unwrap();
    assert_eq!(msg.data.as_ref(), expected);
    let short = &wire[..wire.len() - 1];
    assert!(read_uni_packet(short).await.is_none());
    let error = read_udp_message_stream(&mut &short[2..])
        .await
        .expect_err("short TUIC body");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}
