use super::{
    super::{
        config::{QuicCongestion, TransportOptions},
        driver::{Admission, Driver},
        handle::QuicConnection,
        io::{DirectUdp, DriverIo, TxState, UdpFilter, prepare_batch},
        testutil::{Peer, Pipe, write},
        tx::{FlatSegMeta, TxBatch},
    },
    peer::*,
};
use bytes::Bytes;
use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::{Duration, Instant},
};
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn loopback_streams_receipts_datagrams_and_drop_fin() {
    bounded(async {
        let mut echo = echo();
        let mut offer = true;
        let server = Server::new(move |c| {
            if offer {
                c.stream_send(1, b"from server", false).unwrap();
                offer = false;
            }
            echo(c);
        })
        .await;
        let conn = connect(server.addr, settings("udp", Default::default())).await;
        assert!(conn.handshake_data().is_some());
        assert_eq!(conn.remote_address(), server.addr);
        assert!(conn.rtt() > Duration::ZERO);
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut chunks = [
            Bytes::from_static(b"header:"),
            Bytes::from_static(b"payload"),
        ];
        let write = poll_fn(|cx| send.poll_write_chunks(cx, &mut chunks, 7))
            .await
            .unwrap();
        assert_eq!(write.bytes, 14);
        assert!(chunks.iter().all(Bytes::is_empty));
        assert_eq!(write.receipt.unwrap().await, Ok(true));
        drop(send);
        assert_eq!(recv.read_to_end(14).await.unwrap(), b"header:payload");
        let mut uni = conn.open_uni().await.unwrap();
        uni.write_all(b"unidirectional").await.unwrap();
        uni.finish().unwrap();
        assert_eq!(
            conn.accept_uni()
                .await
                .unwrap()
                .read_to_end(14)
                .await
                .unwrap(),
            b"unidirectional"
        );
        let (mut response, mut request) = conn.accept_bi().await.unwrap();
        let mut bytes = [0; 11];
        request.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"from server");
        response.write_all(b"response").await.unwrap();
        response.finish().unwrap();
        assert_eq!(request.read_to_end(8).await.unwrap(), b"response");
        conn.send_datagram(Bytes::from_static(b"unordered"))
            .await
            .unwrap();
        assert_eq!(conn.read_datagram().await.unwrap(), b"unordered"[..]);
        assert!(conn.stats().udp.tx.datagrams > 3 && conn.stats().udp.rx.bytes > 1200);
        assert!(conn.shutdown(Duration::from_secs(1)).await);
        server.expect_close(0, b"shutdown").await;
    })
    .await;
}

#[test]
fn legacy_cc_batches_plain_udp_and_stops_gso_at_the_short_tail() {
    for congestion in [QuicCongestion::Cubic, QuicCongestion::NewReno] {
        for gso in [false, true] {
            let mut cfg = settings(
                "legacy-batch",
                TransportOptions {
                    congestion,
                    disable_pmtud: true,
                    ..Default::default()
                },
            );
            Arc::get_mut(&mut cfg).unwrap().gso_enabled = gso;
            let mut p = Pipe::new(&cfg, &mut Peer::new());
            p.handshake().unwrap();
            p.turn();
            let mtu = p.client.conn.max_send_udp_payload_size();
            let data = vec![7; 2 * mtu + 100];
            assert_eq!(p.client.conn.stream_send(0, &data, true), Ok(data.len()));
            assert_eq!(p.client.conn.stream_send(4, b"next", true), Ok(4));
            p.client.conn.stream_priority(0, 0, false).unwrap();
            p.client.conn.stream_priority(4, 1, false).unwrap();

            let mut batch = TxBatch::default();
            p.client.pack_tx_batch_at(&mut batch, p.now, 64).unwrap();
            let count = batch.segs.len();
            assert_eq!(count, if gso { 3 } else { 4 });
            assert!(batch.slab.len() <= p.client.conn.send_quantum());
            assert_eq!(batch.gso_stride, gso.then_some(mtu as u16));
            assert!(batch.segs[..2].iter().all(|seg| seg.bytes.len() == mtu));
            assert!(batch.segs[2].bytes.len() < mtu);
            p.batch = batch;
            p.deliver_to_server();
            let mut buf = vec![0; data.len()];
            assert_eq!(p.server.stream_recv(0, &mut buf), Ok((data.len(), true)));
            assert_eq!(buf, data);
            assert_eq!(p.server.stream_recv(4, &mut buf), Ok((4, true)));
            assert_eq!(&buf[..4], b"next");

            let quantum = p.client.conn.send_quantum();
            let bulk = vec![3; quantum + 2 * mtu];
            let mut accepted = 0;
            for _ in 0..8 {
                p.turn();
                match p.client.conn.stream_send(8, &bulk, false) {
                    Ok(n) => accepted = n,
                    Err(quiche::Error::Done) => continue,
                    Err(e) => panic!("bulk stream: {e}"),
                }
                if accepted == bulk.len() {
                    break;
                }
            }
            assert_eq!(accepted, bulk.len(), "cwnd must exceed one quantum");
            p.client.pack_tx_batch_at(&mut p.batch, p.now, 64).unwrap();
            assert_eq!(p.batch.slab.len(), quantum / mtu * mtu);
        }
    }
}

#[tokio::test]
async fn gso_refusal_delivers_original_ciphertext_and_confirms_receipt() {
    bounded(async {
        for errno in [libc::EMSGSIZE, libc::EINVAL, libc::EIO, libc::EOPNOTSUPP] {
            let server = Server::new(echo()).await;
            let mut cfg = settings(
                "gso",
                TransportOptions {
                    congestion: QuicCongestion::Bbr,
                    max_udp_payload_size: 1400,
                    disable_pmtud: true,
                    ..Default::default()
                },
            );
            let c = Arc::get_mut(&mut cfg).unwrap();
            c.gso_enabled = true;
            c.wire.set_initial_rtt(Duration::from_millis(2));
            let io = direct(None);
            let inject = io.gso_error.clone();
            let conn = QuicConnection::connect_direct(io, server.addr, cfg, None, None)
                .await
                .unwrap();
            inject.store(errno, SeqCst);
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            let data = Bytes::from((0..32000).map(|n| (n % 251) as u8).collect::<Vec<_>>());
            let mut chunks = [data.clone()];
            while !chunks[0].is_empty() {
                let w = poll_fn(|cx| send.poll_write_chunks(cx, &mut chunks, 0))
                    .await
                    .unwrap();
                assert_eq!(w.receipt.unwrap().await, Ok(true), "GSO errno {errno}");
            }
            drop(send);
            assert_eq!(recv.read_to_end(data.len()).await.unwrap(), data);
            assert_eq!(inject.load(SeqCst), 0, "test did not reach UDP_SEGMENT");
            assert!(!conn.shared().core.lock().gso_enabled);
            assert!(conn.shutdown(Duration::from_secs(1)).await);
        }
    })
    .await;
}

#[tokio::test]
async fn plain_udp_loss_preserves_submitted_prefix_and_retries_suffix() {
    bounded(async {
        let parts = [b"first".as_slice(), b"second", b"third"];
        for errno in [libc::EMSGSIZE, libc::ENOBUFS, libc::EACCES] {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let remote = receiver.local_addr().unwrap();
            let io = Arc::new(direct(None));
            let driver = Driver::new(
                DriverIo::Direct(io.clone()),
                remote,
                settings("plain-send", Default::default()),
                Admission::default(),
            )
            .unwrap();
            let shared = driver.shared();
            let [first, second, third] = {
                let mut core = shared.core.lock();
                [0, 1, 2].map(|i| core.receipts.register(0, i..i + 1))
            };
            let mut batch = TxBatch::default();
            let now = Instant::now();
            for (i, part) in parts.into_iter().enumerate() {
                let start = batch.slab.len();
                batch.slab.extend_from_slice(part);
                batch.ranges.push((0, i as u64..i as u64 + 1));
                batch.segs.push(FlatSegMeta {
                    bytes: start..batch.slab.len(),
                    info: quiche::SendInfo {
                        from: io.local,
                        to: remote,
                        at: now,
                    },
                    stream_ranges: i..i + 1,
                });
            }
            io.plain_send.lock().extend([Ok(1), Err(errno)]);
            let result = io
                .send(&shared, &mut batch, &mut TxState::new(true), 3, false)
                .await;
            assert_eq!(first.await, Ok(true));
            let mut wire = [0; 16];
            let (n, from) = receiver.recv_from(&mut wire).await.unwrap();
            assert_eq!(from, io.local);
            assert_eq!(&wire[..n], parts[0]);
            let tx = shared.core.lock().udp.tx;
            if errno == libc::EACCES {
                assert_eq!(result.unwrap_err().raw_os_error(), Some(errno));
                assert_eq!((tx.datagrams, tx.bytes, tx.ios), (1, 5, 2));
            } else {
                result.unwrap();
                assert_eq!(second.await, Ok(false));
                assert_eq!(third.await, Ok(true));
                let (n, from) = receiver.recv_from(&mut wire).await.unwrap();
                assert_eq!(from, io.local);
                assert_eq!(&wire[..n], parts[2]);
                assert_eq!((tx.datagrams, tx.bytes, tx.ios), (2, 10, 3));
            }
            assert_eq!(
                receiver.try_recv_from(&mut wire).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    })
    .await;
}

#[test]
fn closing_discards_retained_application_ciphertext_and_flushes_local_close() {
    for peer_closes in [false, true] {
        let cfg = settings(
            "retained-send",
            TransportOptions {
                disable_pmtud: true,
                ..Default::default()
            },
        );
        let mut p = Pipe::new(&cfg, &mut Peer::new());
        p.handshake().unwrap();
        p.turn();
        let mut receipt = write(
            &mut p.client,
            0,
            &mut [Bytes::from_static(b"pending")],
            0,
            true,
        )
        .receipt
        .unwrap();
        let mut batch = TxBatch::default();
        prepare_batch(&mut p.client, &mut batch, p.now, 1).unwrap();
        assert_eq!(batch.ranges, [(0, 0..7)]);

        if peer_closes {
            p.server.close(true, 0, b"finished").unwrap();
            p.deliver_to_client(1500);
            assert!(p.client.conn.is_draining());
        } else {
            p.client.close(0, b"finished").notify();
        }
        let (_, closing) = prepare_batch(&mut p.client, &mut batch, p.now, 1).unwrap();
        assert_eq!(receipt.try_recv(), Ok(false));
        if peer_closes {
            assert!(!closing);
            assert!(batch.segs.get(batch.next_seg_idx).is_none());
        } else {
            assert!(closing);
            p.batch = batch;
            p.deliver_to_server();
            let error = p.server.peer_error().unwrap();
            assert!(error.is_app);
            assert_eq!(error.error_code, 0);
            assert_eq!(error.reason, b"finished");
            assert!(!p.server.stream_readable(0));
        }
    }
}

#[tokio::test]
async fn brutal_full_duplex_drains_downstream_while_upload_is_saturated() {
    bounded(async {
        const UP: usize = 384 * 1024;
        const DOWN: usize = 96 * 1024;
        let seen = Arc::new(AtomicUsize::new(0));
        let received = seen.clone();
        let mut sent = 0;
        let server = Server::new(move |c| {
            let mut buf = [0; 8192];
            while let Ok((n, fin)) = c.stream_recv(0, &mut buf) {
                assert!(buf[..n].iter().all(|b| *b == 19));
                received.fetch_add(n, SeqCst);
                if fin {
                    break;
                }
            }
            if sent < DOWN && received.load(SeqCst) > 0 {
                while sent < DOWN {
                    let n = (DOWN - sent).min(8192);
                    match c.stream_send(3, &[27; 8192][..n], sent + n == DOWN) {
                        Ok(k) => sent += k,
                        Err(quiche::Error::Done) => break,
                        Err(e) => panic!("{e}"),
                    }
                }
            }
            if received.load(SeqCst) == UP && c.stream_capacity(0).is_ok() {
                let _ = c.stream_send(0, b"done", true);
            }
        })
        .await;
        let conn = connect(
            server.addr,
            settings(
                "brutal-driver",
                TransportOptions {
                    congestion: QuicCongestion::Brutal(5_000_000),
                    stream_window: 4096,
                    ..Default::default()
                },
            ),
        )
        .await;
        let (mut send, mut ack) = conn.open_bi().await.unwrap();
        tokio::join!(
            async {
                send.write_all(&vec![19; UP]).await.unwrap();
                send.finish().unwrap();
                assert_eq!(ack.read_to_end(4).await.unwrap(), b"done");
            },
            async {
                let down = conn
                    .accept_uni()
                    .await
                    .unwrap()
                    .read_to_end(DOWN)
                    .await
                    .unwrap();
                assert_eq!(down, vec![27; DOWN]);
                assert!(
                    (1..UP).contains(&seen.load(SeqCst)),
                    "downstream starved until all upstream bytes reached peer"
                );
            }
        );
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}

// Fixed-salt Salamander wire vector: BLAKE2b-256(b"loopback-psk12345678").
const MASK: [u8; 32] = [
    70, 225, 223, 111, 46, 118, 94, 139, 34, 219, 116, 204, 2, 198, 81, 13, 232, 71, 179, 152, 124,
    219, 69, 42, 148, 0, 247, 110, 24, 196, 110, 183,
];
struct Filter {
    hop: Option<(u16, u16)>,
    opened: Arc<AtomicUsize>,
}
impl UdpFilter for Filter {
    fn encode(
        &mut self,
        mut to: SocketAddr,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<SocketAddr> {
        if let Some((base, hop)) = self.hop {
            assert_eq!(to.port(), base);
            to.set_port(hop);
        }
        out.extend_from_slice(b"12345678");
        out.extend(data.iter().enumerate().map(|(i, b)| b ^ MASK[i % 32]));
        Ok(to)
    }
    fn decode(&mut self, mut from: SocketAddr, wire: &mut [u8]) -> Option<(SocketAddr, usize)> {
        if let Some((base, hop)) = self.hop {
            assert_eq!(from.port(), hop);
            from.set_port(base);
        }
        assert!(wire.starts_with(b"12345678"));
        let n = wire.len() - 8;
        for i in 0..n {
            wire[i] = wire[8 + i] ^ MASK[i % 32];
        }
        if self.opened.fetch_add(1, SeqCst) == 0 {
            assert_ne!(
                wire[0] & 0x80,
                0,
                "decoded first packet is not a QUIC long header"
            );
        }
        Some((from, n))
    }
}
#[tokio::test]
async fn salamander_wire_uses_hop_port_and_restores_base_peer() {
    bounded(async {
        let inbound = Arc::<AtomicUsize>::default();
        let outbound = Arc::<AtomicUsize>::default();
        let server = Server::with(
            Peer::new(),
            Some(Box::new(Filter {
                hop: None,
                opened: outbound.clone(),
            })),
            echo(),
        )
        .await;
        let unused = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let base = unused.local_addr().unwrap();
        let sock = direct(Some(Box::new(Filter {
            hop: Some((base.port(), server.addr.port())),
            opened: inbound.clone(),
        })));
        let mut cfg = settings("filter", Default::default());
        Arc::get_mut(&mut cfg).unwrap().gso_enabled = true;
        let conn = QuicConnection::connect_direct(sock, base, cfg, None, None)
            .await
            .unwrap();
        assert!(!conn.shared().core.lock().gso_enabled);
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"filtered echo").await.unwrap();
        drop(send);
        assert_eq!(recv.read_to_end(32).await.unwrap(), b"filtered echo");
        assert!(inbound.load(SeqCst) > 1 && outbound.load(SeqCst) > 1);
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}

#[tokio::test]
async fn socket_closed_before_admission_on_normal_exit_and_abort() {
    bounded(async {
        for abort in [false, true] {
            let server = Server::new(echo()).await;
            let (socket, token) = crate::util::marked_udp_socket_with_mark(
                "127.0.0.1:0".parse().unwrap(),
                Some(server.addr.ip()),
                0,
            )
            .await
            .unwrap();
            let addr = socket.local_addr().unwrap();
            assert_eq!(
                std::net::UdpSocket::bind(addr).unwrap_err().kind(),
                io::ErrorKind::AddrInUse
            );
            let (tx, rx) = tokio::sync::oneshot::channel();
            let lease = Admission {
                token: Some(token),
                on_release: Some(Box::new(move || {
                    let _ = tx.send(std::net::UdpSocket::bind(addr).map(drop));
                })),
            };
            let driver = Driver::new(
                DriverIo::Direct(Arc::new(DirectUdp::new(socket, None).unwrap())),
                server.addr,
                settings("drop-order", Default::default()),
                lease,
            )
            .unwrap();
            let shared = driver.shared();
            let task = driver.start(None).unwrap();
            shared.handshake().await.unwrap();
            if abort {
                task.abort();
            } else {
                shared.close(0, b"finished");
            }
            assert!(task.join().await);
            rx.await
                .unwrap()
                .expect("socket still bound at admission release");
        }
    })
    .await;
}

#[tokio::test]
async fn cancelling_an_unpublished_handshake_releases_the_socket() {
    bounded(async {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = direct(None);
        let local = socket.local;
        let (released, done) = tokio::sync::oneshot::channel();
        let driver = Driver::new(
            DriverIo::Direct(Arc::new(socket)),
            silent.local_addr().unwrap(),
            settings("cancel-handshake", Default::default()),
            Admission {
                token: None,
                on_release: Some(Box::new(move || {
                    let _ = released.send(std::net::UdpSocket::bind(local).map(drop));
                })),
            },
        )
        .unwrap();
        {
            let mut wire = [0; 1500];
            let connect = QuicConnection::connect(driver, None);
            tokio::select! {
                _ = connect => panic!("silent peer completed handshake"),
                r = silent.recv_from(&mut wire) => assert!(r.unwrap().0 >= 1200),
            }
        }
        done.await.unwrap().unwrap();
    })
    .await;
}

#[tokio::test]
async fn dropping_unfinished_reader_stops_only_its_peer_stream() {
    bounded(async {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut started = false;
        let server = Server::new(move |c| {
            if !started {
                c.stream_send(3, b"partial", false).unwrap();
                started = true;
            }
            if let Err(quiche::Error::StreamStopped(code)) = c.stream_capacity(3) {
                let _ = tx.send(code);
            }
        })
        .await;
        let conn = connect(server.addr, settings("reader-drop", Default::default())).await;
        drop(conn.accept_uni().await.unwrap());
        assert_eq!(rx.recv().await, Some(0));
        assert!(conn.close_reason().is_none());
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}
