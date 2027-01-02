#[cfg(any(target_os = "linux", target_os = "android"))]
use super::super::{io::TxState, tx::FlatSegMeta};
use super::{
    super::{
        config::{QuicCongestion, TransportOptions},
        driver::{Admission, Driver},
        handle::QuicConnection,
        io::{DirectUdp, DriverIo, UdpFilter, prepare_batch},
        testutil::{Peer, Pipe, client, shared_core, write},
        tx::TxBatch,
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

fn test_driver(io: Arc<DirectUdp>, remote: SocketAddr, name: &str) -> Driver {
    let cfg = settings(name, Default::default());
    Driver::new(DriverIo::direct(io), remote, cfg, Admission::default()).unwrap()
}

#[tokio::test]
async fn loopback_scatter_streams_datagrams_and_drop_fin() {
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
        assert_eq!(
            poll_fn(|cx| send.poll_chunks(cx, &mut chunks))
                .await
                .unwrap(),
            14
        );
        assert!(chunks.iter().all(Bytes::is_empty));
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

#[tokio::test]
async fn loopback_read_datagrams_returns_queued_prefix() {
    bounded(async {
        let server = Server::new(|conn| {
            if conn.dgram_recv_buf().is_ok() {
                for i in 0..5 {
                    conn.dgram_send(&[i]).unwrap();
                }
            }
        })
        .await;
        let conn = connect(server.addr, settings("batch", Default::default())).await;
        let mut out = Vec::new();
        assert_eq!(conn.read_datagrams(&mut out, 0).await.unwrap(), 0);
        conn.send_datagram(Bytes::from_static(b"start"))
            .await
            .unwrap();
        while conn.shared().core.lock().conn.dgram_recv_queue_len() < 5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(conn.read_datagrams(&mut out, 3).await.unwrap(), 3);
        assert_eq!(conn.read_datagrams(&mut out, 3).await.unwrap(), 2);
        for (id, frame) in (0..5).zip(out) {
            assert_eq!(frame.as_ref(), [id]);
        }
        assert!(conn.shutdown(Duration::from_secs(1)).await);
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
            assert!(batch.used <= p.client.conn.send_quantum());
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
            assert_eq!(p.batch.used, quantum / mtu * mtu);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn gso_refusal_delivers_original_ciphertext() {
    bounded(async {
        for errno in [libc::EMSGSIZE, libc::EINVAL, libc::EIO, libc::EOPNOTSUPP] {
            let server = Server::new(echo()).await;
            let mut cfg = settings(
                "gso",
                TransportOptions {
                    congestion: QuicCongestion::Bbr,
                    max_udp_payload_size: Some(1400),
                    disable_pmtud: true,
                    ..Default::default()
                },
            );
            let c = Arc::get_mut(&mut cfg).unwrap();
            c.gso_enabled = true;
            c.wire.get_mut().set_initial_rtt(Duration::from_millis(2));
            let io = direct();
            let inject = io.gso_error.clone();
            let conn = QuicConnection::connect_direct(
                std::future::ready(Ok((io, None))),
                server.addr,
                cfg,
                None,
            )
            .await
            .unwrap();
            inject.store(errno, SeqCst);
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            let data = Bytes::from((0..32000).map(|n| (n % 251) as u8).collect::<Vec<_>>());
            send.write_chunk(data.clone()).await.unwrap();
            drop(send);
            assert_eq!(recv.read_to_end(data.len()).await.unwrap(), data);
            assert_eq!(inject.load(SeqCst), 0, "test did not reach UDP_SEGMENT");
            assert!(!conn.shared().core.lock().gso_enabled);
            assert!(conn.shutdown(Duration::from_secs(1)).await);
        }
    })
    .await;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn plain_udp_loss_preserves_submitted_prefix_and_retries_suffix() {
    bounded(async {
        let parts = [b"first".as_slice(), b"second", b"third"];
        for errno in [libc::EMSGSIZE, libc::ENOBUFS, libc::EACCES] {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let remote = receiver.local_addr().unwrap();
            let io = Arc::new(direct());
            let driver = test_driver(io.clone(), remote, "plain-send");
            let shared = driver.shared();
            let mut batch = TxBatch::default();
            let now = Instant::now();
            for part in parts {
                let start = batch.slab.len();
                batch.slab.extend_from_slice(part);
                batch.used += part.len();
                batch.segs.push(FlatSegMeta {
                    bytes: start..batch.slab.len(),
                    info: quiche::SendInfo {
                        from: io.local,
                        to: remote,
                        at: now,
                    },
                });
            }
            io.plain_send.lock().extend([Ok(1), Err(errno)]);
            let result = io.send(&shared, &mut batch, &mut TxState::new(true), 3, false);
            let mut wire = [0; 16];
            let (n, from) = receiver.recv_from(&mut wire).await.unwrap();
            assert_eq!(from, io.local);
            assert_eq!(&wire[..n], parts[0]);
            let tx = shared.core.lock().udp.tx;
            if errno == libc::EACCES {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                assert_eq!((tx.datagrams, tx.bytes, tx.ios), (1, 5, 2));
            } else {
                result.unwrap();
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
        assert_eq!(
            write(&mut p.client, 0, &mut [Bytes::from_static(b"pending")]),
            7
        );
        let mut batch = TxBatch::default();
        prepare_batch(&mut p.client, &mut batch, p.now, 1).unwrap();
        assert_eq!(batch.ready_prefix(p.now).len(), 1);

        if peer_closes {
            p.server.close(true, 0, b"finished").unwrap();
            p.deliver_to_client(1500);
            assert!(p.client.conn.is_draining());
        } else {
            p.client.close(0, b"finished").notify();
        }
        let (_, closing) = prepare_batch(&mut p.client, &mut batch, p.now, 1).unwrap();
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

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn direct_submission_releases_core_but_precedes_close_and_reset() {
    use std::sync::mpsc;
    if crate::bootstrap::run_global_test_in_child(
        "quic::engine::tests::direct::direct_submission_releases_core_but_precedes_close_and_reset",
    ) {
        return;
    }

    bounded(async {
        for reset in [false, true] {
            let (seen, delivered) = tokio::sync::oneshot::channel();
            let mut seen = Some(seen);
            let server = Server::new(move |c| {
                let mut buf = [0; 16];
                while let Ok((n, _)) = c.stream_recv(0, &mut buf) {
                    match &buf[..n] {
                        b"ready" => assert_eq!(c.stream_send(0, b"ready", false), Ok(5)),
                        b"x" => seen.take().unwrap().send(()).unwrap(),
                        b"" => break,
                        other => panic!("unexpected bytes: {other:?}"),
                    }
                }
            })
            .await;
            let io = Arc::new(direct());
            let driver = test_driver(io.clone(), server.addr, "submit-order");
            let shared = driver.shared();
            let conn = QuicConnection::connect(driver, None).await.unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(b"ready").await.unwrap();
            let mut echo = [0; 5];
            recv.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"ready");

            let (entered, inside) = mpsc::channel();
            let (attempt, attempting) = mpsc::sync_channel(0);
            let (done, returned) = mpsc::channel();
            *io.before_plain.lock() = Some(Box::new(move || {
                entered.send(()).unwrap();
                attempting.recv_timeout(Duration::from_secs(3)).unwrap();
                assert_eq!(
                    returned.recv_timeout(Duration::from_millis(100)),
                    Err(mpsc::RecvTimeoutError::Timeout),
                    "termination returned before the admitted UDP write"
                );
            }));
            send.write_all(b"x").await.unwrap();
            let terminator = tokio::task::spawn_blocking(move || {
                inside.recv_timeout(Duration::from_secs(3)).unwrap();
                let progress = shared.core.try_lock_for(Duration::from_secs(1)).is_some();
                attempt.send(()).unwrap();
                if reset {
                    send.reset(17).unwrap();
                } else {
                    shared.close(17, b"race");
                }
                let _ = done.send(());
                progress
            });
            assert!(
                terminator.await.unwrap(),
                "core blocked inside UDP submission"
            );
            delivered.await.unwrap();
            assert!(conn.shutdown(Duration::from_secs(1)).await);
            if !reset {
                server.expect_close(17, b"race").await;
            }
        }
    })
    .await;
}

fn direct_pipe(local: SocketAddr, remote: SocketAddr) -> Pipe {
    let cfg = settings(
        "direct-submit",
        TransportOptions {
            disable_pmtud: true,
            ..Default::default()
        },
    );
    let client = cfg
        .connect(
            &quiche::ConnectionId::from_ref(b"client01"),
            local,
            remote,
            None,
            &Default::default(),
        )
        .unwrap();
    let server = quiche::accept(
        &quiche::ConnectionId::from_ref(b"server01"),
        None,
        remote,
        local,
        &mut Peer::new().config,
    )
    .unwrap();
    let mut p = Pipe {
        client,
        server,
        now: Instant::now(),
        batch: TxBatch::default(),
    };
    p.handshake().unwrap();
    p.turn();
    p
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn gso_enobufs_retires_only_the_attempted_ciphertext() {
    bounded(async {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_nonblocking(true).unwrap();
        let remote = receiver.local_addr().unwrap();
        let io = Arc::new(direct());
        let mut p = direct_pipe(io.local, remote);
        p.client.gso_enabled = true;
        let mtu = p.client.conn.max_send_udp_payload_size();
        assert_eq!(
            write(&mut p.client, 0, &mut [Bytes::from(vec![7; 4 * mtu])]),
            4 * mtu
        );
        p.client.conn.stream_priority(0, 255, false).unwrap();
        prepare_batch(&mut p.client, &mut p.batch, p.now, 3).unwrap();
        assert_eq!(p.batch.gso_stride, Some(mtu as u16));
        assert_eq!(p.batch.segs.len(), 3);
        assert!(p.batch.segs.iter().all(|seg| seg.bytes.len() == mtu));
        let shared = shared_core(p.client);
        let mut state = TxState::new(true);
        io.gso_error.store(libc::ENOBUFS, SeqCst);
        io.send(&shared, &mut p.batch, &mut state, 2, false)
            .expect("GSO ENOBUFS must not terminate the carrier");
        assert_eq!(p.batch.next_seg_idx, 2);
        {
            let core = shared.core.lock();
            assert!(core.close_reason().is_none() && core.gso_enabled);
            let tx = core.udp.tx;
            assert_eq!((tx.datagrams, tx.bytes, tx.ios), (0, 0, 1));
        }
        let mut wire = [0; 1500];
        assert_eq!(
            receiver.recv_from(&mut wire).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        io.send(&shared, &mut p.batch, &mut state, 1, false)
            .unwrap();
        let (n, from) = receiver.recv_from(&mut wire).unwrap();
        assert_eq!(&wire[..n], &p.batch.slab[p.batch.segs[2].bytes.clone()]);
        let info = quiche::RecvInfo { from, to: remote };
        p.server.recv_at(&mut wire[..n], info, p.now).unwrap();
        assert!(!p.server.stream_readable(0));
        {
            let mut core = shared.core.lock();
            assert_eq!(write(&mut core, 4, &mut [Bytes::from_static(b"next")]), 4);
            core.conn.stream_priority(4, 0, false).unwrap();
            prepare_batch(&mut core, &mut p.batch, p.now, 1).unwrap();
        }
        io.send(&shared, &mut p.batch, &mut state, 1, false)
            .unwrap();
        let n = receiver.recv(&mut wire).unwrap();
        p.server.recv_at(&mut wire[..n], info, p.now).unwrap();
        let (n, _) = p.server.stream_recv(4, &mut wire).unwrap();
        assert_eq!(&wire[..n], b"next");
        assert!(!p.server.stream_readable(0));
    })
    .await;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn direct_gso_uses_the_wire_family_payload_limit() {
    for (ip, mapped, bytes, tries_gso) in [
        ("127.0.0.1:0", true, 65_508usize, false),
        ("127.0.0.1:0", true, 65_507, true),
        ("127.0.0.1:0", false, 65_507, true),
        ("[::1]:0", false, 65_527, true),
    ] {
        let receiver = std::net::UdpSocket::bind(ip).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let mut peer = receiver.local_addr().unwrap();
        let domain = if mapped || peer.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, None).unwrap();
        if mapped {
            socket.set_only_v6(false).unwrap();
            peer.set_ip(std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().into());
        }
        let bind: SocketAddr = if mapped { "[::]:0" } else { ip }.parse().unwrap();
        socket.bind(&bind.into()).unwrap();
        let io = Arc::new(DirectUdp::new(socket.into()).unwrap());
        let driver = test_driver(io.clone(), peer, "wire-limit");
        let shared = driver.shared();
        let stride = bytes.div_ceil(2);
        let mut batch = TxBatch {
            slab: vec![0; bytes],
            used: bytes,
            gso_stride: Some(stride as u16),
            ..Default::default()
        };
        batch.slab[stride..].fill(1);
        for span in [0..stride, stride..bytes] {
            batch.segs.push(FlatSegMeta {
                bytes: span,
                info: quiche::SendInfo {
                    from: io.local,
                    to: peer,
                    at: Instant::now(),
                },
            });
        }
        // Refusal witnesses the GSO branch without depending on the NIC's offload support.
        io.gso_error.store(libc::EOPNOTSUPP, SeqCst);
        io.send(&shared, &mut batch, &mut TxState::new(true), 2, false)
            .expect("wire-family cap must choose plain before InvalidInput");
        assert_eq!(
            io.gso_error.load(SeqCst),
            if tries_gso { 0 } else { libc::EOPNOTSUPP }
        );
        let mut wire = vec![0; stride];
        for seg in &batch.segs {
            let n = receiver.recv(&mut wire).unwrap();
            assert_eq!(&wire[..n], &batch.slab[seg.bytes.clone()]);
        }
        let tx = shared.core.lock().udp.tx;
        assert_eq!(
            (tx.datagrams, tx.bytes, tx.ios),
            (2, bytes as u64, 1 + u64::from(tries_gso))
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn closed_direct_send_rejects_retained_bytes_on_initial_and_retried_readiness() {
    bounded(async {
        for retry in [false, true] {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let remote = receiver.local_addr().unwrap();
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.connect(remote).unwrap();
            let io = Arc::new(DirectUdp::new(socket).unwrap());
            let mut p = direct_pipe(io.local, remote);
            assert_eq!(
                write(&mut p.client, 0, &mut [Bytes::from_static(b"old")]),
                3
            );
            prepare_batch(&mut p.client, &mut p.batch, p.now, 1).unwrap();
            assert_eq!(p.batch.ready_prefix(p.now).len(), 1);
            let shared = shared_core(p.client);
            let mut state = TxState::new(false);
            if retry {
                io.plain_send.lock().push_back(Err(libc::EAGAIN));
                let err = io
                    .send(&shared, &mut p.batch, &mut state, 1, false)
                    .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            }
            shared.close(17, b"closed");
            io.send(&shared, &mut p.batch, &mut state, 1, false)
                .unwrap();
            assert_eq!(p.batch.next_seg_idx, 0);
            let tx = shared.core.lock().udp.tx;
            assert_eq!((tx.ios, tx.datagrams, tx.bytes), (u64::from(retry), 0, 0));
            let mut wire = [0; 1500];
            assert_eq!(
                receiver.try_recv(&mut wire).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            if !retry {
                let (_, closing) =
                    prepare_batch(&mut shared.core.lock(), &mut p.batch, p.now, 1).unwrap();
                assert!(closing);
                io.send(&shared, &mut p.batch, &mut state, 1, closing)
                    .unwrap();
                let (n, from) = receiver.recv_from(&mut wire).await.unwrap();
                p.server
                    .recv_at(&mut wire[..n], quiche::RecvInfo { from, to: remote }, p.now)
                    .unwrap();
                assert_eq!(p.server.peer_error().unwrap().reason, b"closed");
                assert!(!p.server.stream_readable(0));
            }
        }
    })
    .await;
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
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn direct_send_failure_identifies_the_filtered_wire_peer() {
    struct Redirect(SocketAddr);
    impl UdpFilter for Redirect {
        fn encode(
            &mut self,
            _: SocketAddr,
            bytes: &[u8],
            wire: &mut Vec<u8>,
        ) -> io::Result<SocketAddr> {
            wire.extend_from_slice(bytes);
            Ok(self.0)
        }
        fn decode(&mut self, _: SocketAddr, _: &mut [u8]) -> Option<(SocketAddr, usize)> {
            None
        }
    }
    let wire = SocketAddr::from(([127, 0, 0, 2], 443));
    let remote = SocketAddr::from(([127, 0, 0, 3], 8443));
    let socket = direct();
    socket.plain_send.lock().push_back(Err(libc::ENETUNREACH));
    let io = DriverIo::direct(Arc::new(socket)).with_filter(Some(Box::new(Redirect(wire))));
    let result = bounded(QuicConnection::connect(
        Driver::new(
            io,
            remote,
            settings("filtered-refusal", Default::default()),
            Default::default(),
        )
        .unwrap(),
        None,
    ))
    .await;
    let error = result.expect_err("driver reports its failed physical send");
    let fact = crate::socket_error::PhysicalSocketError::extract(error.as_ref()).unwrap();
    assert_eq!(fact.dialed_ip, wire.ip());
    assert_eq!(
        fact.os_error,
        crate::socket_error::SocketOsError::NetworkUnreachable
    );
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
        let io = DriverIo::direct(Arc::new(direct())).with_filter(Some(Box::new(Filter {
            hop: Some((base.port(), server.addr.port())),
            opened: inbound.clone(),
        })));
        let mut cfg = settings("filter", Default::default());
        Arc::get_mut(&mut cfg).unwrap().gso_enabled = true;
        let conn = QuicConnection::connect(
            Driver::new(io, base, cfg, Default::default()).unwrap(),
            None,
        )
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
async fn direct_receive_checks_hopping_port_before_restoring_the_nominal_peer() {
    struct Recorded(
        Box<dyn UdpFilter>,
        tokio::sync::mpsc::UnboundedSender<Option<SocketAddr>>,
    );
    impl UdpFilter for Recorded {
        fn encode(
            &mut self,
            peer: SocketAddr,
            packet: &[u8],
            wire: &mut Vec<u8>,
        ) -> io::Result<SocketAddr> {
            self.0.encode(peer, packet, wire)
        }
        fn decode(&mut self, peer: SocketAddr, wire: &mut [u8]) -> Option<(SocketAddr, usize)> {
            let marker = wire == b"port-check";
            let decoded = self.0.decode(peer, wire);
            if marker {
                self.1.send(decoded.map(|(from, _)| from)).unwrap();
            }
            decoded
        }
    }
    bounded(async {
        for hopping in [true, false] {
            let server = Server::new(echo()).await;
            let nominal = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let base = if hopping {
                nominal.local_addr().unwrap()
            } else {
                server.addr
            };
            let socket = Arc::new(direct());
            let local = socket.local;
            let (send, mut recv) = tokio::sync::mpsc::unbounded_channel();
            let ports = if hopping {
                vec![server.addr.port()]
            } else {
                Vec::new()
            };
            let filter = Recorded(crate::proxy::hysteria2::test_hop_filter(ports), send);
            let io = DriverIo::direct(socket).with_filter(Some(Box::new(filter)));
            let conn = QuicConnection::connect(
                Driver::new(
                    io,
                    base,
                    settings("port-check", Default::default()),
                    Admission::default(),
                )
                .unwrap(),
                None,
            )
            .await
            .unwrap();
            let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            other.send_to(b"port-check", local).await.unwrap();
            assert_eq!(
                recv.recv().await.unwrap(),
                (!hopping).then(|| other.local_addr().unwrap())
            );
            let (mut tx, mut rx) = conn.open_bi().await.unwrap();
            tx.write_all(b"allowed").await.unwrap();
            drop(tx);
            assert_eq!(rx.read_to_end(16).await.unwrap(), b"allowed");
            assert!(conn.shutdown(Duration::from_secs(1)).await);
        }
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
                DriverIo::direct(Arc::new(DirectUdp::new(socket).unwrap())),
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
        let socket = direct();
        let local = socket.local;
        let (released, done) = tokio::sync::oneshot::channel();
        let driver = Driver::new(
            DriverIo::direct(Arc::new(socket)),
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

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn direct_udp_transport_obeys_physical_socket_purpose() {
    use crate::proxy::SocketPurpose;
    use crate::util::{ProtectPolicy, SocketProtector, socket_protection_refused};
    if crate::bootstrap::run_global_test_in_child(
        "quic::engine::tests::direct::direct_udp_transport_obeys_physical_socket_purpose",
    ) {
        return;
    }
    struct Reject;
    impl SocketProtector for Reject {
        fn protect(&self, _: std::os::fd::RawFd) -> io::Result<()> {
            panic!("missing purpose")
        }
        fn protect_for(&self, _: std::os::fd::RawFd, purpose: SocketPurpose) -> io::Result<()> {
            Err(match purpose {
                SocketPurpose::ProxyOrControl => io::ErrorKind::PermissionDenied,
                SocketPurpose::AppDirect => io::ErrorKind::Unsupported,
                SocketPurpose::RuleDirect => {
                    panic!("QUIC DirectUdp is not a direct policy decision")
                }
            }
            .into())
        }
    }
    ProtectPolicy::Active(Arc::new(Reject)).install(None, true);
    let peer = "192.0.2.1:443".parse().unwrap();
    let ctrl = DirectUdp::bind(peer).await.err().unwrap();
    assert!(socket_protection_refused(&ctrl));
    assert_eq!(ctrl.kind(), io::ErrorKind::PermissionDenied);
    let dns = SocketPurpose::AppDirect
        .scope(DirectUdp::bind(peer))
        .await
        .err()
        .unwrap();
    assert_eq!(dns.kind(), io::ErrorKind::Unsupported);
    assert!(socket_protection_refused(&dns));
    let v6 = DirectUdp::bind("[::1]:443".parse().unwrap())
        .await
        .err()
        .unwrap();
    assert_eq!(v6.kind(), io::ErrorKind::AddrNotAvailable);
}

#[tokio::test]
async fn unpolled_driver_publishes_loss_before_admission() {
    let io = direct();
    let addr = io.local;
    let holder = Arc::new(std::sync::OnceLock::<Arc<super::super::driver::Shared>>::new());
    let inspect = holder.clone();
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let lease = Admission {
        token: None,
        on_release: Some(Box::new(move || {
            let rebound = std::net::UdpSocket::bind(addr).is_ok();
            let lost = matches!(
                inspect.get().unwrap().core.lock().close_reason(),
                Some(crate::quic::ConnectionError::CarrierLost(_))
            );
            tx.send((rebound, lost)).unwrap();
        })),
    };
    let driver = Driver::new(
        DriverIo::direct(Arc::new(io)),
        super::super::testutil::SERVER,
        settings("unpolled", Default::default()),
        lease,
    )
    .unwrap();
    assert!(holder.set(driver.shared()).is_ok());
    drop(driver.run());
    assert_eq!(rx.try_recv().unwrap(), (true, true));
}

#[tokio::test]
async fn earlier_deadline_after_quiet_external_wake() {
    bounded(async {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = receiver.local_addr().unwrap();
        let io = direct();
        let local = io.local;
        let mut p = direct_pipe(local, remote);
        for _ in 0..32 {
            p.turn();
        }
        let driver = Driver::from_core(
            DriverIo::direct(Arc::new(io)),
            local,
            remote,
            p.client,
            Admission::default(),
        )
        .unwrap();
        let shared = driver.shared();
        let task = tokio::spawn(driver.run());
        tokio::task::yield_now().await;
        let idle = shared.core.lock().timeout().unwrap();
        assert!(idle > Instant::now() + Duration::from_secs(4));
        shared.core.lock().send_ack_eliciting().unwrap();
        shared.wake_tx();
        let mut buf = [0; 1500];
        receiver.recv_from(&mut buf).await.unwrap();
        let earlier = shared.core.lock().timeout().unwrap();
        assert!(earlier < idle);
        // No ACK, RX, keepalive or further external permits: PTO alone must wake TX.
        let probe =
            tokio::time::timeout(Duration::from_secs(4), receiver.recv_from(&mut buf)).await;
        assert!(
            probe.is_ok(),
            "PTO not rearmed after quiet application send"
        );
        assert!(Instant::now() >= earlier);
        shared.close(0, b"done");
        task.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn receive_broadcasts_to_all_progress_waiters_without_self_notification() {
    use super::super::driver::TxWake;
    let shared = shared_core(client(&settings("broadcast", Default::default())));
    let a = shared.protocol_progress.notified();
    let b = shared.protocol_progress.notified();
    tokio::pin!(a, b);
    a.as_mut().enable();
    b.as_mut().enable();
    shared.receive(0, 0, 1, |_, _, _| Ok(())).unwrap();
    assert!(futures_util::poll!(a).is_ready());
    assert!(futures_util::poll!(b).is_ready());
    match &shared.tx_wake {
        TxWake::Async(n) => assert!(futures_util::poll!(std::pin::pin!(n.notified())).is_pending()),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        TxWake::Reactor(_) => unreachable!(),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn filtered_suffix_survives_pending_and_respects_pace_and_close() {
    struct Stamp(Arc<AtomicUsize>);
    impl UdpFilter for Stamp {
        fn encode(
            &mut self,
            peer: SocketAddr,
            packet: &[u8],
            wire: &mut Vec<u8>,
        ) -> io::Result<SocketAddr> {
            wire.push(self.0.fetch_add(1, SeqCst) as u8);
            wire.extend_from_slice(packet);
            Ok(peer)
        }
        fn decode(&mut self, _: SocketAddr, _: &mut [u8]) -> Option<(SocketAddr, usize)> {
            unreachable!()
        }
    }
    bounded(async {
        for close in [false, true] {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let remote = receiver.local_addr().unwrap();
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.connect(remote).unwrap();
            let io = Arc::new(DirectUdp::new(socket).unwrap());
            let p = direct_pipe(io.local, remote);
            let shared = shared_core(p.client);
            let calls = Arc::new(AtomicUsize::new(0));
            let tx = DriverIo::direct(io.clone()).with_filter(Some(Box::new(Stamp(calls.clone()))));
            let now = Instant::now();
            let later = now + Duration::from_secs(30);
            let mut batch = TxBatch {
                slab: b"_abc".to_vec(),
                used: 4,
                next_seg_idx: 1,
                segs: [now, now, now, later]
                    .into_iter()
                    .enumerate()
                    .map(|(i, at)| FlatSegMeta {
                        bytes: i..i + 1,
                        info: quiche::SendInfo {
                            from: io.local,
                            to: remote,
                            at,
                        },
                    })
                    .collect(),
                ..Default::default()
            };
            assert_eq!(batch.ready_prefix(later - Duration::from_nanos(1)).len(), 2);
            assert_eq!(batch.ready_prefix(later).len(), 3);
            io.plain_send.lock().extend([Ok(1), Err(libc::EAGAIN)]);
            let mut state = TxState::new(false);
            let mut turn = |writable| {
                tx.transmit_direct(&shared, &mut state, &mut batch, writable)
                    .unwrap()
            };
            assert!(turn(false).unwrap().writable);
            assert!(turn(false).unwrap().writable);
            assert_eq!(calls.load(SeqCst), 2);
            let mut wire = [0; 1500];
            if close {
                let n = receiver.recv(&mut wire).await.unwrap();
                assert_eq!(&wire[..n], b"\0a");
                shared.close(0, b"closed");
                assert!(turn(false).is_none());
                let n = receiver.recv(&mut wire).await.unwrap();
                assert_ne!(&wire[..n], b"\x01b");
                assert_eq!(shared.core.lock().udp.tx.datagrams, 2);
            } else {
                let next = turn(true).unwrap();
                assert!(!next.writable);
                assert_eq!(batch.next_seg_idx, 3);
                assert_eq!(next.deadline, Some(later));
                assert_eq!(batch.slab, b"_abc");
                assert_eq!(calls.load(SeqCst), 2);
                for expected in [b"\0a", b"\x01b"] {
                    let n = receiver.recv(&mut wire).await.unwrap();
                    assert_eq!(&wire[..n], expected);
                }
            }
            assert_eq!(
                receiver.try_recv(&mut wire).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    })
    .await;
}

#[tokio::test]
async fn quiet_established_connection_sends_only_configured_heartbeats() {
    bounded(async {
        for interval in [Duration::ZERO, Duration::from_millis(30)] {
            let server = Server::new(echo()).await;
            let cfg = settings(
                "quiet-heartbeat",
                TransportOptions {
                    keep_alive: Some(interval),
                    disable_pmtud: true,
                    ..Default::default()
                },
            );
            let conn = connect(server.addr, cfg).await;
            while !conn.stats().handshake_confirmed {
                tokio::task::yield_now().await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let before = conn.stats().sent_ack_eliciting;
            tokio::time::sleep(Duration::from_millis(180)).await;
            let sent = conn.stats().sent_ack_eliciting - before;
            if interval.is_zero() {
                assert_eq!(sent, 0);
            } else {
                assert!(sent >= 2);
            }
            assert!(conn.shutdown(Duration::from_secs(1)).await);
        }
    })
    .await;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn filtered_gro_tail_resumes_without_recharging_the_receive_call() {
    struct Sink(Arc<AtomicUsize>, Arc<super::super::driver::Shared>);
    impl UdpFilter for Sink {
        fn encode(&mut self, _: SocketAddr, _: &[u8], _: &mut Vec<u8>) -> io::Result<SocketAddr> {
            unreachable!()
        }
        fn decode(&mut self, _: SocketAddr, wire: &mut [u8]) -> Option<(SocketAddr, usize)> {
            let index = self.0.fetch_add(1, SeqCst);
            assert_eq!(wire, [index as u8]);
            if index == 1 {
                assert_eq!(
                    self.1.core.lock().udp.rx.ios,
                    0,
                    "early receive publication"
                );
            }
            if index == 64 {
                let stats = self.1.core.lock().udp.rx;
                assert_eq!((stats.datagrams, stats.bytes, stats.ios), (64, 64, 1));
            }
            None
        }
    }
    bounded(async {
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = sender.local_addr().unwrap();
        let io = Arc::new(direct());
        let driver = test_driver(io.clone(), remote, "gro-tail");
        let shared = driver.shared();
        let seen = Arc::new(AtomicUsize::new(0));
        let rx = DriverIo::direct(io.clone())
            .with_filter(Some(Box::new(Sink(seen.clone(), shared.clone()))));
        let mut scratch = honk_io::udp::ReceiveBatch::new(8, 65535);
        // A plain head and a full GRO record cross the logical turn boundary by one.
        sender.send_to(&[0], io.local).unwrap();
        let slab: Vec<u8> = (1..=64).collect();
        let mut gso = true;
        let sent = honk_io::udp::BackendKind::Epoll
            .send_segmented(&sender, &io.local.into(), &slab, 1, &mut gso)
            .unwrap();
        assert!(gso && sent == slab.len());
        rx.receive_direct(&shared, &mut scratch).unwrap();
        assert_eq!(seen.load(SeqCst), 65);
        let stats = shared.core.lock().udp.rx;
        assert_eq!((stats.datagrams, stats.bytes, stats.ios), (65, 65, 1));
    })
    .await;
}

#[tokio::test]
async fn abort_join_allows_immediate_direct_socket_reuse() {
    let socket = Arc::new(direct());
    // A second Initial from the old flight is not proof that the retry was registered.
    for _ in 0..2 {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let driver = test_driver(socket.clone(), peer.local_addr().unwrap(), "reuse");
        let shared = driver.shared();
        let task = driver.start(None).unwrap();
        let mut buf = [0; 1500];
        tokio::select! {
            biased;
            e = shared.handshake() => panic!("socket retry failed before Initial: {e:?}"),
            r = peer.recv(&mut buf) => assert!(r.unwrap() >= 1200),
            _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("missing Initial"),
        }
        task.abort();
        assert!(task.join().await);
        assert!(matches!(
            shared.core.lock().close_reason(),
            Some(super::ConnectionError::CarrierLost(_))
        ));
        assert_eq!(Arc::strong_count(&socket), 1);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn writable_retries_blocked_initial_without_external_wake() {
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = peer.local_addr().unwrap();
    for preloaded_hup in [false, true] {
        let socket = Arc::new(direct());
        socket.socket.connect(remote).unwrap();
        socket.plain_send.lock().push_back(Err(libc::EAGAIN));
        let driver = test_driver(socket.clone(), remote, "writable");
        let shared = driver.shared();
        let fd = socket2::SockRef::from(&socket.socket);
        if preloaded_hup {
            for _ in 0..9 {
                peer.send_to(&[0], socket.local).await.unwrap();
            }
            fd.shutdown(std::net::Shutdown::Both).unwrap();
            assert!(bounded(driver.start(None).unwrap().join()).await);
            let rx = shared.core.lock().udp.rx;
            assert_eq!((rx.datagrams, rx.ios), (9, 2));
            continue;
        }
        let task = driver.start(None).unwrap();
        let mut buf = [0; 1500];
        let received = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buf)).await;
        assert!(received.is_ok(), "EPOLLOUT did not retry blocked Initial");
        assert!(received.unwrap().unwrap() >= 1200);
        fd.shutdown(std::net::Shutdown::Both).unwrap();
        assert!(bounded(task.join()).await);
        assert!(shared.core.lock().udp.tx.ios >= 2);
    }
}
