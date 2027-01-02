use super::{
    super::{
        driver::{Admission, Driver},
        error::StreamError,
        io::DriverIo,
    },
    peer, *,
};

#[test]
fn empty_udp_before_valid_sibling_preserves_the_datagram() {
    let mut p = Pipe::ready("empty-sibling");
    p.server.dgram_send(b"sibling").unwrap();
    let mut wire = [0; 1500];
    let (n, info) = p.server.send(&mut wire).unwrap();
    let path = quiche::RecvInfo {
        from: info.from,
        to: info.to,
    };
    p.client
        .on_recv_batch(p.now, [(&mut [][..], path), (&mut wire[..n], path)])
        .unwrap();
    assert!(matches!(p.client.recv_datagram(),Poll::Ready(Ok(b)) if b.as_ref()==b"sibling"));
}

#[test]
fn peer_stop_rejects_only_the_stopped_stream() {
    let mut p = Pipe::ready("stop-sibling");
    let id = p.client.open_stream(true).unwrap().unwrap();
    let other = p.client.open_stream(true).unwrap().unwrap();
    write(&mut p.client, id, &mut [Bytes::from_static(b"open")]);
    p.deliver_to_server();
    write(&mut p.client, id, &mut [Bytes::from_static(b"pending")]);
    write(&mut p.client, other, &mut [Bytes::from_static(b"sibling")]);
    p.server
        .stream_shutdown(id, quiche::Shutdown::Read, 19)
        .unwrap();
    p.deliver_to_client(1500);
    let mut suffix = [Bytes::from_static(b"unsent")];
    assert!(matches!(
        p.client.accept_chunks(id, &mut suffix),
        Poll::Ready(Err(StreamError::Stopped(19)))
    ));
    assert_eq!(suffix[0], b"unsent"[..]);
    p.deliver_to_server();
    let mut buf = [0; 7];
    assert_eq!(p.server.stream_recv(other, &mut buf), Ok((7, false)));
    assert_eq!(&buf, b"sibling");
}

#[test]
fn stopped_finished_uni_is_collected_without_a_writer() {
    let mut p = Pipe::ready("stop-finished");
    let id = p.client.open_stream(false).unwrap().unwrap();
    write(&mut p.client, id, &mut [Bytes::from_static(b"uni")]);
    p.deliver_to_server();
    p.client.finish_stream(id).unwrap();
    p.server
        .stream_shutdown(id, quiche::Shutdown::Read, 19)
        .unwrap();
    for _ in 0..40 {
        p.deliver_to_client(1500);
        p.deliver_to_server();
        p.advance(Duration::from_millis(2));
    }
    assert_eq!(
        p.client.conn.stream_send_offset(id),
        Err(quiche::Error::InvalidStreamState(id))
    );
}

#[test]
fn buffered_stream_reset_precedes_later_carrier_loss() {
    let mut p = Pipe::ready("reset-then-close");
    let id = p.client.open_stream(true).unwrap().unwrap();
    write(&mut p.client, id, &mut [Bytes::from_static(b"open")]);
    p.deliver_to_server();
    p.server
        .stream_shutdown(id, quiche::Shutdown::Write, 23)
        .unwrap();
    p.deliver_to_client(1500);
    p.client
        .carrier_lost(std::io::ErrorKind::BrokenPipe.into())
        .notify();
    assert!(matches!(
        p.client.read_stream(id, &mut [0; 8]),
        Poll::Ready(Err(StreamError::Reset(23)))
    ));
}

#[tokio::test]
async fn exporter_auth_finishes_with_payload_and_survives_peer_stop_sending() {
    peer::bounded(async {
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel();
        let server = peer::Server::new(move |c| {
            for id in c.readable() {
                let mut buf = [0; 64];
                if let Ok((n, fin)) = c.stream_recv(id, &mut buf) {
                    let _ = c.stream_shutdown(id, quiche::Shutdown::Read, 0);
                    let _ = seen_tx.send((n, fin));
                }
            }
        })
        .await;
        let conn =
            peer::connect(server.addr, peer::settings("auth-stop", Default::default())).await;
        let uuid = [0x11u8; 16];
        let stream = crate::quic::exporter_auth(
            &conn,
            &uuid,
            "secret",
            0x05,
            true,
            Duration::from_millis(20),
        )
        .await
        .unwrap();
        assert_eq!(seen_rx.recv().await, Some((50, true)));
        drop(stream);
        assert!(conn.close_reason().is_none());

        // Multi-chunk write_all_fin sets FIN only on the final chunk.
        let mut small_peer = Peer::new();
        small_peer.config.set_initial_max_stream_data_uni(16);
        let (chunks_tx, mut chunks_rx) = tokio::sync::mpsc::unbounded_channel();
        let small_server = peer::Server::with(small_peer, None, move |c| {
            for id in c.readable() {
                let mut buf = [0; 128];
                while let Ok((n, fin)) = c.stream_recv(id, &mut buf) {
                    let _ = chunks_tx.send((n, fin));
                    if fin {
                        let _ = c.stream_shutdown(id, quiche::Shutdown::Read, 0);
                        break;
                    }
                }
            }
        })
        .await;
        let small_conn = peer::connect(
            small_server.addr,
            peer::settings("fin-chunks", Default::default()),
        )
        .await;
        let mut send = small_conn.open_uni().await.unwrap();
        send.write_all_fin(&[0xab; 128]).await.unwrap();
        let mut total = 0;
        let mut saw_fin = false;
        while !saw_fin {
            let (n, fin) = chunks_rx.recv().await.unwrap();
            total += n;
            assert!(!fin || total == 128, "FIN arrived before final byte");
            saw_fin = fin;
        }
        assert_eq!(total, 128);
        assert!(small_conn.close_reason().is_none());
    })
    .await;
}

#[tokio::test]
async fn exporter_auth_prefers_closed_connection_over_elapsed_grace() {
    peer::bounded(async {
        let server = peer::Server::new(|_| {}).await;
        let conn = peer::connect(
            server.addr,
            peer::settings("auth-close", Default::default()),
        )
        .await;
        let uuid = [0x22u8; 16];
        let mut pending = Vec::with_capacity(16);
        for _ in 0..16 {
            let mut auth = Box::pin(crate::quic::exporter_auth(
                &conn,
                &uuid,
                "secret",
                0x05,
                true,
                Duration::from_millis(1),
            ));
            assert!(futures_util::poll!(&mut auth).is_pending());
            pending.push(auth);
        }
        conn.close(0, b"rejected");
        conn.closed().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        for auth in pending {
            let Err(err) = auth.await else {
                panic!("expected auth to fail on closed connection");
            };
            assert!(
                err.to_string()
                    .contains("connection closed during authentication"),
                "unexpected error: {err:#}"
            );
        }
        // Closed connection under Duration::ZERO also fails immediately.
        assert!(
            crate::quic::exporter_auth(&conn, &uuid, "secret", 0x05, true, Duration::ZERO)
                .await
                .is_err()
        );
    })
    .await;
}

#[tokio::test]
async fn explicit_reset_after_finish_discards_only_unsubmitted_bytes() {
    peer::bounded(async {
        let (seen, mut reset) = tokio::sync::mpsc::unbounded_channel();
        let server = peer::Server::new(move |c| {
            for id in c.readable() {
                if let Err(quiche::Error::StreamReset(code)) = c.stream_recv(id, &mut [0; 32]) {
                    let _ = seen.send((id, code));
                }
            }
        })
        .await;
        let conn =
            peer::connect(server.addr, peer::settings("fin-reset", Default::default())).await;
        let mut send = conn.open_uni().await.unwrap();
        let mut body = [Bytes::from_static(b"not yet submitted")];
        conn.shared().core.lock().waiters.credit_held = true;
        assert_eq!(
            std::future::poll_fn(|cx| send.poll_chunks(cx, &mut body))
                .await
                .unwrap(),
            b"not yet submitted".len()
        );
        send.finish().unwrap();
        send.reset(27).unwrap();
        conn.shared().core.lock().waiters.credit_held = false;
        conn.shared().wake_tx();
        assert_eq!(reset.recv().await, Some((send.id(), 27)));
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}

fn cancel_wait(f: impl Future) {
    let witness = Arc::new(Count(0.into()));
    let weak = Arc::downgrade(&witness);
    let mut f = Box::pin(f);
    assert!(
        f.as_mut()
            .poll(&mut Context::from_waker(&Waker::from(witness)))
            .is_pending()
    );
    drop(f);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn cancelling_connection_waits_releases_their_wakers_while_live() {
    let mut server_cfg = Peer::new();
    server_cfg.config.set_initial_max_streams_bidi(0);
    server_cfg.config.set_initial_max_streams_uni(0);
    let server = peer::Server::with(server_cfg, None, peer::echo()).await;
    let cfg = peer::settings("cancel-waits", Default::default());
    let driver = Driver::new(
        DriverIo::direct(Arc::new(peer::direct())),
        server.addr,
        cfg.clone(),
        Admission::default(),
    )
    .unwrap();
    cancel_wait(driver.shared().handshake());
    let conn = peer::connect(server.addr, cfg).await;
    cancel_wait(conn.open_bi());
    cancel_wait(conn.open_uni());
    cancel_wait(conn.accept_bi());
    cancel_wait(conn.accept_uni());
    cancel_wait(conn.closed());
    cancel_wait(conn.read_datagram());
    conn.shared().core.lock().waiters.credit_held = true;
    while !conn.shared().core.lock().conn.is_dgram_send_queue_full() {
        conn.send_datagram(Bytes::from_static(b"q")).await.unwrap();
    }
    cancel_wait(conn.send_datagram(Bytes::from_static(b"pending")));
    assert_eq!(conn.shared().core.lock().waiters.active, [0; 8]);
    conn.shared().core.lock().waiters.credit_held = false;
    let mut open = Box::pin(conn.open_bi());
    assert!(futures_util::poll!(&mut open).is_pending());
    let waiting = || {
        conn.shared()
            .core
            .lock()
            .waiters
            .waiting(super::super::core::WaitSignal::OpenBidi)
    };
    assert!(waiting());
    conn.close(0, b"done");
    assert!(!waiting());
    assert!(conn.shutdown(Duration::from_secs(1)).await);
}
