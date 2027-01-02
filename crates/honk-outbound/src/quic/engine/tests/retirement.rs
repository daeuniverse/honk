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
        // This current-thread runtime cannot run the driver between these ready operations.
        assert_eq!(
            std::future::poll_fn(|cx| send.poll_chunks(cx, &mut body))
                .await
                .unwrap(),
            b"not yet submitted".len()
        );
        send.finish().unwrap();
        send.reset(27).unwrap();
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
    assert!(
        weak.upgrade().is_none(),
        "cancelled future retained its task waker"
    );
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
    while !conn.shared().core.lock().conn.is_dgram_send_queue_full() {
        conn.send_datagram(Bytes::from_static(b"q")).await.unwrap();
    }
    cancel_wait(conn.send_datagram(Bytes::from_static(b"pending")));
    assert!(conn.shutdown(Duration::from_secs(1)).await);
}

#[tokio::test]
async fn writable_stop_edges_continue_after_a_full_scan_without_writers() {
    let mut p = Pipe::ready("writable-scan");
    let mut ids = Vec::new();
    for _ in 0..25 {
        let id = p.client.open_stream(true).unwrap().unwrap();
        p.client.waiters.send_errors.insert(id, None);
        write(&mut p.client, id, &mut [Bytes::from_static(b"pending")]);
        ids.push(id);
    }
    p.deliver_to_server();
    for &id in &ids {
        p.server
            .stream_shutdown(id, quiche::Shutdown::Read, 19)
            .unwrap();
    }
    p.deliver_to_client(1500);
    assert!(p.client.waiters.write.is_empty());
    assert!(
        ids.iter()
            .filter(|&&id| p.client.waiters.writer_error(id).is_none())
            .count()
            > 8
    );
    let io = Arc::new(peer::direct());
    let driver = Driver::from_core(
        DriverIo::direct(io.clone()),
        io.local,
        SERVER,
        p.client,
        Admission::default(),
    )
    .unwrap();
    let shared = driver.shared();
    let tx = DriverIo::direct(io);
    let state = super::super::io::TxState::new(false);
    let parked = peer::bounded(tx.transmit(&shared, (state, Default::default())))
        .await
        .unwrap();
    assert!(parked.is_some());
    for id in ids {
        assert!(
            matches!(
                shared.core.lock().waiters.writer_error(id),
                Some(StreamError::Stopped(19))
            ),
            "missed STOP for {id}"
        );
    }
}
