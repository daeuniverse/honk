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
fn peer_stop_fails_only_its_unsubmitted_receipt_without_a_blocked_writer() {
    let mut p = Pipe::ready("stop-receipt");
    let id = p.client.open_stream(true).unwrap().unwrap();
    let other = p.client.open_stream(true).unwrap().unwrap();
    let mut prefix = write(
        &mut p.client,
        id,
        &mut [Bytes::from_static(b"open")],
        0,
        true,
    )
    .receipt
    .unwrap();
    p.deliver_to_server();
    assert_eq!(prefix.try_recv(), Ok(true));
    let mut pending = write(
        &mut p.client,
        id,
        &mut [Bytes::from_static(b"pending")],
        0,
        true,
    )
    .receipt
    .unwrap();
    let mut sibling = write(
        &mut p.client,
        other,
        &mut [Bytes::from_static(b"sibling")],
        0,
        true,
    )
    .receipt
    .unwrap();
    p.server
        .stream_shutdown(id, quiche::Shutdown::Read, 19)
        .unwrap();
    p.deliver_to_client(1500);
    assert_eq!(
        pending.try_recv(),
        Ok(false),
        "STOP must settle unsubmitted bytes without a writer poll"
    );
    assert_eq!(sibling.try_recv(), Err(TryRecvError::Empty));
    p.deliver_to_server();
    assert_eq!(sibling.try_recv(), Ok(true));
}

#[test]
fn stopped_finished_uni_is_collected_without_a_writer_or_a_receipt() {
    let mut p = Pipe::ready("stop-finished");
    let id = p.client.open_stream(false).unwrap().unwrap();
    write(
        &mut p.client,
        id,
        &mut [Bytes::from_static(b"uni")],
        0,
        false,
    );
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
    write(
        &mut p.client,
        id,
        &mut [Bytes::from_static(b"open")],
        0,
        false,
    );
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
        let mut receipt = std::future::poll_fn(|cx| send.poll_write_chunks(cx, &mut body, 0))
            .await
            .unwrap()
            .receipt
            .unwrap();
        send.finish().unwrap();
        assert_eq!(receipt.try_recv(), Err(TryRecvError::Empty));
        send.reset(27).unwrap();
        assert_eq!(receipt.try_recv(), Ok(false));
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
        DriverIo::Direct(Arc::new(peer::direct(None))),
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
