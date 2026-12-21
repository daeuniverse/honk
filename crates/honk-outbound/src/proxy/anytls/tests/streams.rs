use super::*;
#[tokio::test]
async fn settings_wait_for_the_first_stream_open() {
    let (client, mut server) = tokio::io::duplex(1 << 20);
    let (read, write) = tokio::io::split(client);
    let session = AnyTlsSession::establish(
        "deferred-settings",
        Box::new(read),
        Box::new(write),
        TEST_AUTH,
        bytes::Bytes::from_static(TEST_SETTINGS),
        test_padding(),
        test_inbound_payload_budget(),
    )
    .await
    .unwrap();

    let mut auth = vec![0; TEST_AUTH.len()];
    server.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, TEST_AUTH);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), read_frame(&mut server))
            .await
            .is_err()
    );

    let stream = session
        .open_stream_direct(b"target".to_vec(), session.try_reserve().unwrap())
        .await
        .unwrap();
    assert_eq!(
        read_frame(&mut server).await.unwrap(),
        (CMD_SETTINGS, 0, TEST_SETTINGS.to_vec())
    );
    assert_eq!(
        read_frame(&mut server).await.unwrap(),
        (CMD_SYN, stream.sid, Vec::new())
    );
    assert_eq!(
        read_frame(&mut server).await.unwrap(),
        (CMD_PSH, stream.sid, b"target".to_vec())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn concurrent_first_open_keeps_settings_ahead_of_syn() {
    let (client, mut server) = tokio::io::duplex(1 << 20);
    let (read, write) = tokio::io::split(client);
    let session = AnyTlsSession::establish(
        "concurrent-first-open",
        Box::new(read),
        Box::new(write),
        TEST_AUTH,
        bytes::Bytes::from_static(TEST_SETTINGS),
        test_padding(),
        test_inbound_payload_budget(),
    )
    .await
    .unwrap();

    let mut auth = vec![0; TEST_AUTH.len()];
    server.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, TEST_AUTH);

    let writer_guard = session.writer_q.queue.lock();
    let first = tokio::spawn({
        let session = Arc::clone(&session);
        let permit = session.try_reserve().unwrap();
        async move { session.open_stream_direct(b"first".to_vec(), permit).await }
    });

    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(settings) = session.initial_settings.try_lock() {
            assert!(
                settings.is_some(),
                "first opener released SETTINGS before committing its queue order"
            );
            drop(settings);
            assert!(Instant::now() < deadline, "first opener did not start");
            std::thread::yield_now();
            continue;
        }
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            session.initial_settings.try_lock().is_none(),
            "first opener released SETTINGS while waiting for the writer queue"
        );
        break;
    }

    let second = tokio::spawn({
        let session = Arc::clone(&session);
        let permit = session.try_reserve().unwrap();
        async move { session.open_stream_direct(b"second".to_vec(), permit).await }
    });
    drop(writer_guard);

    let first = first.await.unwrap().unwrap();
    let second = second.await.unwrap().unwrap();
    assert_eq!(
        read_frame(&mut server).await.unwrap(),
        (CMD_SETTINGS, 0, TEST_SETTINGS.to_vec())
    );
    assert_eq!(
        read_frame(&mut server).await.unwrap(),
        (CMD_SYN, first.sid, Vec::new())
    );
    assert_eq!(
        read_frame(&mut server).await.unwrap(),
        (CMD_PSH, first.sid, b"first".to_vec())
    );
    assert_eq!(
        read_frame(&mut server).await.unwrap(),
        (CMD_SYN, second.sid, Vec::new())
    );
    assert_eq!(
        read_frame(&mut server).await.unwrap(),
        (CMD_PSH, second.sid, b"second".to_vec())
    );
}

#[tokio::test]
async fn a_server_alert_does_not_become_clean_eof() {
    use tokio::io::AsyncReadExt;

    let (session, mut server) = establish_test_session("alert").await;
    expect_handshake(&mut server).await;
    let mut stream = session
        .open_stream_direct(b"target".to_vec(), session.try_reserve().unwrap())
        .await
        .unwrap();
    assert_eq!(read_frame(&mut server).await.unwrap().0, CMD_SYN);
    assert_eq!(read_frame(&mut server).await.unwrap().0, CMD_PSH);

    write_frame(&mut server, CMD_ALERT, 0, b"authentication failed")
        .await
        .unwrap();

    let mut buf = [0u8; 8];
    let error = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("read settles")
        .expect_err("an alerted session must not read as clean EOF");
    assert!(crate::group::ScoreOutcome::from_io_error(&error).is_node_failure());
    assert!(
        error.to_string().contains("authentication failed"),
        "error must carry the alert: {error}"
    );
}

#[tokio::test]
async fn failed_session_preserves_node_failure_after_stream_unregistration() {
    use crate::proxy::{MuxSession as _, PacketTransport as _};

    let (session, mut server) = establish_test_session("failed-send").await;
    expect_handshake(&mut server).await;
    let transport = Arc::clone(&session)
        .open_packet(
            session.try_reserve().unwrap(),
            "192.0.2.1:53".parse().unwrap(),
            None,
        )
        .await
        .unwrap_or_else(|_| panic!("UoT transport must open"));
    assert_eq!(read_frame(&mut server).await.unwrap().0, CMD_SYN);
    assert_eq!(read_frame(&mut server).await.unwrap().0, CMD_PSH);
    let queued_permit = session.acquire_data_permit(1).await.unwrap();
    let confirmed_permit = session.acquire_data_permit(1).await.unwrap();

    session.fail(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());

    for error in [
        transport.send_packet(b"late").await.unwrap_err(),
        transport.send_packet_confirmed(b"late").await.unwrap_err(),
        session
            .enqueue_data_with_permit(
                transport.sid,
                data_frame(transport.sid, b"x"),
                queued_permit,
            )
            .unwrap_err(),
        session
            .enqueue_confirmed_data_with_permit(
                transport.sid,
                data_frame(transport.sid, b"x"),
                confirmed_permit,
            )
            .unwrap_err(),
    ] {
        assert!(crate::group::ScoreOutcome::from_io_error(&error).is_node_failure());
        assert!(anyhow::Error::new(error).chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof)
        }));
    }
}

#[tokio::test]
async fn a_deferred_read_error_releases_the_stream_slot() {
    use crate::session::ManagedSession;
    use tokio::io::AsyncReadExt;

    let (session, mut server) = establish_test_session("deferred-error").await;
    expect_handshake(&mut server).await;
    let mut stream = session
        .open_stream_direct(b"target".to_vec(), session.try_reserve().unwrap())
        .await
        .unwrap();
    assert_eq!(read_frame(&mut server).await.unwrap().0, CMD_SYN);
    assert_eq!(read_frame(&mut server).await.unwrap().0, CMD_PSH);
    assert_eq!(session.active_streams(), 1);

    write_frame(&mut server, CMD_PSH, stream.sid, b"hello")
        .await
        .unwrap();
    write_frame(&mut server, CMD_ALERT, 0, &vec![0xff; u16::MAX as usize])
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        while !session.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("alert closes the session");

    let mut buf = [0u8; 32];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello");
    let error = stream.read(&mut buf).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
    assert!(
        error.to_string().len() <= 4096,
        "each stream must retain a bounded diagnostic, not the full server alert"
    );

    assert_eq!(
        session.active_streams(),
        0,
        "the slot must be released once the deferred error is delivered, \
         even while the caller still holds the stream"
    );
    drop(stream);
}

#[tokio::test]
async fn empty_control_frames_do_not_close_the_session() {
    let (session, mut server) = establish_test_session("empty-controls").await;
    expect_handshake(&mut server).await;
    let mut stream = session
        .open_stream_direct(b"target".to_vec(), session.try_reserve().unwrap())
        .await
        .unwrap();
    assert_eq!(read_frame(&mut server).await.unwrap().0, CMD_SYN);
    assert_eq!(read_frame(&mut server).await.unwrap().0, CMD_PSH);
    let padding_md5 = session.padding_state.snapshot().md5.clone();

    write_frame(&mut server, CMD_ALERT, 0, &[]).await.unwrap();
    write_frame(&mut server, CMD_UPDATE_PADDING_SCHEME, 0, &[])
        .await
        .unwrap();
    write_frame(&mut server, CMD_PSH, stream.sid, &[])
        .await
        .unwrap();
    write_frame(&mut server, CMD_PSH, stream.sid, b"alive")
        .await
        .unwrap();
    let mut response = [0; 5];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"alive");
    assert!(!session.is_closed());
    assert_eq!(session.padding_state.snapshot().md5, padding_md5);

    write_frame(&mut server, CMD_SERVER_SETTINGS, 0, b"v=2\n")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !session.peer_supports_synack.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    write_frame(&mut server, CMD_SERVER_SETTINGS, 0, b"v=1\n")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while session.peer_supports_synack.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn padding_update_applies_to_an_active_session_before_stop() {
    let padding_state = Arc::new(PaddingState {
        current: parking_lot::RwLock::new(Arc::new(PaddingScheme::parse(b"stop=8").unwrap())),
    });
    let (client, mut server) = tokio::io::duplex(1 << 20);
    let (read, write) = tokio::io::split(client);
    let session = AnyTlsSession::establish(
        "padding-update",
        Box::new(read),
        Box::new(write),
        TEST_AUTH,
        bytes::Bytes::from_static(TEST_SETTINGS),
        Arc::clone(&padding_state),
        test_inbound_payload_budget(),
    )
    .await
    .unwrap();
    session.flush_initial_settings_for_test().unwrap();
    expect_handshake(&mut server).await;

    let update = b"stop=4\n2=30-30";
    let updated_md5 = PaddingScheme::parse(update).unwrap().md5;
    write_frame(&mut server, CMD_UPDATE_PADDING_SCHEME, 0, update)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while padding_state.snapshot().md5 != updated_md5 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let stream = session
        .open_stream_direct(b"target".to_vec(), session.try_reserve().unwrap())
        .await
        .unwrap();
    assert_eq!(
        read_frame(&mut server).await.unwrap(),
        (CMD_SYN, stream.sid, Vec::new())
    );
    let (cmd, sid, padding) = read_frame(&mut server).await.unwrap();
    assert_eq!((cmd, sid, padding.len()), (CMD_WASTE, 0, 16));
    assert!(padding.iter().all(|byte| *byte == 0));
    assert_eq!(
        read_frame(&mut server).await.unwrap(),
        (CMD_PSH, stream.sid, b"target".to_vec())
    );
}

/// A fake AnyTLS server: consumes each SYN and its address PSH (the
/// address is forwarded to `addr_tx`), echoes payload PSHs back to the
/// same sid, and answers FIN with FIN.
pub(super) fn spawn_echo_server(
    mut server: tokio::io::DuplexStream,
) -> mpsc::UnboundedReceiver<(u32, Vec<u8>)> {
    let (addr_tx, addr_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut pending_addr: HashSet<u32> = HashSet::new();
        let mut known: HashSet<u32> = HashSet::new();
        loop {
            let Ok((cmd, sid, data)) = read_frame(&mut server).await else {
                break;
            };
            match cmd {
                CMD_SYN => {
                    known.insert(sid);
                    pending_addr.insert(sid);
                }
                CMD_PSH if pending_addr.remove(&sid) => {
                    addr_tx.send((sid, data)).unwrap();
                }
                CMD_PSH if known.contains(&sid) => {
                    write_frame(&mut server, CMD_PSH, sid, &data).await.unwrap();
                }
                CMD_FIN if known.contains(&sid) => {
                    known.remove(&sid);
                    write_frame(&mut server, CMD_FIN, sid, &[]).await.unwrap();
                }
                _ => {}
            }
        }
    });
    addr_rx
}

/// poll_write cancel safety: a cancelled write copies nothing, and the call
/// that resumes the permit copies its own buffer and enqueues it once.
#[tokio::test]
async fn test_poll_write_cancel_safety() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (session, mut server) = establish_test_session("127.0.0.1:443").await;
    expect_handshake(&mut server).await;
    let mut addr_rx = spawn_echo_server(server);
    let target = vec![0x01, 127, 0, 0, 1, 0x01, 0xbb];
    let permit = session.try_reserve().unwrap();
    let mut stream = session.open_stream_direct(target, permit).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), addr_rx.recv())
        .await
        .unwrap();

    let sem = Arc::clone(&session.writer_q.data_permits);
    let mut hog = Vec::new();
    while let Ok(p) = Arc::clone(&sem).try_acquire_owned() {
        hog.push(p);
    }
    assert!(!hog.is_empty());

    let one = b"payload-one".to_vec();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), stream.write(&one))
            .await
            .is_err()
    );

    drop(hog.pop());
    tokio::time::timeout(Duration::from_secs(2), stream.write(&one))
        .await
        .unwrap()
        .unwrap();

    let two = b"payload-two".to_vec();
    drop(hog);
    tokio::time::timeout(Duration::from_secs(2), stream.write(&two))
        .await
        .unwrap()
        .unwrap();

    let mut echoed = vec![0u8; one.len() + two.len()];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    let mut want = one.clone();
    want.extend_from_slice(&two);
    assert_eq!(echoed, want);
}

/// The writer queue is bounded in payload bytes as well as frames: with the
/// byte budget spent, a write waits even though frame slots are free, resumes
/// once enough bytes are released, and leaves the whole budget free once its
/// frame has been written.
#[tokio::test]
async fn test_writer_queue_byte_budget_backpressures_writes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (session, mut server) = establish_test_session("127.0.0.1:445").await;
    expect_handshake(&mut server).await;
    let mut addr_rx = spawn_echo_server(server);
    let target = vec![0x01, 127, 0, 0, 1, 0x01, 0xbb];
    let permit = session.try_reserve().unwrap();
    let mut stream = session.open_stream_direct(target, permit).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), addr_rx.recv())
        .await
        .unwrap();

    let payload = vec![0x5a; 4096];
    let bytes = Arc::clone(&session.writer_q.data_bytes);
    // Leave fewer bytes than one payload; frame slots stay untouched.
    let hog = Arc::clone(&bytes)
        .acquire_many_owned((WRITER_DATA_BYTES_CAP - payload.len() + 1) as u32)
        .await
        .unwrap();
    assert!(session.writer_q.data_permits.available_permits() > 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), stream.write(&payload))
            .await
            .is_err()
    );

    drop(hog);
    tokio::time::timeout(Duration::from_secs(2), stream.write_all(&payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while bytes.available_permits() != WRITER_DATA_BYTES_CAP {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{} of {} bytes still reserved after the frame was written",
            WRITER_DATA_BYTES_CAP - bytes.available_permits(),
            WRITER_DATA_BYTES_CAP
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_cancelled_write_does_not_send_or_count_its_bytes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (session, mut server) = establish_test_session("127.0.0.1:444").await;
    expect_handshake(&mut server).await;
    let mut addr_rx = spawn_echo_server(server);
    let target = vec![0x01, 127, 0, 0, 1, 0x01, 0xbb];
    let permit = session.try_reserve().unwrap();
    let mut stream = session.open_stream_direct(target, permit).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), addr_rx.recv())
        .await
        .unwrap();

    let sem = Arc::clone(&session.writer_q.data_permits);
    let mut hog = Vec::new();
    while let Ok(p) = Arc::clone(&sem).try_acquire_owned() {
        hog.push(p);
    }
    assert!(!hog.is_empty());

    let old = b"old-payload".to_vec();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), stream.write(&old))
            .await
            .is_err()
    );

    // The cancelled write queued nothing, so the next call must send its own
    // buffer and report its own length.
    drop(hog);
    let new = b"new".to_vec();
    let written = tokio::time::timeout(Duration::from_secs(2), stream.write(&new))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        written,
        new.len(),
        "count must describe the buffer passed in"
    );

    let mut echoed = vec![0u8; new.len()];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, new, "the cancelled payload must not reach the peer");
}

/// A Pending write accepted no bytes. Flushing or shutting down afterwards
/// must neither send the payload of the write the caller abandoned nor keep
/// the queue slot its wait was granted.
#[tokio::test]
async fn flush_after_a_cancelled_write_sends_nothing() {
    use tokio::io::AsyncWriteExt;

    for (shutdown, release_first) in [(false, true), (true, true), (false, false), (true, false)] {
        let (session, mut server) = establish_test_session("127.0.0.1:447").await;
        expect_handshake(&mut server).await;
        let mut stream = session
            .open_stream_direct(
                vec![0x01, 127, 0, 0, 1, 0x01, 0xbb],
                session.try_reserve().unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_frame(&mut server).await.unwrap().0, CMD_SYN);
        assert_eq!(read_frame(&mut server).await.unwrap().0, CMD_PSH);

        let held = Arc::clone(&session.writer_q.data_permits)
            .try_acquire_many_owned((WRITER_QUEUE_CAP - WRITER_CONTROL_RESERVED) as u32)
            .unwrap();
        {
            let write = stream.write(b"never-accepted");
            tokio::pin!(write);
            assert!(futures_util::poll!(&mut write).is_pending());
        }
        // Flushing must neither wait for the abandoned write's capacity nor
        // send it once that capacity frees up.
        let held = if release_first {
            drop(held);
            None
        } else {
            Some(held)
        };
        let close = async {
            if shutdown {
                stream.shutdown().await
            } else {
                stream.flush().await
            }
        };
        tokio::time::timeout(Duration::from_secs(1), close)
            .await
            .expect("flush must not wait on an abandoned write's capacity")
            .unwrap();
        drop(held);
        assert_eq!(
            session.writer_q.data_permits.available_permits(),
            WRITER_QUEUE_CAP - WRITER_CONTROL_RESERVED,
            "shutdown={shutdown} release_first={release_first}: the abandoned write kept its queue slot"
        );

        let emitted =
            tokio::time::timeout(Duration::from_millis(100), read_frame(&mut server)).await;
        assert!(
            emitted.is_err(),
            "shutdown={shutdown} release_first={release_first}: the abandoned write reached the wire: {emitted:?}"
        );
        session.close();
    }
}

#[tokio::test]
async fn test_pool_offer_reuses_and_invalidates() {
    let pool = crate::session::SessionPool::new(crate::session::SessionPoolConfig::default());
    let addr = "127.0.0.1:1234";
    let (session, mut server) = establish_test_session(addr).await;
    expect_handshake(&mut server).await;
    pool.insert(&session);

    let offered = pool
        .offer(|| async { anyhow::bail!("must not dial") })
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&session, &offered));

    pool.invalidate(&session);
    assert!(session.is_closed());
    assert!(
        pool.offer(|| async { anyhow::bail!("no server") })
            .await
            .is_err()
    );
}

/// Write `payload` on `stream` and assert it echoes back intact.
async fn echo<S>(stream: &mut S, payload: &[u8]) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(payload).await?;
    let mut buf = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut buf))
        .await
        .expect("echo timed out")?;
    assert_eq!(buf, payload);
    Ok(())
}

/// Regression (113666e): Data+Fin enqueued before the first poll must
/// deliver the data first and a zero-byte EOF next — the batched drain
/// must not eat the Fin and hang the relay.
#[tokio::test]
async fn test_data_fin_same_batch_delivers_data_then_eof() {
    let (session, _server) = establish_test_session("127.0.0.1:443").await;
    let sid = 7u32;
    let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAP);
    session
        .streams
        .lock()
        .unwrap()
        .insert(sid, StreamSink::Tcp(tx));
    let permit = session.try_reserve().unwrap();
    let mut stream = AnyTlsStream::new(Arc::clone(&session), sid, rx, permit);

    let sink = session.streams.lock().unwrap().get(&sid).cloned().unwrap();
    sink.send_data(b"hello".to_vec()).await;
    sink.send_fin().await;

    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello");

    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("EOF never delivered — Fin was eaten")
        .unwrap();
    assert_eq!(n, 0);

    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(n, 0);
}

/// Same-batch variant with multiple data frames before the Fin.
#[tokio::test]
async fn test_multi_data_fin_same_batch() {
    let (session, _server) = establish_test_session("127.0.0.1:443").await;
    let sid = 9u32;
    let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAP);
    session
        .streams
        .lock()
        .unwrap()
        .insert(sid, StreamSink::Tcp(tx));
    let permit = session.try_reserve().unwrap();
    let mut stream = AnyTlsStream::new(Arc::clone(&session), sid, rx, permit);

    let sink = session.streams.lock().unwrap().get(&sid).cloned().unwrap();
    sink.send_data(b"aa".to_vec()).await;
    sink.send_data(b"bbb".to_vec()).await;
    sink.send_fin().await;

    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"aabbb", "both frames batch into one read");
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(n, 0);
}

/// 0.5.2/v2: an uncommitted registration cleans the sid and releases
/// the capacity slot on drop.
#[tokio::test]
async fn test_registration_guard_drop_cleans_uncommitted() {
    let (session, _server) = establish_test_session("127.0.0.1:443").await;
    let sid = 11u32;
    let (tx, _rx) = mpsc::channel(STREAM_QUEUE_CAP);
    session
        .streams
        .lock()
        .unwrap()
        .insert(sid, StreamSink::Tcp(tx));
    let permit = session.try_reserve().unwrap();
    assert_eq!(session.active_streams(), 1);
    {
        let _guard = StreamRegistration {
            session: Arc::clone(&session),
            sid,
            frame_started: false,
            committed: false,
            permit: Some(permit),
        };
    }
    assert!(session.streams.lock().unwrap().get(&sid).is_none());
    assert_eq!(session.active_streams(), 0, "the slot is released");
    assert!(
        !session.is_closed(),
        "no frame was started: session must survive"
    );
}

/// v2 writer queue: an abandoned mid-open registration cleans up
/// with a FIN (the queue makes partial frames impossible) — the
/// session survives.
#[tokio::test]
async fn test_registration_guard_partial_frame_sends_fin() {
    let (session, mut server) = establish_test_session("127.0.0.1:443").await;
    let sid = 13u32;
    let (tx, _rx) = mpsc::channel(STREAM_QUEUE_CAP);
    session
        .streams
        .lock()
        .unwrap()
        .insert(sid, StreamSink::Tcp(tx));
    let permit = session.try_reserve().unwrap();
    {
        let _guard = StreamRegistration {
            session: Arc::clone(&session),
            sid,
            frame_started: true,
            committed: false,
            permit: Some(permit),
        };
    }
    assert!(
        !session.is_closed(),
        "no partial frames with the writer queue: session survives"
    );
    assert!(session.streams.lock().unwrap().get(&sid).is_none());

    expect_handshake(&mut server).await;
    let (cmd, got_sid, _) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut server))
        .await
        .expect("FIN frame")
        .unwrap();
    assert_eq!(cmd, CMD_FIN);
    assert_eq!(got_sid, sid);
}

/// v2: commit moves the capacity slot to the caller; end_stream only
/// unregisters — the semaphore is the count.
#[tokio::test]
async fn test_registration_commit_moves_permit() {
    let (session, _server) = establish_test_session("127.0.0.1:443").await;
    let sid = 17u32;
    let (tx, _rx) = mpsc::channel(STREAM_QUEUE_CAP);
    session
        .streams
        .lock()
        .unwrap()
        .insert(sid, StreamSink::Tcp(tx));
    let guard = StreamRegistration {
        session: Arc::clone(&session),
        sid,
        frame_started: false,
        committed: false,
        permit: Some(session.try_reserve().unwrap()),
    };
    let permit = guard.commit();
    assert_eq!(session.active_streams(), 1);
    session.end_stream(sid, false);
    assert_eq!(
        session.active_streams(),
        1,
        "end_stream only unregisters; the permit is the count"
    );
    drop(permit);
    assert_eq!(session.active_streams(), 0);
}

/// v2: a draining session takes no new permits, even after slots free.
#[tokio::test]
async fn test_try_reserve_rejects_draining() {
    use crate::session::{ManagedSession as _, SessionState};
    let (session, _server) = establish_test_session("127.0.0.1:443").await;
    let permit = session.try_reserve().unwrap();
    session.begin_drain();
    assert!(session.try_reserve().is_none(), "draining takes no permits");
    drop(permit);
    assert!(
        session.try_reserve().is_none(),
        "still draining after slots free"
    );
    session.close();
    assert_eq!(session.state(), SessionState::Closed);
}

#[tokio::test]
async fn test_bulk_50mb() {
    const SIZE: usize = 50_000_000;
    let (session, mut server) = establish_test_session("127.0.0.1:443").await;
    expect_handshake(&mut server).await;
    let mut addr_rx = spawn_echo_server(server);
    let stream = session
        .open_stream_direct(
            vec![0x01, 127, 0, 0, 1, 0x01, 0xbb],
            session.try_reserve().unwrap(),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), addr_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let send = async move {
        let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
        writer.write_all(&payload).await
    };
    let receive = async move {
        let mut received = vec![0; SIZE];
        reader.read_exact(&mut received).await?;
        assert!(
            received
                .iter()
                .enumerate()
                .all(|(index, &byte)| byte == (index % 251) as u8)
        );
        Ok::<_, std::io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(send, receive)
    })
    .await
    .unwrap()
    .unwrap();
}

/// Direct-path stream: multi-frame bulk write echoes back intact, and a
/// server FIN surfaces as read EOF.
#[tokio::test]
async fn test_direct_stream_roundtrip_and_fin() {
    let addr = "127.0.0.1:443";
    let (session, mut server) = establish_test_session(addr).await;
    expect_handshake(&mut server).await;
    let mut addr_rx = spawn_echo_server(server);

    let target = vec![0x01, 127, 0, 0, 1, 0x01, 0xbb];
    let permit = session.try_reserve().unwrap();
    let mut stream = session
        .open_stream_direct(target.clone(), permit)
        .await
        .unwrap();

    let (got_sid, got_addr) = tokio::time::timeout(Duration::from_secs(2), addr_rx.recv())
        .await
        .expect("address frame")
        .unwrap();
    assert_eq!(got_sid, stream.sid);
    assert_eq!(got_addr, target);

    let payload: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    stream.write_all(&payload[..70000]).await.unwrap();
    stream.write_all(&payload[70000..140000]).await.unwrap();
    stream.write_all(&payload[140000..]).await.unwrap();

    let mut received = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .expect("echo timed out")
        .unwrap();
    assert_eq!(received, payload);

    stream.shutdown().await.unwrap();
    let mut b = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut b)).await;
    assert!(early.is_err(), "shutdown must not FIN the stream");
    drop(stream);

    let permit = session.try_reserve().unwrap();
    let mut stream2 = session
        .open_stream_direct(target.clone(), permit)
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), addr_rx.recv())
        .await
        .expect("second stream address frame")
        .unwrap();
    stream2.write_all(b"ping").await.unwrap();
    let mut four = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), stream2.read_exact(&mut four))
        .await
        .expect("second stream echo")
        .unwrap();
    assert_eq!(&four, b"ping");
}

/// Three concurrent streams multiplexed on one session, echoing in
/// parallel (sing-anytls semantics).
#[tokio::test]
async fn test_concurrent_streams_on_one_session() {
    let addr = "127.0.0.1:443";
    let (session, mut server) = establish_test_session(addr).await;
    expect_handshake(&mut server).await;
    let mut addr_rx = spawn_echo_server(server);

    let target = |b: u8| vec![0x01, 127, 0, 0, b, 0x01, 0xbb];
    let (s1, s2, s3) = tokio::join!(
        session.open_stream_direct(target(1), session.try_reserve().unwrap()),
        session.open_stream_direct(target(2), session.try_reserve().unwrap()),
        session.open_stream_direct(target(3), session.try_reserve().unwrap()),
    );
    let (mut s1, mut s2, mut s3) = (s1.unwrap(), s2.unwrap(), s3.unwrap());
    assert_eq!(session.active_streams(), 3);

    let mut addrs = Vec::new();
    for _ in 0..3 {
        let (sid, a) = tokio::time::timeout(Duration::from_secs(2), addr_rx.recv())
            .await
            .expect("address frame")
            .unwrap();
        addrs.push((sid, a));
    }
    addrs.sort_by_key(|(sid, _)| *sid);
    assert_eq!(addrs[0].1, target(1));
    assert_eq!(addrs[1].1, target(2));
    assert_eq!(addrs[2].1, target(3));

    tokio::try_join!(
        echo(&mut s1, b"one"),
        echo(&mut s2, b"two"),
        echo(&mut s3, b"three")
    )
    .unwrap();
    drop(s1);
    drop(s2);
    drop(s3);
    tokio::time::timeout(Duration::from_secs(2), async {
        while session.active_streams() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("streams drain");
    assert!(!session.is_closed());

    let mut s4 = session
        .open_stream_direct(target(4), session.try_reserve().unwrap())
        .await
        .unwrap();
    let (sid, a) = tokio::time::timeout(Duration::from_secs(2), addr_rx.recv())
        .await
        .expect("address frame")
        .unwrap();
    assert_eq!(sid, 4);
    assert_eq!(a, target(4));
    echo(&mut s4, b"again").await.unwrap();
}

/// A server-side FIN closes only that stream; sibling streams and the
/// session itself are unaffected.
#[tokio::test]
async fn test_server_fin_closes_only_that_stream() {
    let addr = "127.0.0.1:1443";
    let (session, mut server) = establish_test_session(addr).await;
    expect_handshake(&mut server).await;

    let target = vec![0x01, 127, 0, 0, 1, 0x00, 0x50];
    let mut s1 = session
        .open_stream_direct(target.clone(), session.try_reserve().unwrap())
        .await
        .unwrap();
    let mut s2 = session
        .open_stream_direct(target, session.try_reserve().unwrap())
        .await
        .unwrap();

    for expected_sid in 1..=2u32 {
        let (cmd, sid, _) = read_frame(&mut server).await.unwrap();
        assert_eq!((cmd, sid), (CMD_SYN, expected_sid));
        let (cmd, psid, _) = read_frame(&mut server).await.unwrap();
        assert_eq!((cmd, psid), (CMD_PSH, expected_sid));
    }
    write_frame(&mut server, CMD_FIN, 1, &[]).await.unwrap();

    let mut b = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut b))
        .await
        .expect("s1 EOF")
        .unwrap();
    assert_eq!(n, 0);

    s2.write_all(b"still-here").await.unwrap();
    let (cmd, sid, data) = read_frame(&mut server).await.unwrap();
    assert_eq!((cmd, sid), (CMD_PSH, 2));
    assert_eq!(data, b"still-here");
    write_frame(&mut server, CMD_PSH, 2, &data).await.unwrap();
    let mut buf = vec![0u8; 10];
    tokio::time::timeout(Duration::from_secs(2), s2.read_exact(&mut buf))
        .await
        .expect("s2 echo")
        .unwrap();
    assert_eq!(buf, b"still-here");

    assert!(!session.is_closed());
    assert_eq!(session.active_streams(), 1);
}

#[tokio::test]
async fn stream_drop_unregisters_before_returning() {
    let (session, mut server) = establish_test_session("127.0.0.1:1443").await;
    expect_handshake(&mut server).await;
    let sid = 44;
    let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAP);
    session
        .streams
        .lock()
        .unwrap()
        .insert(sid, StreamSink::Tcp(tx));
    let stream = AnyTlsStream::new(
        Arc::clone(&session),
        sid,
        rx,
        session.try_reserve().unwrap(),
    );

    drop(stream);
    assert!(!session.streams.lock().unwrap().contains_key(&sid));
    let (cmd, got_sid, _) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut server))
        .await
        .expect("drop FIN")
        .unwrap();
    assert_eq!((cmd, got_sid), (CMD_FIN, sid));
    session.close();
}

#[tokio::test]
async fn remote_fin_drop_does_not_enqueue_a_second_fin() {
    let (session, mut server) = establish_test_session("127.0.0.1:1443").await;
    expect_handshake(&mut server).await;

    let target = vec![0x01, 127, 0, 0, 1, 0x00, 0x50];
    let stream = session
        .open_stream_direct(target, session.try_reserve().unwrap())
        .await
        .unwrap();
    let sid = stream.sid;
    let (cmd, got_sid, _) = read_frame(&mut server).await.unwrap();
    assert_eq!((cmd, got_sid), (CMD_SYN, sid));
    let (cmd, got_sid, _) = read_frame(&mut server).await.unwrap();
    assert_eq!((cmd, got_sid), (CMD_PSH, sid));

    session.dispatch_fin(sid).await;
    assert!(session.remote_fin.lock().contains(&sid));
    drop(stream);

    assert!(!session.streams.lock().unwrap().contains_key(&sid));
    assert!(!session.remote_fin.lock().contains(&sid));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), read_frame(&mut server))
            .await
            .is_err(),
        "dropping a remotely closed stream must not send a duplicate FIN"
    );
    session.close();
}

/// Frame bodies come out exact and sized to the frame, and a body the peer
/// cuts short is an error rather than a padded read.
#[tokio::test]
async fn frame_bodies_are_exact_and_reject_short_reads() {
    let (mut peer, mut reader) = tokio::io::duplex(1 << 16);
    peer.write_all(b"firstsecond").await.unwrap();
    let first = read_frame_body(&mut reader, 5).await.unwrap();
    let second = read_frame_body(&mut reader, 6).await.unwrap();
    assert_eq!(&first[..], b"first");
    assert_eq!(&second[..], b"second");

    peer.write_all(b"tail").await.unwrap();
    drop(peer);
    let short = read_frame_body(&mut reader, 8).await.unwrap_err();
    assert_eq!(short.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn retire_observes_reservation_rolled_back_during_drain() {
    use crate::session::{SessionPool, SessionPoolConfig};
    use tokio::sync::Notify;

    let pool = SessionPool::new(SessionPoolConfig::default());
    let (session, mut peer) = establish_test_session("127.0.0.1:1234").await;
    expect_handshake(&mut peer).await;
    pool.insert(&session);
    let acquired = Arc::new(Notify::new());
    let entered = acquired.clone();
    let (resume, wait) = std::sync::mpsc::channel();
    let wait = Mutex::new(wait);
    assert!(
        session
            .after_acquire
            .set(Box::new(move || {
                entered.notify_one();
                wait.lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }))
            .is_ok()
    );
    let contender = session.clone();
    let task = tokio::task::spawn_blocking(move || contender.try_reserve().is_none());
    let limit = Duration::from_secs(2);
    tokio::time::timeout(limit, acquired.notified())
        .await
        .unwrap();
    pool.retire();
    tokio::time::timeout(limit, session.drain_checked.notified())
        .await
        .unwrap();
    assert!(!session.is_closed());
    resume.send(()).unwrap();
    assert!(task.await.unwrap());
    tokio::time::timeout(limit, async {
        while !session.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("last rollback must wake the draining pool");
    let metrics = pool.metrics();
    assert_eq!((metrics.sessions, metrics.streams), (0, 0));
}

#[tokio::test]
async fn demux_reads_one_coalesced_burst_without_header_polls() {
    let (client, mut server) = tokio::io::duplex(1 << 16);
    let (read, write) = tokio::io::split(client);
    let (read, stats) = crate::test_support::stream_frame::observed_read(read);
    let session = AnyTlsSession::establish(
        "burst",
        Box::new(read),
        Box::new(write),
        TEST_AUTH,
        bytes::Bytes::from_static(TEST_SETTINGS),
        test_padding(),
        test_inbound_payload_budget(),
    )
    .await
    .unwrap();
    let mut stream = session
        .open_stream_direct(b"target".to_vec(), session.try_reserve().unwrap())
        .await
        .unwrap();
    let mut burst = Vec::new();
    for i in 0..12 {
        write_frame(&mut burst, CMD_PSH, stream.sid, &[i; 1024])
            .await
            .unwrap();
    }
    stats.polls.store(0, Ordering::Relaxed);
    server.write_all(&burst).await.unwrap();
    for i in 0..12 {
        let mut data = [0; 1024];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(data, [i; 1024]);
    }
    let polls = stats.polls.load(Ordering::Relaxed);
    assert!(
        (1..=2).contains(&polls),
        "demux burst plus pending read: {polls}"
    );
    session.close();
}

#[tokio::test]
async fn cached_route_rejects_replacement_and_cannot_hold_a_channel_open() {
    let (session, _server) = establish_test_session("routes").await;
    let make = || {
        let (tx, rx) = mpsc::channel(1);
        let receive = Arc::new(parking_lot::Mutex::new(TcpReceiveState::new(rx)));
        let owner = TcpInbound::new(&receive);
        session.register_sink(17, StreamSink::Tcp(tx.clone()), Some(owner.clone()));
        let Some(inbound::Route::Tcp(route)) = inbound::Route::resolve(&session, 17) else {
            panic!()
        };
        (tx, receive, owner, route)
    };
    let (old, rx, _owner, route) = make();
    assert!(route.sender(&session).is_some());
    let (new, next, _next_owner, current) = make();
    assert!(route.sender(&session).is_none());
    drop(old);
    assert!(rx.lock().rx.is_closed());
    let budget = &session.inbound_payload_budget;
    let available = budget.available_permits();
    let (credit, _) = budget.acquire(&session, 17, 1).await.unwrap();
    session
        .dispatch_payload(&route, bytes::Bytes::from_static(b"x"), credit.unwrap())
        .await;
    assert_eq!(budget.available_permits(), available);
    assert!(next.lock().rx.is_empty());
    session.end_stream(17, false);
    assert!(current.sender(&session).is_none());
    drop(new);
    assert!(next.lock().rx.is_closed());
    session.close();
}
