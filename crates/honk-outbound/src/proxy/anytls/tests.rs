use super::overflow::{OverflowAction, SESSION_OVERFLOW_HARD_CAP};
use super::padding::write_padded;
use super::writer::write_batch;
use super::*;
use crate::session::ManagedSession as _;
mod overflow_runtime;
mod overflow_state;
mod payload_budget;
mod runtime;
mod streams;
mod synack;

#[test]
fn test_settings_payload_format() {
    let scheme = PaddingScheme::parse(DEFAULT_PADDING_SCHEME).unwrap();
    assert_eq!(scheme.md5, "75cff2ad89aadf5e257059ee571ebe11");
    assert_eq!(
        scheme.settings_payload().as_ref(),
        concat!(
            "v=2\nclient=honk/",
            env!("CARGO_PKG_VERSION"),
            "\npadding-md5=75cff2ad89aadf5e257059ee571ebe11\n"
        )
        .as_bytes()
    );
}

#[test]
fn padding_scheme_matches_upstream_map_boundaries() {
    assert!(PaddingScheme::parse(b"0=30-30").is_none());

    let scheme =
        PaddingScheme::parse(b"stop=bad\nstop=3\n01=900-900\n1=20-10,c\nignored=\xff").unwrap();
    assert_eq!(scheme.stop, 3);
    assert!(!scheme.packets.contains_key(&0));
    let packet_one = scheme.packets.get(&1).unwrap();
    assert!(matches!(packet_one[0], PaddingInstruction::Range(10, 20)));
    assert!(matches!(packet_one[1], PaddingInstruction::Check));

    assert!(PaddingScheme::parse(b"stop=1\n0=c,30-30").is_none());
}

#[test]
fn authentication_packet_covers_padding_length_boundaries() {
    let scheme = PaddingScheme::parse(b"stop=1\n0=30-30").unwrap();
    let auth = authentication_payload("secret", &scheme);
    assert_eq!(auth.len(), 64);
    assert_eq!(&auth[..32], &Sha256::digest(b"secret")[..]);
    assert_eq!(&auth[32..34], &30u16.to_be_bytes());
    assert!(auth[34..].iter().all(|byte| *byte == 0));

    let too_large = PaddingScheme::parse(b"stop=1\n0=65536-65536").unwrap();
    assert_eq!(authentication_payload("secret", &too_large).len(), 34);
}

#[test]
fn server_settings_use_the_final_version_value() {
    assert_eq!(server_synack_setting(b"v=2\n"), Some(true));
    assert_eq!(server_synack_setting(b"v=2\nv=1\n"), Some(false));
    assert_eq!(server_synack_setting(b"v=-1\n"), Some(true));
    assert_eq!(server_synack_setting(b"v=256\n"), Some(false));
    assert_eq!(server_synack_setting(b"v=invalid\n"), None);
    assert_eq!(server_synack_setting(b"client=anytls\n"), None);
}

#[tokio::test]
async fn padding_writer_honors_check_and_frame_size_boundaries() {
    let scheme = PaddingScheme::parse(b"stop=3\n1=20-20,c,30-30").unwrap();

    let mut short = Vec::new();
    write_padded(&mut short, b"hello", &scheme, 1)
        .await
        .unwrap();
    assert_eq!(short.len(), 20);
    assert_eq!(&short[..5], b"hello");
    assert_eq!(short[5], CMD_WASTE);
    assert_eq!(&short[10..12], &8u16.to_be_bytes());

    let payload = [7u8; 25];
    let mut long = Vec::new();
    write_padded(&mut long, &payload, &scheme, 1).await.unwrap();
    assert_eq!(&long[..25], &payload);
    assert_eq!(long.len(), 50);
    assert_eq!(long[25], CMD_WASTE);
    assert_eq!(&long[30..32], &18u16.to_be_bytes());
}

fn anytls_node(name: &str) -> Node {
    let host = format!("{name}.example");
    let mut node = Node {
        name: name.into(),
        address: format!("{host}:443"),
        host,
        port: 443,
        outbound: honk_config::node::OutboundConfig::AnyTls(Default::default()),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

fn zero_idle_anytls_node(name: &str) -> Node {
    let mut node = anytls_node(name);
    node.anytls_mut().unwrap().min_idle_session = Some(0);
    node.id = node.derive_id();
    node
}

#[tokio::test]
async fn stalled_tls_session_dial_respects_its_own_deadline() {
    // Given: the proxy accepts TCP but never sends a TLS ServerHello.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket_addr = listener.local_addr().unwrap();
    let address = socket_addr.to_string();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });
    let node = Node {
        address: address.clone(),
        host: socket_addr.ip().to_string(),
        port: socket_addr.port(),
        outbound: honk_config::node::OutboundConfig::AnyTls(honk_config::node::AnyTlsConfig {
            tls: honk_config::node::TlsOptions {
                sni: Some("localhost".into()),
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        }),
        ..anytls_node("stalled-tls")
    };

    // When: a pool-owned physical AnyTLS session dial reaches that server.
    let result = tokio::time::timeout(
        Duration::from_millis(500),
        dial_session(
            &node,
            &address,
            Duration::from_millis(50),
            None,
            Arc::new(PaddingState::default()),
            InboundPayloadBudget::new(INBOUND_PAYLOAD_BUDGET),
        ),
    )
    .await;
    server.abort();

    // Then: the handshake expires instead of relying on caller cancellation.
    let outcome = result.expect("the AnyTLS dial must enforce an internal deadline");
    assert!(outcome.is_err(), "the stalled TLS dial must fail");
}

#[tokio::test]
async fn test_writer_batch_encoding_matches_sequential_frames() {
    let q = WriterQueue::new();
    let sem = Arc::new(tokio::sync::Semaphore::new(2));
    let bytes = Arc::new(tokio::sync::Semaphore::new(16));
    let p1 = DataPermit {
        _frame: sem.clone().acquire_owned().await.unwrap(),
        _bytes: bytes.clone().acquire_many_owned(5).await.unwrap(),
    };
    let p2 = DataPermit {
        _frame: sem.clone().acquire_owned().await.unwrap(),
        _bytes: bytes.clone().acquire_many_owned(5).await.unwrap(),
    };
    assert!(
        q.push_batch([
            FrameCommand::Control {
                cmd: CMD_SYN,
                sid: 1,
                payload: bytes::Bytes::from_static(b"addr"),
            },
            FrameCommand::Data {
                sid: 1,
                frame: data_frame(1, b"hello"),
                _permit: p1,
                completion: None,
            },
            FrameCommand::Data {
                sid: 2,
                frame: data_frame(2, b"world"),
                _permit: p2,
                completion: None,
            },
            FrameCommand::Control {
                cmd: CMD_FIN,
                sid: 2,
                payload: bytes::Bytes::new(),
            },
        ])
        .is_ok()
    );
    let mut batch = Vec::new();
    q.pop_batch(&mut batch, true).await.unwrap();
    assert_eq!(batch.len(), 4);
    let mut buf = bytes::BytesMut::new();
    for cmd in &batch {
        cmd.encode_into(&mut buf);
    }

    let mut reference: Vec<u8> = Vec::new();
    write_frame(&mut reference, CMD_SYN, 1, b"addr")
        .await
        .unwrap();
    write_frame(&mut reference, CMD_PSH, 1, b"hello")
        .await
        .unwrap();
    write_frame(&mut reference, CMD_PSH, 2, b"world")
        .await
        .unwrap();
    write_frame(&mut reference, CMD_FIN, 2, b"").await.unwrap();
    assert_eq!(&buf[..], &reference[..]);
}

/// Accepts at most one TLS record per call, like a partial-write `SslStream`.
#[derive(Default)]
struct RecordWriter {
    bytes: Vec<u8>,
    writes: Vec<usize>,
    frames: Vec<std::ops::Range<*const u8>>,
    copied: usize,
}

impl AsyncWrite for RecordWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let n = buf.len().min(16 * 1024);
        if !self
            .frames
            .iter()
            .any(|range| range.contains(&buf.as_ptr()))
        {
            self.copied += n;
        }
        self.bytes.extend_from_slice(&buf[..n]);
        self.writes.push(n);
        std::task::Poll::Ready(Ok(n))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn writer_batch_keeps_contiguous_record_boundaries() {
    let frame_permits = Arc::new(tokio::sync::Semaphore::new(4));
    let byte_permits = Arc::new(tokio::sync::Semaphore::new(WRITER_DATA_BYTES_CAP));
    let mut batch = vec![FrameCommand::Control {
        cmd: CMD_SYN,
        sid: 1,
        payload: bytes::Bytes::from_static(b"addr"),
    }];
    for (sid, len) in [(1u32, 65_535usize), (2, 65_535), (1, 5), (2, 40_000)] {
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8 ^ sid as u8).collect();
        batch.push(FrameCommand::Data {
            sid,
            frame: data_frame(sid, &payload),
            _permit: DataPermit {
                _frame: Arc::clone(&frame_permits).acquire_owned().await.unwrap(),
                _bytes: Arc::clone(&byte_permits)
                    .acquire_many_owned(len as u32)
                    .await
                    .unwrap(),
            },
            completion: None,
        });
    }
    batch.push(FrameCommand::Control {
        cmd: CMD_FIN,
        sid: 2,
        payload: bytes::Bytes::new(),
    });

    let mut contiguous = bytes::BytesMut::new();
    for cmd in &batch {
        cmd.encode_into(&mut contiguous);
    }
    let mut writer = RecordWriter::default();
    write_batch(&mut writer, &mut batch, &mut bytes::BytesMut::new())
        .await
        .unwrap();

    assert_eq!(writer.bytes, contiguous[..]);
    let records: Vec<usize> = contiguous.chunks(16 * 1024).map(<[u8]>::len).collect();
    assert_eq!(writer.writes, records);
}

#[tokio::test]
async fn test_writer_batch_caps() {
    let q = WriterQueue::new();
    let payload = bytes::Bytes::from(vec![7u8; 100]);
    for sid in 0..5u32 {
        assert!(
            q.push_batch([FrameCommand::Control {
                cmd: CMD_WASTE,
                sid,
                payload: payload.clone(),
            }])
            .is_ok()
        );
    }

    let mut batch = Vec::new();
    WriterQueue::drain_available(&mut q.queue.lock(), &mut batch, 2, usize::MAX);
    assert_eq!(batch.len(), 2);

    let mut batch = Vec::new();
    WriterQueue::drain_available(&mut q.queue.lock(), &mut batch, usize::MAX, 300);
    assert_eq!(batch.len(), 2);

    let mut batch = Vec::new();
    WriterQueue::drain_available(&mut q.queue.lock(), &mut batch, usize::MAX, usize::MAX);
    assert_eq!(batch.len(), 1);
    assert!(q.queue.lock().is_empty());
}

#[test]
fn writer_queue_bounds_control_pressure_and_rejects_after_close() {
    let q = WriterQueue::new();
    for sid in 0..WRITER_QUEUE_CAP {
        assert!(
            q.push_batch([FrameCommand::Control {
                cmd: CMD_HEART_RESPONSE,
                sid: sid as u32,
                payload: bytes::Bytes::new(),
            }])
            .is_ok()
        );
    }
    assert!(
        q.push_batch([FrameCommand::Control {
            cmd: CMD_HEART_RESPONSE,
            sid: u32::MAX,
            payload: bytes::Bytes::new(),
        }])
        .is_err()
    );

    q.close();
    assert!(q.queue.lock().is_empty());
    assert!(
        q.push_batch([FrameCommand::Control {
            cmd: CMD_FIN,
            sid: 1,
            payload: bytes::Bytes::new(),
        }])
        .is_err()
    );
}

const TEST_AUTH: &[u8] = b"test-auth";
const TEST_SETTINGS: &[u8] = b"test-settings";
const TEST_OVERFLOW_BURST_FRAMES: usize = 512;
const TEST_STREAM_BURST_BYTES: usize = 2 * 1024 * 1024;
const TEST_SESSION_BURST_BYTES: usize = 8 * 1024 * 1024;

fn test_padding() -> Arc<PaddingState> {
    Arc::new(PaddingState {
        current: parking_lot::RwLock::new(Arc::new(PaddingScheme::parse(b"stop=0").unwrap())),
    })
}

fn test_inbound_payload_budget() -> Arc<InboundPayloadBudget> {
    InboundPayloadBudget::new(INBOUND_PAYLOAD_BUDGET)
}

/// Establish a session over an in-memory duplex; returns the session
/// and the server end of the transport.
async fn establish_test_session(addr: &str) -> (Arc<AnyTlsSession>, tokio::io::DuplexStream) {
    establish_test_session_with_budget(addr, test_inbound_payload_budget()).await
}

async fn establish_test_session_with_budget(
    addr: &str,
    inbound_payload_budget: Arc<InboundPayloadBudget>,
) -> (Arc<AnyTlsSession>, tokio::io::DuplexStream) {
    establish_test_session_with_capacity_and_budget(addr, 1 << 20, inbound_payload_budget).await
}

async fn establish_test_session_with_capacity(
    addr: &str,
    capacity: usize,
) -> (Arc<AnyTlsSession>, tokio::io::DuplexStream) {
    establish_test_session_with_capacity_and_budget(addr, capacity, test_inbound_payload_budget())
        .await
}

async fn establish_test_session_with_capacity_and_budget(
    addr: &str,
    capacity: usize,
    inbound_payload_budget: Arc<InboundPayloadBudget>,
) -> (Arc<AnyTlsSession>, tokio::io::DuplexStream) {
    let (client_end, server_end) = tokio::io::duplex(capacity);
    let (read, write) = tokio::io::split(client_end);
    let session = AnyTlsSession::establish(
        addr,
        Box::new(read),
        Box::new(write),
        TEST_AUTH,
        bytes::Bytes::from_static(TEST_SETTINGS),
        test_padding(),
        inbound_payload_budget,
    )
    .await
    .unwrap();
    session.flush_initial_settings_for_test().unwrap();
    (session, server_end)
}

/// Assert the session opened with the auth blob + settings frame.
async fn expect_handshake(server: &mut tokio::io::DuplexStream) {
    let mut auth = vec![0u8; TEST_AUTH.len()];
    server.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, TEST_AUTH);
    let (cmd, sid, data) = read_frame(server).await.unwrap();
    assert_eq!(cmd, CMD_SETTINGS);
    assert_eq!(sid, 0);
    assert_eq!(data, TEST_SETTINGS);
}

#[tokio::test]
async fn maximum_psh_batch_writes_directly_from_frame_storage() {
    let (session, _server) = establish_test_session("gather").await;
    let (mut batch, expected) = maximum_frames(&session, 4).await;
    let mut gather = RecordWriter::default();
    for cmd in &batch {
        let FrameCommand::Data { frame, .. } = cmd else {
            panic!("expected PSH")
        };
        gather.frames.push(frame.storage.as_ptr_range());
    }
    write_batch(&mut gather, &mut batch, &mut bytes::BytesMut::new())
        .await
        .unwrap();
    assert_eq!(gather.bytes, expected);
    assert!(gather.copied <= 128);
    session.close();
}

#[tokio::test]
async fn maximum_frame_recycles_only_after_release_and_cancel_queues_nothing() {
    let (session, mut server) = establish_test_session("cancel").await;
    expect_handshake(&mut server).await;
    let mut stream = session
        .open_stream_direct(b"target".to_vec(), session.try_reserve().unwrap())
        .await
        .unwrap();
    for cmd in [CMD_SYN, CMD_PSH] {
        assert_eq!(read_frame(&mut server).await.unwrap().0, cmd);
    }
    let bytes = &session.writer_q.data_bytes;
    let hog = bytes
        .clone()
        .acquire_many_owned(WRITER_DATA_BYTES_CAP as u32)
        .await
        .unwrap();
    let payload = vec![7; 65535];
    assert!(futures_util::poll!(std::pin::pin!(stream.write(&payload))).is_pending());
    stream.flush().await.unwrap();
    assert!(session.writer_q.queue.lock().is_empty());
    drop(hog);
    let next = vec![9; 65535];
    assert_eq!(stream.write(&next).await.unwrap(), next.len());
    assert_eq!(
        bytes.available_permits(),
        WRITER_DATA_BYTES_CAP - next.len()
    );
    let (cmd, sid, wire) = read_frame(&mut server).await.unwrap();
    assert_eq!((cmd, sid, wire), (CMD_PSH, stream.sid, next));
    session.close();
    FRAMES.with_borrow_mut(Vec::clear);
    let first = data_frame(1, &payload);
    let ptr = first.as_ptr();
    assert!(FRAMES.with_borrow(Vec::is_empty));
    drop(first);
    let second = data_frame(2, &payload);
    assert_eq!(ptr, second.as_ptr());
    assert_eq!(&second[1..5], &2u32.to_be_bytes());
}

async fn maximum_frames(session: &AnyTlsSession, count: u32) -> (Vec<FrameCommand>, Vec<u8>) {
    let mut batch = Vec::new();
    let mut expected = Vec::new();
    for sid in 1..=count {
        let payload = vec![sid as u8; u16::MAX as usize];
        write_frame(&mut expected, CMD_PSH, sid, &payload)
            .await
            .unwrap();
        batch.push(FrameCommand::Data {
            sid,
            frame: data_frame(sid, &payload),
            _permit: session.try_data_permit(payload.len()).unwrap(),
            completion: None,
        });
    }
    (batch, expected)
}

pub(crate) async fn write_max_batch(writer: &mut (impl AsyncWrite + Unpin), count: u32) -> Vec<u8> {
    let (session, _server) = establish_test_session("tls-batch").await;
    let (mut batch, expected) = maximum_frames(&session, count).await;
    write_batch(writer, &mut batch, &mut bytes::BytesMut::new())
        .await
        .unwrap();
    writer.flush().await.unwrap();
    session.close();
    expected
}

#[tokio::test]
async fn demux_gives_live_readers_time_to_drain_before_overflow() {
    check_demux_turns(0).await;
    // Count explicit yields independently of Tokio's cooperative budget.
    tokio::task::unconstrained(check_demux_turns(16)).await;
}

async fn manual_demux() -> (Arc<AnyTlsSession>, tokio::io::DuplexStream, AnyTlsStream) {
    let (session, peer) = establish_test_session("manual").await;
    session.demux.lock().unwrap().take().unwrap().abort();
    let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAP);
    session
        .streams
        .lock()
        .unwrap()
        .insert(1, StreamSink::Tcp(tx));
    let stream = AnyTlsStream::new(session.clone(), 1, rx, session.try_reserve().unwrap());
    (session, peer, stream)
}

fn ready_batch(stream: &mut AnyTlsStream, limit: usize) -> Frame<'_> {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let std::task::Poll::Ready(Ok(Some(frame))) = stream.poll_frame_batch(&mut cx, limit) else {
        panic!("expected a ready PSH batch");
    };
    frame
}

async fn check_demux_turns(backlog: usize) {
    let (session, _peer, mut stream) = manual_demux().await;
    const LEN: usize = 4096;
    let mut wire = vec![];
    for i in 0..256 {
        write_frame(&mut wire, CMD_PSH, 1, &[i as u8; LEN])
            .await
            .unwrap();
    }
    let (mut tx, rx) = tokio::io::duplex(wire.len());
    tx.write_all(&wire).await.unwrap();
    let mut demux = std::pin::pin!(session_demux(session.clone(), Box::new(rx)));
    let mut max_overflow = 0;
    let mut peak = 0;
    let mut consumed = 0;
    let mut buf = vec![0; 64 << 10];
    let mut turns = 0;
    // Keep the requested backlog until the final burst has arrived.
    for _ in 0..512 {
        assert!(futures_util::poll!(&mut demux).is_pending());
        max_overflow = max_overflow.max(session.overflow.lock().usage().frames);
        let queued = stream.receive.lock().rx.len();
        peak = peak.max(queued);
        turns += 1;
        let drain = if consumed + queued == 256 {
            queued
        } else {
            queued.saturating_sub(backlog)
        };
        if drain == 0 {
            continue;
        }
        let buf = &mut buf[..(drain * LEN).min(64 << 10)];
        if let std::task::Poll::Ready(result) =
            futures_util::poll!(std::pin::pin!(stream.read(buf)))
        {
            let n = result.unwrap();
            for frame in buf[..n].chunks(LEN) {
                assert_eq!(frame, &[consumed as u8; LEN]);
                consumed += 1;
            }
        }
        if consumed == 256 {
            break;
        }
    }
    assert!(turns <= 40);
    assert_eq!(consumed, 256);
    assert_eq!(max_overflow, 0);
    assert!(peak < STREAM_QUEUE_CAP);
    assert_eq!(
        session.inbound_payload_budget.available_permits(),
        INBOUND_PAYLOAD_BUDGET
    );
    session.close();
}

#[test]
fn frame_cache_replaces_obsolete_sizes() {
    FRAMES.with_borrow_mut(Vec::clear);
    for len in [4096, 8192] {
        for _ in 0..4 {
            recycle_frame(bytes::BytesMut::with_capacity(len));
        }
    }
    FRAMES.with_borrow(|pool| {
        assert_eq!(pool.len(), 4);
        assert!(
            pool.iter()
                .all(|b| matches!(b, CachedFrame::Buffer(buf) if buf.capacity() == 8192))
        );
    });
}

#[tokio::test]
async fn writer_wakes_only_when_the_queue_becomes_nonempty() {
    let q = WriterQueue::new();
    let push = |sid| {
        assert!(
            q.push_batch([FrameCommand::Control {
                cmd: CMD_WASTE,
                sid,
                payload: bytes::Bytes::new()
            }])
            .is_ok()
        )
    };
    push(1);
    assert!(futures_util::poll!(std::pin::pin!(q.notify.notified())).is_ready());
    push(2);
    assert!(futures_util::poll!(std::pin::pin!(q.notify.notified())).is_pending());
    let mut batch = Vec::new();
    q.pop_batch(&mut batch, true).await.unwrap();
    assert_eq!(batch.len(), 2);
    batch.clear();
    let mut waiting = std::pin::pin!(q.pop_batch(&mut batch, true));
    assert!(futures_util::poll!(&mut waiting).is_pending());
    push(3);
    assert!(futures_util::poll!(&mut waiting).is_ready());
}

#[tokio::test(start_paused = true)]
async fn partial_frame_keeps_credit_until_fin_error_or_stall() {
    let (session, _server) = establish_test_session("frame-loan").await;
    for sid in 1..=3 {
        let (tx, rx) = mpsc::channel(4);
        let mut stream =
            AnyTlsStream::new(session.clone(), sid, rx, session.try_reserve().unwrap());
        let state = stream.receive.clone();
        let inbound = session.tcp_inbound.lock()[&sid].clone();
        let bytes = bytes::Bytes::from_static(b"frame payload");
        let credit = Arc::new(tokio::sync::Semaphore::new(bytes.len()));
        let permit = credit
            .clone()
            .try_acquire_many_owned(bytes.len() as u32)
            .unwrap();
        tx.try_send(StreamEvent::Data(InboundPayload::for_tcp(
            bytes.clone(),
            permit,
            inbound.clone(),
        )))
        .unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        for n in [0, 3] {
            let std::task::Poll::Ready(Ok(Some(frame))) = stream.poll_frame(&mut cx) else {
                panic!("missing loan")
            };
            assert!(state.try_lock().is_some());
            assert_eq!(frame.bytes().as_ptr(), bytes.as_ptr());
            assert_eq!(frame.bytes(), &bytes[..]);
            assert_eq!(credit.available_permits(), 0);
            frame.consume(n);
        }
        assert_eq!(credit.available_permits(), 0);
        if sid == 3 {
            tokio::time::advance(OVERFLOW_STALL_GRACE).await;
            assert!(inbound.reap_if_stalled(Instant::now(), || ()).is_some());
            assert!(matches!(
                stream.poll_frame(&mut cx),
                std::task::Poll::Ready(Err(_))
            ));
        } else {
            if sid == 1 {
                tx.try_send(StreamEvent::Fin).unwrap();
            } else {
                tx.try_send(StreamEvent::Error(crate::SharedError::new(
                    anyhow::anyhow!("failed"),
                )))
                .unwrap();
            }
            let std::task::Poll::Ready(Ok(Some(frame))) = stream.poll_frame(&mut cx) else {
                panic!("lost suffix")
            };
            assert_eq!(frame.bytes().as_ptr(), bytes[3..].as_ptr());
            frame.consume(bytes.len() - 3);
            if sid == 1 {
                assert!(matches!(
                    stream.poll_frame(&mut cx),
                    std::task::Poll::Ready(Ok(None))
                ));
            } else {
                assert!(
                    matches!(stream.poll_frame(&mut cx), std::task::Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset)
                );
            }
        }
        assert_eq!(credit.available_permits(), bytes.len());
        assert!(inbound.stalled_since().is_none());
        assert!(stream._permit.is_none());
    }
    session.close();
}

#[tokio::test(start_paused = true)]
async fn short_batch_write_releases_only_complete_frames() {
    const N: usize = 16 << 10;
    let (session, _peer) = establish_test_session("batch").await;
    let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAP);
    let mut stream = AnyTlsStream::new(session.clone(), 1, rx, session.try_reserve().unwrap());
    let inbound = session.tcp_inbound.lock()[&1].clone();
    let budget = &session.inbound_payload_budget;
    let initial = budget.available_permits();
    let mut pointers = Vec::new();
    for i in 0..4 {
        let bytes = bytes::Bytes::from(vec![i; N]);
        pointers.push(bytes.as_ptr());
        let permit = budget.acquire(&session, 1, N).await.unwrap().0.unwrap();
        tx.try_send(StreamEvent::Data(InboundPayload::for_tcp(
            bytes,
            permit,
            inbound.clone(),
        )))
        .unwrap();
    }
    tx.try_send(StreamEvent::Fin).unwrap();
    for n in [0, N + 1] {
        let mut frame = ready_batch(&mut stream, 65536);
        assert_eq!(frame.batch_len(), 4 * N, "ready frames not grouped");
        let mut count = 0;
        for (i, part) in frame.write_batch(N).enumerate() {
            let honk_netstack::TcpChunk::Borrowed(data) = part else {
                panic!("flat allocation was repacked")
            };
            assert_eq!(data.as_ptr(), pointers[i]);
            assert_eq!(data.len(), N);
            assert!(data.iter().all(|&v| v == i as u8));
            count += 1;
        }
        assert_eq!(count, 4);
        assert_eq!(budget.available_permits(), initial - 4 * N);
        frame.consume(n);
    }
    assert_eq!(budget.available_permits(), initial - 3 * N);
    let mut frame = ready_batch(&mut stream, 65536);
    assert_eq!(frame.batch_len(), 3 * N - 1);
    assert!(
        matches!(frame.write_batch(N).next(), Some(honk_netstack::TcpChunk::Borrowed(data)) if data.as_ptr() == pointers[1].wrapping_add(1))
    );
    frame.consume(3 * N - 1);
    assert_eq!(budget.available_permits(), initial);
    assert!(stream._permit.is_some());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        stream.poll_frame_batch(&mut cx, 65536),
        std::task::Poll::Ready(Ok(None))
    ));
    assert!(stream._permit.is_none());
    session.close();
}

#[tokio::test]
async fn demux_reads_bulk_bodies_into_exchangeable_storage() {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;
    struct Source {
        bytes: std::io::Cursor<Vec<u8>>,
        bodies: Arc<Mutex<Vec<usize>>>,
    }
    impl AsyncRead for Source {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if buf.remaining() >= 16384 - FRAME_HEADER_LEN * STREAM_QUEUE_CAP {
                self.bodies
                    .lock()
                    .unwrap()
                    .push(buf.initialize_unfilled().as_ptr() as usize);
            }
            if self.bytes.position() as usize == self.bytes.get_ref().len() {
                return Poll::Pending;
            }
            Pin::new(&mut self.bytes).poll_read(cx, buf)
        }
    }
    let (session, _peer, mut stream) = manual_demux().await;
    stream.set_tx_chunk_size(16384);
    let mut bytes = Vec::new();
    for i in 0..4 {
        write_frame(&mut bytes, CMD_PSH, 1, &vec![i; 16384])
            .await
            .unwrap();
    }
    let bodies = Arc::new(Mutex::new(vec![]));
    let input = Source {
        bytes: std::io::Cursor::new(bytes),
        bodies: bodies.clone(),
    };
    let mut demux = std::pin::pin!(session_demux(session.clone(), Box::new(input)));
    assert!(futures_util::poll!(demux.as_mut()).is_pending());
    let mut frame = ready_batch(&mut stream, 65536);
    let mut count = 0;
    for (i, part) in frame.write_batch(16384).enumerate() {
        let honk_netstack::TcpChunk::Exchange(data, len) = part else {
            panic!("missed exchange")
        };
        if i != 0 {
            let reads = bodies.lock().unwrap();
            assert!(
                reads.iter().any(|&p| p.wrapping_sub(data.as_ptr() as usize)
                    < FRAME_HEADER_LEN * STREAM_QUEUE_CAP),
                "bulk body copied out of mux window"
            );
        }
        assert_eq!(len, 16384);
        assert!(data.iter().all(|&b| b == i as u8));
        count += 1;
    }
    assert_eq!(count, 4);
    frame.consume(65536);
    session.close();
}

#[tokio::test]
async fn striped_psh_keeps_credit_across_chunk_boundaries() {
    use honk_netstack::TcpChunk;
    for chunk in [4096, 16384] {
        let (session, _peer, mut stream) = manual_demux().await;
        stream.set_tx_chunk_size(chunk);
        let budget = &session.inbound_payload_budget;
        let initial = budget.available_permits();
        let mut input = Vec::new();
        let bulk = 32 << 10;
        let odd = 4096 + 73;
        let data: Vec<_> = (0..bulk).map(|i| (i / chunk + 1) as u8).collect();
        write_frame(&mut input, CMD_PSH, 1, &data).await.unwrap();
        write_frame(&mut input, CMD_PSH, 1, &vec![88; odd])
            .await
            .unwrap();
        write_frame(&mut input, CMD_FIN, 1, &[]).await.unwrap();
        let (mut peer, reader) = tokio::io::duplex(input.len());
        peer.write_all(&input).await.unwrap();
        FRAMES.with_borrow_mut(Vec::clear);
        let slack = bytes::BytesMut::with_capacity(odd + 256);
        let address = slack.as_ptr();
        recycle_frame(slack);
        let mut demux = std::pin::pin!(session_demux(session.clone(), Box::new(reader)));
        assert!(futures_util::poll!(demux.as_mut()).is_pending());
        let mut frame = ready_batch(&mut stream, 65536);
        assert_eq!(frame.batch_len(), bulk + odd);
        let mut second = std::ptr::null();
        let mut offered = 0;
        for part in frame.write_batch(chunk) {
            match part {
                TcpChunk::Exchange(buf, n) => {
                    assert_eq!(n, chunk);
                    assert_eq!(**buf, data[offered..offered + n]);
                    if offered == 0 {
                        *buf = vec![0; chunk].into_boxed_slice();
                    }
                    if offered == chunk {
                        second = buf.as_ptr();
                    }
                    offered += n;
                }
                TcpChunk::Borrowed(s) => {
                    assert_eq!(offered, bulk, "32 KiB PSH not exchangeable");
                    assert_eq!(s.as_ptr(), address, "slack buffer moved");
                    offered += s.len();
                }
            }
        }
        assert_eq!(offered, bulk + odd);
        frame.consume(chunk + 11);
        assert_eq!(budget.available_permits(), initial - bulk - odd);
        for accepted in [0, bulk - chunk - 11] {
            let mut frame = ready_batch(&mut stream, 65536);
            let mut parts = frame.write_batch(chunk);
            let Some(TcpChunk::Borrowed(s)) = parts.next() else {
                panic!("partial chunk repacked")
            };
            assert_eq!(s.as_ptr(), second.wrapping_add(11));
            assert_eq!(s, &data[chunk + 11..2 * chunk]);
            assert!(
                matches!(parts.last(), Some(TcpChunk::Borrowed(s)) if s.as_ptr() == address && s.len() == odd && s.iter().all(|&b| b == 88))
            );
            frame.consume(accepted);
        }
        assert_eq!(
            FRAMES.with_borrow(Vec::len),
            bulk / chunk,
            "warm chunk backing discarded"
        );
        assert_eq!(budget.available_permits(), initial - odd);
        let mut out = vec![0; odd];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(out, vec![88; odd]);
        assert_eq!(budget.available_permits(), initial);
        assert_eq!(stream.read(&mut out).await.unwrap(), 0);
        assert!(stream._permit.is_none());
        let recycled = frame_buffer(odd);
        assert_eq!(
            (recycled.as_ptr(), recycled.capacity()),
            (address, odd + 256)
        );
        session.close();
    }
}

#[tokio::test]
async fn control_headers_share_a_refill_after_a_bulk_body() {
    let (session, _peer, mut stream) = manual_demux().await;
    let chunk = 16384;
    stream.set_tx_chunk_size(chunk);
    let mut wire = Vec::new();
    write_frame(&mut wire, CMD_PSH, 1, &vec![11; chunk])
        .await
        .unwrap();
    for _ in 0..8 {
        write_frame(&mut wire, CMD_WASTE, 0, &[]).await.unwrap();
    }
    write_frame(&mut wire, CMD_FIN, 1, &[]).await.unwrap();
    let (mut peer, reader) = tokio::io::duplex(wire.len());
    peer.write_all(&wire).await.unwrap();
    let (reader, stats) = crate::test_support::stream_frame::observed_read(reader);
    let mut demux = std::pin::pin!(session_demux(session.clone(), Box::new(reader)));
    assert!(futures_util::poll!(demux.as_mut()).is_pending());
    let polls = stats.polls.load(Ordering::Relaxed);
    assert!(
        polls <= 4,
        "expected header window, body tail, command window and Pending; got {polls} reads"
    );
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, vec![11; chunk]);
    session.close();
}

#[tokio::test]
async fn early_psh_exchanges_only_an_untouched_exact_buffer() {
    use honk_netstack::TcpChunk;
    let (session, _peer) = establish_test_session("early").await;
    let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAP);
    let mut stream = AnyTlsStream::new(session.clone(), 1, rx, session.try_reserve().unwrap());
    let state = session.tcp_inbound.lock()[&1].clone();
    let budget = &session.inbound_payload_budget;
    let initial = budget.available_permits();
    let chunk = 16384;
    for (extra, start) in [(0, 0), (256, 0), (0, 1)] {
        let mut data = bytes::BytesMut::with_capacity(chunk + extra);
        data.resize(chunk, 73);
        let ptr = data.as_ptr().wrapping_add(start);
        let permit = budget.acquire(&session, 1, chunk).await.unwrap().0.unwrap();
        tx.try_send(StreamEvent::Data(InboundPayload::for_tcp(
            inbound::Body::Buffer(data),
            permit,
            state.clone(),
        )))
        .unwrap();
        if start != 0 {
            assert_eq!(stream.read_u8().await.unwrap(), 73);
        }
        for n in [0, chunk - start] {
            let mut frame = ready_batch(&mut stream, chunk);
            match frame.write_batch(chunk).next().unwrap() {
                TcpChunk::Exchange(buf, len) => {
                    assert_eq!((extra, start, len), (0, 0, chunk));
                    assert_eq!(buf.as_ptr(), ptr);
                }
                TcpChunk::Borrowed(buf) => {
                    assert!(extra + start > 0);
                    assert_eq!(buf.as_ptr(), ptr);
                }
            }
            frame.consume(n);
        }
        assert_eq!(budget.available_permits(), initial);
    }
    session.close();
}

#[tokio::test]
async fn explicit_ech_does_not_open_an_anytls_session_without_private_dns() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::anytls::tests::explicit_ech_does_not_open_an_anytls_session_without_private_dns",
    ) {
        return;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let node = Node::from_share_link(&format!(
        "anytls://p@{address}?ech=owner.test&sni=127.0.0.1"
    ))
    .unwrap();
    let error = dial_session(
        &node,
        &address,
        Duration::from_millis(250),
        None,
        test_padding(),
        test_inbound_payload_budget(),
    )
    .await
    .err()
    .unwrap();
    crate::test_support::assert_ech_capability_refusal(&error);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "unexpected AnyTLS connect"
    );
}

#[tokio::test]
async fn ech_timeout_still_completes_default_timeout_anytls_dial_and_caches() {
    use boring::pkey::PKey;
    use boring::ssl::{SslAcceptor, SslMethod};
    use boring::x509::X509;
    if crate::bootstrap::run_global_test_in_child(
        "proxy::anytls::tests::ech_timeout_still_completes_default_timeout_anytls_dial_and_caches",
    ) {
        return;
    }
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    silent.set_nonblocking(true).unwrap();
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(
        &silent.local_addr().unwrap().to_string(),
    ));
    let queries = || std::iter::from_fn(|| silent.recv(&mut [0; 512]).ok()).count();

    let cert = rcgen::generate_simple_self_signed(vec!["anytls-ech.test".into()]).unwrap();
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder
        .set_certificate(&X509::from_pem(cert.cert.pem().as_bytes()).unwrap())
        .unwrap();
    builder
        .set_private_key(
            &PKey::private_key_from_pem(cert.signing_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    let acceptor = Arc::new(builder.build());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(async move {
        let mut accepted = Vec::new();
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = tokio_boring::accept(&acceptor, tcp).await.unwrap();
            let mut auth = [0u8; 34];
            tls.read_exact(&mut auth).await.unwrap();
            accepted.push(tls);
        }
        accepted
    });

    let node = Node::from_share_link(&format!(
        "anytls://p@{address}?sni=anytls-ech.test&insecure=1&ech=1"
    ))
    .unwrap();
    let mut sessions = Vec::new();
    for expected_queries in [true, false] {
        let session = dial_session(
            &node,
            &address,
            Duration::from_secs(3),
            None,
            test_padding(),
            test_inbound_payload_budget(),
        )
        .await
        .unwrap();
        assert_eq!(queries() > 0, expected_queries);
        sessions.push(session);
    }
    server.await.unwrap();
    for session in sessions {
        session.close();
    }
}
