use super::test_support::{HEADER_WIRE, fixed_session, hex};
use super::*;
use futures_util::FutureExt;
use std::io;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Byte-level regression vectors produced by running the actual
// Xray-core/sing-vmess Go code (aead/kdf.go, aead/authid.go,
// aead/encrypt.go, encoding/auth.go semantics) with these fixed inputs.
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const CMD_KEY: &str = "b50d916ac0cec067981af8e5f38a758f";
const AUTH_ID_KEY: &str = "1415ba74ca8b3d041a8f583fb4116315";
const AUTH_ID: &str = "7997d3314952dc37e0b284331b6bb2e7"; // ts=1700000000, rand=deadbeef
const HEADER_PLAIN: &str = "0122222222222222222222222222222222111111111111111111111111111111115a053300010050015db8d822aabbcc15eba2f4";
const CHUNK0: &str = "cce0f4cf6e664ef12db2501e5fc2333f0d54118144ce186c4913a9a33a";
const CHUNK1: &str = "821e7f5df60be7f0159bdf89de3bda5c55c920d471fda4d17d24ddb5fd";
const CHUNK_TERM: &str = "f25f875b48011300760c657294fca053c869";
const RESP_HEADER_WIRE: &str =
    "1ed5e218e618e8c5350363b980c93de5efa06015b5dc7a63f67ab72353ff9aa4f47a9ee044da";
const RCHUNK0: &str = "a519478d162a2f176b9d3e71216983fc910451176407bbc97aa4daccb61c4740c0";
const RCHUNK1: &str = "7baab45ea2ec0a90ad19bc5cacb263341906c9224a32ff3ce1dd65f2c0f7817120";

fn fixed_cmd_key() -> [u8; 16] {
    hex(CMD_KEY).try_into().unwrap()
}

#[test]
fn test_derive_cmd_key_vector() {
    let uuid = uuid::Uuid::parse_str(UUID).unwrap();
    assert_eq!(
        VmessHandler::derive_cmd_key(uuid.as_bytes()),
        fixed_cmd_key()
    );
}

#[test]
fn test_kdf_auth_id_key_vector() {
    assert_eq!(
        kdf16(&fixed_cmd_key(), KDF_SALT_AUTH_ID, &[]).to_vec(),
        hex(AUTH_ID_KEY)
    );
}

#[test]
fn test_auth_id_vector() {
    let auth_id =
        VmessHandler::create_auth_id(&fixed_cmd_key(), 1_700_000_000, [0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(auth_id.to_vec(), hex(AUTH_ID));
}

#[test]
fn test_request_header_plain_vector() {
    let session = fixed_session();
    let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
    let plain =
        VmessHandler::build_header_plain(&session, 3, &[0xaa, 0xbb, 0xcc], target, None).unwrap();
    assert_eq!(plain, hex(HEADER_PLAIN));
}

#[test]
fn test_request_header_wire_vector() {
    let session = fixed_session();
    let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
    let plain =
        VmessHandler::build_header_plain(&session, 3, &[0xaa, 0xbb, 0xcc], target, None).unwrap();
    let wire = VmessHandler::seal_request_header(
        &fixed_cmd_key(),
        &hex(AUTH_ID).try_into().unwrap(),
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &plain,
    );
    assert_eq!(wire, hex(HEADER_WIRE));
}

#[test]
fn test_body_chunk_vectors() {
    let session = fixed_session();
    let mut body = BodyChunks::new(&session.req_key, &session.req_iv).unwrap();
    let c0 = body.seal_chunk(b"hello vmess").unwrap();
    let c1 = body.seal_chunk(b"hello vmess").unwrap();
    let term = body.seal_chunk(b"").unwrap();
    assert_eq!(c0, hex(CHUNK0));
    assert_eq!(c1, hex(CHUNK1));
    assert_eq!(term, hex(CHUNK_TERM));
}

/// Feed the exact bytes a Go (Xray-semantics) server would send and
/// check the response header + body chunk decode end to end.
#[tokio::test]
async fn test_response_decode_vectors() {
    let session = fixed_session();
    let mut wire = hex(RESP_HEADER_WIRE);
    wire.extend_from_slice(&hex(RCHUNK0));
    wire.extend_from_slice(&hex(RCHUNK1));

    let mut out = Vec::new();
    response_stream(wire, session)
        .read_to_end(&mut out)
        .await
        .unwrap();
    assert_eq!(out, b"HTTP/1.1 200 OKHTTP/1.1 200 OK");
}

fn response_stream(wire: Vec<u8>, session: Session) -> VmessStream {
    let carrier = tokio::io::join(io::Cursor::new(wire), tokio::io::sink());
    VmessStream::start(Box::new(carrier), vec![1], session).unwrap()
}

#[tokio::test]
async fn shared_wake_header_survives_writer_cancellation() {
    let (mut peer, tx) = tokio::io::simplex(1);
    let reply = hex(&format!("{RESP_HEADER_WIRE}{RCHUNK0}"));
    let carrier = tokio::io::join(io::Cursor::new(reply), tx);
    let stream = VmessStream::start(Box::new(carrier), vec![1, 2], fixed_session()).unwrap();
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (count, waker) = crate::test_support::counting_waker();
    let mut read = std::pin::pin!(rd.read_u8());
    let mut cx = Context::from_waker(&waker);
    assert!(read.as_mut().poll(&mut cx).is_pending());
    assert!(wr.flush().now_or_never().is_none());
    drop(wr);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert_eq!(peer.read_u8().await.unwrap(), 1);
    assert!(count.load(Ordering::SeqCst) > 0, "reader stranded");
    assert_eq!(read.now_or_never().unwrap().unwrap(), b'H');
}

#[tokio::test]
async fn shared_wake_verify_survives_reader_cancellation() {
    let (rx, mut peer) = tokio::io::simplex(128);
    let carrier = tokio::io::join(rx, tokio::io::sink());
    let mut s = VmessStream::start(Box::new(carrier), vec![1], fixed_session()).unwrap();
    s.flush().await.unwrap();
    let mut body = BodyChunks::new(&s.session.resp_key, &s.session.resp_iv).unwrap();
    let tag = body.seal_chunk(&[]).unwrap();
    peer.write_all(&hex(RESP_HEADER_WIRE)).await.unwrap();
    peer.write_all(&tag[..2]).await.unwrap();
    s.upload = Upload::Verify;
    let (mut rd, mut wr) = tokio::io::split(s);
    let (count, waker) = crate::test_support::counting_waker();
    let mut close = std::pin::pin!(wr.shutdown());
    let mut cx = Context::from_waker(&waker);
    assert!(close.as_mut().poll(&mut cx).is_pending());
    assert!(rd.read_u8().now_or_never().is_none());
    drop(rd);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    peer.write_all(&tag[2..]).await.unwrap();
    assert!(count.load(Ordering::SeqCst) > 0, "shutdown stranded");
    close.now_or_never().unwrap().unwrap();
}

#[tokio::test]
async fn terminal_wake_shutdown_error_reaches_parked_reader() {
    let (rx, mut peer) = tokio::io::simplex(8);
    let carrier = tokio::io::join(rx, io::Cursor::new(vec![0u8; 1].into_boxed_slice()));
    let mut s = VmessStream::start(Box::new(carrier), vec![1], fixed_session()).unwrap();
    s.flush().await.unwrap();
    let (mut rd, mut wr) = tokio::io::split(s);
    let (count, waker) = crate::test_support::counting_waker();
    let mut read = std::pin::pin!(rd.read_u8());
    let mut cx = Context::from_waker(&waker);
    assert!(read.as_mut().poll(&mut cx).is_pending());
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let kind = wr.shutdown().await.unwrap_err().kind();
    assert_eq!(kind, io::ErrorKind::WriteZero);
    drop(wr);
    assert!(count.load(Ordering::SeqCst) > 0, "reader stranded");
    peer.write_u8(1).await.unwrap();
    assert_eq!(read.await.unwrap_err().kind(), kind);
}

#[tokio::test]
async fn terminal_wake_read_error_reaches_parked_flush() {
    let (_peer, tx) = tokio::io::simplex(1);
    let carrier = tokio::io::join(io::Cursor::new(vec![0; 18]), tokio::io::BufWriter::new(tx));
    let mut s = VmessStream::start(Box::new(carrier), vec![1], fixed_session()).unwrap();
    s.write_all(b"x").await.unwrap();
    assert!(s.wire.capacity() >= CHUNK_MAX_LEN);
    assert!(s.flush().now_or_never().is_none());
    assert_eq!(s.wire.capacity(), 0);
    let (mut rd, mut wr) = tokio::io::split(s);
    let (count, waker) = crate::test_support::counting_waker();
    let mut flush = std::pin::pin!(wr.flush());
    let mut cx = Context::from_waker(&waker);
    assert!(flush.as_mut().poll(&mut cx).is_pending());
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let kind = rd.read_u8().await.unwrap_err().kind();
    assert_eq!(kind, io::ErrorKind::InvalidData);
    drop(rd);
    assert!(count.load(Ordering::SeqCst) > 0, "flush stranded");
    assert_eq!(flush.await.unwrap_err().kind(), kind);
}

#[tokio::test]
async fn shutdown_seal_failure_is_sticky() {
    let mut s = response_stream(vec![], fixed_session());
    s.flush().await.unwrap();
    s.request.next = None;
    s.received = 1;
    let error = s.shutdown().await.unwrap_err();
    assert!(s.wire.is_empty() && s.received == 0);
    assert_eq!(s.flush().await.unwrap_err().kind(), error.kind());
}

/// The same wire bytes with a tampered response-header byte must fail
/// the response-header equality check, not silently relay.
#[tokio::test]
async fn test_response_header_mismatch_fails() {
    let session = Session {
        resp_header: 0x5b,
        ..fixed_session()
    };
    let wire = hex(RESP_HEADER_WIRE);
    assert!(response_stream(wire, session).read_u8().await.is_err());
}

#[tokio::test]
async fn a_truncated_vmess_response_does_not_identify_a_tunneled_group_hop() {
    let complete = hex(RESP_HEADER_WIRE);
    for routed_carrier in [false, true] {
        for end in [1, complete.len() - 1] {
            let session = Session {
                ambiguous_header_io: routed_carrier,
                ..fixed_session()
            };
            let mut stream = response_stream(complete[..end].to_vec(), session);
            let error = anyhow::Error::new(stream.read_u8().await.unwrap_err());
            let cause = error.root_cause().downcast_ref::<io::Error>().unwrap();
            assert_eq!(cause.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(crate::proxy::node_failure(&error), !routed_carrier);
        }
    }
}

#[test]
fn test_crc32_ieee() {
    // crc32.ChecksumIEEE("123456789") = 0xCBF43926 (classic vector).
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
}

#[test]
fn test_fnv1a32() {
    // fnv.New32a("hello") = 0x4f9f2cab.
    assert_eq!(fnv1a32(b"hello"), 0x4F9F_2CAB);
}

#[test]
fn test_chunk_nonce_layout() {
    let iv = [0x22; 16];
    let nonce = chunk_nonce(&iv, 0x0102);
    assert_eq!(nonce[..2], [0x01, 0x02]);
    assert_eq!(nonce[2..], [0x22; 10]);
}

#[tokio::test]
async fn test_body_chunk_roundtrip() {
    let session = fixed_session();
    let mut tx = BodyChunks::new(&session.req_key, &session.req_iv).unwrap();
    let mut rx = BodyChunks::new(&session.req_key, &session.req_iv).unwrap();
    for payload in [&b"hello vmess aead"[..], &vec![0xAB; CHUNK_MAX_LEN][..]] {
        let wire = tx.seal_chunk(payload).unwrap();
        let len = rx.decode_len([wire[0], wire[1]]) as usize;
        assert_eq!(len, payload.len() + GCM_TAG_LEN);
        let plain = rx.open_chunk(&mut &wire[2..], len).await.unwrap();
        assert_eq!(plain, payload);
    }
}

#[tokio::test]
async fn dropping_vmess_stream_closes_physical_transport() {
    let (physical, mut peer) = tokio::io::duplex(4096);
    let uuid = uuid::Uuid::parse_str(UUID).unwrap();
    let target = "93.184.216.34:53".parse().unwrap();
    let mut stream =
        VmessHandler::perform_handshake(uuid.as_bytes(), Box::new(physical), target, None, false)
            .unwrap();

    stream.stream.flush().await.unwrap();
    let mut first = [0];
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        peer.read_exact(&mut first),
    )
    .await
    .expect("VMess flush must write its request header")
    .unwrap();
    drop(stream);

    let mut rest = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        peer.read_to_end(&mut rest),
    )
    .await
    .expect("dropping the VMess stream must close its physical transport")
    .unwrap();
}

#[derive(Debug, Default)]
struct RecordedUpload {
    wire: Vec<u8>,
    delivered: usize,
    flushes: usize,
    marked: Vec<bool>,
}

#[derive(Debug)]
struct RecordingTransport(Arc<parking_lot::Mutex<RecordedUpload>>);

impl AsyncRead for RecordingTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for RecordingTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut log = self.0.lock();
        log.marked.push(relay_upload::is_terminator());
        log.wire.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut recording = self.0.lock();
        recording.delivered = recording.wire.len();
        recording.flushes += 1;
        recording.marked.push(relay_upload::is_terminator());
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[tokio::test]
async fn short_writes_reuse_scratch_until_explicit_flush() {
    const WRITES: usize = 64;
    const WRITE_SIZE: usize = 8192;
    let payload = vec![0xa5; WRITES * WRITE_SIZE];
    let recording = Arc::new(parking_lot::Mutex::new(RecordedUpload::default()));
    let header = b"request-header";
    let transport = RecordingTransport(recording.clone());
    let mut client =
        VmessStream::start(Box::new(transport), header.to_vec(), fixed_session()).unwrap();
    assert_eq!((client.wire.capacity(), client.recv.capacity()), (0, 0));
    assert!(client.read_u8().now_or_never().is_none());
    assert_eq!(recording.lock().delivered, header.len());
    assert_eq!((client.wire.capacity(), client.recv.capacity()), (0, 0));
    for chunk in payload.chunks(WRITE_SIZE) {
        assert_eq!(client.write(chunk).await.unwrap(), WRITE_SIZE);
    }
    assert_eq!(recording.lock().flushes, 1);
    assert!(client.wire.capacity() >= CHUNK_MAX_LEN);
    client.flush().await.unwrap();
    assert_eq!(client.wire.capacity(), 0);
    let wire_length = header.len() + payload.len() + WRITES * (2 + GCM_TAG_LEN);
    assert_eq!(recording.lock().delivered, wire_length);
    {
        let recording = recording.lock();
        assert_eq!(recording.flushes, 2);
        assert_eq!(&recording.wire[..header.len()], header);
        let mut body = BodyChunks::new(&fixed_session().req_key, &fixed_session().req_iv).unwrap();
        let mut wire = &recording.wire[header.len()..recording.delivered];
        let mut decoded = Vec::new();
        while !wire.is_empty() {
            let length = body.decode_len(wire[..2].try_into().unwrap()) as usize;
            wire = &wire[2..];
            decoded.extend(
                body.open_chunk(&mut wire, length)
                    .now_or_never()
                    .unwrap()
                    .unwrap(),
            );
        }
        assert_eq!(decoded, payload);
    }
    client.shutdown().await.unwrap();
    assert_eq!(recording.lock().delivered, wire_length + 2 + GCM_TAG_LEN);
    assert_eq!(recording.lock().flushes, 3);
}

#[tokio::test]
async fn nested_vmess_marks_only_termination_records() {
    let log = Arc::new(parking_lot::Mutex::new(RecordedUpload::default()));
    let wrap = |carrier| VmessStream::start(carrier, vec![1], fixed_session()).unwrap();
    let inner = wrap(Box::new(RecordingTransport(log.clone())));
    let mut app = wrap(Box::new(inner));
    app.write_all(b"normal").await.unwrap();
    app.flush().await.unwrap();
    assert!(log.lock().marked.iter().all(|v| !v));
    log.lock().marked.clear();
    app.shutdown().await.unwrap();
    assert!(log.lock().marked.starts_with(&[true, true]));
}

/// End-to-end over the WebSocket transport: a mock server parses the
/// real AEAD wire format — auth ID, sealed header length, sealed header
/// (version/option/security/address) — exactly like a sing-box/Xray
/// inbound would.
#[tokio::test]
async fn test_vmess_dial_over_ws_handshake() {
    use futures_util::StreamExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();

        // WebSocket messages need not be aligned with the AEAD header.
        let (mut input, mut output) = tokio::io::duplex(4096);
        let header_plain = tokio::select! {
            header = read_request_header(&mut input) => header,
            () = async {
                while let Some(Ok(frame)) = ws.next().await {
                    output.write_all(&frame.into_data()).await.unwrap();
                }
            } => panic!("incomplete WS header"),
        };
        assert_eq!(header_plain[0], VMESS_VERSION);
        assert_eq!(header_plain[34], REQUEST_OPTION);
        assert_eq!(header_plain[35] & 0x0f, SECURITY_AES128_GCM);
        assert_eq!(header_plain[37], CMD_TCP);
        // port first, then ATYP + address (V2Ray WriteAddressPort).
        assert_eq!(&header_plain[38..40], &[0x00, 0x50]);
        assert_eq!(header_plain[40], ATYP_VMESS.ipv4);
        assert_eq!(&header_plain[41..45], &[93, 184, 216, 34]);
        // fnv1a checksum over everything before it.
        let payload_end = header_plain.len() - 4;
        let sum = u32::from_be_bytes(header_plain[payload_end..].try_into().unwrap());
        assert_eq!(sum, fnv1a32(&header_plain[..payload_end]));
    });

    let mut node = vmess_at(endpoint, false);
    let ws = node.transport_mut().unwrap();
    ws.transport = "ws".into();
    ws.ws_path = Some("/vmess".into());
    node.id = node.derive_id();
    let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
    let mut ps = VmessHandler::new()
        .dial(&node, target, None, std::time::Duration::from_secs(3))
        .await
        .unwrap();

    ps.stream.flush().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}

/// A peer that answers the request with bytes that are not a sealed
/// response header is a rejected dial: the stream must report the
/// failure, not the EOF the dropped relay half would otherwise mean.
#[tokio::test]
async fn rejected_response_header_surfaces_as_stream_error() {
    let (physical, mut peer) = tokio::io::duplex(4096);
    let uuid = uuid::Uuid::parse_str(UUID).unwrap();
    let target = "93.184.216.34:53".parse().unwrap();
    let mut stream =
        VmessHandler::perform_handshake(uuid.as_bytes(), Box::new(physical), target, None, false)
            .unwrap();

    stream.stream.flush().await.unwrap();
    let mut first = [0];
    peer.read_exact(&mut first).await.unwrap();
    // 18 bytes: a full sealed length that does not authenticate.
    peer.write_all(&[0x5a; 18]).await.unwrap();
    drop(peer);

    let mut out = Vec::new();
    let error = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        stream.stream.read_to_end(&mut out),
    )
    .await
    .expect("the stream must settle once the relay fails")
    .expect_err("a rejected response header must not read as EOF");
    assert!(out.is_empty());
    assert!(crate::group::ScoreOutcome::from_io_error(&error).is_node_failure());
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[derive(Debug)]
struct ErrorOnEof(tokio::io::DuplexStream, Option<io::Error>);

impl AsyncRead for ErrorOnEof {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.0).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if buf.filled().len() == before && buf.remaining() != 0 => {
                Poll::Ready(self.1.take().map_or(Ok(()), Err))
            }
            result => result,
        }
    }
}

impl AsyncWrite for ErrorOnEof {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn response_header_eof_and_transport_failures_keep_scope_and_cause() {
    for (prefix_len, failure) in [
        (0, None),
        (3, None),
        (0, Some(io::ErrorKind::ConnectionReset)),
        (3, Some(io::ErrorKind::ConnectionReset)),
        (0, Some(io::ErrorKind::UnexpectedEof)),
    ] {
        let kind = failure.unwrap_or(io::ErrorKind::UnexpectedEof);
        let (physical, mut peer) = tokio::io::duplex(4096);
        let failure = failure.map(|kind| {
            if kind == io::ErrorKind::ConnectionReset {
                io::Error::from_raw_os_error(libc::ECONNRESET)
            } else {
                kind.into()
            }
        });
        let clean_eof = failure.is_none();
        let physical = Box::new(ErrorOnEof(physical, failure));
        let uuid = uuid::Uuid::parse_str(UUID).unwrap();
        let target = "93.184.216.34:53".parse().unwrap();
        let mut stream =
            VmessHandler::perform_handshake(uuid.as_bytes(), physical, target, None, false)
                .unwrap();

        stream.stream.flush().await.unwrap();
        peer.read_exact(&mut [0]).await.unwrap();
        peer.write_all(&[0x5a; 3][..prefix_len]).await.unwrap();
        // Leave the request side open so only the response read can fail.
        peer.shutdown().await.unwrap();

        let error = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            stream.stream.read(&mut [0; 1]),
        )
        .await
        .expect("header transport failure must settle the returned stream")
        .expect_err("an absent or partial response header must not read as clean EOF");
        assert_eq!(error.kind(), kind);
        let outcome = crate::group::ScoreOutcome::from_io_error(&error);
        if prefix_len == 0 && clean_eof {
            assert_eq!(outcome, crate::group::ScoreOutcome::Io(kind));
        } else {
            assert!(outcome.is_node_failure(), "{outcome:?}");
        }
        let error = anyhow::Error::new(error);
        let cause = error.root_cause().downcast_ref::<io::Error>().unwrap();
        assert_eq!(cause.kind(), kind);
        if kind == io::ErrorKind::ConnectionReset {
            assert_eq!(cause.raw_os_error(), Some(libc::ECONNRESET));
        }
    }
}

#[tokio::test]
async fn response_chunk_length_preserves_typed_carrier_failures_after_payload() {
    use crate::group::ScoreOutcome;
    use crate::proxy::error::IntermediateTargetFailure;
    use crate::proxy::{NodeFailure, PacketRejection, TargetFailure};

    let lower_refusal = crate::SharedError::fanout(
        TargetFailure(io::Error::from(io::ErrorKind::ConnectionRefused).into()).into(),
    );
    let episode = lower_refusal.episode().unwrap();
    let intermediate = IntermediateTargetFailure::io(
        2,
        io::Error::new(io::ErrorKind::ConnectionRefused, lower_refusal.clone()),
    );
    let target = io::Error::new(io::ErrorKind::ConnectionRefused, lower_refusal);
    let node_failure = || {
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            NodeFailure(io::Error::from_raw_os_error(libc::ECONNRESET).into()),
        )
    };

    for (failure, expected, length_prefix, terminal_chunk) in [
        (
            Some(intermediate),
            Some(ScoreOutcome::SharedNodeFailure(episode)),
            false,
            false,
        ),
        (Some(target), Some(ScoreOutcome::TargetFailure), true, false),
        (
            Some(node_failure()),
            Some(ScoreOutcome::NodeFailure),
            true,
            false,
        ),
        (
            Some(PacketRejection::Cancelled.into()),
            Some(ScoreOutcome::Cancelled),
            false,
            false,
        ),
        (None, None, false, false),
        (
            None,
            Some(ScoreOutcome::Io(io::ErrorKind::UnexpectedEof)),
            true,
            false,
        ),
        (
            Some(io::Error::from_raw_os_error(libc::ECONNRESET)),
            Some(ScoreOutcome::Io(io::ErrorKind::ConnectionReset)),
            false,
            false,
        ),
        (Some(node_failure()), None, false, true),
    ] {
        let kind = failure.as_ref().map(io::Error::kind);
        let (physical, mut peer) = tokio::io::duplex(4096);
        let mut stream = VmessStream::start(
            Box::new(ErrorOnEof(physical, failure)),
            hex(HEADER_WIRE),
            fixed_session(),
        )
        .unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            peer.write_all(&hex(RESP_HEADER_WIRE)).await.unwrap();
            let session = fixed_session();
            let mut body = BodyChunks::new(&session.resp_key, &session.resp_iv).unwrap();
            let payload = b"HTTP/1.1 200 OK";
            peer.write_all(&body.seal_chunk(payload).unwrap())
                .await
                .unwrap();
            let mut received = [0; b"HTTP/1.1 200 OK".len()];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, payload);
            assert!(stream.recv.capacity() > 0);
            assert!(stream.read_u8().now_or_never().is_none());
            assert_eq!(stream.recv.capacity(), 0);

            if terminal_chunk {
                peer.write_all(&body.seal_chunk(b"").unwrap())
                    .await
                    .unwrap();
            } else if length_prefix {
                peer.write_all(&body.seal_chunk(b"next").unwrap()[..1])
                    .await
                    .unwrap();
            }
            // Keep the request side open so the lower read determines the result.
            peer.shutdown().await.unwrap();

            let result = stream.read(&mut [0; 1]).await;
            if let Some(expected) = expected {
                let error = result.expect_err("response length failure became EOF");
                assert_eq!(error.kind(), kind.unwrap_or(io::ErrorKind::UnexpectedEof));
                assert_eq!(ScoreOutcome::from_io_error(&error), expected);
            } else {
                assert_eq!(result.unwrap(), 0);
                stream.shutdown().await.unwrap();
                let mut expected = hex(HEADER_WIRE);
                let mut upload = BodyChunks::new(&session.req_key, &session.req_iv).unwrap();
                expected.extend(upload.seal_chunk(&[]).unwrap());
                let mut sent = Vec::new();
                drop(stream);
                peer.read_to_end(&mut sent).await.unwrap();
                assert_eq!(sent, expected);
            }
        })
        .await
        .expect("VMess payload and terminal read must settle");
    }
}

async fn read_request_header(wire: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let cmd_key = VmessHandler::derive_cmd_key(uuid::Uuid::parse_str(UUID).unwrap().as_bytes());
    let mut prefix = [0u8; 16 + 18 + 8];
    wire.read_exact(&mut prefix).await.unwrap();
    let auth_id: [u8; 16] = prefix[..16].try_into().unwrap();
    let conn_nonce: [u8; 8] = prefix[34..].try_into().unwrap();
    let extra: [&[u8]; 2] = [&auth_id, &conn_nonce];
    let len_plain = VmessHandler::open_aad(
        &kdf16(&cmd_key, KDF_SALT_HEADER_LEN_KEY, &extra),
        &kdf12(&cmd_key, KDF_SALT_HEADER_LEN_IV, &extra),
        &prefix[16..34],
        &auth_id,
    )
    .unwrap();
    let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    let mut sealed = vec![0u8; header_len + GCM_TAG_LEN];
    wire.read_exact(&mut sealed).await.unwrap();
    VmessHandler::open_aad(
        &kdf16(&cmd_key, KDF_SALT_HEADER_KEY, &extra),
        &kdf12(&cmd_key, KDF_SALT_HEADER_IV, &extra),
        &sealed,
        &auth_id,
    )
    .unwrap()
}

async fn read_first_chunk(wire: &mut (impl AsyncRead + Unpin), header: &[u8]) -> Vec<u8> {
    let mut upload = upload_chunks(header);
    read_upload_chunk(wire, &mut upload).await
}

fn upload_chunks(header: &[u8]) -> BodyChunks {
    BodyChunks::new(
        header[17..33].try_into().unwrap(),
        header[1..17].try_into().unwrap(),
    )
    .unwrap()
}

async fn read_upload_chunk(
    wire: &mut (impl AsyncRead + Unpin),
    upload: &mut BodyChunks,
) -> Vec<u8> {
    let mut len = [0u8; 2];
    wire.read_exact(&mut len).await.unwrap();
    let length = upload.decode_len(len) as usize;
    upload.open_chunk(wire, length).await.unwrap()
}

fn response_wire(header: &[u8], payload: &[u8]) -> Vec<u8> {
    let resp_key: [u8; 16] = Sha256::digest(&header[17..33])[..16].try_into().unwrap();
    let resp_iv: [u8; 16] = Sha256::digest(&header[1..17])[..16].try_into().unwrap();
    let response = [header[33], 0, 0, 0];
    let mut reply = VmessHandler::seal_aad(
        &kdf16(&resp_key, KDF_SALT_RESP_LEN_KEY, &[]),
        &kdf12(&resp_iv, KDF_SALT_RESP_LEN_IV, &[]),
        &(response.len() as u16).to_be_bytes(),
        &[],
    );
    reply.extend(VmessHandler::seal_aad(
        &kdf16(&resp_key, KDF_SALT_RESP_KEY, &[]),
        &kdf12(&resp_iv, KDF_SALT_RESP_IV, &[]),
        &response,
        &[],
    ));
    reply.extend(
        BodyChunks::new(&resp_key, &resp_iv)
            .unwrap()
            .seal_chunk(payload)
            .unwrap(),
    );
    reply
}

/// A minimal AEAD server on the far end of a tunneled carrier: it opens the
/// sealed request and one body chunk, then answers with a response header
/// and one body chunk.
#[tokio::test]
async fn dial_over_relays_through_the_carrier() {
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let header = read_request_header(&mut server).await;
        assert_eq!(
            &header[37..45],
            &[CMD_TCP, 0x00, 0x50, ATYP_VMESS.ipv4, 93, 184, 216, 34]
        );
        assert_eq!(read_first_chunk(&mut server, &header).await, *b"ping");

        server
            .write_all(&response_wire(&header, b"pong"))
            .await
            .unwrap();
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.ok();
    });

    let mut node = vmess_at("198.51.100.1:443".parse().unwrap(), false);
    node.host = "must-not-resolve.invalid".into();
    node.id = node.derive_id();
    let runtime = crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap();
    let mut stream = VmessHandler::new()
        .dial_over(
            runtime,
            Box::new(client),
            "93.184.216.34:80".parse().unwrap(),
            None,
            TunnelDialOptions::new(std::time::Duration::from_secs(3)),
        )
        .await
        .unwrap();
    stream.stream.write_all(b"ping").await.unwrap();
    stream.stream.flush().await.unwrap();
    let mut reply = [0u8; 4];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.stream.read_exact(&mut reply),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&reply, b"pong");
    drop(stream);
    tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}

fn vmess_at(address: SocketAddr, uot: bool) -> Node {
    let mut node = chain_vmess_node();
    node.host = address.ip().to_string();
    node.address = address.to_string();
    node.port = address.port();
    node.vmess_mut().unwrap().udp_over_tcp = uot;
    node.id = node.derive_id();
    node
}

fn chain_vmess_node() -> Node {
    crate::test_support::node(
        "vmess",
        "192.0.2.1",
        1080,
        honk_config::node::OutboundConfig::Vmess(honk_config::node::VmessConfig {
            uuid: Some(UUID.into()),
            ..Default::default()
        }),
    )
}

async fn accept_socks_for_vmess(listener: &tokio::net::TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    let mut request = [0; 10];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(request, [5, 1, 0, 1, 192, 0, 2, 1, 4, 56]);
    stream
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    stream
}

#[tokio::test]
async fn vmess_header_reset_after_open_respects_configured_chain_ownership() {
    use crate::group::{OwnedTarget, RoutedTarget, ScoreOutcome};
    use crate::proxy::{DialFailureScope, ProxyRegistry, dial_failure_scope};
    use crate::runtime::OutboundRuntimeRegistry;
    use crate::test_support::{assert_score_failure_scope, chain, socks5};
    use honk_config::group_graph::{Composed, compose};
    use std::time::Duration;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = socks5("front", "127.0.0.1", listener.local_addr().unwrap().port());
    let vmess = chain_vmess_node();
    let configured = chain(&[&front, &vmess]);
    let Composed::Routed(route) = compose(configured.id, &[front.id, vmess.id], [vmess.id]) else {
        panic!("expected a route with the same physical hops as the chain");
    };
    let standalone = OwnedTarget::node(configured.clone());
    let mut routed = OwnedTarget::node(configured.clone());
    routed.route = Some(Box::new(RoutedTarget {
        route,
        hop_names: [front.name.clone(), vmess.name.clone()].into(),
    }));
    let generation = Arc::new(OutboundRuntimeRegistry::build(&[configured, front, vmess]).unwrap());
    let registry = ProxyRegistry::default_resolver().unwrap();

    for (owned, expected, projected, hard_failures) in [
        (
            &standalone,
            ScoreOutcome::NodeFailure,
            ScoreOutcome::NodeFailure,
            1,
        ),
        (
            &routed,
            ScoreOutcome::Io(io::ErrorKind::ConnectionReset),
            ScoreOutcome::RouteFailure,
            0,
        ),
    ] {
        let client = async {
            let mut stream = registry
                .dial_ref(
                    Arc::clone(&generation),
                    owned.dial_ref(),
                    "127.0.0.1:8080".parse().unwrap(),
                    None,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            stream.stream.write_all(b"ping").await.unwrap();
            stream.stream.read(&mut [0]).await.unwrap_err()
        };
        let peer = async {
            let mut stream = accept_socks_for_vmess(&listener).await;
            let header = read_request_header(&mut stream).await;
            assert_eq!(
                &header[37..45],
                &[CMD_TCP, 31, 144, ATYP_VMESS.ipv4, 127, 0, 0, 1]
            );
            assert_eq!(read_first_chunk(&mut stream, &header).await, *b"ping");
            stream.set_zero_linger().unwrap();
        };
        let (error, ()) =
            tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(client, peer) })
                .await
                .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(dial_failure_scope(&error), DialFailureScope::Unattributed);
        let outcome = ScoreOutcome::from_io_error(&error);
        assert_eq!(outcome, expected);
        let score = owned.score_failure(outcome, &error);
        assert_eq!(score, projected);
        assert_score_failure_scope(&owned.node, &[score], true, hard_failures, hard_failures);
        let error = anyhow::Error::new(error);
        let cause = error.root_cause().downcast_ref::<io::Error>().unwrap();
        assert_eq!(cause.raw_os_error(), Some(libc::ECONNRESET));
    }
    generation.shutdown().await;
}

#[tokio::test]
async fn three_hop_vmess_attributes_a_bad_header_but_not_a_socks_carrier_reset() {
    use crate::group::{OwnedTarget, RoutedTarget, ScoreOutcome};
    use crate::proxy::{DialFailureScope, ProxyRegistry, dial_failure_scope, failed_hop};
    use crate::runtime::OutboundRuntimeRegistry;
    use crate::test_support::{TCP_TARGET, socks5};
    use honk_config::group_graph::{Composed, compose};
    use std::time::Duration;
    use tokio::net::TcpListener;

    for corrupt in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = socks5("front", "127.0.0.1", listener.local_addr().unwrap().port());
        let mid = chain_vmess_node();
        let exit = socks5("exit", "192.0.2.2", 1081);
        let Composed::Routed(route) = compose(front.id, &[front.id], [mid.id, exit.id]) else {
            panic!("expected three hops");
        };
        let mut owned = OwnedTarget::node(front.clone());
        owned.route = Some(Box::new(RoutedTarget {
            route,
            hop_names: [front.name.clone(), mid.name.clone(), exit.name.clone()].into(),
        }));
        let middle_id = mid.id;
        let generation = Arc::new(OutboundRuntimeRegistry::build(&[front, mid, exit]).unwrap());
        let registry = ProxyRegistry::default_resolver().unwrap();
        let server = async {
            let mut stream = accept_socks_for_vmess(&listener).await;

            let header = read_request_header(&mut stream).await;
            assert_eq!(
                &header[37..45],
                &[CMD_TCP, 4, 57, ATYP_VMESS.ipv4, 192, 0, 2, 2]
            );
            // The final SOCKS handler is awaiting its greeting reply, not writing.
            assert_eq!(read_first_chunk(&mut stream, &header).await, [5, 1, 0]);
            if corrupt {
                let resp_key = Sha256::digest(&header[17..33]);
                let resp_iv = Sha256::digest(&header[1..17]);
                let mut len = VmessHandler::seal_aad(
                    &kdf16(&resp_key[..16], KDF_SALT_RESP_LEN_KEY, &[]),
                    &kdf12(&resp_iv[..16], KDF_SALT_RESP_LEN_IV, &[]),
                    &4u16.to_be_bytes(),
                    &[],
                );
                len[2] ^= 1;
                stream.write_all(&len).await.unwrap();
            } else {
                stream.set_zero_linger().unwrap();
            }
        };
        let dial = registry.dial_ref(
            Arc::clone(&generation),
            owned.dial_ref(),
            TCP_TARGET.parse().unwrap(),
            None,
            Duration::from_secs(2),
        );
        let (result, ()) =
            tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(dial, server) })
                .await
                .unwrap();
        let error = result.unwrap_err();
        if corrupt {
            assert_eq!(dial_failure_scope(error.as_ref()), DialFailureScope::Hop(1));
            let located = failed_hop(&error).unwrap();
            assert_eq!((located.hop, located.node), (1, middle_id));
            assert_eq!(owned.failure_owner(&error), Some(middle_id));
            assert!(ScoreOutcome::from_error(&error).is_node_failure());
        } else {
            assert_eq!(
                dial_failure_scope(error.as_ref()),
                DialFailureScope::Unattributed
            );
            assert_eq!(owned.failure_owner(&error), None);
            let cause = error.root_cause().downcast_ref::<io::Error>().unwrap();
            assert_eq!(cause.raw_os_error(), Some(libc::ECONNRESET));
            assert!(!ScoreOutcome::from_error(&error).is_node_failure());
        }
        generation.shutdown().await;
    }
}

mod vmess_uot;
mod websocket;

#[tokio::test]
async fn runtime_shutdown_has_no_vmess_task_to_join() -> anyhow::Result<()> {
    let owner = Arc::new(crate::runtime::TaskOwner::production());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let physical = TcpStream::connect(listener.local_addr()?).await?;
    let (mut peer, _) = listener.accept().await?;
    let mut stream = owner
        .scope(async { VmessStream::start(Box::new(physical), vec![1], fixed_session()) })
        .await?;
    stream.flush().await?;
    assert_eq!(peer.read_u8().await?, 1);
    owner.close().await;
    // The caller, not an owned background task, now holds the carrier.
    drop(stream);
    assert_eq!(peer.read(&mut [0]).await?, 0);
    Ok(())
}

#[tokio::test]
async fn deferred_request_observation_follows_header_flush_not_stream_construction()
-> anyhow::Result<()> {
    use crate::proxy::request_observation_support::{milestones, observed};
    use crate::runtime::flow_observation::Milestone::TargetRequestSent;
    let (observer, events) = observed();
    let (wire, mut peer) = tokio::io::duplex(4096);
    let uuid = uuid::Uuid::parse_str(UUID)?;
    let dst = "127.0.0.1:80".parse()?;
    let mut stream = observer.sync_scope(|| {
        VmessHandler::perform_handshake(uuid.as_bytes(), Box::new(wire), dst, None, false)
    })?;
    assert!(events.lock().is_empty());
    stream.stream.flush().await?;
    peer.read_u8().await?;
    assert_eq!(milestones(&events.lock(), TargetRequestSent), 1);
    drop(stream);
    peer.read_to_end(&mut Vec::new()).await?;
    Ok(())
}
