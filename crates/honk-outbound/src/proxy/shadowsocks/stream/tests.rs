use super::*;
use crate::proxy::shadowsocks::tests::{CARRY_COMPACTION, DRAIN_SHIFT, PLAIN_COMPACTION};
use crate::proxy::shadowsocks::{
    CHUNK_MAX_LEN, CipherConf, ShadowsocksHandler, decrypt_chunks_in_place, hkdf_sha1_derive,
    increment_nonce,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const METHOD: &str = "aes-128-gcm";
const PASSWORD: &str = "test-password";

thread_local! {
    pub(super) static STAGING_TO_CALLER: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn ciphers(master: &[u8], c2s_salt: &[u8], s2c_salt: &[u8]) -> (AeadCipher, AeadCipher) {
    let conf = CipherConf::for_method(METHOD).unwrap();
    let mut c2s_subkey = vec![0u8; conf.key_len];
    hkdf_sha1_derive(master, c2s_salt, &mut c2s_subkey);
    let mut s2c_subkey = vec![0u8; conf.key_len];
    hkdf_sha1_derive(master, s2c_salt, &mut s2c_subkey);
    (
        AeadCipher::new(METHOD, &c2s_subkey).unwrap(),
        AeadCipher::new(METHOD, &s2c_subkey).unwrap(),
    )
}

fn legacy_stream(
    server: TcpStream,
    send_cipher: AeadCipher,
    recv_cipher: AeadCipher,
) -> SsStream<TcpStream> {
    SsStream::new(server, send_cipher, [0u8; 12], recv_cipher, [0u8; 12])
}

fn wire_stream(recv: AeadCipher) -> (SsStream<Box<dyn AsyncReadWrite>>, tokio::io::DuplexStream) {
    let (io, peer) = tokio::io::duplex(2 * RECV_BUF_CAP);
    let boxed: Box<dyn AsyncReadWrite> = Box::new(io);
    let send = AeadCipher::new(METHOD, &[7; 16]).unwrap();
    (SsStream::new(boxed, send, [0; 12], recv, [0; 12]), peer)
}

fn record(cipher: &AeadCipher, nonce: &mut [u8; 12], payload: &[u8], wire: &mut Vec<u8>) {
    let len = u16::try_from(payload.len()).unwrap().to_be_bytes();
    for part in [len.as_slice(), payload] {
        cipher.seal_into(nonce, part, wire).unwrap();
        increment_nonce(nonce);
    }
}

#[tokio::test]
async fn idle_batches_release_and_ready_batches_reuse() {
    let cipher = || AeadCipher::new(METHOD, &[7; 16]).unwrap();
    let (mut stream, mut peer) = wire_stream(cipher());
    let capacities = |s: &SsStream<Box<dyn AsyncReadWrite>>| {
        (s.codec.send_buf.capacity(), s.codec.recv_buf.capacity())
    };
    assert_eq!(capacities(&stream), (0, 0));
    let mut nonce = [0; 12];
    let mut warm = None;
    for _ in 0..4 {
        let mut wire = Vec::new();
        record(&cipher(), &mut nonce, b"payload", &mut wire);
        record(&cipher(), &mut nonce, b"tail", &mut wire);
        peer.write_all(&wire).await.unwrap();
        stream.write_all(b"payload").await.unwrap();
        assert_eq!(stream.read(&mut [0; 42]).await.unwrap(), 7);
        assert_eq!(stream.codec.carry, 1);
        stream.read_exact(&mut [0; 4]).await.unwrap();
        assert_eq!(capacities(&stream), (SEND_BUF_CAP, RECV_BUF_CAP));
        let pointers = (
            stream.codec.send_buf.as_ptr(),
            stream.codec.recv_buf.as_ptr(),
        );
        assert_eq!(*warm.get_or_insert(pointers), pointers);
    }
    stream.flush().await.unwrap();
    assert!(futures_util::poll!(std::pin::pin!(stream.read(&mut [0]))).is_pending());
    assert_eq!(capacities(&stream), (0, 0));
}

#[tokio::test]
async fn staging_moves_only_later_plaintext_and_shifts_the_tail_once() {
    use crate::proxy::shadowsocks::aead2022::Ss2022Method;

    let method = Ss2022Method::new("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA==").unwrap();
    for (legacy, caller) in [
        (false, 1),
        (false, 17),
        (false, 65535),
        (false, 65536),
        (true, 17),
    ] {
        let cipher = || {
            if legacy {
                AeadCipher::new(METHOD, &[7; 16]).unwrap()
            } else {
                method.aead(&method.session_subkey(&[7; 16])).unwrap()
            }
        };
        let (mut stream, mut peer) = wire_stream(cipher());
        let (size, tail, nonce_at_tail) = if legacy {
            (2 * CHUNK_MAX_LEN + 37, 3, 6)
        } else {
            (65535, 8159, 3)
        };
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut nonce = [0; 12];
        let mut wire = Vec::new();
        let key = cipher();
        if legacy {
            seal_chunks_into(&key, &mut nonce, &payload, &mut wire).unwrap();
        } else {
            record(&key, &mut nonce, &payload, &mut wire);
        }
        let split = wire.len() + tail;
        let next = vec![0x6d; 9000];
        record(&key, &mut nonce, &next, &mut wire);
        peer.write_all(&wire[..split]).await.unwrap();
        PLAIN_COMPACTION.set(0);
        CARRY_COMPACTION.set(0);
        DRAIN_SHIFT.set(0);
        let mut out = vec![0; caller];
        let mut received = Vec::new();
        while received.len() < size {
            let n = stream.read(&mut out).await.unwrap();
            assert_ne!(n, 0);
            received.extend_from_slice(&out[..n]);
            if received.len() < size {
                assert_eq!(
                    DRAIN_SHIFT.get(),
                    0,
                    "unread plaintext still owns the batch"
                );
            }
        }
        assert_eq!(received, payload);
        let moves = (
            PLAIN_COMPACTION.get(),
            CARRY_COMPACTION.get(),
            DRAIN_SHIFT.get(),
        );
        let mut expected_nonce = [0; 12];
        expected_nonce[0] = nonce_at_tail;
        assert_eq!(stream.codec.recv_nonce, expected_nonce);
        assert_eq!(stream.codec.recv_pending_len, (!legacy).then_some(9000));
        assert_eq!(
            moves,
            (if legacy { size - CHUNK_MAX_LEN } else { 0 }, 0, tail),
            "staging moves"
        );
        peer.write_all(&wire[split..]).await.unwrap();
        drop(peer);
        received.clear();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, next);
        assert_eq!(stream.codec.recv_nonce, nonce);
    }
}

#[tokio::test]
async fn fill_buf_drains_without_copy() {
    use tokio::io::AsyncBufReadExt;

    let method = crate::proxy::shadowsocks::aead2022::Ss2022Method::new(
        "2022-blake3-aes-128-gcm",
        "AAAAAAAAAAAAAAAAAAAAAA==",
    )
    .unwrap();
    let cipher = || method.aead(&method.session_subkey(&[7; 16])).unwrap();
    let first: Vec<_> = (0..65535).map(|i| (i % 251) as u8).collect();
    let second = vec![0x6d; 9000];
    let mut nonce = [0; 12];
    let mut wire = Vec::new();
    record(&cipher(), &mut nonce, &first, &mut wire);
    record(&cipher(), &mut nonce, &second, &mut wire);
    for (mode, expected_copies) in [("read", 65535), ("buffered", 0), ("interleaved", 9)] {
        let (mut stream, mut peer) = wire_stream(cipher());
        peer.write_all(&wire[..RECV_BUF_CAP]).await.unwrap();
        let mut plain = vec![0; first.len()];
        STAGING_TO_CALLER.set(0);
        if mode == "read" {
            stream.read_exact(&mut plain[..1]).await.unwrap();
            stream.read_exact(&mut plain[1..]).await.unwrap();
        } else {
            let mut pos = 0;
            for step in [0, 1, 17] {
                let slice = stream.fill_buf().await.unwrap();
                assert_eq!(slice, &first[pos..]);
                plain[pos..pos + step].copy_from_slice(&slice[..step]);
                Pin::new(&mut stream).consume(step);
                pos += step;
            }
            if mode == "interleaved" {
                stream.read_exact(&mut plain[pos..pos + 9]).await.unwrap();
                pos += 9;
            }
            let rest = stream.fill_buf().await.unwrap();
            plain[pos..].copy_from_slice(rest);
            let n = rest.len();
            Pin::new(&mut stream).consume(n);
        }
        assert_eq!(plain, first);
        let copies = STAGING_TO_CALLER.get();
        assert_eq!(
            (
                stream.codec.carry_start,
                stream.codec.carry,
                stream.codec.recv_pending_len,
                stream.codec.recv_nonce[0]
            ),
            (0, 8159, Some(9000), 3)
        );
        assert_eq!(copies, expected_copies, "staging-to-caller copy bytes");
        peer.write_all(&wire[RECV_BUF_CAP..]).await.unwrap();
        drop(peer);
        assert_eq!(stream.fill_buf().await.unwrap(), second);
        Pin::new(&mut stream).consume(second.len());
        assert!(stream.fill_buf().await.unwrap().is_empty());
        assert_eq!(stream.codec.recv_nonce, nonce);
    }
}

#[tokio::test]
async fn buffered_owners_outlive_the_erased_socket_in_attachment_order() {
    use crate::proxy::ProxyStream;
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};

    struct Owner(u8, UnixStream, Arc<Mutex<Vec<(u8, bool)>>>);
    impl Drop for Owner {
        fn drop(&mut self) {
            let closed = matches!(self.1.read(&mut [0]), Ok(0));
            self.2.lock().unwrap().push((self.0, closed));
        }
    }
    let (socket, peer) = UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    let carrier: Box<dyn AsyncReadWrite> =
        Box::new(tokio::net::UnixStream::from_std(socket).unwrap());
    let cipher = || AeadCipher::new(METHOD, &[7; 16]).unwrap();
    let codec = SsStream::new(carrier, cipher(), [0; 12], cipher(), [0; 12]);
    let observed = Arc::new(Mutex::new(Vec::new()));
    let mut proxy = ProxyStream::new(Box::new(codec), "127.0.0.1:80".parse().unwrap(), None)
        .with_owner(Owner(1, peer.try_clone().unwrap(), observed.clone()))
        .with_owner(Owner(2, peer, observed.clone()));
    assert!(proxy.buffered_duplex_mut().is_some());
    let (reader, writer) = tokio::io::split(proxy.into_boxed_io());
    drop(writer);
    assert!(observed.lock().unwrap().is_empty());
    drop(reader);
    assert_eq!(*observed.lock().unwrap(), [(1, true), (2, true)]);
}

#[tokio::test]
async fn empty_records_yield_progress_or_real_eof() {
    for last in [b"".as_slice(), b"x"] {
        let cipher = || AeadCipher::new(METHOD, &[7; 16]).unwrap();
        let (mut stream, mut peer) = wire_stream(cipher());
        let mut wire = Vec::new();
        let mut nonce = [0; 12];
        let key = cipher();
        for _ in 0..=RECV_BUF_CAP / 34 {
            record(&key, &mut nonce, b"", &mut wire);
        }
        if !last.is_empty() {
            record(&key, &mut nonce, last, &mut wire);
        }
        peer.write_all(&wire).await.unwrap();
        drop(peer);
        let local = tokio::task::LocalSet::new();
        let reader = local.spawn_local(async move {
            let mut out = [0; 1];
            let n = stream.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], last);
            assert_eq!(stream.codec.recv_nonce, nonce);
            assert_eq!(stream.read(&mut out).await.unwrap(), 0);
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), local.run_until(reader))
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn staged_tail_distinguishes_truncation_from_failed_authentication() {
    let cipher = || AeadCipher::new(METHOD, &[7; 16]).unwrap();
    let mut wire = Vec::new();
    let mut nonce = [0; 12];
    record(&cipher(), &mut nonce, b"first", &mut wire);
    let first = wire.len();
    record(&cipher(), &mut nonce, b"second", &mut wire);
    let end = wire.len();
    for keep in [first + 1, first + 17, first + 18, first + 21, end - 1] {
        let (mut stream, mut peer) = wire_stream(cipher());
        peer.write_all(&wire[..keep]).await.unwrap();
        let mut out = [0; 17];
        drop(peer);
        let n = stream.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"first");
        let error = stream.read(&mut out).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(
            !error
                .get_ref()
                .is_some_and(|e| e.is::<crate::proxy::NodeFailure>())
        );
    }
    let (mut stream, mut peer) = wire_stream(cipher());
    peer.write_all(&wire[..end - 1]).await.unwrap();
    let mut out = [0; 17];
    let n = stream.read(&mut out).await.unwrap();
    assert_eq!(&out[..n], b"first");
    peer.write_all(&[wire[end - 1] ^ 1]).await.unwrap();
    drop(peer);
    let error = stream.read(&mut out).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.get_ref().unwrap().is::<crate::proxy::NodeFailure>());
    assert_eq!(
        (stream.codec.recv_pending_len, stream.codec.recv_nonce[0]),
        (Some(6), 3)
    );
}

#[tokio::test]
async fn pending_read_releases_caller_and_publishes_only_the_unfilled_prefix() {
    let cipher = || AeadCipher::new(METHOD, &[7; 16]).unwrap();
    let (mut stream, mut peer) = wire_stream(cipher());
    let mut wire = Vec::new();
    record(&cipher(), &mut [0; 12], b"one", &mut wire);
    assert!(matches!(
        futures_util::poll!(std::pin::pin!(stream.read(&mut []))),
        Poll::Ready(Ok(0))
    ));
    peer.write_all(&wire[..20]).await.unwrap();
    let mut old = [0; 64];
    assert!(futures_util::poll!(std::pin::pin!(stream.read(&mut old))).is_pending());
    old.fill(0xff);
    assert_eq!(
        (stream.codec.recv_pending_len, stream.codec.recv_nonce[0]),
        (Some(3), 1)
    );
    peer.write_all(&wire[20..]).await.unwrap();
    let mut next = [0; 64];
    let mut out = ReadBuf::new(&mut next);
    out.put_slice(b"prefix:");
    std::future::poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut out))
        .await
        .unwrap();
    assert_eq!(out.filled(), b"prefix:one");
    let mut nonce = [0; 12];
    nonce[0] = 2;
    wire.clear();
    record(&cipher(), &mut nonce, b"two", &mut wire);
    peer.write_all(&wire).await.unwrap();
    std::future::poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut out))
        .await
        .unwrap();
    assert_eq!(out.filled(), b"prefix:onetwo");
    assert_eq!(stream.codec.recv_nonce, nonce);
    assert_eq!(old, [0xff; 64]);
}

#[tokio::test]
async fn caller_carry_is_copied_once_across_pending_reads() {
    let mut copies = Vec::new();
    for (r, truncate) in [(0, false), (3, false), (20, false), (3, true), (20, true)] {
        let cipher = || AeadCipher::new(METHOD, &[7; 16]).unwrap();
        let (io, mut peer) = tokio::io::duplex(256);
        let transport: Box<dyn AsyncReadWrite> = Box::new(io);
        let mut stream = SsStream::new(transport, cipher(), [0; 12], cipher(), [0; 12]);
        let (a, b) = (b"first", b"second");
        let mut nonce = [0; 12];
        let (mut prefix, mut next) = (Vec::new(), Vec::new());
        seal_chunks_into(&cipher(), &mut nonce, a, &mut prefix).unwrap();
        seal_chunks_into(&cipher(), &mut nonce, b, &mut next).unwrap();
        prefix.extend_from_slice(&next[..r]);
        peer.write_all(&prefix).await.unwrap();
        let mut out = [0; 128];
        super::super::CARRY_BYTES.set(0);
        let n = stream.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], a);
        copies.push(super::super::CARRY_BYTES.get());
        assert_eq!(
            stream.codec.recv_pending_len,
            (r >= 18).then_some(b.len() as u16)
        );
        assert_eq!(stream.codec.recv_nonce[0], 2 + u8::from(r >= 18));
        assert!(futures_util::poll!(std::pin::pin!(stream.read(&mut out))).is_pending());
        if truncate {
            drop(peer);
            assert_eq!(
                stream.read(&mut out).await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        } else {
            peer.write_all(&next[r..]).await.unwrap();
            let n = stream.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], b);
            assert_eq!(&stream.codec.recv_nonce[..], &nonce);
            drop(peer);
            assert_eq!(stream.read(&mut out).await.unwrap(), 0);
        }
    }
    assert_eq!(copies, [0, 3, 20, 3, 20], "caller carry bytes copied");
}

#[tokio::test]
async fn truncated_tail_and_eof_in_one_read_turn_report_unexpected_eof() {
    let cipher = || AeadCipher::new(METHOD, &[7; 16]).unwrap();
    let (io, mut peer) = tokio::io::duplex(64);
    let transport: Box<dyn AsyncReadWrite> = Box::new(io);
    let mut stream = SsStream::new(transport, cipher(), [0; 12], cipher(), [0; 12]);
    peer.write_all(&[1, 2]).await.unwrap();
    drop(peer);
    let mut byte = [0];
    let read = futures_util::poll!(std::pin::pin!(stream.read(&mut byte)));
    assert!(matches!(read, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof));
}

#[tokio::test]
async fn authenticated_stream_corruption_is_a_node_failure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let (send, recv) = ciphers(&master, &[7; 16], &[9; 16]);
    let mut stream = legacy_stream(client, send, recv);
    stream.codec.recv_buf.resize(RECV_BUF_CAP, 0);
    stream.codec.recv_buf[0] = b'x';
    stream.codec.plain_end = 1;
    assert_eq!(stream.read_u8().await.unwrap(), b'x');
    assert_eq!(stream.codec.recv_buf.capacity(), RECV_BUF_CAP);
    peer.write_all(&[0; 18]).await.unwrap();
    let error = tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut [0; 18]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(stream.codec.recv_buf.capacity(), 0);
    assert_eq!(
        crate::group::ScoreOutcome::from_io_error(&error),
        crate::group::ScoreOutcome::NodeFailure
    );
}

/// AsyncWrite contract: a peer that accepts only a few bytes at a time
/// (forcing Pending flushes) must still receive a byte-exact stream,
/// and a write issued after a Pending must not lose or duplicate data.
#[tokio::test]
async fn poll_write_contract_under_backpressure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let c2s_salt = vec![7u8; conf.salt_len];
    let s2c_salt = vec![9u8; conf.salt_len];
    let (send_cipher, peer_read_cipher) = ciphers(&master, &c2s_salt, &s2c_salt);

    let peer_salt = c2s_salt;
    let peer = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // Slow reader: tiny reads with a delay so the writer's flush
        // path repeatedly hits Pending.
        let mut plain_seen = Vec::new();
        let mut buf = vec![0u8; RECV_BUF_CAP];
        let mut carry = 0usize;
        let mut pending_len = None;
        let mut nonce = [0u8; 12];
        let conf = CipherConf::for_method(METHOD).unwrap();
        let m = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
        let mut subkey = vec![0u8; conf.key_len];
        hkdf_sha1_derive(&m, &peer_salt, &mut subkey);
        let read_cipher = AeadCipher::new(METHOD, &subkey).unwrap();
        loop {
            let end = (carry + 977).min(buf.len());
            let n = sock.read(&mut buf[carry..end]).await.unwrap();
            if n == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            let total = carry + n;
            let (out_len, rest) = decrypt_chunks_in_place(
                &read_cipher,
                &mut nonce,
                &mut pending_len,
                &mut buf,
                total,
                conf.tag_len,
            )
            .unwrap();
            plain_seen.extend_from_slice(&buf[..out_len]);
            if rest > 0 {
                buf.copy_within(out_len..out_len + rest, 0);
            }
            carry = rest;
            if plain_seen.len() >= 300_000 {
                break;
            }
        }
        let expected: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(plain_seen, expected);
    });

    let client = TcpStream::connect(addr).await.unwrap();
    let mut stream = legacy_stream(client, send_cipher, peer_read_cipher);
    let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    // Many writes of varying size; write_all retries transparently.
    let mut off = 0;
    for chunk in [100_000usize, 1, 77, 150_000, 49_922] {
        let end = (off + chunk).min(payload.len());
        stream.write_all(&payload[off..end]).await.unwrap();
        off = end;
    }
    assert_eq!(off, payload.len());
    stream.flush().await.unwrap();
    drop(stream);
    peer.await.unwrap();
}

/// Legacy AEAD: a server that sends its response salt only AFTER the
/// first client payload chunk (the strictest valid behavior) must not
/// deadlock dial() and must receive that first chunk.
#[tokio::test]
async fn legacy_deferred_response_salt() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conf = CipherConf::for_method(METHOD).unwrap();

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let m = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
        // Client salt, then the header chunk (sealed).
        let mut c2s_salt = vec![0u8; conf.salt_len];
        sock.read_exact(&mut c2s_salt).await.unwrap();
        let mut subkey = vec![0u8; conf.key_len];
        hkdf_sha1_derive(&m, &c2s_salt, &mut subkey);
        let c2s_cipher = AeadCipher::new(METHOD, &subkey).unwrap();
        let mut c2s_nonce = vec![0u8; conf.nonce_len];

        // Read until BOTH the header chunk and the first payload chunk
        // have arrived (they may share one TCP segment).
        let mut buf = vec![0u8; 8192];
        let mut carry = 0usize;
        let mut pending_len = None;
        let mut plain_seen: Vec<u8> = Vec::new();
        let header_len = 4usize; // "t:80"
        while plain_seen.len() < header_len + 4 {
            let n = sock.read(&mut buf[carry..]).await.unwrap();
            if n == 0 {
                panic!("client closed before first payload");
            }
            let total = carry + n;
            let (out_len, rest) = decrypt_chunks_in_place(
                &c2s_cipher,
                &mut c2s_nonce,
                &mut pending_len,
                &mut buf,
                total,
                conf.tag_len,
            )
            .unwrap();
            plain_seen.extend_from_slice(&buf[..out_len]);
            if rest > 0 {
                buf.copy_within(out_len..out_len + rest, 0);
            }
            carry = rest;
        }
        assert_eq!(&plain_seen[..header_len], b"t:80");
        assert_eq!(&plain_seen[header_len..header_len + 4], b"ping");
        sock.write_all(&[9u8; 16]).await.unwrap();
        let mut s2c_subkey = vec![0u8; conf.key_len];
        hkdf_sha1_derive(&m, &[9u8; 16], &mut s2c_subkey);
        let s2c_cipher = AeadCipher::new(METHOD, &s2c_subkey).unwrap();
        let mut s2c_nonce = vec![0u8; conf.nonce_len];
        let mut sealed = Vec::new();
        seal_chunks_into(&s2c_cipher, &mut s2c_nonce, b"pong", &mut sealed).unwrap();
        sock.write_all(&sealed).await.unwrap();
    });

    let node_server = TcpStream::connect(addr).await.unwrap();
    let send_master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let c2s_salt = vec![7u8; conf.salt_len];
    let mut send_subkey = vec![0u8; conf.key_len];
    hkdf_sha1_derive(&send_master, &c2s_salt, &mut send_subkey);
    let send_cipher = AeadCipher::new(METHOD, &send_subkey).unwrap();

    let mut server = node_server;
    server.write_all(&c2s_salt).await.unwrap();
    let mut send_nonce = [0; 12];
    write_all_sealed(&mut server, &send_cipher, &mut send_nonce, b"t:80")
        .await
        .unwrap();

    let stage = Stage::LegacySalt(CipherKind::Aes128, fixed_key(&send_master));
    let mut stream = SsStream::initial(server, send_cipher, send_nonce, stage);
    // The payload goes out BEFORE the server salt exists anywhere.
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_exact(&mut buf),
    )
    .await
    .expect("response timed out")
    .unwrap();
    assert_eq!(&buf, b"pong");
}

/// EOF with a truncated chunk tail is UnexpectedEof, not a clean close.
#[tokio::test]
async fn truncated_tail_is_unexpected_eof() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let c2s_salt = vec![7u8; conf.salt_len];
    let s2c_salt = vec![9u8; conf.salt_len];
    let (send_cipher, peer_read_cipher) = ciphers(&master, &c2s_salt, &s2c_salt);

    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        // Close immediately after a partial write (garbage tail).
        drop(sock);
    });

    let client = TcpStream::connect(addr).await.unwrap();
    let mut stream = legacy_stream(client, send_cipher, peer_read_cipher);
    // Manually place a truncated chunk into the recv path: seal a chunk
    // with the peer's cipher, feed only half of it via the socket.
    let mut sealed = Vec::new();
    let peer_master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let mut sub = vec![0u8; conf.key_len];
    hkdf_sha1_derive(&peer_master, &s2c_salt, &mut sub);
    let s2c = AeadCipher::new(METHOD, &sub).unwrap();
    let mut nonce = [0u8; 12];
    seal_chunks_into(&s2c, &mut nonce, b"hello-tail", &mut sealed).unwrap();
    stream
        .codec
        .recv_buf
        .extend_from_slice(&sealed[..sealed.len() / 2]);
    stream.codec.carry = sealed.len() / 2;
    let mut buf = [0u8; 64];
    let err = stream
        .read(&mut buf)
        .await
        .expect_err("must fail on truncated tail");
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn tcp_carrier_samples_transport_pressure() -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let (mut peer, _) = listener.accept().await?;
    let quality = std::sync::Arc::new(crate::transport_quality::TransportQuality::default());
    quality.enable();
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let (send, recv) = ciphers(&master, &[7; 16], &[9; 16]);
    let mut stream = quality
        .scope(async move { legacy_stream(client, send, recv) })
        .await;
    assert!(stream.pressure.delivered_sample().is_none());

    let started = std::time::Instant::now();
    stream.write_all(b"ping").await?;
    stream.flush().await?;
    let flushed = std::time::Instant::now();
    let mut sealed = [0; 2 + 16 + 4 + 16];
    peer.read_exact(&mut sealed).await?;

    let sample = stream.pressure.delivered_sample().unwrap();
    assert!((started..=flushed).contains(&sample.at));
    #[cfg(target_os = "linux")]
    {
        let p = crate::proxy::ProxyStream::new(Box::new(stream), peer.local_addr()?, None);
        let native = p.packet_extra() - size_of::<Codec>();
        assert_eq!(native, 1152);
        let (socket, mut codec) = p.into_packet_tcp()?;
        let rust = size_of::<SsStream<TcpStream>>();
        assert_eq!(codec.restored_bytes(), rust + native);
        let mailbox = codec.mailbox();
        for sec in 1..=5 {
            std::io::Write::write_all(&mut &socket, b"ping")?;
            peer.read_exact(&mut [0; 4]).await?;
            let at = flushed + std::time::Duration::from_secs(sec);
            let wake = codec.observe(&socket, &mailbox, true, at);
            assert!(!wake, "quiet pressure wake");
        }
    }
    Ok(())
}

fn reset_after(wire: Vec<u8>) -> SsStream<Box<dyn AsyncReadWrite>> {
    #[derive(Debug)]
    struct ResetOnce(bool);
    impl AsyncRead for ResetOnce {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(if std::mem::take(&mut self.0) {
                Err(io::Error::from_raw_os_error(libc::ECONNRESET))
            } else {
                Ok(())
            })
        }
    }
    let rd = std::io::Cursor::new(wire).chain(ResetOnce(true));
    let transport: Box<dyn AsyncReadWrite> = Box::new(tokio::io::join(rd, tokio::io::sink()));
    let cipher = || AeadCipher::new(METHOD, &[7; 16]).unwrap();
    SsStream::new(transport, cipher(), [0; 12], cipher(), [0; 12])
}

#[tokio::test]
async fn authenticated_prefix_precedes_carrier_reset() {
    use tokio::io::AsyncBufReadExt;

    let plain = b"complete";
    let cipher = AeadCipher::new(METHOD, &[7; 16]).unwrap();
    let mut nonce = [0; 12];
    let mut wire = Vec::new();
    record(&cipher, &mut nonce, plain, &mut wire);
    let end = wire.len();
    record(&cipher, &mut nonce, b"unfinished", &mut wire);
    for tail in [0, 20] {
        for (peek, read_error) in [(false, true), (true, false), (true, true)] {
            let mut stream = reset_after(wire[..end + tail].to_vec());
            let mut got = [0; 8];
            if peek {
                let bytes = stream
                    .fill_buf()
                    .await
                    .expect("authenticated prefix must precede carrier reset");
                assert_eq!(bytes, plain);
                let n = if read_error { 2 } else { bytes.len() };
                got[..n].copy_from_slice(&bytes[..n]);
                Pin::new(&mut stream).consume(n);
                if n != got.len() {
                    stream.read_exact(&mut got[n..]).await.unwrap();
                }
            } else {
                stream
                    .read_exact(&mut got)
                    .await
                    .expect("authenticated prefix must precede carrier reset");
            }
            assert_eq!(&got, plain);
            let err = if read_error {
                stream.read(&mut got).await.unwrap_err()
            } else {
                stream.fill_buf().await.unwrap_err()
            };
            assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
            assert!(stream.fill_buf().await.unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn carrier_reset_without_plaintext_does_not_hide_an_invalid_tag() {
    use tokio::io::AsyncBufReadExt;

    let cipher = AeadCipher::new(METHOD, &[7; 16]).unwrap();
    let mut wire = Vec::new();
    record(&cipher, &mut [0; 12], b"payload", &mut wire);
    let mut empty = Vec::new();
    record(&cipher, &mut [0; 12], b"", &mut empty);
    for prefix in [&[][..], &wire[..3], &wire[..20], &empty] {
        let mut stream = reset_after(prefix.to_vec());
        let err = stream.fill_buf().await.unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
        assert!(stream.fill_buf().await.unwrap().is_empty());
    }
    *wire.last_mut().unwrap() ^= 1;
    let mut stream = reset_after(wire);
    let err = stream.fill_buf().await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.get_ref().unwrap().is::<crate::proxy::NodeFailure>());
}

#[tokio::test]
async fn t1b_ss_delayed_prologue() -> anyhow::Result<()> {
    use super::super::aead2022::{Ss2022Method, dial_stream, unix_timestamp};
    use crate::transport_quality::TransportQuality;
    use tokio::time::{Duration, timeout};
    let quality = std::sync::Arc::new(TransportQuality::default());
    quality.enable();
    for fault in [0, 1, 2, 3, 4, 5] {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let fd = TcpStream::connect(l.local_addr().unwrap()).await?;
        let (mut peer, _) = l.accept().await?;
        let method = || {
            Ss2022Method::new(
                "2022-blake3-aes-128-gcm",
                "AAECAwQFBgcICQoLDA0ODw==:AAAAAAAAAAAAAAAAAAAAAA==",
            )
            .unwrap()
        };
        let mut s = quality
            .clone()
            .scope(dial_stream(fd, method(), vec![1; 7]))
            .await?;
        assert_eq!(s.codec.buffered(), 0);
        assert!(!std::mem::needs_drop::<Stage>());
        s.write_all(b"q").await?;
        s.flush().await?;
        assert_eq!(s.codec.send_nonce[0], 4);
        let mut echo = [0; 16];
        peer.read_exact(&mut echo).await?;
        echo[0] ^= u8::from(fault == 3);
        let salt = [3; 16];
        let key = method().aead(&method().session_subkey(&salt)).unwrap();
        let ts = unix_timestamp() - if fault == 2 { 31 } else { 0 };
        let mut fixed = vec![if fault == 1 { 0 } else { 1 }];
        fixed.extend(ts.to_be_bytes());
        fixed.extend(echo);
        fixed.extend([255; 2]);
        let mut header = key.seal(&[0; 12], &fixed).unwrap();
        header[0] ^= u8::from(fault == 4);
        for p in [&salt[..1], &salt[1..], &header[..1]] {
            peer.write_all(p).await?;
            assert!(
                timeout(Duration::from_millis(5), s.read_u8())
                    .await
                    .is_err()
            );
            assert!(!s.codec.peer_authenticated && s.pressure.delivered_sample().is_none());
        }
        peer.write_all(&header[1..]).await?;
        let payload = vec![9; 65535];
        if fault == 0 || fault == 5 {
            let mut nonce = [0; 12];
            nonce[0] = 1;
            let mut wire = key.seal(&nonce, &payload).unwrap();
            wire[0] ^= u8::from(fault == 5);
            assert_eq!(wire.len(), 65551);
            peer.write_all(&wire).await?;
        }
        peer.shutdown().await?;
        let mut body = vec![];
        let r = s.read_to_end(&mut body).await;
        if fault != 0 {
            let e = r.unwrap_err();
            assert!(e.get_ref().unwrap().is::<crate::proxy::NodeFailure>());
            assert!(body.is_empty() && !s.codec.peer_authenticated);
        } else {
            assert_eq!(r.unwrap(), payload.len());
            assert_eq!(body, payload);
            assert!(s.codec.peer_authenticated && s.pressure.delivered_sample().is_some());
        }
    }
    Ok(())
}
