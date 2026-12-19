mod drain;
#[cfg(target_os = "linux")]
mod remote;

use super::*;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};

fn ss_node() -> honk_config::node::Node {
    use honk_config::node::{Node, OutboundConfig, ShadowsocksConfig};
    Node {
        name: "relay-ss".into(),
        host: "127.0.0.1".into(),
        port: 8388,
        outbound: OutboundConfig::Shadowsocks(ShadowsocksConfig {
            encryption: Some("aes-128-gcm".into()),
            password: Some("a2-test".into()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn ss_response(wire: &[u8]) -> (honk_outbound::ProxyStream, TcpStream) {
    use honk_outbound::proxy::{TcpOutbound, shadowsocks::ShadowsocksHandler};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let (mut peer, _) = server.unwrap();
    let proxy = ShadowsocksHandler::new()
        .dial_with_tcp(
            &ss_node(),
            addr,
            None,
            client.unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    peer.write_all(wire).await.unwrap();
    peer.shutdown().await.unwrap();
    (proxy, peer)
}

fn ss_record(plain: &[u8]) -> Vec<u8> {
    use aes_gcm::{Aes128Gcm, KeyInit, Nonce, aead::Aead};
    use md5::{Digest, Md5};
    let salt = [12u8; 16];
    let mut key = [0; 16];
    hkdf::Hkdf::<sha1::Sha1>::new(Some(&salt), &Md5::digest(b"a2-test"))
        .expand(b"ss-subkey", &mut key)
        .unwrap();
    let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
    let mut wire = salt.to_vec();
    let mut nonce = [0; 12];
    wire.extend(
        cipher
            .encrypt(
                &Nonce::from(nonce),
                u16::try_from(plain.len()).unwrap().to_be_bytes().as_slice(),
            )
            .unwrap(),
    );
    nonce[0] = 1;
    wire.extend(cipher.encrypt(&Nonce::from(nonce), plain).unwrap());
    wire
}

struct StagingSink {
    start: usize,
    same_slice: bool,
    received: Vec<u8>,
    limit: usize,
    gate: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl AsyncRead for StagingSink {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for StagingSink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.same_slice &= buf.as_ptr() as usize == self.start + self.received.len();
        if let Some(gate) = &mut self.gate {
            std::task::ready!(Pin::new(gate).poll(cx)).unwrap();
            self.gate = None;
        }
        let n = buf.len().min(self.limit);
        self.received.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn buffered_ss_downlink_uses_staging_slice() {
    use honk_outbound::proxy::RuntimeOwnedIo;
    use tokio::io::AsyncBufReadExt;
    let plain: Vec<u8> = (0..143).collect();
    let wire = ss_record(&plain);
    for buffered in [false, true] {
        let (mut proxy, _peer) = ss_response(&wire).await;
        let addr = proxy.target_addr;
        let staged = proxy
            .buffered_duplex_mut()
            .unwrap()
            .fill_buf()
            .await
            .unwrap();
        assert_eq!(staged, plain);
        let (release, gate) = tokio::sync::oneshot::channel();
        let mut sink = StagingSink {
            start: staged.as_ptr() as usize,
            same_slice: true,
            received: vec![],
            limit: 17,
            gate: Some(gate),
        };
        if !buffered {
            proxy = honk_outbound::ProxyStream::new(
                Box::new(RuntimeOwnedIo::new(proxy.into_boxed_io(), ())),
                addr,
                None,
            );
        }
        assert_eq!(proxy.buffered_duplex_mut().is_some(), buffered);
        let seen = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicU64::new(0));
        let rx = Arc::new(AtomicU64::new(0));
        let tracker = Arc::new(crate::stats::OutboundTracker::default());
        let progress = RelayProgress {
            upload: Arc::default(),
            download: rx.clone(),
            outbound: Some(tracker.clone()),
            first_response: Some(Arc::new({
                let seen = seen.clone();
                move || {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
            })),
            on_transfer: Some(Arc::new({
                let accepted = accepted.clone();
                move |up, n| {
                    assert_eq!(up, 0);
                    accepted.fetch_add(n, Ordering::Relaxed);
                }
            })),
        };
        DOWNLINK_COPY_ALLOCS.set(0);
        {
            let mut relay = std::pin::pin!(relay_plain_proxy(
                &mut sink, proxy, addr, addr, progress, None
            ));
            for _ in 0..3 {
                assert!(futures::poll!(relay.as_mut()).is_pending());
                assert_eq!(
                    (
                        seen.load(Ordering::Relaxed),
                        rx.load(Ordering::Relaxed),
                        tracker.rx_bytes.load(Ordering::Relaxed),
                        accepted.load(Ordering::Relaxed)
                    ),
                    (1, 143, 143, 0)
                );
            }
            release.send(()).unwrap();
            let stats = tokio::time::timeout(Duration::from_secs(2), relay)
                .await
                .unwrap()
                .unwrap();
            assert_eq!((stats.client_to_proxy, stats.proxy_to_client), (0, 143));
        }
        assert_eq!(sink.received, plain);
        assert_eq!(
            (
                seen.load(Ordering::Relaxed),
                rx.load(Ordering::Relaxed),
                tracker.rx_bytes.load(Ordering::Relaxed),
                accepted.load(Ordering::Relaxed)
            ),
            (1, 143, 143, 143)
        );
        let allocs = DOWNLINK_COPY_ALLOCS.get();
        assert_eq!(
            (allocs == 0, sink.same_slice),
            (buffered, buffered),
            "buffered downlink must write the staging slice without a copy buffer"
        );
    }
}

#[tokio::test]
async fn buffered_ss_reports_write_zero_truncation_and_authentication_separately() {
    for kind in [
        ErrorKind::WriteZero,
        ErrorKind::UnexpectedEof,
        ErrorKind::InvalidData,
    ] {
        let mut wire = ss_record(b"answer");
        match kind {
            ErrorKind::UnexpectedEof => {
                wire.pop();
            }
            ErrorKind::InvalidData => *wire.last_mut().unwrap() ^= 1,
            _ => {}
        }
        let (proxy, _peer) = ss_response(&wire).await;
        let addr = proxy.target_addr;
        let progress = RelayProgress {
            upload: Arc::default(),
            download: Arc::default(),
            outbound: None,
            first_response: None,
            on_transfer: None,
        };
        let sink = StagingSink {
            start: 0,
            same_slice: false,
            received: vec![],
            limit: 0,
            gate: None,
        };
        let error = relay_plain_proxy(sink, proxy, addr, addr, progress, None)
            .await
            .unwrap_err();
        let error = error.downcast_ref::<io::Error>().unwrap();
        assert_eq!(error.kind(), kind);
        assert_eq!(
            error
                .get_ref()
                .is_some_and(|e| e.is::<honk_outbound::proxy::NodeFailure>()),
            kind == ErrorKind::InvalidData
        );
    }
}

#[tokio::test]
async fn cancelling_a_ready_client_write_does_not_consume_the_blocked_reply() {
    let (proxy, _peer) = ss_response(&ss_record(b"unaccepted")).await;
    let addr = proxy.target_addr;
    let (release, gate) = tokio::sync::oneshot::channel();
    let mut sink = StagingSink {
        start: 0,
        same_slice: false,
        received: vec![],
        limit: 17,
        gate: Some(gate),
    };
    let download = Arc::new(AtomicU64::new(0));
    let progress = RelayProgress {
        upload: Arc::default(),
        download: download.clone(),
        outbound: None,
        first_response: None,
        on_transfer: Some(Arc::new(|_, _| {
            panic!("cancelled write reported accepted bytes")
        })),
    };
    {
        let (future, abort) = futures::future::abortable(relay_plain_proxy(
            &mut sink, proxy, addr, addr, progress, None,
        ));
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            if download.load(Ordering::Relaxed) > 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        release.send(()).unwrap();
        abort.abort();
        assert!(future.await.is_err());
    }
    assert_eq!(download.load(Ordering::Relaxed), 10);
    assert!(sink.received.is_empty());
}

#[tokio::test]
async fn copy_reports_response_while_client_blocked_and_progress_before_eof() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (mut client, mut relay_client) = tokio::io::duplex(1);
        let (relay_proxy, mut peer) = tokio::io::duplex(64);
        relay_client.write_all(b"x").await.unwrap();
        peer.write_all(b"pong").await.unwrap();
        let responses = Arc::new(AtomicUsize::new(0));
        let response_ready = Arc::new(tokio::sync::Notify::new());
        let transferred = Arc::new((AtomicU64::new(0), AtomicU64::new(0)));
        let progress = RelayProgress {
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            outbound: None,
            first_response: Some(Arc::new({
                let responses = responses.clone();
                let response_ready = response_ready.clone();
                move || {
                    responses.fetch_add(1, Ordering::Relaxed);
                    response_ready.notify_one();
                }
            })),
            on_transfer: Some(Arc::new({
                let transferred = transferred.clone();
                move |up, down| {
                    assert!(up == 0 || down == 0);
                    transferred.0.fetch_add(up, Ordering::Relaxed);
                    transferred.1.fetch_add(down, Ordering::Relaxed);
                }
            })),
        };
        let address = "127.0.0.1:1".parse().unwrap();
        let relay = tokio::spawn(splice::relay_auto(
            relay_client,
            relay_proxy,
            address,
            address,
            Some(progress),
            None,
        ));
        response_ready.notified().await;
        assert_eq!(responses.load(Ordering::Relaxed), 1);
        assert_eq!(transferred.1.load(Ordering::Relaxed), 0);
        assert!(!relay.is_finished());

        let mut prefix = [0; 1];
        client.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"x");
        for expected in [b"pong", b"more"] {
            if expected == b"more" {
                peer.write_all(expected).await.unwrap();
            }
            let mut reply = [0; 4];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, expected);
        }
        client.write_all(b"u").await.unwrap();
        let mut request = [0; 1];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"u");
        assert_eq!(transferred.0.load(Ordering::Relaxed), 1);
        assert_eq!(transferred.1.load(Ordering::Relaxed), 8);
        assert_eq!(responses.load(Ordering::Relaxed), 1);
        assert!(!relay.is_finished());

        client.shutdown().await.unwrap();
        peer.shutdown().await.unwrap();
        let stats = relay.await.unwrap().unwrap();
        assert_eq!((stats.client_to_proxy, stats.proxy_to_client), (1, 8));
        assert_eq!(transferred.0.load(Ordering::Relaxed), 1);
        assert_eq!(transferred.1.load(Ordering::Relaxed), 8);
    })
    .await
    .expect("copy observations waited for client reads or EOF");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FailurePoint {
    Read,
    Write,
    BufferedFlush,
    PendingFlush,
    EofFlush,
    Shutdown,
}

#[derive(Debug)]
struct FailAfter {
    inner: DuplexStream,
    remaining: usize,
    point: FailurePoint,
    error: Option<io::Error>,
}

impl AsyncRead for FailAfter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.point == FailurePoint::Read && self.remaining == 0 {
            return Poll::Ready(Err(self.error.take().unwrap()));
        }
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        if self.point == FailurePoint::Read {
            self.remaining -= buf.filled().len() - before;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FailAfter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let fail_write = matches!(
            self.point,
            FailurePoint::Write | FailurePoint::BufferedFlush
        );
        if fail_write && self.remaining == 0 {
            return Poll::Ready(self.error.take().map_or(Ok(0), Err));
        }
        let len = if fail_write {
            bytes.len().min(self.remaining).min(3)
        } else {
            bytes.len()
        };
        let written = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, &bytes[..len]))?;
        if self.point != FailurePoint::Read {
            self.remaining = self.remaining.saturating_sub(written);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if matches!(
            self.point,
            FailurePoint::PendingFlush | FailurePoint::EofFlush
        ) && self.remaining == 0
            && let Some(error) = self.error.take()
        {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.point == FailurePoint::Shutdown
            && self.remaining == 0
            && let Some(error) = self.error.take()
        {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("transport failure")]
struct TransportFailure(Arc<()>);

#[tokio::test]
async fn copy_errors_preserve_endpoint_origin_original_error_and_accepted_bytes() {
    use FailurePoint::*;

    tokio::time::timeout(Duration::from_secs(2), async {
        for (point, kind, errno, disconnect) in [
            (
                Read,
                ErrorKind::ConnectionReset,
                Some(libc::ECONNRESET),
                true,
            ),
            (Write, ErrorKind::BrokenPipe, None, true),
            (
                BufferedFlush,
                ErrorKind::NotConnected,
                Some(libc::ENOTCONN),
                true,
            ),
            (
                PendingFlush,
                ErrorKind::TimedOut,
                Some(libc::ETIMEDOUT),
                true,
            ),
            (
                Read,
                ErrorKind::HostUnreachable,
                Some(libc::EHOSTUNREACH),
                true,
            ),
            (
                Write,
                ErrorKind::NetworkUnreachable,
                Some(libc::ENETUNREACH),
                true,
            ),
            (
                EofFlush,
                ErrorKind::ConnectionAborted,
                Some(libc::ECONNABORTED),
                true,
            ),
            (Shutdown, ErrorKind::UnexpectedEof, None, true),
            (Read, ErrorKind::InvalidData, None, false),
            (Write, ErrorKind::WriteZero, None, false),
            (
                PendingFlush,
                ErrorKind::OutOfMemory,
                Some(libc::ENOMEM),
                false,
            ),
            (Shutdown, ErrorKind::Other, None, false),
        ] {
            for client_side in [true, false] {
                let payload = Arc::new(());
                let error = if kind == ErrorKind::WriteZero {
                    None
                } else {
                    Some(match errno {
                        Some(errno) => io::Error::from_raw_os_error(errno),
                        None => io::Error::new(kind, TransportFailure(payload.clone())),
                    })
                };
                let (fault_stream, mut fault_peer) = tokio::io::duplex(64);
                let (other_stream, mut other_peer) = tokio::io::duplex(64);
                let mut fault_stream = tokio::io::BufWriter::with_capacity(
                    if point == BufferedFlush { 64 } else { 1 },
                    FailAfter {
                        inner: fault_stream,
                        remaining: match point {
                            Write => 5,
                            BufferedFlush => 0,
                            _ => 8,
                        },
                        point,
                        error,
                    },
                );
                match point {
                    Read => fault_peer.write_all(b"abcdefgh").await.unwrap(),
                    BufferedFlush => fault_stream.write_all(b"prefix").await.unwrap(),
                    _ => {
                        other_peer.write_all(b"abcdefgh").await.unwrap();
                        if matches!(point, EofFlush | Shutdown) {
                            other_peer.shutdown().await.unwrap();
                        }
                    }
                }
                let upload = Arc::new(AtomicU64::new(0));
                let download = Arc::new(AtomicU64::new(0));
                let accepted = Arc::new((AtomicU64::new(0), AtomicU64::new(0)));
                let progress = RelayProgress {
                    upload: upload.clone(),
                    download: download.clone(),
                    outbound: None,
                    first_response: None,
                    on_transfer: Some(Arc::new({
                        let accepted = accepted.clone();
                        move |up, down| {
                            accepted.0.fetch_add(up, Ordering::Relaxed);
                            accepted.1.fetch_add(down, Ordering::Relaxed);
                        }
                    })),
                };
                let address = "127.0.0.1:1".parse().unwrap();
                let result = if client_side {
                    splice::relay_auto(
                        fault_stream,
                        other_stream,
                        address,
                        address,
                        Some(progress),
                        None,
                    )
                    .await
                } else {
                    splice::relay_auto(
                        other_stream,
                        fault_stream,
                        address,
                        address,
                        Some(progress),
                        None,
                    )
                    .await
                };
                let error = result
                    .unwrap_err()
                    .context("relay caller")
                    .context("connection caller");
                assert_eq!(
                    error.is::<ClientIoError>(),
                    client_side && disconnect,
                    "{point:?}, {kind:?}, client_side={client_side}: {error:#}"
                );
                let original = error.downcast_ref::<io::Error>().unwrap();
                assert_eq!(original.kind(), kind);
                assert_eq!(original.raw_os_error(), errno);
                if errno.is_none() && kind != ErrorKind::WriteZero {
                    let inner = original
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<TransportFailure>()
                        .unwrap();
                    assert!(Arc::ptr_eq(&inner.0, &payload));
                }
                let expected_accepted = match point {
                    Write => 5,
                    BufferedFlush => 0,
                    _ => 8,
                };
                let expected_read = if point == BufferedFlush { 0 } else { 8 };
                let is_upload = if point == Read {
                    client_side
                } else {
                    !client_side
                };
                assert_eq!(
                    (
                        upload.load(Ordering::Relaxed),
                        download.load(Ordering::Relaxed)
                    ),
                    if is_upload {
                        (expected_read, 0)
                    } else {
                        (0, expected_read)
                    },
                    "source-read accounting changed for {point:?}, client_side={client_side}"
                );
                assert_eq!(
                    (
                        accepted.0.load(Ordering::Relaxed),
                        accepted.1.load(Ordering::Relaxed)
                    ),
                    if is_upload {
                        (expected_accepted, 0)
                    } else {
                        (0, expected_accepted)
                    },
                    "accepted-write accounting changed for {point:?}, client_side={client_side}"
                );
                let receiver = if point == Read {
                    &mut other_peer
                } else {
                    &mut fault_peer
                };
                let mut received = Vec::new();
                receiver.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, &b"abcdefgh"[..expected_accepted as usize]);
            }
        }
    })
    .await
    .expect("copy failure did not terminate relay");
}

#[tokio::test(start_paused = true)]
async fn websocket_copy_drains_after_client_eof_but_not_after_client_error() {
    use futures::StreamExt;
    use honk_config::node::{Node, OutboundConfig, TrojanConfig};
    use honk_outbound::proxy::{TcpOutbound, TunnelDialOptions, trojan::TrojanHandler};
    use honk_outbound::runtime::NodeRuntime;
    use tokio::sync::oneshot;
    use tokio_tungstenite::tungstenite::Message;

    #[derive(Debug)]
    struct FinalFrameWriter {
        inner: tokio::io::WriteHalf<DuplexStream>,
        blocked: Option<oneshot::Sender<()>>,
        release: oneshot::Receiver<()>,
        drip: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl AsyncWrite for FinalFrameWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            // The only masked four-byte application frame is "last".
            if bytes.starts_with(&[0x82, 0x84]) {
                if let Some(blocked) = self.blocked.take() {
                    blocked.send(()).unwrap();
                }
                if !self.release.is_terminated() {
                    std::task::ready!(Pin::new(&mut self.release).poll(cx)).unwrap();
                }
            }
            if self.blocked.is_none()
                && let Some(delay) = &mut self.drip
            {
                std::task::ready!(delay.as_mut().poll(cx));
                delay
                    .as_mut()
                    .reset(tokio::time::Instant::now() + DRAIN_DEADLINE / 4);
                return Pin::new(&mut self.inner).poll_write(cx, &bytes[..1]);
            }
            Pin::new(&mut self.inner).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let mut node = Node {
        name: "ws".into(),
        address: "127.0.0.1:80".into(),
        host: "127.0.0.1".into(),
        port: 80,
        outbound: OutboundConfig::Trojan(TrojanConfig {
            password: Some("secret".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    node.transport_mut().unwrap().transport = "ws".into();
    node.id = node.derive_id();
    let runtime = NodeRuntime::try_ephemeral(&node).unwrap();
    let addr = "127.0.0.1:80".parse().unwrap();
    #[derive(Clone, Copy, PartialEq)]
    enum End {
        Released,
        Idle,
        ClientError,
        CarrierDrip,
    }
    for end in [End::Released, End::Idle, End::ClientError, End::CarrierDrip] {
        tokio::time::timeout(DRAIN_DEADLINE * 4, async {
            let (physical, peer) = tokio::io::duplex(4096);
            let (rd, wr) = tokio::io::split(physical);
            let (blocked, reached) = oneshot::channel();
            let (release, open) = oneshot::channel();
            let gate = FinalFrameWriter {
                inner: wr,
                blocked: Some(blocked),
                release: open,
                drip: (end == End::CarrierDrip)
                    .then(|| Box::pin(tokio::time::sleep(DRAIN_DEADLINE / 4))),
            };
            let (proxy, peer) = tokio::join!(
                TrojanHandler.dial_over(
                    runtime.clone(),
                    Box::new(tokio::io::join(rd, gate)),
                    addr,
                    None,
                    TunnelDialOptions::new(Duration::from_secs(2))
                ),
                tokio_tungstenite::accept_async(peer),
            );
            let mut peer = peer.unwrap();
            let header = peer.next().await.unwrap().unwrap().into_data();
            assert_eq!(&header[56..], b"\r\n\x01\x01\x7f\0\0\x01\0\x50\r\n");

            let (mut client, relay_client) = tokio::io::duplex(64);
            let relay_client = FailAfter {
                inner: relay_client,
                remaining: 5,
                point: FailurePoint::Read,
                error: Some(io::Error::from_raw_os_error(libc::ECONNRESET)),
            };
            let relay = tokio::spawn(relay_tcp(
                relay_client,
                proxy.unwrap().into_boxed_io(),
                addr,
                addr,
            ));
            client.write_all(b"last").await.unwrap();
            reached.await.unwrap();
            let start = tokio::time::Instant::now();
            if end == End::ClientError {
                client.write_all(b"!").await.unwrap();
            } else {
                client.shutdown().await.unwrap();
            }

            if end == End::Released {
                tokio::time::sleep(DRAIN_DEADLINE / 2).await;
                assert!(!relay.is_finished());
                release.send(()).unwrap();
                let stats = relay.await.unwrap().unwrap();
                assert_eq!(stats.client_to_proxy, 4);
                assert_eq!(
                    peer.next().await.unwrap().unwrap().into_data().as_ref(),
                    b"last"
                );
                assert_eq!(peer.next().await.unwrap().unwrap(), Message::Close(None));
            } else if end == End::CarrierDrip {
                // The WS worker is writing one real byte per quarter-deadline,
                // but the copy directions have made no new byte progress.
                release.send(()).unwrap();
                let stats = relay.await.unwrap().unwrap();
                assert_eq!(stats.client_to_proxy, 4);
                let mut raw = Vec::new();
                peer.get_mut().read_to_end(&mut raw).await.unwrap();
                assert!(raw.starts_with(&[0x82, 0x84]));
                assert!(
                    raw.len() < 10,
                    "the entire frame drained despite an idle copy"
                );
            } else {
                let result = relay.await.unwrap();
                if end == End::ClientError {
                    let err = result.unwrap_err();
                    assert!(err.is::<ClientIoError>());
                    assert_eq!(
                        err.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                        Some(libc::ECONNRESET)
                    );
                    assert!(start.elapsed() < DRAIN_DEADLINE);
                } else {
                    assert_eq!(result.unwrap().client_to_proxy, 4);
                    assert!(start.elapsed() >= DRAIN_DEADLINE);
                }
                assert!(release.send(()).is_err());
                let mut wire = Vec::new();
                peer.get_mut().read_to_end(&mut wire).await.unwrap();
                assert!(wire.is_empty());
            }
        })
        .await
        .expect("copy relay outlived the existing drain deadline");
    }
}

#[tokio::test]
async fn buffered_ss_accounts_for_the_authenticated_reply_before_reset() {
    use honk_outbound::proxy::{TcpOutbound, TunnelDialOptions, shadowsocks::ShadowsocksHandler};

    let plain = b"server first";
    let wire = ss_record(plain);
    let (socket, mut peer) = tokio::io::duplex(256);
    peer.write_all(&wire).await.unwrap();
    let carrier = FailAfter {
        inner: socket,
        remaining: wire.len(),
        point: FailurePoint::Read,
        error: Some(io::Error::from_raw_os_error(libc::ECONNRESET)),
    };
    let mut node = ss_node();
    node.id = node.derive_id();
    let runtime = honk_outbound::runtime::NodeRuntime::try_ephemeral(&node).unwrap();
    let addr = "192.0.2.1:443".parse().unwrap();
    let mut proxy = ShadowsocksHandler::new()
        .dial_over(
            runtime,
            Box::new(carrier),
            addr,
            None,
            TunnelDialOptions::new(Duration::from_secs(2)),
        )
        .await
        .unwrap();
    assert!(proxy.buffered_duplex_mut().is_some());
    let first = Arc::new(AtomicUsize::new(0));
    let download = Arc::new(AtomicU64::new(0));
    let accepted = Arc::new(AtomicU64::new(0));
    let tracker = Arc::new(crate::stats::OutboundTracker::default());
    let progress = RelayProgress {
        upload: Arc::default(),
        download: download.clone(),
        outbound: Some(tracker.clone()),
        first_response: Some(Arc::new({
            let first = first.clone();
            move || {
                first.fetch_add(1, Ordering::Relaxed);
            }
        })),
        on_transfer: Some(Arc::new({
            let accepted = accepted.clone();
            let first = first.clone();
            move |up, down| {
                assert_eq!(up, 0);
                assert_eq!(first.load(Ordering::Relaxed), 1);
                accepted.fetch_add(down, Ordering::Relaxed);
            }
        })),
    };
    let (client, mut reader) = tokio::io::duplex(64);
    let err = relay_plain_proxy(client, proxy, addr, addr, progress, None)
        .await
        .unwrap_err();
    assert!(!err.is::<ClientIoError>());
    assert_eq!(
        err.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::ECONNRESET)
    );
    let mut got = Vec::new();
    reader.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, plain);
    let n = plain.len() as u64;
    assert_eq!(
        (
            first.load(Ordering::Relaxed),
            download.load(Ordering::Relaxed),
            tracker.rx_bytes.load(Ordering::Relaxed),
            accepted.load(Ordering::Relaxed)
        ),
        (1, n, n, n)
    );
}

fn anytls_frame(wire: &mut Vec<u8>, cmd: u8, sid: u32, data: &[u8]) {
    wire.push(cmd);
    wire.extend_from_slice(&sid.to_be_bytes());
    wire.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(data);
}

#[tokio::test]
async fn blocked_anytls_downlink_counts_reads_without_copying() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (proxy, mut peer, addr, sid) = anytls_peer().await;
        let bytes: Vec<u8> = (0..24001).map(|n| (n % 137) as u8).collect();
        let mut wire = Vec::new();
        anytls_frame(&mut wire, 2, sid, &bytes);
        anytls_frame(&mut wire, 3, sid, &[]);
        peer.write_all(&wire).await.unwrap();
        peer.flush().await.unwrap();
        let (release, gate) = tokio::sync::oneshot::channel();
        let mut sink = StagingSink {
            start: 0,
            same_slice: false,
            received: Vec::new(),
            limit: 101,
            gate: Some(gate),
        };
        let observed = Arc::new(tokio::sync::Notify::new());
        let accepted = Arc::new(AtomicU64::new(0));
        let progress = RelayProgress {
            upload: Arc::default(),
            download: Arc::default(),
            outbound: None,
            first_response: Some(Arc::new({
                let observed = observed.clone();
                move || observed.notify_one()
            })),
            on_transfer: Some(Arc::new({
                let accepted = accepted.clone();
                move |_, n| {
                    accepted.fetch_add(n, Ordering::Relaxed);
                }
            })),
        };
        DOWNLINK_COPY_ALLOCS.set(0);
        let unblock = async {
            observed.notified().await;
            assert_eq!(
                progress.download.load(Ordering::Relaxed),
                bytes.len() as u64
            );
            assert_eq!(accepted.load(Ordering::Relaxed), 0);
            release.send(()).unwrap();
        };
        let (stats, ()) = tokio::join!(
            relay_plain_proxy(&mut sink, proxy, addr, addr, progress.clone(), None),
            unblock
        );
        assert_eq!(stats.unwrap().proxy_to_client, bytes.len() as u64);
        assert_eq!(sink.received, bytes);
        assert_eq!(
            progress.download.load(Ordering::Relaxed),
            bytes.len() as u64
        );
        assert_eq!(accepted.load(Ordering::Relaxed), bytes.len() as u64);
        assert_eq!(
            DOWNLINK_COPY_ALLOCS.get(),
            0,
            "AnyTLS allocated a second relay buffer"
        );
    })
    .await
    .unwrap();
}

async fn anytls_peer() -> (
    honk_outbound::ProxyStream,
    tokio_boring::SslStream<TcpStream>,
    SocketAddr,
    u32,
) {
    use honk_config::node::{AnyTlsConfig, OutboundConfig};
    use honk_outbound::proxy::{TcpOutbound, anytls::AnyTlsHandler};
    let deadline = Duration::from_secs(5);
    let (listener, acceptor, node) = tls_listener(OutboundConfig::AnyTls(AnyTlsConfig {
        password: Some("secret".into()),
        ..Default::default()
    }))
    .await;
    let addr = listener.local_addr().unwrap();
    let accept = async {
        let (tcp, _) = listener.accept().await.unwrap();
        tokio_boring::accept(&acceptor, tcp).await.unwrap()
    };
    let (dial, mut peer) = tokio::join!(AnyTlsHandler.dial(&node, addr, None, deadline), accept);
    let proxy = dial.unwrap();
    peer.read_exact(&mut [0; 32]).await.unwrap();
    let padding = peer.read_u16().await.unwrap();
    peer.read_exact(&mut vec![0; usize::from(padding)])
        .await
        .unwrap();
    let sid = loop {
        let cmd = peer.read_u8().await.unwrap();
        let sid = peer.read_u32().await.unwrap();
        let n = peer.read_u16().await.unwrap();
        peer.read_exact(&mut vec![0; usize::from(n)]).await.unwrap();
        if cmd == 2 {
            break sid;
        }
    };
    (proxy, peer, addr, sid)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn anytls_reports_only_the_accepted_batch_prefix() {
    use crate::control::netstack::tests::{TX_BATCHES, handshake, runtime};
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut proxy, mut peer, target, sid) = anytls_peer().await;
        let now = std::time::Instant::now();
        let (scope, owner, budget) = runtime(now);
        let client = "10.0.0.2:40000".parse().unwrap();
        let (mut flow, _) = handshake(&scope, now, client, 100);
        let chunk = flow.tx_chunk_size().unwrap();
        let mut wire = Vec::new();
        for n in 0..4 {
            anytls_frame(&mut wire, 2, sid, &vec![n; chunk]);
        }
        peer.write_all(&wire).await.unwrap();
        peer.flush().await.unwrap();
        // Synchronize on actual queue contents, not scheduler timing.
        let stream = anytls_stream(&mut proxy).unwrap();
        loop {
            let ready = match stream
                .poll_frame_batch(&mut Context::from_waker(std::task::Waker::noop()), 65536)
            {
                Poll::Ready(Ok(Some(frame))) => frame.batch_len() == 4 * chunk,
                Poll::Pending => false,
                _ => panic!("lost AnyTLS frames"),
            };
            if ready {
                break;
            }
            tokio::task::yield_now().await;
        }
        let reports = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicU64::new(0));
        let progress = RelayProgress {
            upload: Arc::default(),
            download: Arc::default(),
            outbound: None,
            first_response: None,
            on_transfer: Some(Arc::new({
                let reports = reports.clone();
                let accepted = accepted.clone();
                move |_, n| {
                    reports.fetch_add(1, Ordering::Relaxed);
                    accepted.fetch_add(n, Ordering::Relaxed);
                }
            })),
        };
        {
            TX_BATCHES.set(0);
            let mut relay = std::pin::pin!(relay_tun_proxy(
                &mut flow,
                proxy,
                client,
                target,
                progress.clone(),
                None,
            ));
            assert!(futures::poll!(relay.as_mut()).is_pending());
            assert_eq!(
                progress.download.load(Ordering::Relaxed),
                4 * chunk as u64,
                "queued frames not offered together"
            );
            assert_eq!(accepted.load(Ordering::Relaxed), 8192);
            assert_eq!(reports.load(Ordering::Relaxed), 1);
            assert_eq!(
                TX_BATCHES.get(),
                2,
                "one accepted batch then a blocked retry"
            );
            assert!(futures::poll!(relay.as_mut()).is_pending());
            assert_eq!(progress.download.load(Ordering::Relaxed), 4 * chunk as u64);
            assert_eq!(reports.load(Ordering::Relaxed), 1);
        }
        scope.shutdown(true);
        drop((flow, owner, scope));
        assert_eq!(budget.used(), 0);
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn one_psh_exchanges_two_funded_chunks() {
    use crate::control::netstack::tests::{handshake, runtime};
    use honk_netstack::TcpChunk;
    fn chunk_addresses(
        frame: &mut honk_outbound::proxy::anytls::Frame<'_>,
        chunk: usize,
    ) -> [*const u8; 2] {
        let mut parts = frame.write_batch(chunk);
        let ptrs = std::array::from_fn(|_| {
            let Some(TcpChunk::Exchange(bytes, len)) = parts.next() else {
                panic!("not exchangeable")
            };
            assert_eq!(len, chunk);
            bytes.as_ptr()
        });
        assert!(parts.next().is_none());
        ptrs
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut proxy, mut peer, _, sid) = anytls_peer().await;
        let now = std::time::Instant::now();
        let (scope, owner, budget) = runtime(now);
        let (mut flow, _) = handshake(&scope, now, "10.0.0.2:40000".parse().unwrap(), 100);
        let stream = anytls_stream(&mut proxy).unwrap();
        let chunk = flow.tx_chunk_size().unwrap();
        stream.set_tx_chunk_size(chunk);
        let n = 2 * chunk;
        let mut wire = Vec::new();
        anytls_frame(&mut wire, 2, sid, &vec![39; n]);
        peer.write_all(&wire).await.unwrap();
        peer.flush().await.unwrap();
        std::future::poll_fn(|cx| {
            let mut frame = ready!(stream.poll_frame_batch(cx, n))?.unwrap();
            let original = chunk_addresses(&mut frame, chunk);
            let result = flow.poll_write_chunks(cx, frame.write_batch(chunk));
            assert!(matches!(result, Poll::Ready(Ok((written, _))) if written == n));
            let replaced = chunk_addresses(&mut frame, chunk);
            for (before, after) in original.into_iter().zip(replaced) {
                assert_ne!(before, after, "Tcb copied the frame");
            }
            frame.consume(n);
            Poll::Ready(io::Result::Ok(()))
        })
        .await
        .unwrap();
        scope.shutdown(true);
        drop((flow, owner, scope));
        assert_eq!(budget.used(), 0);
    })
    .await
    .unwrap();
}
