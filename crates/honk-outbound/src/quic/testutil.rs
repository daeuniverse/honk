//! In-process QUIC test servers: self-signed certs plus endpoint builders
//! shared by the TUIC and Juicity handler tests.

use std::sync::Arc;

use anyhow::anyhow;
use quinn::{ServerConfig, TransportConfig};

pub(crate) struct ReceiveMutex<T>(tokio::sync::Mutex<T>);

thread_local! { static RX_LOCKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

impl<T> ReceiveMutex<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(tokio::sync::Mutex::new(value))
    }

    pub(crate) async fn lock(&self) -> tokio::sync::MutexGuard<'_, T> {
        let guard = self.0.lock().await;
        RX_LOCKS.set(RX_LOCKS.get() + 1);
        guard
    }
}

pub(crate) async fn check_cancelled_receiver(
    transport: &dyn crate::proxy::PacketTransport,
    reply: impl Future<Output = ()>,
    expected: std::net::SocketAddr,
) {
    let (mut first, mut second) = ([0; 32], [0; 32]);
    let mut cancelled = transport.recv_packet(&mut first);
    let mut survivor = transport.recv_packet(&mut second);
    assert!(futures_util::poll!(&mut cancelled).is_pending());
    assert!(futures_util::poll!(&mut survivor).is_pending());
    drop(cancelled);
    let before = RX_LOCKS.get();
    reply.await;
    let (n, peer) = tokio::time::timeout(std::time::Duration::from_secs(5), survivor)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((peer, &second[..n]), (expected, &b"reply"[..]));
    assert_eq!(
        RX_LOCKS.get() - before,
        1,
        "association acquisitions for delivered frame"
    );
}

pub(crate) fn check_compact_fragments<T>(
    wire: &[u8],
    decode: impl Fn(bytes::Bytes) -> T,
    payload: impl Fn(T) -> Vec<u8>,
) {
    use super::defrag::Defragmenter;

    let mut storage = vec![0; 2_564_096];
    storage[8192..8192 + wire.len()].copy_from_slice(wire);
    let owner: Arc<[u8]> = storage.into();
    let witness = Arc::downgrade(&owner);
    let batch = bytes::Bytes::from_owner(owner);
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    for _ in 0..2 {
        assert!(
            tx.try_send(decode(batch.slice(8192..8192 + wire.len())))
                .is_ok()
        );
    }
    let mut defrag = Defragmenter::new(128);
    let peer = "192.0.2.1:53".parse().unwrap();
    let mut out = [0; 2];
    assert!(
        defrag
            .feed(
                7,
                0,
                2,
                Some(peer),
                payload(rx.try_recv().unwrap()),
                &mut out
            )
            .is_none()
    );
    drop(batch);
    assert!(
        witness.upgrade().is_none(),
        "queued or pending fragment retained the receive batch"
    );
    assert_eq!(
        defrag.feed(7, 1, 2, None, payload(rx.try_recv().unwrap()), &mut out),
        Some(Ok((2, peer)))
    );
    assert_eq!(&out, b"xx");
}

/// Build a quinn server config with a freshly generated self-signed
/// certificate (valid for `localhost`) and the given ALPN list.
///
/// When `datagrams` is false the server does not advertise QUIC datagram
/// support, which exercises the UDP-over-stream fallback of clients.
pub fn server_config(alpn: &[&[u8]], datagrams: bool) -> anyhow::Result<ServerConfig> {
    server_config_with_cert(alpn, datagrams).map(|(config, _)| config)
}

/// [`server_config`] that also returns the leaf certificate DER (for
/// pinSHA256 tests).
pub fn server_config_with_cert(
    alpn: &[&[u8]],
    datagrams: bool,
) -> anyhow::Result<(ServerConfig, Vec<u8>)> {
    server_config_impl(alpn, datagrams, false)
}

/// [`server_config`] restricted to TLS 1.3 ChaCha20-Poly1305, forcing the
/// peer onto the ChaCha20 header-protection path.
pub fn server_config_chacha20(alpn: &[&[u8]], datagrams: bool) -> anyhow::Result<ServerConfig> {
    server_config_impl(alpn, datagrams, true).map(|(config, _)| config)
}

fn server_config_impl(
    alpn: &[&[u8]],
    datagrams: bool,
    chacha20_only: bool,
) -> anyhow::Result<(ServerConfig, Vec<u8>)> {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;

    let mut provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
    if chacha20_only {
        // ChaCha20 first so the handshake negotiates it; AES-128 stays
        // because quinn derives QUIC initial keys from it.
        provider.cipher_suites = vec![
            tokio_rustls::rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            tokio_rustls::rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ];
    }
    let mut tls_config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
                signing_key.serialize_der().into(),
            ),
        )
        .map_err(|e| anyhow!("TLS server config: {e}"))?;
    if chacha20_only {
        // rustls defaults to client order; honk's BoringSSL client offers
        // AES first, so the suite restriction alone is not enough.
        tls_config.ignore_client_order = true;
    }
    tls_config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
        .map_err(|e| anyhow!("rustls server config is not QUIC-compatible: {e}"))?;
    let mut config = ServerConfig::with_crypto(Arc::new(quic_crypto));
    if !datagrams {
        let mut transport = TransportConfig::default();
        transport.datagram_receive_buffer_size(None);
        config.transport_config(Arc::new(transport));
    }
    Ok((config, cert.der().to_vec()))
}

/// Start a QUIC server endpoint on a loopback ephemeral port.
pub fn server_endpoint(
    alpn: &[&[u8]],
    datagrams: bool,
) -> anyhow::Result<(quinn::Endpoint, std::net::SocketAddr)> {
    let endpoint = quinn::Endpoint::server(
        server_config(alpn, datagrams)?,
        "127.0.0.1:0".parse().expect("hardcoded bind address"),
    )?;
    let addr = endpoint.local_addr()?;
    Ok((endpoint, addr))
}

/// [`server_endpoint`] restricted to ChaCha20-Poly1305.
pub fn server_endpoint_chacha20(
    alpn: &[&[u8]],
    datagrams: bool,
) -> anyhow::Result<(quinn::Endpoint, std::net::SocketAddr)> {
    let endpoint = quinn::Endpoint::server(
        server_config_chacha20(alpn, datagrams)?,
        "127.0.0.1:0".parse().expect("hardcoded bind address"),
    )?;
    let addr = endpoint.local_addr()?;
    Ok((endpoint, addr))
}
