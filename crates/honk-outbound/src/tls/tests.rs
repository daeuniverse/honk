use super::*;
use base64::{Engine as _, engine::general_purpose};
use honk_config::node::validate_ech_config_list;
const VALID_ECH: &[u8] = include_bytes!("../../tests/fixtures/echconfiglist");
use boring::pkey::PKey;
use std::time::{Duration, Instant};

#[test]
fn root_store_clones_share_one_store() {
    use foreign_types::ForeignType;
    let a = root_store().unwrap();
    let b = root_store().unwrap();
    assert_eq!(a.as_ptr(), b.as_ptr());
}

/// No context keeps a private copy of the OS CA bundle (~0.8 MiB each):
/// verifying, non-verifying and REALITY connectors all hold the shared store.
#[test]
fn connectors_share_the_process_root_store() {
    use foreign_types::{ForeignType, ForeignTypeRef};
    let shared = root_store().unwrap();
    let skipping = build_connector(&test_node()).unwrap();
    let mut verifying_node = test_node();
    verifying_node.tls_mut().unwrap().skip_cert_verify = false;
    let verifying = build_connector(&verifying_node).unwrap();
    let reality = build_reality_connector(false).unwrap();
    for context in [
        skipping.connector.context(),
        verifying.connector.context(),
        reality.context(),
    ] {
        assert_eq!(context.cert_store().as_ptr(), shared.as_ptr());
    }
}

/// Dials of one node shape share a context instead of re-parsing the CA
/// bundle per connection; a differing pin builds its own.
#[test]
fn dials_share_one_context_per_shape() {
    use foreign_types::ForeignTypeRef;
    let mut node = test_node();
    node.tls_mut().unwrap().pin_sha256 = Some("ee".repeat(32));
    // Other tests flip the process-wide TLS mode; each connector records the
    // mode its context was keyed by. Holding them keeps their contexts alive,
    // so a later context cannot reuse a compared address.
    let (first, second) = loop {
        let pair = (
            build_connector(&node).unwrap(),
            build_connector(&node).unwrap(),
        );
        if pair.0.chrome == pair.1.chrome {
            break pair;
        }
    };
    let context = |connector: &TlsConnector| connector.connector.context().as_ptr();
    assert_eq!(context(&first), context(&second));
    node.tls_mut().unwrap().pin_sha256 = Some("ef".repeat(32));
    let other_pin = build_connector(&node).unwrap();
    assert_ne!(context(&other_pin), context(&first));
}

/// The pin decides the handshake even when an unpinned context of the same
/// shape is already cached.
#[tokio::test]
async fn pin_is_not_bypassed_by_a_cached_unpinned_context() {
    use boring::hash::MessageDigest;
    use tokio::io::AsyncWriteExt;
    let (cert, key) = server_cert();
    let pin: String = X509::from_pem(cert.as_bytes())
        .unwrap()
        .digest(MessageDigest::sha256())
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let (port, server) = spawn_server(&cert, &key);
    let mut stream = loopback_connect(&test_node(), false, port).await.unwrap();
    stream.shutdown().await.unwrap();
    server.join().unwrap();

    let mut pinned = test_node();
    pinned.tls_mut().unwrap().pin_sha256 = Some("00".repeat(32));
    let (port, server) = spawn_server(&cert, &key);
    assert!(
        loopback_connect(&pinned, false, port).await.is_err(),
        "a wrong pin must be rejected"
    );
    server.join().unwrap();

    pinned.tls_mut().unwrap().pin_sha256 = Some(pin);
    let (port, server) = spawn_server(&cert, &key);
    let mut stream = loopback_connect(&pinned, false, port).await.unwrap();
    stream.shutdown().await.unwrap();
    server.join().unwrap();
}

/// Swapping the context's cert store must leave verification on and
/// fail-closed: an untrusted self-signed certificate is rejected.
#[tokio::test]
async fn verifying_connector_rejects_an_untrusted_certificate() {
    let (cert, key) = server_cert();
    let mut node = test_node();
    node.tls_mut().unwrap().skip_cert_verify = false;
    let (port, server) = spawn_server(&cert, &key);
    assert!(loopback_connect(&node, false, port).await.is_err());
    server.join().unwrap();
}
use boring::ssl::{SslAcceptor, SslStream};
use std::io::Read;
use std::net::TcpListener;
use std::thread;

/// rcgen self-signed server cert (PEM) for loopback handshakes.
fn server_cert() -> (String, String) {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn server_acceptor(cert_pem: &str, key_pem: &str) -> SslAcceptor {
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
    acceptor
        .set_certificate(&X509::from_pem(cert_pem.as_bytes()).unwrap())
        .unwrap();
    acceptor
        .set_private_key(&PKey::private_key_from_pem(key_pem.as_bytes()).unwrap())
        .unwrap();
    acceptor.build()
}

fn spawn_server(cert_pem: &str, key_pem: &str) -> (u16, thread::JoinHandle<Vec<u8>>) {
    spawn_acceptor(server_acceptor(cert_pem, key_pem))
}

fn spawn_acceptor(acceptor: SslAcceptor) -> (u16, thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        // A client that rejects the certificate aborts the handshake; that is
        // the client's verdict, not a server failure.
        if let Ok(mut tls) = acceptor.accept(stream) {
            tls.read_to_end(&mut buf).ok();
        }
        buf
    });
    (port, handle)
}

async fn loopback_connect(
    node: &Node,
    chrome: bool,
    port: u16,
) -> anyhow::Result<TlsStream<tokio::net::TcpStream>> {
    set_tls_mode(if chrome { "utls" } else { "tls" });
    let connector = build_connector(node)?;
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    connector.connect("localhost", tcp).await
}

fn test_node() -> Node {
    Node {
        outbound: honk_config::node::OutboundConfig::Trojan(honk_config::node::TrojanConfig {
            tls: honk_config::node::TlsOptions {
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn handshake_standard_and_chrome() {
    for chrome in [false, true] {
        let (cert, key) = server_cert();
        let (port, server) = spawn_server(&cert, &key);
        let mut stream = loopback_connect(&test_node(), chrome, port)
            .await
            .unwrap_or_else(|e| panic!("chrome={chrome}: {e:?}"));
        use tokio::io::AsyncWriteExt;
        stream.write_all(b"ping").await.unwrap();
        stream.shutdown().await.unwrap();
        let received = server.join().unwrap();
        assert_eq!(received, b"ping", "chrome={chrome}");
    }
}

#[tokio::test]
async fn xhttp_tls_rejects_missing_h2_but_raw_tls_preserves_no_alpn() {
    use crate::proxy::transport::{MaybeTls, maybe_tls_wrap_concrete};
    use std::time::Duration;

    tokio::time::timeout(Duration::from_secs(5), async {
        for xhttp in [false, true] {
            let (cert, key) = server_cert();
            let (port, server) = spawn_server(&cert, &key);
            let mut node = test_node();
            let tls = node.tls_mut().unwrap();
            tls.enabled = true;
            tls.sni = Some("localhost".into());
            if xhttp {
                tls.alpn = vec!["h2".into()];
                let transport = node.transport_mut().unwrap();
                transport.transport = "xhttp".into();
                transport.xhttp = Some(Default::default());
            }
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let result = maybe_tls_wrap_concrete(&node, Some(tcp), Duration::from_secs(1)).await;
            if xhttp {
                let Err(error) = result else {
                    panic!("XHTTP accepted TLS without negotiated h2");
                };
                assert!(
                    error
                        .to_string()
                        .contains("XHTTP requires negotiated h2 ALPN")
                );
            } else {
                let MaybeTls::Tls(tls) = result.unwrap() else {
                    panic!("enabled TLS returned plaintext");
                };
                assert_eq!(tls.ssl().selected_alpn_protocol(), None);
                drop(tls);
            }
            assert!(server.join().unwrap().is_empty());
        }
    })
    .await
    .unwrap();
}

/// Like `spawn_server`, but returns the SNI the client offered (`None` if absent).
fn spawn_sni_server(cert_pem: &str, key_pem: &str) -> (u16, thread::JoinHandle<Option<String>>) {
    let acceptor = server_acceptor(cert_pem, key_pem);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let tls = acceptor.accept(stream).ok()?;
        tls.ssl()
            .servername(boring::ssl::NameType::HOST_NAME)
            .map(str::to_owned)
    });
    (port, handle)
}

/// The dial must put the WebSocket `Host` name on the wire as SNI when the
/// endpoint is an IP literal and no explicit `sni` is set; calling only the
/// helper would not catch a call site that stops using it.
#[tokio::test]
async fn ws_tls_dial_offers_the_host_header_as_sni() {
    use crate::proxy::transport::maybe_tls_wrap_concrete;
    use std::time::Duration;

    tokio::time::timeout(Duration::from_secs(5), async {
        let (cert, key) = server_cert();
        let (port, server) = spawn_sni_server(&cert, &key);
        let mut node = test_node();
        node.host = "127.0.0.1".into();
        node.port = port;
        node.tls_mut().unwrap().enabled = true;
        let transport = node.transport_mut().unwrap();
        transport.transport = "ws".into();
        transport.ws_host = Some("cdn.example:8443".into());
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let stream = maybe_tls_wrap_concrete(&node, Some(tcp), Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(server.join().unwrap().as_deref(), Some("cdn.example"));
        drop(stream);
    })
    .await
    .unwrap();
}

/// Spawn a server holding real ECH keys (boring test fixtures:
/// public_name ech.com, DHKEM-P256-SHA256).
fn spawn_ech_server(cert_pem: &str, key_pem: &str) -> (u16, thread::JoinHandle<Vec<u8>>) {
    use boring::hpke::HpkeKey;
    use boring::ssl::SslEchKeys;

    static ECH_CONFIG: &[u8] = include_bytes!("../../tests/fixtures/echconfig");
    static ECH_KEY: &[u8] = include_bytes!("../../tests/fixtures/echkey");

    // NB: boring's mozilla_intermediate/_modern set NO_TLSV1_3; ECH needs
    // TLS 1.3, so use the v5 profile (1.2+1.3) and pin 1.3.
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_certificate(&X509::from_pem(cert_pem.as_bytes()).unwrap())
        .unwrap();
    acceptor
        .set_private_key(&PKey::private_key_from_pem(key_pem.as_bytes()).unwrap())
        .unwrap();

    let key = HpkeKey::dhkem_p256_sha256(ECH_KEY).unwrap();
    let mut ech_keys = SslEchKeys::builder().unwrap();
    ech_keys.add_key(true, ECH_CONFIG, key).unwrap();
    acceptor.set_ech_keys(&ech_keys.build()).unwrap();

    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();

    let acceptor = acceptor.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut tls: SslStream<_> = acceptor.accept(stream).unwrap();
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).ok();
        buf
    });
    (port, handle)
}

/// Full ECH round-trip: client offers real ECH, server decrypts it,
/// `ech_accepted()` must report true.
#[tokio::test]
async fn ech_accepted_end_to_end() {
    let mut node = test_node();
    let tls = node.tls_mut().unwrap();
    tls.ech_enabled = true;
    tls.ech_config = Some(general_purpose::STANDARD.encode(VALID_ECH));
    let (cert, key) = server_cert();
    let (port, server) = spawn_ech_server(&cert, &key);
    let mut stream = loopback_connect(&node, true, port).await.unwrap();
    assert!(stream.ssl().ech_accepted(), "ECH must be accepted");
    use tokio::io::AsyncWriteExt;
    stream.write_all(b"ok").await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(server.join().unwrap(), b"ok");
}

/// Real ECH against a server with NO ECH keys fails closed
/// (`ECH_REJECTED`): BoringSSL refuses to complete a handshake whose ECH
/// offer was not confirmed, per RFC anti-downgrade rules. Proves the
/// config list is actually parsed and offered.
#[tokio::test]
async fn ech_rejected_when_server_lacks_keys() {
    let mut node = test_node();
    let tls = node.tls_mut().unwrap();
    tls.ech_enabled = true;
    tls.ech_config = Some(general_purpose::STANDARD.encode(VALID_ECH));
    let (cert, key) = server_cert();
    let (port, _server) = spawn_server(&cert, &key);
    let err = loopback_connect(&node, true, port)
        .await
        .expect_err("handshake must fail when ECH is not accepted");
    let msg = format!("{err:?}");
    assert!(msg.contains("ECH_REJECTED"), "unexpected error: {msg}");
}

/// The urltest probe connector offers `h2,http/1.1` and honors the
/// server's pick in both directions (the probe handles either).
#[tokio::test]
async fn probe_connector_negotiates_h2_and_http1() {
    use boring::ssl::AlpnError;

    fn spawn_alpn_server(cert_pem: &str, key_pem: &str, prefer_h2: bool) -> u16 {
        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor
            .set_certificate(&X509::from_pem(cert_pem.as_bytes()).unwrap())
            .unwrap();
        acceptor
            .set_private_key(&PKey::private_key_from_pem(key_pem.as_bytes()).unwrap())
            .unwrap();
        acceptor.set_alpn_select_callback(move |_ssl, protos| {
            let mut i = 0;
            let (mut h2, mut http11) = (None, None);
            while i < protos.len() {
                let n = protos[i] as usize;
                let p = &protos[i + 1..i + 1 + n];
                if p == b"h2" {
                    h2 = Some(p);
                }
                if p == b"http/1.1" {
                    http11 = Some(p);
                }
                i += 1 + n;
            }
            if prefer_h2 {
                h2.or(http11).ok_or(AlpnError::NOACK)
            } else {
                // h1-only server: refuses anything else.
                http11.ok_or(AlpnError::NOACK)
            }
        });
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut tls: SslStream<_> = acceptor.accept(stream).unwrap();
            let mut buf = Vec::new();
            tls.read_to_end(&mut buf).ok();
            buf
        });
        port
    }

    for chrome in [false, true] {
        set_tls_mode(if chrome { "utls" } else { "tls" });

        // h2-preferring server: probe must negotiate h2.
        let (cert, key) = server_cert();
        let port = spawn_alpn_server(&cert, &key, true);
        let connector = build_http_probe_connector(true).unwrap();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let stream = connector.connect("localhost", tcp).await.unwrap();
        assert_eq!(
            stream.ssl().selected_alpn_protocol(),
            Some(b"h2".as_slice()),
            "chrome={chrome}: probe must take h2 when the server prefers it"
        );

        // h1-only server: probe must fall back to http/1.1.
        let (cert, key) = server_cert();
        let port = spawn_alpn_server(&cert, &key, false);
        let connector = build_http_probe_connector(true).unwrap();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let stream = connector.connect("localhost", tcp).await.unwrap();
        assert_eq!(
            stream.ssl().selected_alpn_protocol(),
            Some(b"http/1.1".as_slice()),
            "chrome={chrome}: probe must fall back to http/1.1"
        );
    }
}

/// DNS response with one HTTPS answer carrying the given ech SvcParam
/// (`None` → NODATA), for the discovery stub server.
fn https_response(query: &[u8], ech: Option<&[u8]>, ttl: u32) -> Vec<u8> {
    if ech.is_some() {
        return crate::test_support::make_https_response(query, 1, ech, ttl);
    }
    let mut resp = query.to_vec();
    resp[2..4].copy_from_slice(&[0x81, 0x80]);
    resp[6..8].fill(0);
    resp
}

/// Stub UDP DNS server answering every query with the canned HTTPS
/// response, counting queries. Installed via the bootstrap resolver.
async fn spawn_https_dns(
    ech: Option<Vec<u8>>,
    ttl: u32,
) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::AtomicUsize;
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let count2 = count.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, peer)) = server.recv_from(&mut buf).await {
            count2.fetch_add(1, Ordering::SeqCst);
            let resp = https_response(&buf[..n], ech.as_deref(), ttl);
            server.send_to(&resp, peer).await.ok();
        }
    });
    (addr, count)
}

#[tokio::test]
async fn discover_ech_config_caches_positive_and_negative() {
    use std::sync::atomic::Ordering as AOrd;
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::discover_ech_config_caches_positive_and_negative",
    ) {
        return;
    }

    // Positive: two lookups for the same name cost one DNS query.
    let (addr, count) = spawn_https_dns(Some(VALID_ECH.to_vec()), 120).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&format!(
        "udp://{addr}"
    )));
    let first = discover_ech_config("ech-pos-unique.test").await.unwrap();
    let second = discover_ech_config("ech-pos-unique.test").await.unwrap();
    assert_eq!(first.as_deref(), Some(VALID_ECH));
    assert_eq!(second, first);
    assert_eq!(count.load(AOrd::SeqCst), 1, "second lookup must hit cache");

    // Negative: NODATA is cached too.
    let (addr, count) = spawn_https_dns(None, 120).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&format!(
        "udp://{addr}"
    )));
    assert_eq!(
        discover_ech_config("ech-neg-unique.test").await.unwrap(),
        None
    );
    assert_eq!(
        discover_ech_config("ech-neg-unique.test").await.unwrap(),
        None
    );
    assert_eq!(
        count.load(AOrd::SeqCst),
        1,
        "negative lookup must hit cache"
    );

    // IP literals never query.
    assert_eq!(discover_ech_config("203.0.113.7").await.unwrap(), None);
    crate::bootstrap::set_global(None);
}

/// End-to-end: `ech_enabled` with no static config discovers the
/// ECHConfigList via DNS and completes a real ECH handshake.
#[tokio::test]
async fn ech_discovery_end_to_end() {
    if crate::bootstrap::run_global_test_in_child("tls::tests::ech_discovery_end_to_end") {
        return;
    }

    let (addr, _count) = spawn_https_dns(Some(VALID_ECH.to_vec()), 300).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&format!(
        "udp://{addr}"
    )));
    let mut node = test_node();
    node.tls_mut().unwrap().ech_enabled = true;
    let (cert, key) = server_cert();
    let (port, server) = spawn_ech_server(&cert, &key);
    let mut stream = loopback_connect(&node, true, port).await.unwrap();
    assert!(
        stream.ssl().ech_accepted(),
        "ECH via DNS discovery must be accepted"
    );
    use tokio::io::AsyncWriteExt;
    stream.write_all(b"ok").await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(server.join().unwrap(), b"ok");
    crate::bootstrap::set_global(None);
}

#[test]
fn dns_connector_shares_context_and_root_store_per_shape() {
    use foreign_types::{ForeignType, ForeignTypeRef};
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::dns_connector_shares_context_and_root_store_per_shape",
    ) {
        return;
    }

    let shared_store = root_store().unwrap();
    let dns = |skip, alpn| {
        let c = build_dns_connector(skip, alpn).unwrap();
        assert_eq!(
            c.connector.context().cert_store().as_ptr(),
            shared_store.as_ptr()
        );
        c
    };

    set_tls_mode("tls");
    let dot = dns(false, b"\x03dot");
    let doh = dns(false, b"\x02h2");
    let empty = dns(false, b"");
    let skip_dot = dns(true, b"\x03dot");
    assert_eq!(dot.context_ptr(), dns(false, b"\x03dot").context_ptr());
    assert_eq!(empty.context_ptr(), dns(false, b"").context_ptr());
    assert_ne!(doh.context_ptr(), dot.context_ptr());
    assert_ne!(empty.context_ptr(), dot.context_ptr());
    assert_ne!(skip_dot.context_ptr(), dot.context_ptr());

    let mut plain = test_node();
    plain.tls_mut().unwrap().skip_cert_verify = false;
    assert_eq!(
        empty.context_ptr(),
        build_connector(&plain).unwrap().context_ptr()
    );

    assert!(build_dns_connector(false, b"\x05hi").is_err());
    assert!(build_dns_connector(false, b"\x05hi").is_err());

    set_tls_mode("utls");
    let dot_utls = dns(false, b"\x03dot");
    assert!(!dot.is_chrome() && dot_utls.is_chrome());
    assert_ne!(dot_utls.context_ptr(), dot.context_ptr());
    assert_eq!(dot_utls.context_ptr(), dns(false, b"\x03dot").context_ptr());

    set_tls_mode("tls");
    assert_eq!(dns(false, b"\x03dot").context_ptr(), dot.context_ptr());
}

fn cache_entry(cfg: Option<&[u8]>, expires: Instant) -> EchCacheEntry {
    EchCacheEntry {
        epoch: crate::util::current_network_epoch(),
        version: ECH_CACHE_VERSION.load(Ordering::Acquire),
        config: cfg.map(Arc::from),
        expires,
    }
}

#[tokio::test]
async fn ech_discovery_cache_enforces_bound_and_eviction_order() {
    use std::sync::atomic::Ordering as AOrd;
    use std::time::{Duration, Instant};
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::ech_discovery_cache_enforces_bound_and_eviction_order",
    ) {
        return;
    }

    let now = Instant::now();
    let has = |k: &str| ECH_DISCOVERY_CACHE.lock().contains_key(k);
    let len = || ECH_DISCOVERY_CACHE.lock().len();
    {
        let mut cache = ECH_DISCOVERY_CACHE.lock();
        cache.clear();
        for name in ["expired-1.test", "expired-2.test"] {
            cache.insert(
                name.into(),
                cache_entry(Some(b"old"), now - Duration::from_secs(1)),
            );
        }
        for name in ["tie-b.test", "tie-a.test"] {
            cache.insert(
                name.into(),
                cache_entry(None, now + Duration::from_secs(30)),
            );
        }
        for i in 0..(MAX_ECH_CACHE_ENTRIES - 4) {
            cache.insert(
                format!("live-{i:03}.test"),
                cache_entry(Some(&[i as u8]), now + Duration::from_secs(600)),
            );
        }
    }

    let (addr, count) = spawn_https_dns(Some(VALID_ECH.to_vec()), 120).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&format!(
        "udp://{addr}"
    )));

    assert_eq!(
        discover_ech_config("fresh.test").await.unwrap().as_deref(),
        Some(VALID_ECH)
    );
    assert_eq!(len(), MAX_ECH_CACHE_ENTRIES - 1);
    assert!(!has("expired-1.test") && !has("expired-2.test") && has("tie-a.test"));

    assert!(discover_ech_config("fill.test").await.unwrap().is_some());
    insert_ech_cache_entry(
        &mut ECH_DISCOVERY_CACHE.lock(),
        "fresh.test".into(),
        cache_entry(Some(b"updated"), now + Duration::from_secs(700)),
        Instant::now(),
    );
    assert_eq!(len(), MAX_ECH_CACHE_ENTRIES);
    assert!(has("tie-a.test"));
    assert_eq!(
        discover_ech_config("fresh.test").await.unwrap().as_deref(),
        Some(b"updated".as_slice())
    );
    assert_eq!(count.load(AOrd::SeqCst), 2);

    assert!(
        discover_ech_config("overflow-1.test")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(len(), MAX_ECH_CACHE_ENTRIES);
    assert!(!has("tie-a.test") && has("tie-b.test") && has("overflow-1.test"));
    assert!(
        discover_ech_config("overflow-1.test")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(count.load(AOrd::SeqCst), 3);

    assert!(discover_ech_config("tie-a.test").await.unwrap().is_some());
    assert_eq!(count.load(AOrd::SeqCst), 4);
    assert_eq!(len(), MAX_ECH_CACHE_ENTRIES);
    assert!(!has("tie-b.test") && has("tie-a.test"));
    crate::bootstrap::set_global(None);
}

#[tokio::test]
async fn ech_transient_dns_failure_retries_and_zero_ttl_is_not_cached() {
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::ech_transient_dns_failure_retries_and_zero_ttl_is_not_cached",
    ) {
        return;
    }
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(
        &server.local_addr().unwrap().to_string(),
    ));
    let job = tokio::spawn(async move {
        let mut buf = [0; 512];
        for (rcode, ttl) in [(2, 0), (0, 0), (0, 1)] {
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            let mut response = https_response(&buf[..n], Some(VALID_ECH), ttl);
            response[3] |= rcode;
            server.send_to(&response, peer).await.unwrap();
        }
    });
    let host = "transient.test";
    assert!(discover_ech_config(host).await.unwrap().is_none());
    assert!(
        !ECH_DISCOVERY_CACHE.lock().contains_key(host),
        "SERVFAIL must not be cached"
    );
    assert_eq!(
        discover_ech_config(host).await.unwrap().as_deref(),
        Some(VALID_ECH)
    );
    assert!(
        !ECH_DISCOVERY_CACHE.lock().contains_key(host),
        "TTL zero must not be cached"
    );
    assert_eq!(
        discover_ech_config(host).await.unwrap().as_deref(),
        Some(VALID_ECH)
    );
    assert!(
        ECH_DISCOVERY_CACHE.lock()[host].expires
            <= std::time::Instant::now() + std::time::Duration::from_secs(1)
    );
    job.await.unwrap();
    let (addr, hits) = spawn_https_dns(Some(VALID_ECH.to_vec()), 300).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(
        &addr.to_string(),
    ));
    let list = discover_ech_config(host).await.unwrap().unwrap();
    assert!(Arc::ptr_eq(
        &list,
        &discover_ech_config(host).await.unwrap().unwrap()
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn changed_bootstrap_fences_late_ech_publication() {
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::changed_bootstrap_fences_late_ech_publication",
    ) {
        return;
    }
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(
        &server.local_addr().unwrap().to_string(),
    ));
    let pending = tokio::spawn(discover_ech_config("late.test"));
    let mut buf = [0; 512];
    let (n, peer) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        server.recv_from(&mut buf),
    )
    .await
    .unwrap()
    .unwrap();
    let (next, hits) = spawn_https_dns(None, 120).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(
        &next.to_string(),
    ));
    server
        .send_to(&https_response(&buf[..n], Some(VALID_ECH), 120), peer)
        .await
        .unwrap();
    let error = pending.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    use crate::fault::{FaultOrigin, FaultPhase, HealthEffect, LocalRefusal, local_refusal};
    let kind = LocalRefusal::Packet(crate::proxy::PacketRejection::Cancelled);
    assert_eq!(local_refusal(&error), Some(kind));
    let origin = FaultOrigin::from_cause(&error, FaultPhase::PreSetup);
    assert_eq!(origin, FaultOrigin::LocalRefusal { kind });
    assert_eq!(
        origin.to_score_outcome(),
        crate::group::ScoreOutcome::Cancelled
    );
    assert_eq!(origin.bare_health_effect(), HealthEffect::None);
    assert!(local_refusal(&io::Error::from(io::ErrorKind::Interrupted)).is_none());
    assert!(!ECH_DISCOVERY_CACHE.lock().contains_key("late.test"));
    assert!(discover_ech_config("late.test").await.unwrap().is_none());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

struct StrictAnswer(Option<Vec<u8>>);

impl crate::bootstrap::EchResolver for StrictAnswer {
    fn lookup(&self, host: &str) -> io::Result<Option<crate::bootstrap::EchLookup>> {
        let mut query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in host.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 65, 0, 1]);
        let reply = https_response(&query, self.0.as_deref(), 120);
        Ok(Some(Box::pin(std::future::ready(Ok(reply)))))
    }
}

async fn assert_strict_rejection(connector: &TlsConnector, answer: Option<Vec<u8>>, message: &str) {
    use tokio::io::AsyncReadExt;
    crate::bootstrap::set_ech_resolver(Some(Arc::new(StrictAnswer(answer))));
    let (client, mut server) = tokio::io::duplex(8192);
    let (result, written) = tokio::join!(connector.connect("localhost", client), async move {
        server.read(&mut [0; 1]).await.unwrap()
    });
    assert_eq!(written, 0, "{message}");
    assert!(result.is_err());
    assert!(!ECH_DISCOVERY_CACHE.lock().contains_key("localhost"));
}

#[tokio::test]
async fn strict_ech_rejects_missing_and_unselectable_before_client_hello() {
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::strict_ech_rejects_missing_and_unselectable_before_client_hello",
    ) {
        return;
    }
    let mut node = test_node();
    node.tls_mut().unwrap().ech_enabled = true;
    let connector = build_connector(&node).unwrap();
    for answer in [None, Some(vec![0, 4, 0xfe, 14, 0, 0]), Some(vec![0])] {
        let reason = "no ClientHello before strict discovery succeeds";
        assert_strict_rejection(&connector, answer, reason).await;
    }
    crate::bootstrap::set_ech_resolver(Some(Arc::new(StrictAnswer(Some(VALID_ECH.to_vec())))));
    ECH_DISCOVERY_CACHE.lock().insert(
        "localhost".into(),
        cache_entry(None, Instant::now() + Duration::from_secs(90)),
    );
    assert_eq!(
        discover_ech_config("localhost").await.unwrap().as_deref(),
        Some(VALID_ECH)
    );
    let (cert, key) = server_cert();
    let (port, server) = spawn_ech_server(&cert, &key);
    let stream = loopback_connect(&node, true, port).await.unwrap();
    assert!(stream.ssl().ech_accepted());
    drop(stream);
    server.join().unwrap();
}

#[tokio::test]
async fn strict_ech_rejects_unaccepted_handshake() {
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::strict_ech_rejects_unaccepted_handshake",
    ) {
        return;
    }
    let mut node = test_node();
    node.tls_mut().unwrap().ech_enabled = true;
    crate::bootstrap::set_ech_resolver(Some(Arc::new(StrictAnswer(Some(VALID_ECH.to_vec())))));
    let (cert, key) = server_cert();
    // The v5 profile allows TLS 1.3 but this server has no ECH keys.
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder
        .set_certificate(&X509::from_pem(cert.as_bytes()).unwrap())
        .unwrap();
    builder
        .set_private_key(&PKey::private_key_from_pem(key.as_bytes()).unwrap())
        .unwrap();
    let (port, server) = spawn_acceptor(builder.build());
    let error = loopback_connect(&node, true, port)
        .await
        .expect_err("unaccepted ECH must fail");
    assert!(
        error.to_string().contains("ECH_REJECTED")
            || error.to_string().contains("did not accept required ECH"),
        "{error:#}"
    );
    server.join().unwrap();
    // The legacy intermediate profile disables TLS 1.3.
    let (port, server) = spawn_server(&cert, &key);
    let error = loopback_connect(&node, true, port)
        .await
        .expect_err("TLS 1.2 must not be negotiated");
    assert!(error.to_string().contains("PROTOCOL_VERSION"), "{error:#}");
    server.join().unwrap();
}

#[tokio::test]
async fn strict_ech_invalid_public_name_stops_before_hello_and_cache() {
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::strict_ech_invalid_public_name_stops_before_hello_and_cache",
    ) {
        return;
    }
    let mut node = test_node();
    node.tls_mut().unwrap().ech_enabled = true;
    let connector = build_connector(&node).unwrap();
    for public_name in [
        b"_ch.com", b"ech.co.", b"1.2.3.4", b"ech..co", b"-ch.com", b"ec-.com", b"abc.123",
    ] {
        let mut list = VALID_ECH.to_vec();
        list[55..62].copy_from_slice(public_name);
        validate_ech_config_list(&list).unwrap();
        let reason = "invalid public_name must stop before ClientHello";
        assert_strict_rejection(&connector, Some(list), reason).await;
    }
}

#[tokio::test]
async fn direct_marked_quic_honors_strict_ech_before_first_packet() {
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::direct_marked_quic_honors_strict_ech_before_first_packet",
    ) {
        return;
    }
    let node = Node::from_share_link("hy2://p@127.0.0.1:443?ech=1&sni=localhost").unwrap();
    let config = crate::quic::client_config(&node, &[b"h3"], Default::default())
        .await
        .unwrap();
    crate::bootstrap::set_ech_resolver(Some(Arc::new(StrictAnswer(None))));
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let start =
        crate::quic::QuicConnection::connect_marked(peer.local_addr().unwrap(), config, None, None);
    let error = tokio::time::timeout(std::time::Duration::from_secs(1), start)
        .await
        .unwrap()
        .err()
        .unwrap();
    assert!(error.to_string().contains("no selectable ECH"), "{error:#}");
    assert_eq!(
        peer.try_recv(&mut [0; 1500]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn strict_ech_rechecks_network_on_failed_lookup() {
    use crate::fault::{LocalRefusal, local_refusal};
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::strict_ech_rechecks_network_on_failed_lookup",
    ) {
        return;
    }
    struct Changed;
    impl crate::bootstrap::EchResolver for Changed {
        fn lookup(&self, _: &str) -> io::Result<Option<crate::bootstrap::EchLookup>> {
            Ok(Some(Box::pin(async {
                crate::util::advance_network_epoch();
                Err(io::ErrorKind::TimedOut.into())
            })))
        }
    }
    crate::bootstrap::set_ech_resolver(Some(Arc::new(Changed)));
    let error = discover_ech_config("localhost").await.unwrap_err();
    assert_eq!(local_refusal(&error), Some(LocalRefusal::SocketProtection));
    assert!(!ECH_DISCOVERY_CACHE.lock().contains_key("localhost"));
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn network_resolver_precedes_even_a_current_ech_cache_hit() {
    use crate::util::ProtectPolicy;
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::network_resolver_precedes_even_a_current_ech_cache_hit",
    ) {
        return;
    }
    let (addr, count) = spawn_https_dns(Some(VALID_ECH.to_vec()), 120).await;
    crate::bootstrap::set_fallback_resolvers(vec![addr]);
    ProtectPolicy::set_engine_resolver(Some(Arc::new(|_| panic!("no address lookup for ECH"))));
    let name = "localhost";
    ECH_DISCOVERY_CACHE.lock().insert(
        name.into(),
        cache_entry(Some(VALID_ECH), Instant::now() + Duration::from_secs(90)),
    );
    assert!(discover_ech_config(name).await.unwrap().is_none());
    assert!(
        discover_ech_config("uncached.test")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
    crate::bootstrap::set_ech_resolver(Some(Arc::new(StrictAnswer(Some(VALID_ECH.to_vec())))));
    assert_eq!(
        discover_ech_config(name).await.unwrap().as_deref(),
        Some(VALID_ECH)
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn ech_wire_acceptance_matches_boringssl() {
    let ctx = SslContextBuilder::new(SslMethod::tls()).unwrap().build();
    let check = |wire: &[u8]| {
        let mut ssl = boring::ssl::Ssl::new(&ctx).unwrap();
        assert_eq!(
            validate_ech_config_list(wire).is_ok(),
            ssl.set_ech_config_list(wire).is_ok(),
            "len={}",
            wire.len()
        );
    };
    for end in 0..=VALID_ECH.len() {
        check(&VALID_ECH[..end]);
    }
    check(&[0, 4, 0xfe, 14, 0, 0]);
    check(&[0, 4, 0xfe, 13, 0, 0]);
    for i in 0..VALID_ECH.len() {
        let mut changed = VALID_ECH.to_vec();
        changed[i] ^= 0xff;
        check(&changed);
    }
}

#[tokio::test]
async fn tcp_ech_greases_unknown_versions() {
    use boring::ssl::ExtensionType;
    if crate::bootstrap::run_global_test_in_child("tls::tests::tcp_ech_greases_unknown_versions") {
        return;
    }
    let (cert, key) = server_cert();
    let mut n = test_node();
    n.tls_mut().unwrap().ech_config =
        Some(general_purpose::STANDARD.encode([0, 4, 0xfe, 14, 0, 0]));
    for chrome in [false, true] {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder
            .set_certificate(&X509::from_pem(cert.as_bytes()).unwrap())
            .unwrap();
        builder
            .set_private_key(&PKey::private_key_from_pem(key.as_bytes()).unwrap())
            .unwrap();
        let seen = Arc::new(parking_lot::Mutex::new(None));
        let event = seen.clone();
        builder.set_select_certificate_callback(move |hello| {
            *event.lock() = Some(
                hello
                    .get_extension(ExtensionType::ENCRYPTED_CLIENT_HELLO)
                    .is_some(),
            );
            Ok(())
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            builder
                .build()
                .accept(listener.accept().unwrap().0)
                .unwrap();
        });
        let _stream = loopback_connect(&n, chrome, port).await.unwrap();
        server.join().unwrap();
        assert_eq!(*seen.lock(), Some(chrome));
    }
}

#[tokio::test]
async fn quic_ech_redial_refreshes_expired_config_but_reuse_does_not_query() {
    use std::time::Duration;
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::quic_ech_redial_refreshes_expired_config_but_reuse_does_not_query",
    ) {
        return;
    }
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(
        &dns.local_addr().unwrap().to_string(),
    ));
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls = hits.clone();
    let responder = tokio::spawn(async move {
        let mut buf = [0; 1024];
        loop {
            let (n, peer) = dns.recv_from(&mut buf).await.unwrap();
            let answer = (calls.fetch_add(1, Ordering::SeqCst) != 0).then_some(VALID_ECH);
            dns.send_to(&https_response(&buf[..n], answer, 1), peer)
                .await
                .unwrap();
        }
    });
    let (endpoint, addr) = crate::quic::testutil::server_endpoint(&[b"h3"], true).unwrap();
    let server = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    conn.closed().await;
                }
            });
        }
    });
    let mut node = Node::from_share_link("hy2://p@127.0.0.1:443?ech=1&sni=localhost").unwrap();
    node.tls_mut().unwrap().skip_cert_verify = true;
    let config = crate::quic::client_config(&node, &[b"h3"], Default::default())
        .await
        .unwrap();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "config creation must not resolve ECH"
    );
    let client = crate::quic::QuicClient::new("127.0.0.1", addr.port(), config);
    let dial = || client.connection_with(Duration::from_secs(2), |_| async { Ok(()) });
    let (first, held) = dial().await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // Expire the initial NODATA entry without sleeping for its five-minute TTL.
    ECH_DISCOVERY_CACHE
        .lock()
        .get_mut("localhost")
        .unwrap()
        .expires = std::time::Instant::now();
    assert_eq!(dial().await.unwrap().0.stable_id(), first.stable_id());
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "hot reuse must skip discovery"
    );
    client.invalidate(&first).await;
    assert!(
        dial().await.is_err(),
        "plain peer must reject the new real ECH offer"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "cold redial needs one fresh lookup"
    );
    assert_eq!(
        ECH_DISCOVERY_CACHE.lock()["localhost"].config.as_deref(),
        Some(VALID_ECH)
    );
    drop(held);
    client.force_close().await;
    server.abort();
    responder.abort();
}

#[tokio::test]
async fn quic_ech_one_zero_ttl_snapshot_for_all_addresses_and_retries() {
    use std::time::Duration;
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::quic_ech_one_zero_ttl_snapshot_for_all_addresses_and_retries",
    ) {
        return;
    }
    struct Addresses;
    impl crate::bootstrap::NodeHostResolver for Addresses {
        fn lookup(&self, host: &str) -> Option<crate::bootstrap::NodeHostLookup> {
            assert_eq!(host, "node.test");
            Some(Box::pin(async {
                Ok(vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()])
            }))
        }
    }
    crate::bootstrap::set_node_host_resolver(Some(Arc::new(Addresses)));
    let (dns, hits) = spawn_https_dns(Some(VALID_ECH.to_vec()), 0).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&dns.to_string()));
    async fn peers() -> (tokio::net::UdpSocket, tokio::net::UdpSocket) {
        for _ in 0..8 {
            let v4 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            match tokio::net::UdpSocket::bind(("::1", v4.local_addr().unwrap().port())).await {
                Ok(v6) => return (v4, v6),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("IPv6 bind: {e}"),
            }
        }
        panic!("no shared port for the two loopback families")
    }
    async fn three_attempts(peer: &tokio::net::UdpSocket) {
        let mut ids = std::collections::HashSet::new();
        let mut buf = vec![0; 65535];
        while ids.len() < 3 {
            let n = peer.recv(&mut buf).await.unwrap();
            let header = quiche::Header::from_slice(&mut buf[..n], 0).unwrap();
            if header.ty == quiche::Type::Initial {
                assert!(n >= 1200);
                ids.insert(header.scid.as_ref().to_vec());
            }
        }
    }
    let (first, second) = peers().await;
    let port = first.local_addr().unwrap().port();
    let node = Node::from_share_link("hy2://p@node.test:443?ech=1&sni=localhost").unwrap();
    let config = crate::quic::client_config(&node, &[b"h3"], Default::default())
        .await
        .unwrap();
    let client = crate::quic::QuicClient::new("node.test", port, config);
    tokio::time::timeout(Duration::from_secs(10), async {
        let (dial, (), ()) = tokio::join!(
            client.connection_with(Duration::from_millis(400), |_| async { Ok(()) }),
            three_attempts(&first),
            three_attempts(&second)
        );
        assert!(dial.is_err());
    })
    .await
    .expect("three distinct QUIC Initial flights per address");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(!ECH_DISCOVERY_CACHE.lock().contains_key("localhost"));
}

#[tokio::test]
async fn dns_tls_and_quic_connectors_do_not_discover_ech() {
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::dns_tls_and_quic_connectors_do_not_discover_ech",
    ) {
        return;
    }
    crate::test_support::forbid_ech_lookup("recursive ECH discovery");
    let (cert, key) = server_cert();
    let (port, server) = spawn_server(&cert, &key);
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let connector = build_dns_connector(true, b"\x03dot").unwrap();
    drop(connector.connect("localhost", tcp).await.unwrap());
    server.join().unwrap();
    for doh3 in [true, false] {
        let config =
            crate::quic::QuicClientConfig::for_dns("127.0.0.1", 443, "localhost", doh3).unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client =
            crate::quic::QuicClient::new("127.0.0.1", peer.local_addr().unwrap().port(), config);
        let mut packet = vec![0; 65535];
        tokio::select! {
            result = client.connection_with(std::time::Duration::from_secs(3), |_| async { Ok(()) }) => panic!("unexpected DNS dial completion: {:?}", result.err()),
            received = peer.recv(&mut packet) => assert!(received.unwrap() >= 1200),
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => panic!("DNS QUIC sent no packet"),
        }
        client.force_close().await;
    }
}

#[tokio::test]
async fn quic_ech_discovery_only_after_validation_and_bad_rr_is_negative() {
    use std::time::{Duration, Instant};
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::quic_ech_discovery_only_after_validation_and_bad_rr_is_negative",
    ) {
        return;
    }
    let (addr, hits) = spawn_https_dns(Some(vec![0]), 86400).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&format!(
        "udp://{addr}"
    )));
    let mut node = Node::from_share_link("hy2://p@127.0.0.1:443?ech=1&sni=Ech-Neg.Test.").unwrap();
    async fn prepare(n: &Node) -> anyhow::Result<Arc<crate::quic::QuicClientConfig>> {
        crate::quic::client_config(n, &[b"h3"], Default::default()).await
    }
    let mut invalid = node.clone();
    invalid.tls_mut().unwrap().sni = Some("a".repeat(256));
    assert!(prepare(&invalid).await.is_err());
    invalid.tls_mut().unwrap().sni = Some("[::1]".into());
    prepare(&invalid).await.unwrap();
    node.tls_mut().unwrap().ech_config = Some("AA==".into());
    assert!(prepare(&node).await.is_err());
    node.tls_mut().unwrap().ech_config = Some(general_purpose::STANDARD.encode(VALID_ECH));
    prepare(&node).await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    node.tls_mut().unwrap().ech_config = None;
    let config = prepare(&node).await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client =
        crate::quic::QuicClient::new("127.0.0.1", peer.local_addr().unwrap().port(), config);
    let start = Instant::now();
    assert!(
        client
            .connection_with(Duration::from_millis(20), |_| async { Ok(()) })
            .await
            .is_err()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(discover_ech_config("ech-neg.test").await.unwrap(), None);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let expiry = ECH_DISCOVERY_CACHE.lock()["ech-neg.test"].expires;
    assert!(
        (start + Duration::from_secs(300)..=Instant::now() + Duration::from_secs(300))
            .contains(&expiry)
    );
    crate::bootstrap::set_global(None);
}

#[tokio::test]
async fn ws_ipv6_ip_san() -> anyhow::Result<()> {
    let key = rcgen::KeyPair::generate()?;
    let pem = rcgen::CertificateParams::new(vec!["2001:db8::1".into()])?
        .self_signed(&key)?
        .pem();
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(X509::from_pem(pem.as_bytes())?)?;
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_cert_store(store.build());
    builder.set_verify(SslVerifyMode::PEER);
    let mut connector = build_connector(&test_node())?;
    connector.connector = builder.build();
    for (host, ok) in [
        (None, true),
        (Some("[2001:db8::1]:8443"), true),
        (Some("2001:db8::2"), false),
    ] {
        let (port, peer) = spawn_sni_server(&pem, &key.serialize_pem());
        let mut n = test_node();
        n.host = "[2001:db8::1]".into();
        let t = n.transport_mut().unwrap();
        t.transport = "ws".into();
        t.ws_host = host.map(Into::into);
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        assert_eq!(
            connector.connect(&n.tls_server_name(), tcp).await.is_ok(),
            ok
        );
        assert_eq!(peer.join().unwrap(), None);
    }
    Ok(())
}

#[tokio::test]
async fn buffered_tls_records_share_one_carrier_read_and_preserve_fd() {
    use std::os::fd::{AsFd, AsRawFd};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (cert, key) = server_cert();
    let acceptor = server_acceptor(&cert, &key);
    let connector = build_connector(&test_node()).unwrap();
    let (client, server) = tokio::io::duplex(65536);
    let (read, write) = tokio::io::split(client);
    let (read, stats) = crate::test_support::stream_frame::observed_read(read);
    let (client, server) = tokio::join!(
        connector.connect("localhost", tokio::io::join(read, write)),
        tokio_boring::accept(&acceptor, server)
    );
    let mut stream = BatchRead::new(client.unwrap());
    let mut server = server.unwrap();
    for seq in 0..4 {
        server.write_all(&[seq; 4096]).await.unwrap();
    }
    server.flush().await.unwrap();
    let mut burst = vec![0; 16384];
    stats.polls.store(0, Ordering::Relaxed);
    stream.read_exact(&mut burst).await.unwrap();
    for (i, data) in burst.as_chunks::<4096>().0.iter().enumerate() {
        assert!(data.iter().all(|&b| b == i as u8));
    }
    assert_eq!(
        stats.polls.load(Ordering::Relaxed),
        1,
        "queued TLS records need one carrier read"
    );
    let (port, peer) = spawn_server(&cert, &key);
    let tls = loopback_connect(&test_node(), false, port).await.unwrap();
    let fd = tls.get_ref().get_ref().as_fd().as_raw_fd();
    let proxy = crate::proxy::ProxyStream::new(
        Box::new(BatchRead::new(tls)),
        "127.0.0.1:443".parse().unwrap(),
        None,
    );
    assert_eq!(proxy.borrowed_fd().unwrap().as_raw_fd(), fd);
    drop(proxy);
    peer.join().unwrap();

    // Embedders can supply an ordinary tokio-boring stream directly.
    let (port, peer) = spawn_server(&cert, &key);
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let fd = tcp.as_raw_fd();
    let bare = tokio_boring::connect(connector.configuration(None).unwrap(), "localhost", tcp)
        .await
        .unwrap();
    let proxy =
        crate::proxy::ProxyStream::new(Box::new(bare), "127.0.0.1:443".parse().unwrap(), None);
    assert_eq!(proxy.borrowed_fd().unwrap().as_raw_fd(), fd);
    drop(proxy);
    peer.join().unwrap();
}

#[tokio::test]
async fn record_promotion_waits_for_a_drained_pair_of_full_reads() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    const N: usize = 18 * 1024 + 5;
    let (mut send, recv) = tokio::io::duplex(128 << 10);
    let mut read = RecordReads::Buffered.wrap(recv);
    send.write_all(&vec![1; N + 5]).await.unwrap();
    assert_eq!(read.read_u8().await.unwrap(), 1);
    assert_eq!(read.buffer().len(), N - 1);
    read.consume(N - 1);
    assert_eq!(read.fill_buf().await.unwrap(), &[1; 5]);
    read.consume(5);
    for value in [2, 3] {
        assert!(futures_util::poll!(std::pin::pin!(read.fill_buf())).is_pending());
        send.write_all(&vec![value; N]).await.unwrap();
        if value == 3 {
            // Leave another record queued so premature promotion is observable.
            send.write_all(&vec![4; N]).await.unwrap();
        }
        assert_eq!(read.fill_buf().await.unwrap().len(), N);
        read.consume(1);
        assert_eq!(read.fill_buf().await.unwrap(), vec![value; N - 1]);
        read.consume(N - 1);
    }
    for (value, remaining) in [(4, 65536 - N), (5, 65536)] {
        send.write_all(&vec![value; remaining]).await.unwrap();
        assert_eq!(read.fill_buf().await.unwrap(), vec![value; 65536]);
        read.consume(65536);
    }
    let mut exact = RecordReads::Exact.wrap(&b"header-tail"[..]);
    let mut head = [0; 6];
    exact.read_exact(&mut head).await.unwrap();
    assert_eq!(exact.get_ref(), &b"-tail".as_slice());
    assert!(exact.buffer().is_empty());
}

mod relay_writes {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

    #[derive(Debug)]
    struct Carrier {
        io: DuplexStream,
        read_errors: std::collections::VecDeque<io::Error>,
        reads: usize,
        vector_error: Option<io::Error>,
        panic_read: bool,
        pause_shutdown: bool,
        calls: usize,
        polls: usize,
        vectors: usize,
        limit: usize,
        stop: Option<usize>,
        pause_once: Option<usize>,
        waiter: Option<std::task::Waker>,
        vectored: bool,
        would_block: usize,
        fail: bool,
    }

    impl AsyncRead for Carrier {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            dst: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.reads += 1;
            assert!(!self.panic_read, "injected BIO panic");
            if let Some(error) = self.read_errors.pop_front() {
                return Poll::Ready(Err(error));
            }
            Pin::new(&mut self.io).poll_read(cx, dst)
        }
    }
    impl AsyncWrite for Carrier {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.polls += 1;
            self.waiter = None;
            if self.pause_once == Some(self.polls) {
                self.pause_once = None;
                self.waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if self.would_block > 0 {
                self.would_block -= 1;
                return Poll::Ready(Err(io::ErrorKind::WouldBlock.into()));
            }
            if self.stop == Some(self.calls) {
                return Poll::Pending;
            }
            if self.fail {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let n = self.limit.min(buf.len());
            let sent = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, &buf[..n]))?;
            self.calls += 1;
            Poll::Ready(Ok(sent))
        }
        fn is_write_vectored(&self) -> bool {
            self.vectored
        }
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectors += 1;
            if let Some(error) = self.vector_error.take() {
                return Poll::Ready(Err(error));
            }
            assert_eq!(bufs.len(), 2);
            self.poll_write(cx, &[&bufs[0][..], &bufs[1][..]].concat())
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if std::mem::take(&mut self.pause_shutdown) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    use std::task::{Wake, Waker};
    #[derive(Default)]
    struct Flag(AtomicBool);
    impl Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    type Client = BatchRead<TlsStream<Carrier>>;
    type Peer = tokio_boring::SslStream<DuplexStream>;

    async fn expect_bytes(peer: &mut Peer, expected: &[u8]) {
        let mut got = vec![0; expected.len()];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
    }

    fn carrier(io: DuplexStream) -> Carrier {
        Carrier {
            read_errors: Default::default(),
            reads: 0,
            vector_error: None,
            panic_read: false,
            pause_shutdown: false,
            io,
            calls: 0,
            polls: 0,
            vectors: 0,
            limit: usize::MAX,
            stop: None,
            pause_once: None,
            waiter: None,
            vectored: false,
            would_block: 0,
            fail: false,
        }
    }

    async fn pair(reads: RecordReads) -> (Client, Peer) {
        let (cert, key) = server_cert();
        let acceptor = server_acceptor(&cert, &key);
        let mut connector = build_connector(&test_node()).unwrap();
        connector.reads = reads;
        let (io, peer) = tokio::io::duplex(2 << 20);
        let io = carrier(io);
        let (client, server) = tokio::join!(
            connector.connect("localhost", io),
            tokio_boring::accept(&acceptor, peer)
        );
        let mut client = client.unwrap();
        let carrier = client.get_mut().get_mut();
        carrier.calls = 0;
        carrier.polls = 0;
        carrier.vectors = 0;
        (BatchRead::relay(client), server.unwrap())
    }

    #[tokio::test]
    async fn bio_wake_eintr_on_borrowed_stream() {
        use io::ErrorKind::{Interrupted, WouldBlock};
        let (cert, key) = server_cert();
        let acceptor = server_acceptor(&cert, &key);
        let (io, peer) = tokio::io::duplex(65536);
        let mut raw = carrier(io);
        raw.pause_once = Some(1);
        raw.would_block = 1;
        raw.read_errors = [Interrupted.into(), WouldBlock.into()].into();
        let mut cfg = build_connector(&test_node())
            .unwrap()
            .configuration(None)
            .unwrap();
        let verified = Arc::new(AtomicBool::new(false));
        let done = verified.clone();
        cfg.set_async_custom_verify_callback(SslVerifyMode::PEER, move |_| {
            let done = done.clone();
            Ok(Box::pin(async move {
                tokio::task::yield_now().await;
                done.store(true, Ordering::Relaxed);
                Ok(Box::new(|_: &mut boring::ssl::SslRef| Ok(()))
                    as boring::ssl::BoxCustomVerifyFinish)
            }))
        });
        let flag = Arc::new(Flag::default());
        let waker = Waker::from(flag.clone());
        let mut cx = Context::from_waker(&waker);
        let mut handshake = std::pin::pin!(bridge::connect(
            cfg,
            "localhost",
            RecordReads::Exact.wrap(&mut raw),
            "TLS"
        ));
        assert!(handshake.as_mut().poll(&mut cx).is_pending());
        assert!(!flag.0.load(Ordering::Relaxed));
        assert_eq!(Arc::strong_count(&flag), 3, "only carrier retains waiter");
        for _ in 0..2 {
            assert!(handshake.as_mut().poll(&mut cx).is_pending());
            assert!(
                flag.0.swap(false, Ordering::Relaxed),
                "explicit WouldBlock must self-wake"
            );
            assert_eq!(Arc::strong_count(&flag), 2);
        }
        let (client, peer) = tokio::join!(handshake, tokio_boring::accept(&acceptor, peer));
        let (mut tls, mut peer) = (client.unwrap(), peer.unwrap());
        assert!(verified.load(Ordering::Relaxed));
        let raw = tls.get_mut().get_mut();
        raw.pause_once = Some(raw.polls + 1);
        assert!(Pin::new(&mut tls).poll_write(&mut cx, b"!").is_pending());
        assert!(!flag.0.load(Ordering::Relaxed));
        tls.get_mut().get_mut().waiter.take().unwrap().wake();
        assert!(flag.0.swap(false, Ordering::Relaxed));
        tls.write_all(b"!").await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'!');
        let mut data = [0];
        let mut dst = ReadBuf::new(&mut data);
        tls.get_mut()
            .get_mut()
            .read_errors
            .extend((0..16).map(|_| io::Error::from(Interrupted)));
        assert!(Pin::new(&mut tls).poll_read(&mut cx, &mut dst).is_pending());
        assert!(flag.0.swap(false, Ordering::Relaxed), "bounded EINTR retry");
        tls.get_mut().get_mut().read_errors.clear();
        peer.write_all(b"?").await.unwrap();
        assert!(matches!(
            Pin::new(&mut tls).poll_read(&mut cx, &mut dst),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(dst.filled(), b"?");
        assert_eq!(Arc::strong_count(&flag), 2);
        tls.get_mut().get_mut().panic_read = true;
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = Pin::new(&mut tls).poll_read(&mut cx, &mut ReadBuf::new(&mut data));
        }));
        assert!(panic.is_err());
        assert_eq!(Arc::strong_count(&flag), 2, "both wakers cleared on unwind");
    }

    #[tokio::test]
    async fn handshake_distinguishes_raw_eof_and_typed_carrier_failure() {
        use crate::fault::{LocalRefusal::SocketProtection, local_refusal};
        use crate::proxy::{
            PacketRejection::Capacity, TargetFailure, packet_rejection, target_failure,
        };
        use io::ErrorKind::{ConnectionReset, Interrupted, WouldBlock};
        let connector = build_connector(&test_node()).unwrap();
        let target = io::Error::other(TargetFailure(anyhow::anyhow!("refused")));
        for (error, reads, wakes) in [
            (io::Error::new(Interrupted, SocketProtection), 1, 0),
            (Capacity.into(), 1, 0),
            (Interrupted.into(), 2, 0),
            (WouldBlock.into(), 1, 1),
            (io::Error::new(ConnectionReset, "peer reset"), 1, 0),
            (target, 1, 0),
        ] {
            let (io, mut peer) = tokio::io::duplex(65536);
            peer.shutdown().await.unwrap();
            let mut raw = carrier(io);
            let kind = error.kind();
            raw.read_errors.push_back(error);
            let (count, waker) = crate::test_support::counting_waker();
            let result = std::pin::pin!(connector.connect("localhost", &mut raw))
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .map(Result::unwrap_err);
            assert_eq!(raw.reads, reads, "unexpected read after {kind:?}");
            assert_eq!(count.load(Ordering::Relaxed), wakes);
            assert_eq!(result.is_pending(), wakes == 1);
            let Poll::Ready(err) = result else { continue };
            if reads == 2 {
                assert!(format!("{err:#}").contains("unexpected EOF"));
                continue;
            }
            assert_eq!(err.downcast_ref::<io::Error>().unwrap().kind(), kind);
            match kind {
                Interrupted => assert_eq!(local_refusal(err.as_ref()), Some(SocketProtection)),
                WouldBlock => assert_eq!(packet_rejection(&err), Some(Capacity)),
                ConnectionReset => assert!(format!("{err}").contains("peer reset")),
                _ => assert!(target_failure(&err)),
            }
        }
    }

    #[tokio::test]
    async fn vector_refusal_does_not_retry_as_scalar() {
        use crate::proxy::{PacketRejection::Capacity, io_packet_rejection};
        let (mut client, _peer) = pair(RecordReads::Buffered).await;
        let raw = client.inner.get_mut().get_mut();
        raw.vectored = true;
        raw.vector_error = Some(Capacity.into());
        let err = client.write(&vec![1; 32768]).await.unwrap_err();
        assert_eq!(io_packet_rejection(&err), Some(Capacity));
        assert_eq!(client.inner.get_ref().get_ref().polls, 0);
    }

    #[tokio::test]
    async fn eof_fatal_shutdown_keeps_typed_errors_and_reverse_data() {
        use io::ErrorKind::{ConnectionReset, NotConnected, WriteZero};
        for kind in [ConnectionReset, NotConnected, WriteZero] {
            let (mut client, mut peer) = pair(RecordReads::Exact).await;
            let raw = client.inner.get_mut().get_mut();
            if kind == WriteZero {
                raw.limit = 0;
                assert_eq!(client.write(b"!").await.unwrap_err().kind(), kind);
            } else {
                raw.read_errors.push_back(io::Error::new(
                    kind,
                    crate::proxy::NodeFailure(anyhow::anyhow!("reset")),
                ));
                let error = client.read(&mut [0]).await.unwrap_err();
                assert_eq!(error.kind(), kind);
                assert!(crate::proxy::io_node_failure(&error));
            }
            let calls = client.inner.get_ref().get_ref().polls;
            client.shutdown().await.unwrap();
            assert_eq!(
                client.inner.get_ref().get_ref().polls,
                calls,
                "fatal must skip SSL_shutdown"
            );
            assert_eq!(peer.get_mut().read(&mut [0]).await.unwrap(), 0);
        }
        for notify in [false, true] {
            let (mut client, mut peer) = pair(RecordReads::Buffered).await;
            if notify {
                peer.shutdown().await.unwrap();
            } else {
                peer.get_mut().shutdown().await.unwrap();
            }
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        }
        let (mut client, mut peer) = pair(RecordReads::Buffered).await;
        let raw = client.inner.get_mut().get_mut();
        raw.pause_once = Some(1);
        raw.pause_shutdown = true;
        assert!(futures_util::poll!(std::pin::pin!(client.shutdown())).is_pending());
        client
            .inner
            .get_mut()
            .get_mut()
            .waiter
            .take()
            .unwrap()
            .wake();
        assert!(futures_util::poll!(std::pin::pin!(client.shutdown())).is_pending());
        assert_eq!(
            client.inner.get_ref().get_ref().calls,
            1,
            "retry blocked close_notify"
        );
        peer.write_all(b"response").await.unwrap();
        assert!(matches!(
            futures_util::poll!(std::pin::pin!(client.shutdown())),
            Poll::Ready(Ok(()))
        ));
        let mut response = [0; 8];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"response");
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn bulk_writes_make_progress_without_an_explicit_flush() {
        let (mut client, mut peer) = pair(RecordReads::Buffered).await;
        let payload: Vec<_> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            for chunk in payload.chunks(65536) {
                client.write_all(chunk).await.unwrap();
            }
            expect_bytes(&mut peer, &payload).await;
            peer.write_all(b"!").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'!');
        })
        .await
        .unwrap();
        let stats = client.inner.get_ref().get_ref();
        assert!(stats.calls <= 20);
    }

    #[tokio::test]
    async fn bulk_pending_retries_only_ciphertext_and_releases_storage() {
        let (mut client, mut peer) = pair(RecordReads::Buffered).await;
        let data = vec![37; 65536];
        client.write_all(b"small").await.unwrap();
        assert_eq!(client.inner.get_ref().flight_capacity(), 0);
        let raw = client.inner.get_mut().get_mut();
        raw.limit = 777;
        raw.stop = Some(raw.calls + 1);
        assert!(futures_util::poll!(std::pin::pin!(client.write(&data))).is_pending());
        assert!((65536..=74000).contains(&client.inner.get_ref().flight_capacity()));
        client.inner.get_mut().get_mut().stop = None;
        assert_eq!(client.write(&data).await.unwrap(), data.len());
        assert_eq!(client.inner.get_ref().flight_capacity(), 0);
        let mut got = vec![0; data.len() + 5];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..5], b"small");
        assert_eq!(&got[5..], &data);
        client.write_all(b"!").await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'!');
    }

    #[tokio::test]
    async fn blocked_flight_orders_flush_shutdown_and_errors() {
        use io::ErrorKind::{BrokenPipe, WriteZero};
        for (shutdown, failure) in [
            (false, None),
            (true, None),
            (false, Some(BrokenPipe)),
            (false, Some(WriteZero)),
        ] {
            let (mut client, mut peer) = pair(RecordReads::Buffered).await;
            let data = vec![7; 65536];
            let raw = client.inner.get_mut().get_mut();
            raw.limit = 311;
            raw.stop = Some(1);
            assert!(futures_util::poll!(std::pin::pin!(client.write(&data))).is_pending());
            if shutdown {
                assert!(futures_util::poll!(std::pin::pin!(client.shutdown())).is_pending());
            } else {
                assert!(futures_util::poll!(std::pin::pin!(client.flush())).is_pending());
            }
            let raw = client.inner.get_mut().get_mut();
            raw.stop = None;
            if let Some(kind) = failure {
                raw.fail = kind == BrokenPipe;
                if kind == WriteZero {
                    raw.limit = 0;
                }
                assert_eq!(client.write(&data).await.unwrap_err().kind(), kind);
                assert!(client.flush().await.is_err());
                continue;
            }
            if shutdown {
                client.shutdown().await.unwrap();
            } else {
                client.flush().await.unwrap();
                client.write_all(b"next").await.unwrap();
            }
            expect_bytes(&mut peer, &data).await;
            if shutdown {
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            } else {
                expect_bytes(&mut peer, b"next").await;
            }
        }
    }

    #[tokio::test]
    async fn vision_exact_bypasses_flights_and_leaves_raw_suffix() {
        let (mut client, mut peer) = pair(RecordReads::Exact).await;
        client.write_all(&vec![55; 65536]).await.unwrap();
        assert_eq!(client.inner.get_ref().get_ref().calls, 4);
        assert_eq!(client.inner.get_ref().flight_capacity(), 0);
        let mut wire = vec![0; 65536];
        peer.read_exact(&mut wire).await.unwrap();
        assert!(wire.iter().all(|b| *b == 55));
        peer.write_all(b"!").await.unwrap();
        peer.get_mut().write_all(b"raw").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'!');
        assert!(client.inner.get_ref().buffer().is_empty());
        client
            .inner
            .get_mut()
            .get_mut()
            .read_exact(&mut wire[..3])
            .await
            .unwrap();
        assert_eq!(&wire[..3], b"raw");
    }

    #[tokio::test]
    async fn vectored_flight_handles_both_sides_of_the_record_boundary() {
        let (mut client, mut peer) = pair(RecordReads::Buffered).await;
        let data: Vec<_> = (0..65535).map(|i| (i % 251) as u8).collect();
        let mut got = vec![0; data.len()];
        for limit in [usize::MAX, 49000, 50000] {
            let raw = client.inner.get_mut().get_mut();
            raw.vectored = true;
            raw.calls = 0;
            raw.limit = limit;
            if limit != usize::MAX {
                raw.stop = Some(1);
                assert!(futures_util::poll!(std::pin::pin!(client.write(&data))).is_pending());
                client.inner.get_mut().get_mut().stop = None;
            }
            client.write_all(&data).await.unwrap();
            peer.read_exact(&mut got).await.unwrap();
            assert_eq!(got, data);
            assert_eq!(
                client.inner.get_ref().get_ref().calls,
                if limit == usize::MAX { 1 } else { 2 }
            );
        }
        client.inner.get_mut().get_mut().fail = true;
        assert_eq!(
            client.write(&data).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(client.flush().await.is_err());
    }

    #[tokio::test]
    async fn explicit_would_block_preserves_the_entire_flight() {
        let (mut client, mut peer) = pair(RecordReads::Buffered).await;
        for vectored in [false, true] {
            let raw = client.inner.get_mut().get_mut();
            raw.vectored = vectored;
            raw.would_block = 2;
            let payload = vec![u8::from(vectored); 65536];
            let mut copy = vec![0; payload.len()];
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                client.write_all(&payload).await.unwrap();
                peer.read_exact(&mut copy).await.unwrap();
            })
            .await
            .unwrap();
            assert_eq!(copy, payload);
        }
    }

    #[tokio::test]
    async fn maximum_psh_batches_avoid_tiny_tls_records() {
        let (mut client, mut peer) = pair(RecordReads::Buffered).await;
        for count in 1..=4 {
            let raw = client.inner.get_mut().get_mut();
            raw.vectored = true;
            raw.polls = 0;
            raw.vectors = 0;
            let expected = crate::proxy::anytls::write_max_batch(&mut client, count).await;
            let mut plain = vec![0; expected.len()];
            let mut offset = 0;
            while offset < plain.len() {
                let n = peer.read(&mut plain[offset..]).await.unwrap();
                assert!(n >= 8192, "short TLS record: {n} bytes");
                offset += n;
            }
            assert_eq!(plain, expected);
            let raw = client.inner.get_ref().get_ref();
            assert_eq!((raw.vectors, raw.polls), (count as usize, count as usize));
        }
    }

    #[tokio::test]
    async fn pending_vector_defers_drain_until_retry_flush_or_shutdown() {
        for action in ["retry", "flush", "shutdown"] {
            let (mut client, mut peer) = pair(RecordReads::Buffered).await;
            let raw = client.inner.get_mut().get_mut();
            raw.vectored = true;
            raw.stop = Some(0);
            let data = vec![33; 65542];
            assert!(futures_util::poll!(std::pin::pin!(client.write(&data))).is_pending());
            let raw = client.inner.get_mut().get_mut();
            assert_eq!((raw.vectors, raw.polls), (1, 1));
            raw.stop = None;
            match action {
                "retry" => client.write_all(&data).await.unwrap(),
                "flush" => client.flush().await.unwrap(),
                _ => client.shutdown().await.unwrap(),
            }
            expect_bytes(&mut peer, &data).await;
            if action == "shutdown" {
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            } else {
                client.write_all(b"!").await.unwrap();
                assert_eq!(peer.read_u8().await.unwrap(), b'!');
            }
        }
    }

    async fn overflowing(pause: usize, vectored: bool) -> (Client, Peer) {
        let (mut client, peer) = pair(RecordReads::Buffered).await;
        let bio = client.inner.get_mut();
        // Fit only the first record so the next BIO write must drain it.
        bio.test_flight_limit = Some(20 << 10);
        bio.get_mut().vectored = vectored;
        bio.get_mut().pause_once = Some(pause);
        (client, peer)
    }

    #[tokio::test]
    async fn synchronous_overflow_drain_clears_the_vectored_waiter() {
        let (mut client, mut peer) = overflowing(1, true).await;
        let data = vec![0x55; 32 << 10];
        let result = futures_util::poll!(std::pin::pin!(client.write(&data)));
        let raw = client.inner.get_ref().get_ref();
        assert_eq!((raw.vectors, raw.calls), (1, 2));
        assert!(raw.waiter.is_none());
        assert!(matches!(result, Poll::Ready(Ok(n)) if n == data.len()));
        expect_bytes(&mut peer, &data).await;
    }

    async fn check_overflow_retry(flush: bool, suffix: &[u8], pause: usize) {
        let (mut client, mut peer) = overflowing(pause, false).await;
        let data: Vec<_> = (0..32768).map(|i| (i % 251) as u8).collect();
        assert!(futures_util::poll!(std::pin::pin!(client.write(&data))).is_pending());
        let raw = client.inner.get_mut().get_mut();
        raw.waiter
            .take()
            .expect("blocked write needs a waiter")
            .wake();
        let moved = data.clone();
        assert_ne!(data.as_ptr(), moved.as_ptr());
        let n = client.write(&moved).await.unwrap();
        assert_eq!(n, data.len());
        if flush {
            client.flush().await.unwrap();
        }
        if !suffix.is_empty() {
            client.write_all(suffix).await.unwrap();
        }
        let expected = [&data[..], suffix].concat();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        peer.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn overflow_retry_commits_once_before_write_flush_or_shutdown() {
        for pause in [1, 2] {
            check_overflow_retry(false, b"!", pause).await;
            check_overflow_retry(true, b"after", pause).await;
            check_overflow_retry(false, b"", pause).await;
        }
    }

    #[tokio::test]
    async fn raw_would_block_wakes_the_write_task() {
        let (mut client, mut peer) = overflowing(2, false).await;
        let data = vec![0x76; 32768];
        assert!(futures_util::poll!(std::pin::pin!(client.write(&data))).is_pending());
        let raw = client.inner.get_mut().get_mut();
        raw.waiter.take().unwrap().wake();
        raw.would_block = 1;
        let flag = Arc::new(Flag::default());
        let waker = Waker::from(flag.clone());
        assert!(
            Pin::new(&mut client)
                .poll_write(&mut Context::from_waker(&waker), &data)
                .is_pending()
        );
        assert!(flag.0.load(Ordering::Relaxed));
        client.write_all(&data).await.unwrap();
        expect_bytes(&mut peer, &data).await;
    }
}

async fn forbid_endpoint_lookup(message: &'static str) -> Arc<std::sync::atomic::AtomicUsize> {
    struct NoAddressLookup(&'static str);
    impl crate::bootstrap::NodeHostResolver for NoAddressLookup {
        fn lookup(&self, _: &str) -> Option<crate::bootstrap::NodeHostLookup> {
            panic!("{}", self.0)
        }
    }
    crate::bootstrap::set_node_host_resolver(Some(Arc::new(NoAddressLookup(message))));
    let (addr, count) = spawn_https_dns(None, 90).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(
        &addr.to_string(),
    ));
    count
}

#[tokio::test]
async fn explicit_ech_without_upstream_refuses_before_tcp_or_dns() {
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::explicit_ech_without_upstream_refuses_before_tcp_or_dns",
    ) {
        return;
    }
    let count = forbid_endpoint_lookup("resolved TCP endpoint before ECH admission").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    for host in ["node.test", "127.0.0.1"] {
        let n = Node::from_share_link(&format!(
            "trojan://p@{host}:{}?sni=127.0.0.1&ech=owner.test",
            listener.local_addr().unwrap().port()
        ))
        .unwrap();
        let error = crate::proxy::transport::maybe_tls_wrap(&n, None, Duration::from_millis(250))
            .await
            .unwrap_err();
        crate::test_support::assert_ech_capability_refusal(&error);
        let (client, mut peer) = tokio::io::duplex(8192);
        let connector = build_connector(&n).unwrap();
        let server_name = n.tls_server_name();
        let (result, bytes) = tokio::join!(connector.connect(&server_name, client), async move {
            peer.read(&mut [0; 1]).await.unwrap()
        });
        assert_eq!(bytes, 0, "unexpected ClientHello");
        crate::test_support::assert_ech_capability_refusal(&result.unwrap_err());
    }
    assert_eq!(count.load(Ordering::SeqCst), 0, "unexpected raw DNS");
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn explicit_ech_without_upstream_refuses_before_quic_resolution_or_udp() {
    use std::time::Duration;
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::explicit_ech_without_upstream_refuses_before_quic_resolution_or_udp",
    ) {
        return;
    }
    let count = forbid_endpoint_lookup("resolved QUIC endpoint before ECH admission").await;
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = peer.local_addr().unwrap();
    let n = Node::from_share_link("hy2://p@node.test:443?sni=127.0.0.1&ech=owner.test").unwrap();
    let config = crate::quic::client_config(&n, &[b"h3"], Default::default())
        .await
        .unwrap();
    let client = crate::quic::QuicClient::new(n.host(), remote.port(), config.clone());
    let error = client
        .connection_with(Duration::from_millis(60), |_| async { Ok(()) })
        .await
        .err()
        .unwrap();
    crate::test_support::assert_ech_capability_refusal(&error);
    #[cfg(feature = "socket-protect")]
    crate::util::protect_tests::install(|_| {
        panic!("UDP admission started before ECH capability check")
    });
    let error = tokio::time::timeout(
        Duration::from_secs(1),
        crate::quic::QuicConnection::connect_marked(remote, config, None, None),
    )
    .await
    .unwrap()
    .unwrap_err();
    crate::test_support::assert_ech_capability_refusal(&error);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert_eq!(
        peer.try_recv(&mut [0; 1500]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn explicit_ech_tcp_query_is_not_the_verification_name() {
    use boring::x509::store::X509StoreBuilder;
    if crate::bootstrap::run_global_test_in_child(
        "tls::tests::explicit_ech_tcp_query_is_not_the_verification_name",
    ) {
        return;
    }
    struct Resolver(Arc<parking_lot::Mutex<Vec<String>>>);
    impl crate::bootstrap::EchResolver for Resolver {
        fn lookup(&self, host: &str) -> io::Result<Option<crate::bootstrap::EchLookup>> {
            self.0.lock().push(host.to_owned());
            StrictAnswer(Some(VALID_ECH.to_vec())).lookup(host)
        }
    }
    let calls = Arc::new(parking_lot::Mutex::new(Vec::new()));
    crate::bootstrap::set_ech_resolver(Some(Arc::new(Resolver(calls.clone()))));
    for name in ["localhost", "127.0.0.1"] {
        let n = Node::from_share_link(&format!(
            "trojan://p@edge.test:443?sni={name}&ech=Owner.Test"
        ))
        .unwrap();
        let mut connector = build_connector(&n).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        let mut roots = X509StoreBuilder::new().unwrap();
        roots
            .add_cert(X509::from_der(cert.cert.der()).unwrap())
            .unwrap();
        let mut builder = base_builder(false).unwrap();
        builder.set_verify_cert_store(roots.build()).unwrap();
        connector.connector = builder.build();
        let (port, server) = spawn_ech_server(&cert.cert.pem(), &cert.signing_key.serialize_pem());
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let stream = connector.connect(&n.tls_server_name(), tcp).await.unwrap();
        assert!(stream.ssl().ech_accepted());
        assert_eq!(
            stream.ssl().servername(boring::ssl::NameType::HOST_NAME),
            (name == "localhost").then_some(name)
        );
        drop(stream);
        server.join().unwrap();
    }
    assert_eq!(*calls.lock(), ["owner.test", "owner.test"]);
}

#[tokio::test]
async fn fd_projection_excludes_opaque_and_legacy_from_record_reads() {
    use crate::proxy::{AsyncReadWrite, ProxyStream};
    use crate::transport_quality::tcp::ObservedTcp;
    use std::os::fd::AsRawFd;
    let (cert, key) = server_cert();
    let connector = build_connector(&test_node()).unwrap();
    for shape in ["new", "batch", "old-batch", "old-record", "opaque"] {
        let (port, peer) = spawn_server(&cert, &key);
        let addr = ([127, 0, 0, 1], port).into();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let fd = tcp.as_raw_fd();
        let tcp = ObservedTcp::new(tcp);
        let stream: Box<dyn AsyncReadWrite> = match shape {
            "old-batch" => Box::new(BatchRead::new(
                tokio_boring::connect(connector.configuration(None).unwrap(), "localhost", tcp)
                    .await
                    .unwrap(),
            )),
            "old-record" => Box::new(BatchRead::new(
                tokio_boring::connect(
                    connector.configuration(None).unwrap(),
                    "localhost",
                    RecordReads::Buffered.wrap(tcp),
                )
                .await
                .unwrap(),
            )),
            "opaque" => {
                let carrier: Box<dyn AsyncReadWrite> = Box::new(tcp);
                Box::new(BatchRead::new(
                    connector.connect("localhost", carrier).await.unwrap(),
                ))
            }
            "batch" => Box::new(BatchRead::new(
                connector.connect("localhost", tcp).await.unwrap(),
            )),
            _ => Box::new(connector.connect("localhost", tcp).await.unwrap()),
        };
        let proxy = ProxyStream::new(stream, addr, None);
        assert_eq!(
            proxy.borrowed_fd().map(|s| s.as_raw_fd()),
            (shape != "opaque").then_some(fd),
            "{shape}"
        );
        assert_eq!(proxy.reads_tls_records(), shape == "batch", "{shape}");
        drop(proxy);
        peer.join().unwrap();
    }
}

use tokio::net::TcpStream as Tcp;

pub(crate) async fn t2b_pair() -> (Tcp, Tcp) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = Tcp::connect(listener.local_addr().unwrap()).await.unwrap();
    let peer = listener.accept().await.unwrap().0;
    peer.set_nodelay(true).unwrap();
    (tcp, peer)
}

pub(crate) async fn t2b_tls(reads: RecordReads) -> (TlsStream<Tcp>, tokio_boring::SslStream<Tcp>) {
    let (tcp, peer) = t2b_pair().await;
    let (cert, key) = server_cert();
    let acceptor = server_acceptor(&cert, &key);
    let mut connector = build_connector(&test_node()).unwrap();
    connector.reads = reads;
    let (c, s) = tokio::join!(
        connector.connect("localhost", tcp),
        tokio_boring::accept(&acceptor, peer)
    );
    (c.unwrap(), s.unwrap())
}

#[tokio::test]
async fn t2b_tls_sync_roundtrip_and_restore() {
    use crate::transport_quality::{TransportQuality, tcp::TcpPressure};
    use TlsStep::*;
    use futures_util::FutureExt;
    use std::os::fd::AsRawFd;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let (mut tls, mut peer) = t2b_tls(RecordReads::Buffered).await;
    let fd = tls.get_ref().get_ref().as_raw_fd();
    let ssl = tls.ssl().as_ptr();
    let quality = Arc::new(TransportQuality::default());
    quality.enable();
    let mut pressure = quality
        .scope(async { TcpPressure::new(tls.get_ref().get_ref()) })
        .await;
    pressure.observe(tls.get_ref().get_ref());
    let baseline = pressure.delivered_sample().unwrap().at;
    peer.write_all(b"sync").await.unwrap();
    let tail = tls.get_mut().fill_buf().await.unwrap().to_vec();
    assert!(!tail.is_empty());
    let mut batch = BatchRead::relay(tls);
    batch.pending_error = Some(io::ErrorKind::TimedOut.into());
    let (inner, pending_error, write) = (batch.inner, batch.pending_error, batch.write);
    let mut sync = inner
        .into_sync(|tcp| {
            (tcp, move |tcp| {
                assert_eq!(pressure.delivered_sample().unwrap().at, baseline);
                tcp
            })
        })
        .unwrap();
    assert_eq!(sync.get_ref().buffer(), tail);
    assert!(sync.has_buffered_input() && sync.buffered_bytes() >= tail.len());
    assert_eq!(sync.socket_ref().unwrap().as_raw_fd(), fd);
    let mut out = [0; 4];
    assert_eq!(sync.try_read_step(&mut out[..1]).unwrap(), Bytes(1));
    assert!(sync.has_buffered_input());
    assert_eq!(sync.try_read_step(&mut out[1..]).unwrap(), Bytes(3));
    assert_eq!(&out, b"sync");
    assert_eq!(sync.try_read_step(&mut out).unwrap(), WantRead);
    assert_eq!(sync.try_write_step(b"x").unwrap(), Bytes(1));
    assert_eq!(peer.read_u8().await.unwrap(), b'x');
    let mut tls = sync.restore_async().unwrap();
    assert_eq!(tls.ssl().as_ptr(), ssl);
    assert_eq!(tls.get_ref().get_ref().as_raw_fd(), fd);
    tls.write_u8(1).await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 1);
    let burst = vec![5; 49152];
    peer.write_all(&burst).await.unwrap();
    tls.read_exact(&mut vec![0; burst.len()]).await.unwrap();
    assert!(tls.read(&mut out).now_or_never().is_none());
    assert_eq!(tls.buffered_bytes(), 0);
    let split = |tcp| (tcp, std::convert::identity);
    let sync = tls.into_sync(split).unwrap();
    assert!(sync.buffered_bytes() >= 16384);
    let mut tls = sync.restore_async().unwrap();
    peer.write_all(b"back").await.unwrap();
    let tail = tls.get_mut().fill_buf().await.unwrap().to_vec();
    let inner = tls.into_sync(split).unwrap().restore_async().unwrap();
    assert_eq!(inner.get_ref().buffer(), tail);
    let mut batch = BatchRead {
        inner,
        write,
        pending_error,
    };
    assert!(batch.write.is_some());
    assert_eq!(
        batch.read(&mut out).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    batch.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"back");
    batch.shutdown().await.unwrap();
    assert_eq!(peer.read(&mut out).await.unwrap(), 0);
    let (tls, _peer) = t2b_tls(RecordReads::Buffered).await;
    let mut relay = BatchRead::relay(tls);
    while let Some(result) = relay.write(&burst).now_or_never() {
        assert!(result.unwrap() > 0)
    }
    assert!(relay.inner.get_ref().has_flight());
    refused(relay.inner.into_sync(split));
}

#[tokio::test]
async fn t2b_tls_into_raw_tcp_preserves_fd_and_tail() {
    use std::os::fd::AsRawFd;
    use tokio::io::AsyncWriteExt;
    let (tls, mut peer) = t2b_tls(RecordReads::Buffered).await;
    peer.write_all(b"direct").await.unwrap();
    peer.get_mut().write_all(b"tail").await.unwrap();
    let mut sync = tls.into_sync(|tcp| (tcp, std::convert::identity)).unwrap();
    let fd = sync.socket_ref().unwrap().as_raw_fd();
    let mut dst = [0; 6];
    assert_eq!(sync.try_read_step(&mut dst).unwrap(), TlsStep::Bytes(6));
    assert_eq!(&dst, b"direct");
    assert_eq!(sync.get_ref().buffer(), b"tail");
    let (mut raw, tail) = sync.into_raw_tcp().unwrap();
    assert_eq!(raw.as_raw_fd(), fd);
    assert_eq!(tail, b"tail");
    peer.get_mut().write_all(b"suffix").await.unwrap();
    raw.read_exact(&mut dst).unwrap();
    assert_eq!(&dst, b"suffix");
}

fn refused<T>(result: bridge::Handoff<TlsStream<Tcp>, T>) -> TlsStream<Tcp> {
    let Err((Some(owner), err)) = result else {
        panic!("lost owner")
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    *owner
}

#[tokio::test]
async fn t2b_tls_pending_handoff() {
    use TlsStep::*;
    use futures_util::FutureExt;
    use io::ErrorKind::InvalidInput;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let split = |tcp| (tcp, std::convert::identity);
    let block = [7; 8192];
    let grown = vec![7; block.len() * 2];
    for reads in [RecordReads::Buffered, RecordReads::Exact] {
        for sync in [false, true] {
            let (mut tls, mut peer) = t2b_tls(reads).await;
            socket2::SockRef::from(tls.get_ref().get_ref())
                .set_send_buffer_size(4096)
                .unwrap();
            let mut sent = 0;
            if sync {
                tls = tls.into_sync(split).unwrap();
                let mut step = tls.try_write_step(&block).unwrap();
                while let Bytes(n) = step {
                    sent += n;
                    step = tls.try_write_step(&block).unwrap();
                }
                assert_eq!(step, WantWrite);
                tls = refused(tls.restore_async());
                tls = refused(tls.into_raw_tcp());
                assert_eq!(tls.try_shutdown_step().unwrap_err().kind(), InvalidInput);
                let short = tls.try_write_step(&block[..1]);
                assert_eq!(short.unwrap_err().kind(), InvalidInput);
            } else {
                while let Some(r) = tls.write(&block).now_or_never() {
                    sent += r.unwrap()
                }
                tls = refused(tls.into_sync(split));
                assert_eq!(tls.flush().await.unwrap_err().kind(), InvalidInput);
                assert_eq!(tls.shutdown().await.unwrap_err().kind(), InvalidInput);
            }
            let mut got = vec![0; sent];
            peer.read_exact(&mut got).await.unwrap();
            if sync {
                let step = loop {
                    match tls.try_write_step(&grown).unwrap() {
                        WantWrite => tokio::task::yield_now().await,
                        step => break step,
                    }
                };
                assert_eq!(step, Bytes(block.len()));
                tls = tls.restore_async().unwrap();
            } else {
                assert_eq!(tls.write(&grown).await.unwrap(), block.len());
            }
            tls.flush().await.unwrap();
            tls.shutdown().await.unwrap();
            assert_eq!(peer.read_to_end(&mut got).await.unwrap(), block.len());
            assert!(got.iter().all(|&b| b == 7));
        }
    }
}
