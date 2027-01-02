use super::{RealityConfig, reality_connect_with_key_shares, reality_fixup_cb, setup_reality_ssl};
use std::io::Cursor;
use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine as _;
use boring::derive::Deriver;
use boring::pkey::{Id, PKey, Private};
use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
use boring::x509::X509;
use foreign_types::ForeignTypeRef as _;
use futures_util::FutureExt as _;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use honk_config::node::{Node, OutboundConfig, TlsOptions, TrojanConfig};
use sha2::{Sha256, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::proxy::ProxyRegistry;
use crate::proxy::transport::{MaybeTls, maybe_tls_wrap_concrete};
use crate::runtime::OutboundRuntimeRegistry;
use crate::test_support::{TCP_TARGET, chain, socks5, socks5_relay};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const CLIENT_DATA: &[u8] = b"authenticated client data";
const SERVER_DATA: &[u8] = b"authenticated server data";

#[derive(Clone, Copy)]
enum Reply {
    Mask,
    Authenticated,
    InvalidHmac,
    TlsAlert,
}

struct Captured {
    peer: SocketAddr,
    hello: Vec<u8>,
}

fn node(addr: SocketAddr, key: &PKey<Private>, supplied: bool) -> Node {
    let mut public = [0; 32];
    key.raw_public_key(&mut public).unwrap();
    Node {
        // A supplied socket must retry its peer, not resolve the node again.
        host: if supplied {
            "must-not-resolve.invalid".into()
        } else {
            addr.ip().to_string()
        },
        port: addr.port(),
        outbound: OutboundConfig::Trojan(TrojanConfig {
            tls: TlsOptions {
                enabled: true,
                sni: Some("localhost".into()),
                reality_public_key: Some(
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public),
                ),
                reality_short_id: Some("1919191919191919".into()),
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn read_hello(tcp: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut record = vec![0; 5];
    tcp.read_exact(&mut record).await.unwrap();
    assert_eq!(record[0], 22);
    let len = u16::from_be_bytes([record[3], record[4]]) as usize;
    record.resize(5 + len, 0);
    tcp.read_exact(&mut record[5..]).await.unwrap();
    assert_eq!(record[5], 1);
    assert_eq!(record[5 + 38], 32);
    record
}

fn hello_extension(hello: &[u8], extension: u16) -> Option<&[u8]> {
    let mut cursor = 71;
    cursor += 2 + u16::from_be_bytes([hello[cursor], hello[cursor + 1]]) as usize;
    cursor += 1 + hello[cursor] as usize;
    let end = cursor + 2 + u16::from_be_bytes([hello[cursor], hello[cursor + 1]]) as usize;
    cursor += 2;
    while cursor < end {
        let kind = u16::from_be_bytes([hello[cursor], hello[cursor + 1]]);
        let len = u16::from_be_bytes([hello[cursor + 2], hello[cursor + 3]]) as usize;
        cursor += 4;
        if kind == extension {
            return Some(&hello[cursor..cursor + len]);
        }
        cursor += len;
    }
    None
}

fn key_shares(hello: &[u8]) -> Vec<(u16, &[u8])> {
    let extension = hello_extension(hello, 51).expect("ClientHello omitted key_share");
    let mut shares = Vec::new();
    let mut cursor = 2;
    while cursor < extension.len() {
        let group = u16::from_be_bytes([extension[cursor], extension[cursor + 1]]);
        let size = u16::from_be_bytes([extension[cursor + 2], extension[cursor + 3]]) as usize;
        cursor += 4;
        shares.push((group, &extension[cursor..cursor + size]));
        cursor += size;
    }
    shares.retain(|(group, _)| group >> 8 != group & 0xff || group & 0x0f != 0x0a);
    shares
}

fn authenticate_hello(hello: &[u8], server_key: &PKey<Private>) -> [u8; 32] {
    let shares = key_shares(hello);
    let classic = shares.iter().find(|(group, _)| *group == 29).unwrap().1;
    // RFC 8410 X25519 SubjectPublicKeyInfo, decoded through the safe API.
    let mut public_der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0,
    ];
    public_der.extend_from_slice(classic);
    let public = PKey::public_key_from_der(&public_der).unwrap();
    let mut derive = Deriver::new(server_key).unwrap();
    derive.set_peer(&public).unwrap();
    let shared = derive.derive_to_vec().unwrap();
    let mut auth_key = [0; 32];
    Hkdf::<Sha256>::new(Some(&hello[6..26]), &shared)
        .expand(b"REALITY", &mut auth_key)
        .unwrap();
    let mut aad = hello.to_vec();
    aad[39..71].fill(0);
    let mut sealed = hello[39..71].to_vec();
    let (plaintext, tag) = sealed.split_at_mut(16);
    boring::aead::AeadCtx::new_default_tag(&boring::aead::Algorithm::aes_256_gcm(), &auth_key)
        .unwrap()
        .open_in_place(&hello[26..38], plaintext, tag, &aad)
        .unwrap();
    assert_eq!(&plaintext[8..], &[0x19; 8]);
    auth_key
}

fn acceptor(reply: Reply, auth_key: &[u8; 32], alpn: Option<&'static [u8]>) -> SslAcceptor {
    let key = if matches!(reply, Reply::Mask) {
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
    } else {
        // BoringSSL requires PKCS#8 v1; rcgen's Ed25519 generator emits v2.
        let key = PKey::generate(Id::ED25519).unwrap();
        rcgen::KeyPair::try_from(key.private_key_to_der_pkcs8().unwrap()).unwrap()
    };
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key = PKey::private_key_from_der(&key.serialize_der()).unwrap();
    let mut der = cert.der().to_vec();
    if !matches!(reply, Reply::Mask) {
        let mut public = [0; 32];
        key.raw_public_key(&mut public).unwrap();
        let mut mac = Hmac::<Sha512>::new_from_slice(auth_key).unwrap();
        mac.update(&public);
        let mut signature = mac.finalize().into_bytes();
        if matches!(reply, Reply::InvalidHmac) {
            signature[0] ^= 1;
        }
        // Ed25519's final DER BIT STRING is 64 signature bytes, no unused bits.
        let offset = der.len() - 64;
        assert_eq!(&der[offset - 3..offset], &[0x03, 0x41, 0]);
        der[offset..].copy_from_slice(&signature);
    }
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor.set_curves_list("X25519").unwrap();
    acceptor
        .set_certificate(&X509::from_der(&der).unwrap())
        .unwrap();
    acceptor.set_private_key(&key).unwrap();
    if let Some(alpn) = alpn {
        acceptor.set_alpn_select_callback(move |_, client| {
            boring::ssl::select_next_proto(alpn, client).ok_or(boring::ssl::AlpnError::NOACK)
        });
    }
    acceptor.build()
}

async fn serve(listener: &TcpListener, reply: Reply, key: &PKey<Private>) -> Captured {
    let (tcp, peer) = listener.accept().await.unwrap();
    let hello = serve_stream(tcp, reply, key).await;
    Captured { peer, hello }
}

async fn accept_hello<S: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug>(
    stream: S,
    record: Vec<u8>,
    reply: Reply,
    key: &PKey<Private>,
) -> impl AsyncRead + AsyncWrite + Unpin + use<S> {
    let auth_key = if matches!(reply, Reply::Authenticated | Reply::InvalidHmac) {
        authenticate_hello(&record[5..], key)
    } else {
        [0; 32]
    };
    let (read, write) = tokio::io::split(stream);
    let replay = tokio::io::join(Cursor::new(record).chain(read), write);
    tokio_boring::accept(&acceptor(reply, &auth_key, None), replay)
        .await
        .unwrap()
}

/// Answer one REALITY handshake on `stream` and return the captured ClientHello.
async fn serve_stream(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug,
    reply: Reply,
    key: &PKey<Private>,
) -> Vec<u8> {
    let record = read_hello(&mut stream).await;
    let hello = record[5..].to_vec();
    if matches!(reply, Reply::TlsAlert) {
        stream.write_all(&[21, 3, 3, 0, 2, 2, 80]).await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.ok();
    } else {
        let mut tls = accept_hello(stream, record, reply, key).await;
        // Send before the client's post-handshake authentication; a failure must
        // never publish this stream or let the client write application bytes.
        tls.write_all(SERVER_DATA).await.ok();
        let mut received = Vec::new();
        tls.read_to_end(&mut received).await.ok();
        if matches!(reply, Reply::Authenticated) {
            assert_eq!(received, CLIENT_DATA);
        } else {
            assert!(
                received.is_empty(),
                "application data escaped failed REALITY auth"
            );
        }
    }
    hello
}

async fn server_keys() -> (TcpListener, SocketAddr, PKey<Private>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr, PKey::generate(Id::X25519).unwrap())
}

pub(crate) async fn packet_pair(
    mut n: Node,
) -> (
    Node,
    crate::proxy::ProxyStream,
    impl AsyncRead + AsyncWrite + Unpin,
) {
    let (listener, addr, key) = server_keys().await;
    n.host = addr.ip().to_string();
    n.port = addr.port();
    n.address = addr.to_string();
    *n.tls_mut().unwrap() = node(addr, &key, false).tls().unwrap().clone();
    n.id = n.derive_id();
    let reg = ProxyRegistry::default_resolver().unwrap();
    let (client, peer) = tokio::join!(reg.dial(&n, addr, None, CONNECT_TIMEOUT), async {
        let mut tcp = listener.accept().await.unwrap().0;
        let record = read_hello(&mut tcp).await;
        accept_hello(tcp, record, Reply::Authenticated, &key).await
    });
    (n, client.unwrap(), peer)
}

async fn exchange(node: &Node, tcp: Option<TcpStream>) -> anyhow::Result<Vec<u8>> {
    let MaybeTls::Tls(mut tls) = maybe_tls_wrap_concrete(node, tcp, CONNECT_TIMEOUT).await? else {
        panic!("REALITY returned plaintext");
    };
    tls.write_all(CLIENT_DATA).await?;
    let mut received = vec![0; SERVER_DATA.len()];
    tls.read_exact(&mut received).await?;
    Ok(received)
}

async fn exercise(replies: &[Reply], supplied: bool) -> Vec<Captured> {
    timeout(Duration::from_secs(10), async {
        let (listener, addr, key) = server_keys().await;
        let node = node(addr, &key, supplied);
        let (registry, _) =
            crate::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
                &[],
                1,
                1,
                1,
                false,
                None,
            )
            .unwrap();
        let client = async {
            let tcp = if supplied {
                Some(TcpStream::connect(addr).await.unwrap())
            } else {
                None
            };
            exchange(&node, tcp).await
        };
        let server = async {
            let mut captured = Vec::new();
            for reply in replies {
                captured.push(serve(&listener, *reply, &key).await);
            }
            captured
        };
        let (result, captured) = tokio::join!(registry.scope_dials(client), server);
        if matches!(replies.last(), Some(Reply::Authenticated)) {
            assert_eq!(result.unwrap(), SERVER_DATA);
        } else {
            assert!(
                result.is_err(),
                "unauthenticated REALITY connection succeeded"
            );
        }
        assert!(
            listener.accept().now_or_never().is_none(),
            "unexpected extra dial"
        );
        captured
    })
    .await
    .unwrap()
}

fn assert_fresh_classical_retry(captured: &[Captured]) {
    assert_eq!(captured.len(), 2);
    let first = &captured[0];
    let second = &captured[1];
    assert_ne!(first.peer, second.peer);
    let first_shares = key_shares(&first.hello);
    let second_shares = key_shares(&second.hello);
    assert_eq!(
        first_shares
            .iter()
            .map(|(group, _)| *group)
            .collect::<Vec<_>>(),
        [0x11ec, 29]
    );
    assert_eq!(
        second_shares
            .iter()
            .map(|(group, _)| *group)
            .collect::<Vec<_>>(),
        [29]
    );
    assert_ne!(&first.hello[6..38], &second.hello[6..38]);
    assert_ne!(&first.hello[26..38], &second.hello[26..38]);
    assert_ne!(first_shares[1].1, second_shares[0].1);
}

#[tokio::test]
async fn mask_retries_fresh_classical_and_only_authenticated_stream_carries_data() {
    for supplied in [false, true] {
        let captured = exercise(&[Reply::Mask, Reply::Authenticated], supplied).await;
        assert_fresh_classical_retry(&captured);
    }
    assert_eq!(exercise(&[Reply::Authenticated], false).await.len(), 1);
}

#[tokio::test]
async fn refused_reality_replacement_counts_as_a_pinned_proxy_connect() {
    use crate::group::ScoreOutcome;
    use crate::proxy::{DialFailureScope, dial_failure_scope};
    use std::io;

    timeout(Duration::from_secs(10), async {
        for supplied in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let configured = if supplied {
                decoy.local_addr().unwrap()
            } else {
                addr
            };
            let key = PKey::generate(Id::X25519).unwrap();
            let node = node(configured, &key, false);
            let (registry, _) =
                OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(&[], 1, 1, 1, false, None)
                    .unwrap();
            let scope = registry.dial_scope(|| {});
            let client = scope.scope(async {
                let tcp = if supplied {
                    Some(TcpStream::connect(addr).await.unwrap())
                } else {
                    None
                };
                exchange(&node, tcp).await
            });
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                assert_eq!(
                    registry.acquire_dial_permit().now_or_never().is_some(),
                    supplied
                );
                // The accepted socket can deliver the mask after its listener closes.
                drop(listener);
                serve_stream(stream, Reply::Mask, &key).await;
            };
            let (result, ()) = tokio::join!(client, server);
            assert!(decoy.accept().now_or_never().is_none());
            let error = result.unwrap_err();
            assert_eq!(dial_failure_scope(error.as_ref()), DialFailureScope::Hop(0));
            assert_eq!(
                ScoreOutcome::from_error(&error),
                ScoreOutcome::Io(io::ErrorKind::ConnectionRefused)
            );
            let original = error.root_cause().downcast_ref::<io::Error>().unwrap();
            assert_eq!(original.raw_os_error(), Some(libc::ECONNREFUSED));
            assert!(registry.acquire_dial_permit().now_or_never().is_some());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn chain_reality_mask_retries_through_socks5_at_dial_limit_one() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const TROJAN_REQUEST: &[u8] = b"751843b5d9048eb239d6df153dd1b985b1209d8321522dc0a09b2a90\r\n\
        \x01\x01\x5d\xb8\xd8\x22\x00\x50\r\n";
    timeout(Duration::from_secs(10), async {
        for (routed, second) in [
            (false, Reply::Authenticated),
            (false, Reply::Mask),
            (true, Reply::Authenticated),
            (true, Reply::Mask),
        ] {
            let (listener, addr, key) = server_keys().await;
            let mut exit = node(addr, &key, false);
            exit.name = "exit".into();
            exit.trojan_mut().unwrap().password = Some("chain-test-password".into());
            exit.id = exit.derive_id();
            let relay = socks5_relay(Vec::new(), false).await;
            let front = socks5("front", "127.0.0.1", relay.addr.port());
            let via = chain(&[&front, &exit]);
            let via_id = via.id;
            let honk_config::group_graph::Composed::Routed(route) =
                honk_config::group_graph::compose(front.id, &[front.id], [exit.id])
            else {
                panic!("two distinct physical hops")
            };
            let (generation, _) = OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
                &[via, front, exit],
                1,
                1,
                1,
                false,
                None,
            )
            .unwrap();
            let generation = Arc::new(generation);
            let (sibling, _) = OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
                &[],
                1,
                1,
                1,
                false,
                Some(generation.as_ref()),
            )
            .unwrap();
            let starts = Arc::new(AtomicUsize::new(0));
            let scope = generation.dial_scope({
                let starts = Arc::clone(&starts);
                move || {
                    starts.fetch_add(1, Ordering::SeqCst);
                }
            });
            let registry = ProxyRegistry::default_resolver().unwrap();
            let client = scope.scope(async {
                let mut stream = registry
                    .dial_ref(
                        Arc::clone(&generation),
                        if routed {
                            crate::proxy::DialRef::Route(&route)
                        } else {
                            crate::proxy::DialRef::Node(via_id)
                        },
                        TCP_TARGET.parse().unwrap(),
                        None,
                        CONNECT_TIMEOUT,
                    )
                    .await?
                    .into_boxed_io();
                stream.write_all(CLIENT_DATA).await?;
                stream.flush().await?;
                let mut received = [0; SERVER_DATA.len()];
                stream.read_exact(&mut received).await?;
                Ok::<_, anyhow::Error>(received)
            });
            let server = async {
                let mut captured = Vec::new();
                for reply in [Reply::Mask, second] {
                    let (mut stream, peer) = listener.accept().await.unwrap();
                    assert!(generation.acquire_dial_permit().now_or_never().is_none());
                    assert!(sibling.acquire_dial_permit().now_or_never().is_none());
                    let record = read_hello(&mut stream).await;
                    captured.push(Captured {
                        peer,
                        hello: record[5..].to_vec(),
                    });
                    let mut tls = accept_hello(stream, record, reply, &key).await;
                    if matches!(reply, Reply::Mask) {
                        let mut received = Vec::new();
                        let _ = tls.read_to_end(&mut received).await;
                        assert!(received.is_empty(), "a masked attempt must send no request");
                    } else {
                        let mut request = [0; TROJAN_REQUEST.len()];
                        tls.read_exact(&mut request).await.unwrap();
                        assert_eq!(request, TROJAN_REQUEST);
                        let mut received = [0; CLIENT_DATA.len()];
                        tls.read_exact(&mut received).await.unwrap();
                        assert_eq!(received, CLIENT_DATA);
                        tls.write_all(SERVER_DATA).await.unwrap();
                        tls.flush().await.unwrap();
                    }
                }
                captured
            };
            let (result, captured) = tokio::join!(client, server);
            if matches!(second, Reply::Authenticated) {
                assert_eq!(result.unwrap(), SERVER_DATA);
            } else if routed {
                let error = result.unwrap_err();
                let stage = crate::proxy::failed_hop(&error).unwrap();
                assert_eq!(stage.hop, 1);
                assert!(stage.error.is::<super::RealityMaskCertificate>());
            } else {
                assert!(result.unwrap_err().is::<super::RealityMaskCertificate>());
            }
            assert_fresh_classical_retry(&captured);
            assert_eq!(relay.requests(), [addr.to_string(), addr.to_string()]);
            assert!(listener.accept().now_or_never().is_none());
            assert_eq!(starts.load(Ordering::SeqCst), 1);
            assert!(generation.acquire_dial_permit().now_or_never().is_some());
            assert!(sibling.acquire_dial_permit().now_or_never().is_some());
            drop(scope);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn supplied_fallback_waits_for_capacity_without_spending_sibling_credit() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sibling_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = PKey::generate(Id::X25519).unwrap();
        let node = node(listener.local_addr().unwrap(), &key, true);
        let (registry, _) =
            crate::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
                &[],
                2,
                2,
                2,
                false,
                None,
            )
            .unwrap();
        let occupied = registry.acquire_dial_permit().await;
        let (sibling, scope) = registry
            .scope_dials(async {
                let sibling = crate::runtime::admit_physical_dial(TcpStream::connect(
                    sibling_listener.local_addr().unwrap(),
                ))
                .await
                .unwrap();
                (sibling, crate::runtime::capture_dial_scope())
            })
            .await;
        let tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut client = Box::pin(scope.clone().scope(exchange(&node, Some(tcp))));
        let first = tokio::select! {
            captured = serve(&listener, Reply::Mask, &key) => captured,
            result = &mut client => panic!("fallback completed before mask exchange: {result:?}"),
        };
        assert!(timeout(Duration::from_millis(20), async {
            tokio::select! {
                _ = listener.accept() => panic!("supplied fallback spent a sibling's credit"),
                result = &mut client => panic!("fallback completed without capacity: {result:?}"),
            }
        }).await.is_err());
        drop(occupied);
        let (result, second) = tokio::join!(client, serve(&listener, Reply::Authenticated, &key));
        assert_eq!(result.unwrap(), SERVER_DATA);
        assert_fresh_classical_retry(&[first, second]);
        assert!(
            timeout(Duration::from_millis(20), registry.acquire_dial_permit())
                .await
                .is_err()
        );
        drop((sibling, scope));
        timeout(Duration::from_secs(1), registry.acquire_dial_permit())
            .await
            .unwrap();
        assert!(listener.accept().now_or_never().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn second_authentication_failure_is_final_without_application_data() {
    for second in [Reply::Mask, Reply::InvalidHmac] {
        let captured = exercise(&[Reply::Mask, second], false).await;
        assert_fresh_classical_retry(&captured);
    }
}

#[tokio::test]
async fn invalid_ed25519_hmac_and_tls_errors_never_retry() {
    for reply in [Reply::InvalidHmac, Reply::TlsAlert] {
        assert_eq!(exercise(&[reply], true).await.len(), 1);
    }
}

#[tokio::test]
async fn cancelling_classical_handshake_drops_the_replacement_socket() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = PKey::generate(Id::X25519).unwrap();
        let node = node(listener.local_addr().unwrap(), &key, false);
        let client =
            tokio::spawn(
                async move { maybe_tls_wrap_concrete(&node, None, CONNECT_TIMEOUT).await },
            );
        serve(&listener, Reply::Mask, &key).await;
        let (mut tcp, _) = listener.accept().await.unwrap();
        read_hello(&mut tcp).await;
        client.abort();
        assert!(client.await.err().unwrap().is_cancelled());
        let mut remaining = Vec::new();
        tcp.read_to_end(&mut remaining).await.unwrap();
        assert!(listener.accept().now_or_never().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn setup_deadline_includes_the_replacement_handshake() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = PKey::generate(Id::X25519).unwrap();
        let node = node(listener.local_addr().unwrap(), &key, false);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let client = tokio::spawn(async move {
            started_tx.send(tokio::time::Instant::now()).unwrap();
            maybe_tls_wrap_concrete(&node, None, CONNECT_TIMEOUT).await
        });
        let started = started_rx.await.unwrap();
        tokio::time::sleep(CONNECT_TIMEOUT).await;
        serve(&listener, Reply::Mask, &key).await;
        let (mut tcp, _) = listener.accept().await.unwrap();
        read_hello(&mut tcp).await;
        tokio::time::pause();
        let remaining = (3 * CONNECT_TIMEOUT).saturating_sub(started.elapsed());
        tokio::time::advance(remaining + Duration::from_millis(50)).await;
        assert!(
            timeout(Duration::from_millis(1), client)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        let mut remaining = Vec::new();
        tcp.read_to_end(&mut remaining).await.unwrap();
        assert!(listener.accept().now_or_never().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn setup_deadline_includes_initial_dial_admission() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let key = PKey::generate(Id::X25519).unwrap();
    let node = node(listener.local_addr().unwrap(), &key, false);
    let (registry, _) = crate::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
        &[],
        1,
        1,
        1,
        false,
        None,
    )
    .unwrap();
    let _occupied = registry.acquire_dial_permit().await;
    let result = timeout(
        4 * CONNECT_TIMEOUT,
        registry.scope_dials(maybe_tls_wrap_concrete(&node, None, CONNECT_TIMEOUT)),
    )
    .await
    .expect("REALITY setup must time out before admission becomes available");
    let error = result
        .err()
        .expect("unadmitted REALITY dial cannot succeed");
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(listener.accept().now_or_never().is_none());
}

#[tokio::test]
async fn targeted_h2_and_raw_reality_profiles_negotiate_and_authenticate() {
    timeout(Duration::from_secs(10), async {
        let key = PKey::generate(Id::X25519).unwrap();
        let mut public_key = [0; 32];
        key.raw_public_key(&mut public_key).unwrap();
        let config = RealityConfig {
            public_key,
            short_id: [0x19; 8],
            server_name: "localhost".into(),
        };
        for chrome in [false, true] {
            for hybrid in [false, true] {
                for targeted in [false, true] {
                    let (client, mut peer) = tokio::io::duplex(16 * 1024);
                    let selected = (chrome || targeted).then_some(b"h2".as_slice());
                    let server = async {
                        let record = read_hello(&mut peer).await;
                        let hello = &record[5..];
                        let shares: Vec<_> = key_shares(hello)
                            .into_iter()
                            .map(|(group, bytes)| (group, bytes.len()))
                            .collect();
                        let expected_shares = if hybrid {
                            vec![(0x11ec, 1184 + 32), (29, 32)]
                        } else {
                            vec![(29, 32)]
                        };
                        assert_eq!(
                            shares, expected_shares,
                            "chrome={chrome}, hybrid={hybrid}, targeted={targeted}"
                        );
                        let expected_alpn = if targeted {
                            Some(b"\0\x03\x02h2".as_slice())
                        } else {
                            chrome.then_some(b"\0\x0c\x02h2\x08http/1.1".as_slice())
                        };
                        assert_eq!(hello_extension(hello, 16), expected_alpn);
                        assert_eq!(
                            hello_extension(hello, 0x4469),
                            chrome.then_some(b"\0\x03\x02h2".as_slice())
                        );
                        let auth_key = authenticate_hello(hello, &key);
                        let (read, write) = tokio::io::split(peer);
                        let replay = tokio::io::join(Cursor::new(record).chain(read), write);
                        let acceptor = acceptor(Reply::Authenticated, &auth_key, Some(b"\x02h2"));
                        let mut tls = tokio_boring::accept(&acceptor, replay).await.unwrap();
                        assert_eq!(tls.ssl().selected_alpn_protocol(), selected);
                        let mut received = vec![0; CLIENT_DATA.len()];
                        tls.read_exact(&mut received).await.unwrap();
                        assert_eq!(received, CLIENT_DATA);
                        tls.write_all(SERVER_DATA).await.unwrap();
                        tls.flush().await.unwrap();
                    };
                    let client = async {
                        let (read, write) = tokio::io::split(client);
                        let (read, stats) = crate::test_support::stream_frame::observed_read(read);
                        let client = tokio::io::join(read, write);
                        let result = if !targeted && hybrid {
                            super::reality_connect(client, &config, chrome).await
                        } else {
                            reality_connect_with_key_shares(
                                crate::tls::RecordReads::Buffered.wrap(client),
                                &config,
                                chrome,
                                hybrid,
                                targeted.then_some(b"\x02h2".as_slice()),
                            )
                            .await
                        };
                        let mut tls = result.unwrap();
                        assert!(
                            stats
                                .largest_offer
                                .load(std::sync::atomic::Ordering::Relaxed)
                                > 16 * 1024
                        );
                        assert_eq!(tls.ssl().selected_alpn_protocol(), selected);
                        tls.write_all(CLIENT_DATA).await.unwrap();
                        let mut received = vec![0; SERVER_DATA.len()];
                        tls.read_exact(&mut received).await.unwrap();
                        assert_eq!(received, SERVER_DATA);
                    };
                    tokio::join!(client, server);
                }
            }
        }
    })
    .await
    .unwrap();
}

#[test]
fn repeated_client_hello_is_rejected_without_resealing() {
    let connector = crate::tls::build_reality_connector(false).unwrap();
    let ssl = connector.configure().unwrap();
    setup_reality_ssl(
        &ssl,
        &RealityConfig {
            public_key: [7; 32],
            short_id: [0; 8],
            server_name: "localhost".into(),
        },
        true,
    )
    .unwrap();
    let mut hello = vec![1, 0, 0, 0x4d, 3, 3];
    hello.extend_from_slice(&[0x33; 32]);
    hello.push(32);
    hello.extend_from_slice(&[0; 32]);
    hello.extend(0xa0..0xb0);
    assert_eq!(
        reality_fixup_cb(ssl.as_ptr(), hello.as_mut_ptr(), hello.len()),
        1
    );
    let sealed = hello.clone();
    assert_eq!(
        reality_fixup_cb(ssl.as_ptr(), hello.as_mut_ptr(), hello.len()),
        0
    );
    assert_eq!(hello, sealed);
}

#[tokio::test]
async fn tunneled_handshake_authenticates_and_follows_the_key_share_option() {
    for (offer_hybrid, groups) in [(true, &[0x11ec, 29][..]), (false, &[29][..])] {
        let key = PKey::generate(Id::X25519).unwrap();
        let node = node(SocketAddr::from(([198, 51, 100, 1], 443)), &key, true);
        let options = crate::proxy::TunnelDialOptions {
            reality_key_shares: offer_hybrid,
            ..crate::proxy::TunnelDialOptions::new(CONNECT_TIMEOUT)
        };
        let (carrier, server) = tokio::io::duplex(64 * 1024);
        let client = async {
            let mut stream =
                crate::proxy::transport::wrap_tunnel(&node, Box::new(carrier), options).await?;
            stream.write_all(CLIENT_DATA).await?;
            let mut received = vec![0; SERVER_DATA.len()];
            stream.read_exact(&mut received).await?;
            anyhow::Ok(received)
        };
        let (result, hello) = timeout(Duration::from_secs(10), async {
            tokio::join!(client, serve_stream(server, Reply::Authenticated, &key))
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap(), SERVER_DATA);
        assert_eq!(
            key_shares(&hello)
                .iter()
                .map(|(group, _)| *group)
                .collect::<Vec<_>>(),
            groups
        );
    }
}
