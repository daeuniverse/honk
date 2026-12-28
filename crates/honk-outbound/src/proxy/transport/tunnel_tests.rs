use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use boring::pkey::PKey;
use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
use boring::x509::X509;
use honk_config::node::{Node, OutboundConfig, TlsOptions, TrojanConfig};
use honk_config::types::NodeProtocol;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::wrap_tunnel;
use crate::group::ScoreOutcome;
use crate::proxy::{
    ProxyStream, TcpOutbound, TunnelDialOptions, TunnelUnsupported, tunnel_unsupported,
};

const TIMEOUT: Duration = Duration::from_secs(5);

fn tls_node(tls: TlsOptions) -> Node {
    Node {
        name: "tunnel-node".into(),
        address: "198.51.100.1:443".into(),
        // A tunneled hop must not resolve its own server address.
        host: "must-not-resolve.invalid".into(),
        port: 443,
        outbound: OutboundConfig::Trojan(TrojanConfig {
            password: Some("secret".into()),
            tls,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn skip_verify_tls() -> TlsOptions {
    TlsOptions {
        enabled: true,
        sni: Some("localhost".into()),
        skip_cert_verify: true,
        ..Default::default()
    }
}

fn acceptor() -> SslAcceptor {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor
        .set_certificate(&X509::from_der(cert.der()).unwrap())
        .unwrap();
    acceptor
        .set_private_key(&PKey::private_key_from_der(&key.serialize_der()).unwrap())
        .unwrap();
    acceptor.build()
}

async fn ping_pong(stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin)) {
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0; 4];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"pong");
}

async fn tls_server(stream: DuplexStream) -> tokio_boring::SslStream<DuplexStream> {
    tokio_boring::accept(&acceptor(), stream).await.unwrap()
}

#[tokio::test]
async fn tls_runs_over_a_tunneled_carrier() {
    // A literal IP gives ECH discovery no name to query, so it is allowed.
    let ech_with_sni = |sni: &str| TlsOptions {
        ech_enabled: true,
        sni: Some(sni.into()),
        ..skip_verify_tls()
    };
    for tls in [
        skip_verify_tls(),
        ech_with_sni("127.0.0.1"),
        ech_with_sni("[::1]"),
    ] {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut tls = tls_server(server).await;
            let mut request = [0; 4];
            tls.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"ping");
            tls.write_all(b"pong").await.unwrap();
            tls.flush().await.unwrap();
        });

        let node = tls_node(tls);
        let mut stream = tokio::time::timeout(
            TIMEOUT,
            wrap_tunnel(&node, Box::new(client), TunnelDialOptions::new(TIMEOUT)),
        )
        .await
        .unwrap()
        .unwrap();
        ping_pong(&mut stream).await;
        server.await.unwrap();
    }
}

#[tokio::test]
async fn websocket_runs_over_tls_on_a_tunneled_carrier() {
    use futures_util::{SinkExt, StreamExt};

    let (client, server) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let tls = tls_server(server).await;
        let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
        let message = ws.next().await.unwrap().unwrap();
        assert_eq!(&message.into_data()[..], b"ping");
        ws.send(tokio_tungstenite::tungstenite::Message::Binary(
            b"pong".to_vec().into(),
        ))
        .await
        .unwrap();
    });

    let mut node = tls_node(skip_verify_tls());
    let transport = node.transport_mut().unwrap();
    transport.transport = "ws".into();
    transport.ws_path = Some("/tunnel".into());
    let mut stream = tokio::time::timeout(
        TIMEOUT,
        wrap_tunnel(&node, Box::new(client), TunnelDialOptions::new(TIMEOUT)),
    )
    .await
    .unwrap()
    .unwrap();
    ping_pong(&mut stream).await;
    server.await.unwrap();
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WsFailureSide {
    Read,
    Flush,
}

#[derive(Debug)]
struct FailingWsCarrier {
    inner: DuplexStream,
    side: WsFailureSide,
    failure: Option<(io::Error, tokio::sync::oneshot::Sender<()>)>,
    upgraded: Arc<AtomicBool>,
}

impl FailingWsCarrier {
    fn fail(&mut self) -> Option<io::Error> {
        let (error, receipt) = self.failure.take()?;
        let _ = receipt.send(());
        Some(error)
    }
}

impl tokio::io::AsyncRead for FailingWsCarrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if self.side == WsFailureSide::Read
            && matches!(result, Poll::Ready(Ok(())))
            && buf.remaining() != 0
            && buf.filled().len() == before
            && let Some(error) = self.fail()
        {
            return Poll::Ready(Err(error));
        }
        result
    }
}

impl tokio::io::AsyncWrite for FailingWsCarrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.side == WsFailureSide::Flush
            && self.upgraded.load(Relaxed)
            && let Some(error) = self.fail()
        {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn ws_relay_failure(side: WsFailureSide, failure: io::Error, expected: ScoreOutcome) {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    tokio::time::timeout(TIMEOUT, async {
        let kind = failure.kind();
        let mut node = tls_node(TlsOptions::default());
        node.transport_mut().unwrap().transport = "ws".into();
        let (client, peer) = tokio::io::duplex(256 * 1024);
        let upgraded = Arc::new(AtomicBool::new(false));
        let (receipt, failed) = tokio::sync::oneshot::channel();
        let carrier = FailingWsCarrier {
            inner: client,
            side,
            failure: Some((failure, receipt)),
            upgraded: Arc::clone(&upgraded),
        };
        let (stream, peer) = tokio::join!(
            wrap_tunnel(&node, Box::new(carrier), TunnelDialOptions::new(TIMEOUT)),
            tokio_tungstenite::accept_async(peer),
        );
        let mut stream = stream.unwrap();
        let mut peer = peer.unwrap();
        upgraded.store(true, Relaxed);

        let payload = match side {
            WsFailureSide::Read => bytes::Bytes::from_static(b"buffered reply"),
            // Larger than the relay pipe so part of this decoded frame is still
            // held by the relay when the upload fails.
            WsFailureSide::Flush => bytes::Bytes::from(vec![0x5a; 128 * 1024]),
        };
        peer.send(Message::Binary(payload.clone())).await.unwrap();
        let mut received = Vec::new();
        match side {
            WsFailureSide::Read => peer.get_mut().shutdown().await.unwrap(),
            WsFailureSide::Flush => {
                let mut first = [0];
                stream.read_exact(&mut first).await.unwrap();
                received.extend_from_slice(&first);
                stream.write_all(b"next request").await.unwrap();
            }
        }
        failed.await.unwrap();

        assert_eq!(stream.read(&mut []).await.unwrap(), 0);
        let error = stream.read_to_end(&mut received).await.unwrap_err();
        assert_eq!(received.as_slice(), payload.as_ref());
        assert_eq!(error.kind(), kind);
        assert_eq!(ScoreOutcome::from_io_error(&error), expected);
        for error in [
            stream.write(b"later").await.unwrap_err(),
            stream
                .write_vectored(&[io::IoSlice::new(b"later")])
                .await
                .unwrap_err(),
            stream.flush().await.unwrap_err(),
        ] {
            assert_eq!(error.kind(), kind);
            assert_eq!(ScoreOutcome::from_io_error(&error), expected);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn websocket_relay_retains_lower_failures_after_delivery() {
    use crate::proxy::error::IntermediateTargetFailure;
    use crate::proxy::{NodeFailure, PacketRejection, TargetFailure};

    for side in [WsFailureSide::Read, WsFailureSide::Flush] {
        let shared = crate::SharedError::fanout(TargetFailure(anyhow::anyhow!("refused")).into());
        let expected = ScoreOutcome::SharedNodeFailure(shared.episode().unwrap());
        let kind = io::ErrorKind::ConnectionRefused;
        let failure = IntermediateTargetFailure::io(1, io::Error::new(kind, shared));
        ws_relay_failure(side, failure, expected).await;
        ws_relay_failure(
            side,
            PacketRejection::Cancelled.into(),
            ScoreOutcome::Cancelled,
        )
        .await;
        let target = TargetFailure(anyhow::anyhow!("target refused"));
        let failure = io::Error::new(kind, target);
        ws_relay_failure(side, failure, ScoreOutcome::TargetFailure).await;
        let node = NodeFailure(anyhow::anyhow!("carrier closed"));
        let failure = io::Error::new(kind, node);
        ws_relay_failure(side, failure, ScoreOutcome::NodeFailure).await;
    }
}

#[tokio::test]
async fn websocket_relay_keeps_pong_and_graceful_close() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    tokio::time::timeout(TIMEOUT, async {
        let mut node = tls_node(TlsOptions::default());
        node.transport_mut().unwrap().transport = "ws".into();
        let (client, peer) = tokio::io::duplex(4096);
        let (stream, peer) = tokio::join!(
            wrap_tunnel(&node, Box::new(client), TunnelDialOptions::new(TIMEOUT)),
            tokio_tungstenite::accept_async(peer),
        );
        let mut stream = stream.unwrap();
        let mut peer = peer.unwrap();
        let ping = bytes::Bytes::from_static(b"still here");
        peer.send(Message::Ping(ping.clone())).await.unwrap();
        assert_eq!(peer.next().await.unwrap().unwrap(), Message::Pong(ping));
        peer.send(Message::Binary(bytes::Bytes::from_static(b"reply")))
            .await
            .unwrap();
        peer.send(Message::Close(None)).await.unwrap();
        assert_eq!(peer.next().await.unwrap().unwrap(), Message::Close(None));
        drop(peer);
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(&received, b"reply");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reality_mask_certificate_error_keeps_its_type() {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let mut server = server;
        // An ordinary certificate fails REALITY authentication on the client.
        if let Ok(mut tls) = tokio_boring::accept(&acceptor(), &mut server).await {
            let _ = tls.read(&mut [0; 1]).await;
        }
    });

    let server_key = PKey::generate(boring::pkey::Id::X25519).unwrap();
    let mut public = [0; 32];
    server_key.raw_public_key(&mut public).unwrap();
    let node = tls_node(TlsOptions {
        enabled: true,
        sni: Some("localhost".into()),
        reality_public_key: Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public)),
        reality_short_id: Some("1919191919191919".into()),
        ..Default::default()
    });
    let error = tokio::time::timeout(
        TIMEOUT,
        wrap_tunnel(&node, Box::new(client), TunnelDialOptions::new(TIMEOUT)),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(
        error.is::<crate::reality::RealityMaskCertificate>(),
        "{error:#}"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn shapes_that_need_more_than_the_carrier_are_refused() {
    let mut xhttp = tls_node(skip_verify_tls());
    xhttp.transport_mut().unwrap().transport = "xhttp".into();
    let ech_discovery = tls_node(TlsOptions {
        ech_enabled: true,
        ..skip_verify_tls()
    });
    let without_stream_transport = |protocol: NodeProtocol| Node {
        outbound: OutboundConfig::from_protocol(protocol),
        ..tls_node(skip_verify_tls())
    };
    let cases = [
        (xhttp, "xhttp"),
        (ech_discovery, "tls ech discovery"),
        (without_stream_transport(NodeProtocol::SS), "ss"),
        (
            without_stream_transport(NodeProtocol::Hysteria2),
            "hysteria2",
        ),
    ];
    for (node, reason) in cases {
        let (client, mut server) = tokio::io::duplex(1024);
        let error = tokio::time::timeout(
            TIMEOUT,
            wrap_tunnel(&node, Box::new(client), TunnelDialOptions::new(TIMEOUT)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(tunnel_unsupported(&error), "{error:#}");
        assert_eq!(
            error.downcast_ref::<TunnelUnsupported>(),
            Some(&TunnelUnsupported(reason))
        );
        let mut written = Vec::new();
        server.read_to_end(&mut written).await.unwrap();
        assert!(written.is_empty(), "{reason} wrote to the carrier");
    }
}

#[tokio::test]
async fn websocket_upgrade_preserves_a_lower_carriers_cancellation() {
    use crate::proxy::{PacketRejection, packet_rejection};

    #[derive(Debug)]
    struct CancelledRead;
    impl tokio::io::AsyncRead for CancelledRead {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(PacketRejection::Cancelled.into()))
        }
    }

    let mut node = tls_node(TlsOptions::default());
    node.transport_mut().unwrap().transport = "ws".into();
    let carrier = tokio::io::join(CancelledRead, tokio::io::sink());
    let error = wrap_tunnel(&node, Box::new(carrier), TunnelDialOptions::new(TIMEOUT))
        .await
        .unwrap_err();
    assert_eq!(packet_rejection(&error), Some(PacketRejection::Cancelled));
}

struct DialOnly;

#[async_trait::async_trait]
impl TcpOutbound for DialOnly {
    async fn dial(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        unreachable!("a tunneled dial must not fall back to a direct dial")
    }
}

#[tokio::test]
async fn default_dial_over_refuses_the_tunnel() {
    let (client, _server) = tokio::io::duplex(1024);
    let mut node = tls_node(skip_verify_tls());
    node.id = node.derive_id();
    let runtime: Arc<_> = crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap();
    let error = DialOnly
        .dial_over(
            runtime,
            Box::new(client),
            "192.0.2.1:443".parse().unwrap(),
            None,
            TunnelDialOptions::new(TIMEOUT),
        )
        .await
        .unwrap_err();
    assert!(tunnel_unsupported(&error), "{error:#}");
    assert_eq!(
        error.downcast_ref::<TunnelUnsupported>(),
        Some(&TunnelUnsupported("trojan"))
    );
}

#[cfg(feature = "rprx")]
mod relayed_request {
    use futures_util::StreamExt;
    use honk_config::node::VmessConfig;

    use super::*;
    use crate::proxy::request_observation_support::{milestones, observed};
    use crate::proxy::transport::write_request;
    use crate::proxy::vmess::VmessHandler;
    use crate::runtime::flow_observation::Milestone;

    #[tokio::test]
    async fn a_masked_hop_does_not_consume_the_final_request_milestone() {
        use crate::runtime::flow_observation::without_target_milestones;

        let (mut carrier, mut peer) = tokio::io::duplex(8);
        let (observer, events) = observed();
        observer
            .scope(without_target_milestones(write_request(
                &mut carrier,
                b"hop",
            )))
            .await
            .unwrap();
        assert!(events.lock().is_empty());
        observer
            .scope(write_request(&mut carrier, b"last"))
            .await
            .unwrap();
        assert_eq!(milestones(&events.lock(), Milestone::TargetRequestSent), 1);
        let mut bytes = [0; 7];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"hoplast");
    }

    fn vmess_over_websocket() -> Node {
        let mut node = Node {
            name: "vmess-ws".into(),
            address: "198.51.100.1:443".into(),
            host: "must-not-resolve.invalid".into(),
            port: 443,
            outbound: OutboundConfig::Vmess(VmessConfig {
                uuid: Some("b831381d-6324-4d53-ad4f-8cda48b30811".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let transport = node.transport_mut().unwrap();
        transport.transport = "ws".into();
        transport.ws_path = Some("/".into());
        node.id = node.derive_id();
        node
    }

    #[tokio::test]
    async fn final_request_flush_is_local_to_the_vmess_stream() {
        for physical_write_completes in [true, false] {
            // Room for the WebSocket upgrade, but not for the request below.
            let (client, server) = tokio::io::duplex(4096);
            let (open, opened) = tokio::sync::oneshot::channel::<bool>();
            let peer = tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(server).await.unwrap();
                if opened.await.unwrap() {
                    while let Some(Ok(_)) = ws.next().await {}
                }
            });

            let runtime =
                crate::runtime::NodeRuntime::try_ephemeral(&vmess_over_websocket()).unwrap();
            let handler = VmessHandler::new();
            let hop = handler.dial_over(
                runtime,
                Box::new(client),
                "192.0.2.1:443".parse().unwrap(),
                None,
                TunnelDialOptions::new(TIMEOUT),
            );
            let mut hop =
                tokio::time::timeout(TIMEOUT, crate::runtime::flow_observation::without(hop))
                    .await
                    .unwrap()
                    .unwrap();

            let (observer, events) = observed();
            observer
                .scope(write_request(&mut hop.stream, &[0x42; 16 * 1024]))
                .await
                .unwrap();
            assert_eq!(milestones(&events.lock(), Milestone::TargetRequestSent), 1);

            open.send(physical_write_completes).unwrap();
            if !physical_write_completes {
                // The failed physical write tears down both relays.
                let _ = tokio::time::timeout(TIMEOUT, hop.stream.read(&mut [0; 1]))
                    .await
                    .unwrap();
                assert_eq!(milestones(&events.lock(), Milestone::TargetRequestSent), 1);
            }
            peer.abort();
        }
    }
}

#[tokio::test]
async fn fresh_tls_handshake_failure_demotes_multi_addr_domain_only() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::transport::tunnel_tests::fresh_tls_handshake_failure_demotes_multi_addr_domain_only",
    ) {
        return;
    }

    use crate::address_race::{AddressKind, clear_address_health, race_resolved_addrs_for};
    use crate::bootstrap::{NodeHostLookup, NodeHostResolver, set_node_host_resolver};
    use std::net::{IpAddr, Ipv4Addr};

    async fn bind_loopback_pair(
        ip_a: Ipv4Addr,
        ip_b: Ipv4Addr,
    ) -> (tokio::net::TcpListener, tokio::net::TcpListener) {
        for _ in 0..16 {
            let a = tokio::net::TcpListener::bind((ip_a, 0)).await.unwrap();
            let port = a.local_addr().unwrap().port();
            if let Ok(b) = tokio::net::TcpListener::bind((ip_b, port)).await {
                return (a, b);
            }
        }
        panic!("failed to bind matching loopback port on {ip_a} and {ip_b}");
    }

    struct StaticHost {
        name: &'static str,
        ips: Vec<IpAddr>,
    }
    impl NodeHostResolver for StaticHost {
        fn lookup(&self, host: &str) -> Option<NodeHostLookup> {
            let ips = self.ips.clone();
            (host == self.name).then(|| Box::pin(async move { Ok(ips) }) as _)
        }
    }

    // Pair 1: bad_addr drops TCP immediately (TLS EOF); good_addr speaks TLS.
    let (bad_listener, good_listener) =
        bind_loopback_pair(Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(127, 0, 0, 2)).await;
    let bad_addr = bad_listener.local_addr().unwrap();
    let good_addr = good_listener.local_addr().unwrap();
    let bad_accept = tokio::spawn(async move {
        while let Ok((stream, _)) = bad_listener.accept().await {
            drop(stream);
        }
    });
    let tls_acceptor = acceptor();
    let good_accept = tokio::spawn(async move {
        while let Ok((mut stream, _)) = good_listener.accept().await {
            let acc = tls_acceptor.clone();
            tokio::spawn(async move {
                let _ = tokio_boring::accept(&acc, &mut stream).await;
            });
        }
    });

    clear_address_health();

    let mut domain_node = tls_node(skip_verify_tls());
    domain_node.host = "broken-tls.example".into();
    domain_node.port = bad_addr.port();
    domain_node.address = format!("broken-tls.example:{}", bad_addr.port());

    // 1. Pooled (cold == false) TCP stream failing TLS must NOT touch TcpTls health.
    let pooled_tcp = tokio::net::TcpStream::connect(bad_addr).await.unwrap();
    assert!(
        super::maybe_tls_wrap_concrete(&domain_node, Some(pooled_tcp), TIMEOUT)
            .await
            .is_err()
    );
    assert_eq!(
        race_resolved_addrs_for(
            AddressKind::TcpTls,
            &[bad_addr, good_addr],
            |_| false,
            |addr| async move { Ok::<_, io::Error>(addr) },
        )
        .await
        .unwrap()
        .unwrap(),
        bad_addr,
        "pooled-TCP handshake failure must not demote peer"
    );

    // 2. IP-literal node failing TLS must NOT touch TcpTls health.
    clear_address_health();
    let mut ip_node = tls_node(skip_verify_tls());
    ip_node.host = "127.0.0.1".into();
    ip_node.port = bad_addr.port();
    ip_node.address = bad_addr.to_string();
    assert!(
        super::maybe_tls_wrap_concrete(&ip_node, None, TIMEOUT)
            .await
            .is_err()
    );
    assert_eq!(
        race_resolved_addrs_for(
            AddressKind::TcpTls,
            &[bad_addr, good_addr],
            |_| false,
            |addr| async move { Ok::<_, io::Error>(addr) },
        )
        .await
        .unwrap()
        .unwrap(),
        bad_addr,
        "IP-literal handshake failure must not touch address health"
    );

    // 3. Single-IP domain node failing TLS must NOT touch TcpTls health.
    clear_address_health();
    set_node_host_resolver(Some(Arc::new(StaticHost {
        name: "broken-tls.example",
        ips: vec![bad_addr.ip()],
    })));
    assert!(
        super::maybe_tls_wrap_concrete(&domain_node, None, TIMEOUT)
            .await
            .is_err()
    );
    set_node_host_resolver(None);
    assert_eq!(
        race_resolved_addrs_for(
            AddressKind::TcpTls,
            &[bad_addr, good_addr],
            |_| false,
            |addr| async move { Ok::<_, io::Error>(addr) },
        )
        .await
        .unwrap()
        .unwrap(),
        bad_addr,
        "single-IP domain handshake failure must not pollute shared address health"
    );

    // 4. Multi-IP domain failing TLS EOF demotes bad_addr in TcpTls (isolated from Tcp)
    // and the next dial immediately routes to good_addr and completes TLS.
    clear_address_health();
    set_node_host_resolver(Some(Arc::new(StaticHost {
        name: "broken-tls.example",
        ips: vec![bad_addr.ip(), good_addr.ip()],
    })));
    assert!(
        super::maybe_tls_wrap_concrete(&domain_node, None, TIMEOUT)
            .await
            .is_err(),
        "EOF during TLS handshake must fail"
    );
    assert_eq!(
        race_resolved_addrs_for(
            AddressKind::Tcp,
            &[bad_addr, good_addr],
            |_| false,
            |addr| async move { Ok::<_, io::Error>(addr) },
        )
        .await
        .unwrap()
        .unwrap(),
        bad_addr,
        "TcpTls failure must stay isolated from raw Tcp health"
    );
    let recovered = super::maybe_tls_wrap_concrete(&domain_node, None, TIMEOUT)
        .await
        .expect("second dial must skip demoted bad_addr and succeed on good_addr");
    assert!(matches!(recovered, super::MaybeTls::Tls(_)));
    set_node_host_resolver(None);

    // 5. Standard TLS handshake timeout (peer accepts TCP then never sends ServerHello)
    // must time out bounded by connect_timeout, demote the silent IP, and recover
    // on the next dial.
    let (silent_listener, good_listener2) =
        bind_loopback_pair(Ipv4Addr::new(127, 0, 0, 3), Ipv4Addr::new(127, 0, 0, 4)).await;
    let silent_addr = silent_listener.local_addr().unwrap();
    let good_addr2 = good_listener2.local_addr().unwrap();
    let silent_accept = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = silent_listener.accept().await {
            held.push(stream);
        }
    });
    let tls_acceptor2 = acceptor();
    let good_accept2 = tokio::spawn(async move {
        while let Ok((mut stream, _)) = good_listener2.accept().await {
            let acc = tls_acceptor2.clone();
            tokio::spawn(async move {
                let _ = tokio_boring::accept(&acc, &mut stream).await;
            });
        }
    });

    clear_address_health();
    let mut silent_node = tls_node(skip_verify_tls());
    silent_node.host = "silent-tls.example".into();
    silent_node.port = silent_addr.port();
    silent_node.address = format!("silent-tls.example:{}", silent_addr.port());
    set_node_host_resolver(Some(Arc::new(StaticHost {
        name: "silent-tls.example",
        ips: vec![silent_addr.ip(), good_addr2.ip()],
    })));
    let short_timeout = Duration::from_millis(80);
    let err = super::maybe_tls_wrap_concrete(&silent_node, None, short_timeout)
        .await
        .err()
        .expect("silent TLS peer must time out");
    assert_eq!(
        err.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::TimedOut),
        "silent standard TLS handshake must fail with TimedOut: {err:#}"
    );
    let recovered = super::maybe_tls_wrap_concrete(&silent_node, None, TIMEOUT)
        .await
        .expect("subsequent dial must skip timed-out silent_addr and succeed on good_addr2");
    assert!(matches!(recovered, super::MaybeTls::Tls(_)));

    // 6. XHTTP carrier setup outer deadline (4×) must allow maybe_tls_wrap_concrete's
    // inner TLS timeout (1×) to fire and demote silent_addr before outer cancellation.
    clear_address_health();
    let mut xhttp_silent = silent_node.clone();
    {
        let transport = xhttp_silent.transport_mut().unwrap();
        transport.transport = "xhttp".into();
        transport.xhttp = Some(honk_config::node::XhttpOptions {
            mode: honk_config::node::XhttpMode::StreamOne,
            ..Default::default()
        });
    }
    xhttp_silent.normalize_stream_transport().unwrap();
    xhttp_silent.id = xhttp_silent.derive_id();
    let xhttp_owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(&xhttp_silent).unwrap();
    let xhttp_rt = xhttp_owner.runtime();
    let err = super::xhttp::XhttpRuntime::warm(&xhttp_rt, short_timeout)
        .await
        .expect_err("XHTTP silent TLS peer must time out");
    assert!(
        err.chain().any(|cause| cause
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)),
        "XHTTP silent TLS peer must return TimedOut: {err:#}"
    );
    assert_eq!(
        race_resolved_addrs_for(
            AddressKind::TcpTls,
            &[silent_addr, good_addr2],
            |_| false,
            |addr| async move { Ok::<_, io::Error>(addr) },
        )
        .await
        .unwrap()
        .unwrap(),
        good_addr2,
        "XHTTP inner TLS timeout must demote silent_addr before outer carrier deadline"
    );
    set_node_host_resolver(None);

    clear_address_health();
    bad_accept.abort();
    good_accept.abort();
    silent_accept.abort();
    good_accept2.abort();
}

mod quic_submission;
