fn registry_test_node(name: &str, protocol: NodeProtocol) -> Node {
    if protocol == NodeProtocol::Direct {
        return honk_config::config::Config::builtin_direct_node();
    }
    if protocol == NodeProtocol::Block {
        return honk_config::config::Config::builtin_block_node();
    }
    let host = format!("{name}.example");
    let mut outbound = honk_config::node::OutboundConfig::from_protocol(protocol);
    let credential = "00000000-0000-4000-8000-000000000001".to_string();
    match &mut outbound {
        honk_config::node::OutboundConfig::Vmess(config) => config.uuid = Some(credential.clone()),
        honk_config::node::OutboundConfig::Vless(config) => config.uuid = Some(credential.clone()),
        honk_config::node::OutboundConfig::Tuic(config) => config.uuid = Some(credential.clone()),
        honk_config::node::OutboundConfig::Juicity(config) => config.uuid = Some(credential),
        _ => {}
    }
    let mut node = Node {
        name: name.into(),
        address: format!("{host}:443"),
        host,
        port: 443,
        outbound,
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}
use std::io::ErrorKind;
use std::slice::from_ref;
use tokio::time::timeout;
const SECS: fn(u64) -> Duration = Duration::from_secs;
use super::*;

/// Closes the client side of a QUIC carrier (`LocallyClosed`) and requires
/// neither direction to report a node failure.
pub(super) async fn assert_udp_local_close_is_not_node_failure(
    client_conn: crate::quic::QuicConnection,
    transport: &dyn PacketTransport,
    timeout: std::time::Duration,
) {
    client_conn.close(0, b"local close");
    let error = transport.send_packet(b"query").await.unwrap_err();
    assert!(
        !crate::group::ScoreOutcome::from_io_error(&error).is_node_failure(),
        "local close send must not report node failure: {error:?}"
    );
    let error = tokio::time::timeout(timeout, transport.recv_packet(&mut [0; 64]))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        !crate::group::ScoreOutcome::from_io_error(&error).is_node_failure(),
        "local close recv must not report node failure: {error:?}"
    );
}

/// Closes the server side of a QUIC carrier and requires every concurrent flow
/// (both send and recv) to share the exact same `SharedNodeFailure(episode)`.
pub(super) async fn assert_udp_peer_close_shares_single_episode(
    peer_conn: crate::quic::QuicConnection,
    transports: &[&dyn PacketTransport],
    timeout: std::time::Duration,
) -> u64 {
    use crate::group::ScoreOutcome;
    let waiters = futures_util::future::join_all(transports.iter().map(|transport| async move {
        let rx = transport.recv_packet(&mut [0; 64]).await.unwrap_err();
        let tx = transport.send_packet(b"query").await.unwrap_err();
        let outcome = ScoreOutcome::from_io_error(&rx);
        let observed = ScoreOutcome::from_io_error(&tx);
        assert_eq!(
            observed, outcome,
            "send and receive disagree: {tx:?}, {rx:?}"
        );
        let ScoreOutcome::SharedNodeFailure(ep) = outcome else {
            panic!("expected a shared carrier failure: {rx:?}")
        };
        ep
    }));
    let (episodes, ()) = tokio::join!(biased; tokio::time::timeout(timeout, waiters), async { peer_conn.close(0x42, b"peer carrier drop"); });
    let episodes = episodes.expect("all carrier waiters must finish");
    let first = *episodes.first().expect("at least one flow");
    assert!(
        episodes.iter().all(|ep| *ep == first),
        "carrier episodes: {episodes:?}"
    );
    first
}

#[test]
fn test_registry_default_handlers() {
    let registry = ProxyRegistry::default_resolver().unwrap();
    assert!(registry.handler_count() >= 4);
    assert!(registry.find(NodeProtocol::Socks5).is_some());
    assert!(registry.find(NodeProtocol::Direct).is_some());
    assert!(registry.find(NodeProtocol::Block).is_some());
    assert!(registry.find(NodeProtocol::Trojan).is_some());
    assert!(registry.find(NodeProtocol::SS).is_some());
    assert!(registry.find(NodeProtocol::AnyTLS).is_some());
    assert!(registry.find(NodeProtocol::Hysteria2).is_some());
    #[cfg(feature = "rprx")]
    assert!(registry.find(NodeProtocol::VMess).is_some());
    assert!(registry.find(NodeProtocol::Tuic).is_some());
    assert!(registry.find(NodeProtocol::Juicity).is_some());
}
#[test]
fn packet_error_class_separates_backpressure_from_dead_tunnel() {
    for kind in [ErrorKind::WouldBlock, ErrorKind::Interrupted] {
        let observed = packet_error_class(&std::io::Error::new(kind, "backpressure"));
        assert_eq!(observed, PacketErrorClass::Congestion);
    }
    let observed = packet_error_class(&std::io::Error::from_raw_os_error(libc::ENOBUFS));
    assert_eq!(observed, PacketErrorClass::Congestion);
    let observed = packet_error_class(&std::io::Error::new(ErrorKind::BrokenPipe, "closed"));
    assert_eq!(observed, PacketErrorClass::ConnectionDead);
    let observed = packet_error_class(&std::io::Error::new(
        ErrorKind::TimedOut,
        "operation timeout",
    ));
    assert_eq!(observed, PacketErrorClass::Other);
    let quic_error = std::io::Error::other(crate::quic::SendDatagramError::ConnectionLost(
        crate::quic::ConnectionError::LocallyClosed,
    ));
    let observed = packet_error_class(&quic_error);
    assert_eq!(observed, PacketErrorClass::ConnectionDead);
    let too_large = std::io::Error::other(crate::quic::SendDatagramError::TooLarge);
    assert_eq!(packet_error_class(&too_large), PacketErrorClass::Congestion);
    for (cause, expected) in [
        (
            crate::quic::SendDatagramError::ConnectionLost(
                crate::quic::ConnectionError::LocallyClosed,
            ),
            PacketErrorClass::ConnectionDead,
        ),
        (
            crate::quic::SendDatagramError::TooLarge,
            PacketErrorClass::Congestion,
        ),
    ] {
        let error = quic_carrier_io_error(std::io::Error::other(cause));
        let shared = crate::SharedError::new(anyhow::Error::new(error).context("carrier send"));
        let error = std::io::Error::other(std::io::Error::other(shared));
        assert_eq!(packet_error_class(&error), expected);
    }
}

#[test]
fn typed_packet_rejections_survive_io_and_anyhow_context() {
    for (rejection, kind) in [
        (PacketRejection::Policy, ErrorKind::PermissionDenied),
        (PacketRejection::InvalidSize, ErrorKind::InvalidInput),
    ] {
        let io_error = std::io::Error::from(rejection);
        assert_eq!(io_error.kind(), kind);
        assert_eq!(packet_error_class(&io_error), PacketErrorClass::Rejected);
        assert!(is_packet_rejection(
            &anyhow::Error::new(io_error).context("outer context")
        ));
        assert!(is_packet_rejection(
            &anyhow::Error::new(rejection).context("outer context")
        ));
        let nested = std::io::Error::other(std::io::Error::from(rejection));
        assert_eq!(packet_error_class(&nested), PacketErrorClass::Rejected);
        assert!(is_packet_rejection(&anyhow::Error::new(nested)));
    }
    let observed = packet_error_class(&std::io::Error::new(
        ErrorKind::WouldBlock,
        PacketRejection::Policy,
    ));
    assert_eq!(observed, PacketErrorClass::Rejected);
    for kind in [ErrorKind::InvalidInput, ErrorKind::PermissionDenied] {
        let io_error = std::io::Error::new(kind, "untyped refusal");
        assert_eq!(packet_error_class(&io_error), PacketErrorClass::Other);
        assert!(!is_packet_rejection(&anyhow::Error::new(io_error)));
    }
}

#[test]
fn failure_provenance_survives_shared_io_context_without_losing_cause() {
    use crate::group::ScoreOutcome;
    let failure = TargetFailure(anyhow::Error::new(std::io::Error::from_raw_os_error(
        libc::ECONNREFUSED,
    )));
    let shared = crate::SharedError::new(anyhow::Error::new(failure).context("remote reply"));
    let error = std::io::Error::other(std::io::Error::other(shared));
    let observed = ScoreOutcome::from_io_error(&error);
    assert_eq!(observed, ScoreOutcome::TargetFailure);
    let error = anyhow::Error::new(error).context("caller");
    assert!(target_failure(&error));
    let observed = ScoreOutcome::from_error(&error);
    assert_eq!(observed, ScoreOutcome::TargetFailure);
    let observed = error
        .root_cause()
        .downcast_ref::<std::io::Error>()
        .unwrap()
        .raw_os_error();
    assert_eq!(observed, Some(libc::ECONNREFUSED));

    let error = anyhow::Error::new(NodeFailure(anyhow::Error::new(
        crate::quic::ConnectionError::TimedOut,
    )));
    assert_eq!(ScoreOutcome::from_error(&error), ScoreOutcome::NodeFailure);
    let error = std::io::Error::from(crate::quic::StreamError::ConnectionLost(
        crate::quic::ConnectionError::TimedOut,
    ));
    let kind = error.kind();
    assert_eq!(ScoreOutcome::from_io_error(&error), ScoreOutcome::Io(kind));
    let shared = crate::SharedError::new(anyhow::Error::new(error).context("DoQ response"));
    let error = std::io::Error::new(kind, shared);
    assert_eq!(ScoreOutcome::from_io_error(&error), ScoreOutcome::Io(kind));
    assert!(!node_failure(&anyhow::Error::new(error)));

    let error = quic_carrier_io_error(std::io::Error::from(
        crate::quic::StreamError::ConnectionLost(crate::quic::ConnectionError::TimedOut),
    ));
    assert_eq!(error.kind(), kind);
    let shared = crate::SharedError::new(anyhow::Error::new(error).context("proxy carrier"));
    let error = std::io::Error::other(std::io::Error::other(shared));
    // An independently shared cause is its own failure, not a fanned-out episode.
    let observed = ScoreOutcome::from_io_error(&error);
    assert_eq!(observed, ScoreOutcome::NodeFailure);
    let cause = anyhow::Error::new(error);
    let observed = cause
        .root_cause()
        .downcast_ref::<crate::quic::ConnectionError>();
    assert!(matches!(
        observed,
        Some(crate::quic::ConnectionError::TimedOut)
    ));
    for error in [
        std::io::Error::from(crate::quic::StreamError::Reset(0)),
        std::io::Error::from(crate::quic::StreamError::Stopped(0)),
    ] {
        let error = quic_carrier_io_error(error);
        let observed = ScoreOutcome::from_io_error(&error);
        assert_eq!(observed, ScoreOutcome::Io(ErrorKind::ConnectionReset));
    }
    let error = anyhow::Error::new(TargetFailure(anyhow::Error::new(
        PacketRejection::Cancelled,
    )));
    assert_eq!(ScoreOutcome::from_error(&error), ScoreOutcome::Cancelled);
    let error = anyhow::Error::new(NodeFailure(anyhow::Error::new(PacketRejection::Capacity)));
    assert_eq!(ScoreOutcome::from_error(&error), ScoreOutcome::Rejected);
    assert!(!target_failure(&anyhow::Error::new(
        std::io::Error::from_raw_os_error(libc::ECONNREFUSED)
    )));
}

/// Without the `rprx` feature a parsed VLESS/VMess node must hit the
/// ordinary no-handler refusal, never a panic.
#[cfg(not(feature = "rprx"))]
#[tokio::test]
async fn rprx_off_refuses_vless_vmess_without_handler() {
    let registry = ProxyRegistry::default_resolver().unwrap();
    for protocol in [NodeProtocol::VLess, NodeProtocol::VMess] {
        assert!(registry.find(protocol).is_none());
        let node = Node {
            outbound: honk_config::node::OutboundConfig::from_protocol(protocol),
            ..Default::default()
        };
        let err = registry
            .dial(&node, "93.184.216.34:443".parse().unwrap(), None, SECS(1))
            .await
            .expect_err("no handler registered without rprx");
        assert!(err.to_string().contains("No handler for protocol"));
    }
}

#[test]
#[should_panic(expected = "declares UDP without a packet handler")]
fn consistency_rejects_missing_packet_implementation() {
    let direct = Arc::new(DirectHandler::new());
    RegisteredProtocol::Custom(Arc::new(ProtocolEntry::new(NodeProtocol::Direct, direct)))
        .validate_consistency();
}

#[test]
#[should_panic(expected = "generation runtime without a warm handler")]
fn consistency_rejects_missing_warm_implementation() {
    let anytls = Arc::new(AnyTlsHandler::new());
    RegisteredProtocol::Custom(Arc::new(
        ProtocolEntry::new(NodeProtocol::AnyTLS, anytls.clone()).with_packet(anytls),
    ))
    .validate_consistency();
}

#[cfg(feature = "rprx")]
#[tokio::test]
async fn vless_capability_and_policy_are_distinct_in_every_packet_registry_path() {
    let registry = ProxyRegistry::default_resolver().unwrap();
    for policy_rejected in [false, true] {
        let mut node = registry_test_node("udp-gate", NodeProtocol::VLess);
        let vless = node.vless_mut().unwrap();
        if policy_rejected {
            vless.multiplex = honk_config::node::VlessMultiplex::xray(
                -1,
                -1,
                honk_config::node::Udp443Policy::Reject,
            );
        } else {
            vless.network = Some("tcp".into());
        }
        node.id = node.derive_id();
        let target = "8.8.8.8:443".parse().unwrap();

        let error = registry
            .dial_udp_transport(&node, target, None, Duration::from_millis(10))
            .await
            .unwrap_err();
        assert_eq!(is_packet_rejection(&error), policy_rejected);

        let generation =
            Arc::new(crate::runtime::OutboundRuntimeRegistry::build(from_ref(&node)).unwrap());
        let error = registry
            .dial_udp_transport_runtime(
                generation.clone(),
                node.id,
                target,
                None,
                Duration::from_millis(10),
            )
            .await
            .unwrap_err();
        assert_eq!(is_packet_rejection(&error), policy_rejected);
        let error = registry
            .dial_udp_transport_speculative(
                generation,
                node.id,
                target,
                None,
                Duration::from_millis(10),
            )
            .await
            .unwrap_err();
        assert_eq!(is_packet_rejection(&error), policy_rejected);
    }
}

/// The built-in block node carries NodeProtocol::Block; the registry must
/// dispatch it to BlockHandler (regression: block rules silently dialed
/// direct when block shared direct's protocol marker).
#[tokio::test]
async fn test_block_node_dispatches_to_block_handler() {
    let registry = ProxyRegistry::default_resolver().unwrap();
    let node = Node {
        id: uuid::Uuid::new_v4(),
        name: "block".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Block),
        ..Default::default()
    };
    let target: SocketAddr = "10.0.0.1:80".parse().unwrap();
    let err = registry
        .dial(&node, target, None, SECS(1))
        .await
        .expect_err("block node must not dial");
    assert!(err.to_string().contains("blocked"));
    let err = registry
        .dial_udp_transport(&node, target, None, SECS(1))
        .await
        .expect_err("block node must not dial UDP");
    assert!(err.to_string().contains("blocked"));
}

/// Regression test for the `Box<dyn AsyncReadWrite>` method-resolution
/// trap: `as_any`/`into_any` must see the inner stream, not the Box.
#[tokio::test]
async fn test_into_tcp_stream_plain_tcp() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let ps = ProxyStream::new(Box::new(tcp), addr, None);
    assert!(ps.into_tcp_stream().is_ok());
}

#[tokio::test]
async fn borrowed_fd_covers_plain_tls_and_batched_carriers_with_and_without_owner() {
    use crate::{tls::BatchRead, transport_quality::tcp::ObservedTcp};
    use boring::{
        pkey::PKey,
        ssl::{SslAcceptor, SslMethod},
        x509::X509,
    };
    use std::os::fd::AsRawFd;
    use tokio::net::{TcpListener, TcpStream};

    async fn check<T: AsyncReadWrite + 'static>(wrap: fn(TcpStream) -> T, acceptor: &SslAcceptor) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut node = registry_test_node("tls", NodeProtocol::Trojan);
        node.tls_mut().unwrap().skip_cert_verify = true;
        let connector = crate::tls::build_connector(&node).unwrap();
        for depth in 0..=2 {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let expected = tcp.as_raw_fd();
            let (peer, _) = listener.accept().await.unwrap();
            let stream = wrap(tcp);
            let io: Box<dyn AsyncReadWrite> = if depth == 0 {
                Box::new(stream)
            } else {
                let (client, server) = tokio::join!(
                    connector.connect("localhost", stream),
                    tokio_boring::accept(acceptor, peer)
                );
                server.unwrap();
                let tls = client.unwrap();
                if depth == 1 {
                    Box::new(tls)
                } else {
                    Box::new(BatchRead::new(tls))
                }
            };
            let proxy = ProxyStream::new(io, addr, None);
            assert_eq!(proxy.borrowed_fd().unwrap().as_raw_fd(), expected);
            let credit = Arc::new(tokio::sync::Semaphore::new(1));
            let owned = proxy.with_owner(credit.clone().try_acquire_owned().unwrap());
            let observed = owned.borrowed_fd().expect("owned socket").as_raw_fd();
            assert_eq!(observed, expected);
            assert_eq!(credit.available_permits(), 0);
            let owned = owned
                .into_tcp_stream()
                .expect_err("borrowing is not a handoff");
            assert_eq!(credit.available_permits(), 0);
            drop(owned);
            assert_eq!(credit.available_permits(), 1);
        }
    }

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_certificate(&X509::from_der(cert.cert.der()).unwrap())
        .unwrap();
    acceptor
        .set_private_key(&PKey::private_key_from_der(&cert.signing_key.serialize_der()).unwrap())
        .unwrap();
    let acceptor = acceptor.build();
    timeout(SECS(5), async {
        check(std::convert::identity, &acceptor).await;
        check(ObservedTcp::new, &acceptor).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn borrowed_fd_none_for_non_tcp() {
    // A stream without a reachable socket (duplex bridge, as used by
    // the WebSocket transport) must report "cannot probe".
    let (client, _server) = tokio::io::duplex(64);
    let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let ps = ProxyStream::new(Box::new(client), addr, None);
    assert!(ps.borrowed_fd().is_none());
}

#[tokio::test]
async fn warm_udp_is_not_applicable_without_reusable_udp_state() {
    let mut nodes = vec![registry_test_node("direct", NodeProtocol::Direct)];
    for (name, protocol) in [
        ("socks", NodeProtocol::Socks5),
        ("ss", NodeProtocol::SS),
        ("trojan", NodeProtocol::Trojan),
    ] {
        nodes.push(registry_test_node(name, protocol));
    }
    let mut tcp_only = registry_test_node("tcp-only-anytls", NodeProtocol::AnyTLS);
    tcp_only.anytls_mut().unwrap().network = Some("tcp".into());
    tcp_only.id = tcp_only.derive_id();
    nodes.push(tcp_only);
    let generation = Arc::new(crate::runtime::OutboundRuntimeRegistry::build(&nodes).unwrap());
    let registry = ProxyRegistry::default_resolver().unwrap();

    for node in &nodes {
        assert_eq!(
            registry
                .warm_udp(generation.clone(), node.id, SECS(1))
                .await
                .unwrap(),
            WarmOutcome::NotApplicable,
            "{} must not masquerade as a warmable UDP session",
            node.name
        );
    }
}
struct RejectingWarmable;

#[async_trait]
impl WarmableOutbound for RejectingWarmable {
    async fn warm(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        anyhow::bail!("warm rejected")
    }
}

struct PendingWarmable {
    started: tokio::sync::mpsc::UnboundedSender<()>,
}

#[async_trait]
impl WarmableOutbound for PendingWarmable {
    async fn warm(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        self.started.send(()).unwrap();
        std::future::pending().await
    }
}

#[tokio::test]
async fn cancelled_warm_releases_only_its_inserted_retention() {
    let node = registry_test_node("cancelled-anytls", NodeProtocol::AnyTLS);
    let generation =
        Arc::new(crate::runtime::OutboundRuntimeRegistry::build(from_ref(&node)).unwrap());
    let runtime = generation.get(&node.id).unwrap();
    let pool = runtime.anytls_pool().unwrap();
    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut registry = ProxyRegistry::new();
    registry.register(
        ProtocolEntry::new(NodeProtocol::AnyTLS, Arc::new(AnyTlsHandler::new())).with_warmable(
            Arc::new(PendingWarmable {
                started: started_tx,
            }),
        ),
    );
    let registry = Arc::new(registry);

    let task = tokio::spawn({
        let registry = registry.clone();
        let generation = generation.clone();
        async move { registry.warm_session(generation, node.id, SECS(1)).await }
    });
    started_rx.recv().await.unwrap();
    assert!(pool.is_warm_retained());
    task.abort();
    let _ = task.await;
    assert!(!pool.is_warm_retained());

    runtime
        .retain_warm(crate::runtime::WarmRetention::Selector)
        .await
        .commit();
    let task = tokio::spawn({
        let registry = registry.clone();
        async move { registry.warm_session(generation, node.id, SECS(1)).await }
    });
    started_rx.recv().await.unwrap();
    task.abort();
    let _ = task.await;
    assert!(pool.is_warm_retained());
    runtime
        .release_warm(crate::runtime::WarmRetention::Selector)
        .await;
}

#[tokio::test]
async fn failed_warm_releases_its_policy_retention() {
    let node = registry_test_node("failing-anytls", NodeProtocol::AnyTLS);
    let generation =
        Arc::new(crate::runtime::OutboundRuntimeRegistry::build(from_ref(&node)).unwrap());
    let runtime = generation.get(&node.id).unwrap();
    let pool = runtime.anytls_pool().unwrap();
    let mut registry = ProxyRegistry::new();
    registry.register(
        ProtocolEntry::new(NodeProtocol::AnyTLS, Arc::new(AnyTlsHandler::new()))
            .with_warmable(Arc::new(RejectingWarmable)),
    );

    let error = registry
        .warm_session(generation.clone(), node.id, SECS(1))
        .await
        .unwrap_err();

    assert!(error.to_string().contains("warm rejected"));
    assert!(!pool.is_warm_retained());

    runtime
        .retain_warm(crate::runtime::WarmRetention::Selector)
        .await
        .commit();
    assert!(pool.is_warm_retained());
    registry
        .warm_session(generation, node.id, SECS(1))
        .await
        .unwrap_err();
    assert!(pool.is_warm_retained());
    runtime
        .release_warm(crate::runtime::WarmRetention::Selector)
        .await;
    assert!(!pool.is_warm_retained());
}

#[tokio::test]
async fn warm_udp_rejects_a_shutdown_generation_before_dispatch() {
    let node = registry_test_node("old-anytls", NodeProtocol::AnyTLS);
    let generation =
        Arc::new(crate::runtime::OutboundRuntimeRegistry::build(from_ref(&node)).unwrap());
    generation.shutdown().await;

    assert!(
        ProxyRegistry::default_resolver()
            .unwrap()
            .warm_udp(generation, node.id, SECS(1))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn speculative_udp_rejects_a_shutdown_generation_before_dispatch() {
    let node = registry_test_node("direct", NodeProtocol::Direct);
    let generation =
        Arc::new(crate::runtime::OutboundRuntimeRegistry::build(from_ref(&node)).unwrap());
    generation.shutdown().await;

    assert!(
        ProxyRegistry::default_resolver()
            .unwrap()
            .dial_udp_transport_speculative(
                generation,
                node.id,
                "127.0.0.1:53".parse().unwrap(),
                None,
                SECS(1),
            )
            .await
            .is_err()
    );
}

#[test]
fn first_registration_keeps_custom_socks5_out_of_plain_packet_relay() {
    for kind in [NodeProtocol::Socks5, NodeProtocol::SS] {
        let mut r = ProxyRegistry::new();
        r.register(ProtocolEntry::new(kind, Arc::new(DirectHandler::new())));
        RegisteredProtocol::install_stock(&mut r);
        let n = registry_test_node("custom", kind);
        let g = crate::runtime::OutboundRuntimeRegistry::build(from_ref(&n)).unwrap();
        assert!(
            r.plain_packet_relay_node(&g, &crate::group::OwnedTarget::node(n))
                .is_none()
        );
    }
}

#[tokio::test]
async fn owned_tcp_refuses_handoff_and_retains_credit_through_io_drop() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let stream = tokio::net::TcpStream::connect(target).await.unwrap();
    let credit = Arc::new(tokio::sync::Semaphore::new(1));
    let proxy = ProxyStream::new(Box::new(stream), target, None)
        .with_owner(credit.clone().try_acquire_owned().unwrap());
    assert!(!proxy.is_unowned_tcp());
    let io = proxy
        .into_tcp_stream()
        .expect_err("raw handoff would release the admission credit")
        .into_boxed_io();
    assert_eq!(credit.available_permits(), 0);
    drop(io);
    assert_eq!(credit.available_permits(), 1);
}

pub(super) async fn assert_pmtud_echo(
    conn: &crate::quic::QuicConnection,
    mut stream: ProxyStream,
    disabled: bool,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let before = conn.stats().acknowledged;
    timeout(std::time::Duration::from_secs(5), async {
        stream.stream.write_all(b"ping").await.unwrap();
        let mut reply = [0; 4];
        stream.stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        // An application ACK can arrive before the path probe has been acknowledged.
        while conn.stats().acknowledged == before || (!disabled && conn.stats().mtu != 1252) {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("QUIC echo and ACK progress");
    assert_eq!(conn.revalidate_pmtu_for_test(), !disabled);
    if disabled {
        assert_eq!(conn.stats().sent_pmtud_probes, 0);
    }
}

#[cfg(all(feature = "rprx", target_os = "linux"))]
#[tokio::test]
async fn t1a_gate_and_no_remote() {
    use crate::group::OwnedTarget as Target;
    use crate::runtime::OutboundRuntimeRegistry as Gen;
    use NodeProtocol::VLess;
    use honk_config::node::VlessMultiplex as Mux;
    let r = ProxyRegistry::default_resolver().unwrap();
    let mut custom = ProxyRegistry::new();
    custom.register(ProtocolEntry::new(VLess, Arc::new(DirectHandler::new())));
    for variant in "tcp ws grpc xhttp tls vision encrypted reality h2 cool".split_whitespace() {
        let mut n = registry_test_node("plain", NodeProtocol::VLess);
        let v = n.vless_mut().unwrap();
        let key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
        v.tls.enabled = matches!(variant, "tls" | "vision");
        match variant {
            "vision" => v.flow = Some("xtls-rprx-vision".into()),
            "xhttp" => {
                v.transport.transport = variant.into();
                v.transport.xhttp = Some(Default::default());
                v.tls.alpn.push("h2".into());
            }
            "tls" => (),
            "reality" => v.tls.reality_public_key = Some(key.into()),
            "encrypted" => {
                v.encryption = Some(format!("mlkem768x25519plus.native.1rtt.100-35-35.{key}"))
            }
            "h2" => v.multiplex = Mux::H2 { padding: false },
            "cool" => v.multiplex = Mux::xray(8, 0, Default::default()),
            other => v.transport.transport = other.into(),
        }
        n.id = n.derive_id();
        let g = Gen::build(from_ref(&n)).unwrap_or_else(|e| panic!("{variant}: {e:?}"));
        assert_eq!(g.get_ref(&n.id).unwrap().node.vless(), n.vless());
        let mut t = Target::node(n.clone());
        let accepts = |g: &Gen, t: &Target| r.plain_packet_relay_node(g, t).is_some();
        assert_eq!(
            accepts(&g, &t),
            matches!(variant, "tcp" | "tls" | "vision" | "reality"),
            "{variant}"
        );
        if variant != "tcp" {
            continue;
        }
        assert!(custom.plain_packet_relay_node(&g, &t).is_none());
        assert!(!accepts(&Gen::build(&[]).unwrap(), &t));
        t.node.vless_mut().unwrap().uuid = None;
        assert!(!accepts(&g, &t));
        g.shutdown().await;
        assert!(!accepts(&g, &Target::node(n)));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn t1b_stock_ss() {
    use crate::{group::OwnedTarget, runtime::OutboundRuntimeRegistry as Gen};
    let r = ProxyRegistry::default_resolver().unwrap();
    let mut ss = registry_test_node("ss", NodeProtocol::SS);
    let mut uot = registry_test_node("uot", NodeProtocol::VMess);
    uot.vmess_mut().unwrap().transport.transport = "ws".into();
    uot.id = uot.derive_id();
    for mode in ["aes-128-gcm", "2022-blake3-aes-128-gcm", "plugin"] {
        let s = ss.shadowsocks_mut().unwrap();
        s.password = Some("AAECAwQFBgcICQoLDA0ODw==".into());
        s.encryption = (mode != "plugin").then(|| mode.into());
        s.plugin = (mode == "plugin").then(|| "obfs".into());
        ss.id = ss.derive_id();
        let chain = crate::test_support::chain(&[&ss, &uot]);
        let g = Gen::build(&[ss.clone(), chain.clone(), uot.clone()]).unwrap();
        let ok = |n| {
            r.plain_packet_relay_node(&g, &OwnedTarget::node(n))
                .is_some()
        };
        assert_eq!(ok(ss.clone()), mode != "plugin");
        assert!(!ok(chain) && !ok(uot.clone()));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn t2br_reality_and_stock_gate() -> anyhow::Result<()> {
    use crate::{
        group::OwnedTarget, runtime::OutboundRuntimeRegistry as Gen,
        transport_quality::TransportQuality,
    };
    use NodeProtocol::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let accepts = |reg: &ProxyRegistry, g: &Gen, node| {
        reg.plain_packet_relay_node(g, &OwnedTarget::node(node))
            .is_some()
    };
    let reg = ProxyRegistry::default_resolver()?;
    let any = registry_test_node("other", AnyTLS);
    let g = Gen::build(from_ref(&any))?;
    assert!(!accepts(&reg, &g, any));
    for protocol in [Trojan, VLess, VMess] {
        if protocol != Trojan && !cfg!(feature = "rprx") {
            continue;
        }
        let q = Arc::new(TransportQuality::default());
        q.enable();
        let mut node = registry_test_node("loop", protocol);
        if let Some(t) = node.trojan_mut() {
            t.password = Some("test".into())
        }
        let (mut n, p, mut peer) = q.scope(crate::reality::wire_tests::packet_pair(node)).await;
        let g = Gen::build(from_ref(&n))?;
        assert!(accepts(&reg, &g, n.clone()));
        let mut custom = ProxyRegistry::new();
        custom.register(ProtocolEntry::new(protocol, Arc::new(DirectHandler::new())));
        assert!(!accepts(&custom, &g, n.clone()));
        let bytes = p.packet_extra(protocol).unwrap();
        let codec = p.into_packet_tcp(protocol)?;
        let before = codec.pressure.delivered_sample().unwrap().at;
        let mut c = ProxyStream::new(codec.restore_packet()?, n.address.parse()?, None)
            .into_packet_tcp(protocol)?;
        assert_eq!(c.pressure.delivered_sample().unwrap().at, before);
        let at = before + std::time::Duration::from_secs(2);
        assert!(!c.observe(&c.mailbox(), false, at));
        assert_eq!(c.pressure.delivered_sample().unwrap().at, at);
        let b = honk_quota::MemoryBudget::new(1 << 20);
        c.fund(honk_quota::reserve_with_cap(&b, None, bytes).unwrap());
        let mut charge = honk_quota::reserve_with_cap(&b, Some(&b), 0).unwrap();
        let cap = c.reserve(&mut charge)?;
        c.claim(charge, cap);
        if protocol == VMess {
            assert!(c.has_pending_write());
            let mut sent = false;
            c.try_write_step(&[], &mut sent)?;
            assert!(sent);
            assert!(!c.has_pending_write());
        } else {
            if protocol == VLess {
                peer.write_all(&[0, 2, 7, 8]).await?;
            }
            peer.write_all(b"x").await?;
            let mut out = [0];
            timeout(std::time::Duration::from_secs(2), async {
                loop {
                    match c.try_read_step(&mut [std::io::IoSliceMut::new(&mut out)])? {
                        crate::tls::TlsStep::Bytes(1) => break Ok::<_, std::io::Error>(()),
                        crate::tls::TlsStep::WantRead => tokio::task::yield_now().await,
                        other => panic!("{other:?}"),
                    }
                }
            })
            .await??;
            assert_eq!(out, *b"x");
        }
        c.try_write_step(&[std::io::IoSlice::new(b"q")], &mut false)?;
        assert!(peer.read(&mut [0; 256]).await? > 0);
        n.transport_mut().unwrap().transport = "ws".into();
        n.id = n.derive_id();
        let g = Gen::build(from_ref(&n))?;
        assert!(!accepts(&reg, &g, n));
    }
    Ok(())
}
