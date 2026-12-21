use super::http::ProxyHttpProber;
use super::*;
use crate::control::tests::support::{UdpTestHandler, UdpTestMode, udp_test_node};
use honk_outbound::alive::{HttpProbeResult, HttpProber, UdpProber};
use honk_outbound::group::{ScoreSelectionContext, SelectionNetwork};
use honk_outbound::proxy::{ProtocolEntry, ProxyStream, TcpOutbound};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod route_recovery;

struct LoopbackOutbound;

#[async_trait::async_trait]
impl TcpOutbound for LoopbackOutbound {
    async fn dial(
        &self,
        _node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Ok(ProxyStream::new(
            Box::new(tokio::net::TcpStream::connect(target).await?),
            target,
            target_domain,
        ))
    }
}

fn test_prober(method: &str) -> (ProxyHttpProber, uuid::Uuid, PublishedGenerationHandle) {
    let mut node = Node {
        name: "http-probe-test".into(),
        address: "127.0.0.1:1".into(),
        host: "127.0.0.1".into(),
        port: 1,
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        ..Node::default()
    };
    node.id = node.derive_id();
    let node_id = node.id;
    let config = Arc::new(RwLock::new(Arc::new(Config {
        nodes: vec![node.clone()],
        ..Config::default()
    })));
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(
        node.protocol(),
        Arc::new(LoopbackOutbound),
    ));
    let runtimes = Arc::new(parking_lot::RwLock::new(Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
            .unwrap(),
    )));
    let groups = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
        &[],
        std::slice::from_ref(&node),
    ))));
    let published = PublishedGenerationHandle::fixture(
        config.try_read().unwrap().clone(),
        Arc::new(Router::new(&[], "direct").unwrap()),
        groups.read().clone(),
        runtimes.read().clone(),
    );
    (
        ProxyHttpProber::new(published.downgrade(), Arc::new(registry), method.into()),
        node_id,
        published,
    )
}

#[tokio::test]
async fn refused_http_exchange_produces_neither_latency_nor_health_failure() {
    struct Refused;
    #[async_trait::async_trait]
    impl TcpOutbound for Refused {
        async fn dial(
            &self,
            _: &Node,
            _: SocketAddr,
            _: Option<&str>,
            _: Duration,
        ) -> anyhow::Result<ProxyStream> {
            Err(honk_outbound::proxy::TunnelUnsupported("probe transport").into())
        }
    }
    let (mut prober, id, _published) = test_prober("HEAD");
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(NodeProtocol::Socks5, Arc::new(Refused)));
    prober.proxy_registry = Arc::new(registry);
    let outcome = prober
        .probe_http(
            id,
            "127.0.0.1:80".parse().unwrap(),
            "http://127.0.0.1/",
            Duration::from_secs(1),
            Default::default(),
        )
        .await;
    assert_eq!(
        outcome.result,
        HttpProbeResult::LocalRefusal(honk_outbound::fault::LocalRefusal::Capability)
    );
    assert!(outcome.observation.is_none());
}

#[tokio::test]
async fn standalone_http_measurements_cannot_change_score_baseline() {
    async fn peer(delay: Duration) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..2 {
                read_request_head(&mut stream).await;
                tokio::time::sleep(delay).await;
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        (addr, task)
    }

    let nodes: Vec<_> = ["slow", "fast"]
        .into_iter()
        .map(|name| {
            let mut node = Node {
                name: name.into(),
                address: "127.0.0.1".into(),
                host: "127.0.0.1".into(),
                port: 1,
                outbound: honk_config::node::OutboundConfig::Socks5(
                    honk_config::node::Socks5Config {
                        username: Some(name.into()),
                        ..Default::default()
                    },
                ),
                ..Node::default()
            };
            node.id = node.derive_id();
            node
        })
        .collect();
    let url = "http://quality.example.test/";
    let mut config = Config {
        nodes: nodes.clone(),
        groups: vec![honk_config::group::Group {
            name: "score".into(),
            policy: honk_config::group::GroupPolicy::Score,
            nodes: nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        }],
        ..Default::default()
    };
    config.global.tcp_check_url = vec![url.into()];
    let manager = Arc::new(GroupManager::new(&config.groups, &nodes));
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(
        NodeProtocol::Socks5,
        Arc::new(LoopbackOutbound),
    ));
    let generation =
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&nodes).unwrap());
    let published = PublishedGenerationHandle::fixture(
        Arc::new(config),
        Arc::new(Router::new(&[], "direct").unwrap()),
        Arc::clone(&manager),
        generation,
    );
    let prober = ProxyHttpProber::new(published.downgrade(), Arc::new(registry), "HEAD".into());
    for (node, delay) in nodes
        .iter()
        .zip([Duration::from_millis(100), Duration::ZERO])
    {
        let (addr, task) = peer(delay).await;
        assert!(matches!(
            prober
                .probe_http(
                    node.id,
                    addr,
                    url,
                    Duration::from_secs(2),
                    Default::default()
                )
                .await
                .result,
            HttpProbeResult::WarmSuccess(_),
        ));
        finish_server(task).await;
    }
    assert_eq!(
        manager.get_score_selection_for_network("score", SelectionNetwork::Tcp),
        Some("slow".into()),
    );
}

async fn read_request_head(stream: &mut tokio::net::TcpStream) -> String {
    let mut request = Vec::new();
    loop {
        let mut byte = [0];
        stream.read_exact(&mut byte).await.unwrap();
        request.push(byte[0]);
        if request.ends_with(b"\r\n\r\n") {
            return String::from_utf8(request).unwrap();
        }
    }
}

async fn finish_server<T>(mut server: tokio::task::JoinHandle<T>) -> T {
    match tokio::time::timeout(Duration::from_secs(2), &mut server).await {
        Ok(result) => result.unwrap(),
        Err(_) => {
            server.abort();
            let _ = server.await;
            panic!("HTTP probe fixture did not finish");
        }
    }
}

#[tokio::test]
async fn rejected_first_response_cannot_become_fallback_success() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request_head(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let (prober, node_id, _published) = test_prober("GET");

    let result = prober
        .probe_http(
            node_id,
            addr,
            &format!("http://probe.invalid:{}/health", addr.port()),
            Duration::from_secs(1),
            honk_outbound::alive::ProbeCancellation::default(),
        )
        .await;

    finish_server(server).await;
    assert!(
        matches!(&result.result, HttpProbeResult::ExchangeFailure(_)),
        "503 warm-up followed by close must fail, got {result:?}"
    );
}

#[tokio::test]
async fn c25_health_sends_authority_and_path_query_without_credentials() {
    for (url_host, suffix, path) in [
        ("localhost", "/check?q=1#fragment", "/check?q=1"),
        ("localhost", "?q=1", "/?q=1"),
        ("localhost", "/a/../health?q=1#fragment", "/a/../health?q=1"),
        (
            "localhost",
            "/a/%2e%2e/health?q=1#fragment",
            "/a/%2e%2e/health?q=1",
        ),
        ("[::1]", "/check?q=1#fragment", "/check?q=1"),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_authority = format!("{url_host}:{}", addr.port());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..2 {
                let request = read_request_head(&mut stream).await;
                assert_eq!(
                    request.split_once("\r\n").unwrap().0,
                    format!("HEAD {path} HTTP/1.1")
                );
                assert!(request.contains(&format!("\r\nHost: {expected_authority}\r\n")));
                assert!(!request.contains("PRIVATE") && !request.contains("Authorization:"));
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        let url = format!("http://user:PRIVATE@{url_host}:{}{suffix}", addr.port());
        let (prober, node_id, _published) = test_prober("HEAD");
        let result = prober
            .probe_http(
                node_id,
                addr,
                &url,
                Duration::from_secs(2),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        assert!(
            matches!(&result.result, HttpProbeResult::WarmSuccess(_)),
            "{result:?}"
        );
        finish_server(server).await;
    }
}

#[tokio::test]
async fn configured_target_and_method_reach_the_server() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let first = read_request_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let second = read_request_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        [first, second]
    });
    let (prober, node_id, _published) = test_prober("POST");

    let result = prober
        .probe_http(
            node_id,
            addr,
            &format!(
                "probe.invalid:{}/ready/check?region=west,192.0.2.1,2001:db8::1",
                addr.port()
            ),
            Duration::from_secs(1),
            honk_outbound::alive::ProbeCancellation::default(),
        )
        .await;

    let [first, second] = finish_server(server).await;
    assert!(
        matches!(&result.result, HttpProbeResult::WarmSuccess(_)),
        "{result:?}"
    );
    assert_eq!(
        first.lines().next(),
        Some("HEAD /ready/check?region=west HTTP/1.1")
    );
    assert_eq!(
        second.lines().next(),
        Some("POST /ready/check?region=west HTTP/1.1")
    );
    let authority = format!("host: probe.invalid:{}", addr.port());
    for request in [&first, &second] {
        assert!(
            request
                .lines()
                .any(|line| line.eq_ignore_ascii_case(&authority)),
            "configured authority did not reach the server: {request:?}"
        );
    }
}

#[tokio::test]
async fn https_probe_starts_with_tls() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut content_type = [0u8; 1];
        stream.read_exact(&mut content_type).await.unwrap();
        content_type[0]
    });
    let (prober, node_id, _published) = test_prober("HEAD");

    let result = prober
        .probe_http(
            node_id,
            addr,
            &format!("https://localhost:{}/secure", addr.port()),
            Duration::from_secs(1),
            honk_outbound::alive::ProbeCancellation::default(),
        )
        .await;

    let content_type = finish_server(server).await;
    assert!(matches!(
        &result.result,
        HttpProbeResult::ExchangeFailure(_)
    ));
    assert_eq!(content_type, 22, "TLS handshake record expected");
}

fn invalid_probe_nodes() -> Vec<Node> {
    let node = udp_test_node();
    let mut nil = node.clone();
    nil.id = uuid::Uuid::nil();
    let mut stale = node.clone();
    stale.port += 1;
    let mut intrinsic = node;
    intrinsic.port = 0;
    vec![nil, stale, intrinsic]
}

#[tokio::test]
async fn only_network_warm_failure_produces_unavailable_evidence() {
    use honk_outbound::alive::HealthState;
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = socket.local_addr().unwrap(); // Bound, not listening: guaranteed refusal.
    let node = Node::from_share_link(&format!("anytls://credential@{addr}#test")).unwrap();
    let published = PublishedGenerationHandle::fixture(
        Arc::new(Config {
            nodes: vec![node.clone()],
            ..Default::default()
        }),
        Arc::new(Router::new(&[], "direct").unwrap()),
        Arc::new(GroupManager::new(&[], std::slice::from_ref(&node))),
        Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
                .unwrap(),
        ),
    );
    let prober = ProxyHttpProber::new(
        published.downgrade(),
        Arc::new(ProxyRegistry::default_resolver().unwrap()),
        "HEAD".into(),
    );
    let probe = |id| {
        prober.probe_http(
            id,
            addr,
            "http://localhost/",
            Duration::from_secs(1),
            Default::default(),
        )
    };
    let network = probe(node.id).await;
    assert!(matches!(network.result, HttpProbeResult::SetupFailure(_)));
    let sample = network.observation.unwrap();
    assert_eq!(
        (sample.state, sample.latency, sample.error),
        (HealthState::Unavailable, None, Some("warm_failed"))
    );
    let missing = probe(uuid::Uuid::new_v4()).await;
    assert!(matches!(missing.result, HttpProbeResult::SetupFailure(_)));
    assert!(missing.observation.is_none());
}

#[tokio::test]
async fn c27_http_rejects_invalid_nodes_before_dial() {
    for node in invalid_probe_nodes() {
        let original = udp_test_node();
        let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(&[original]).unwrap(),
        )));
        let captured = Arc::new(std::sync::Mutex::new(None));
        let mut registry = ProxyRegistry::new();
        registry.register(honk_outbound::proxy::ProtocolEntry::new(
            node.protocol(),
            Arc::new(UdpTestHandler {
                mode: UdpTestMode::TcpCaptureTarget(captured.clone()),
            }),
        ));
        let config = Config {
            nodes: vec![node.clone()],
            ..Config::default()
        };
        let manager = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            &[],
            &[],
        ))));
        let published = PublishedGenerationHandle::fixture(
            Arc::new(config),
            Arc::new(Router::new(&[], "direct").unwrap()),
            manager.read().clone(),
            generation.read().clone(),
        );
        let prober = ProxyHttpProber::new(published.downgrade(), Arc::new(registry), "HEAD".into());
        let result = prober
            .probe_http(
                node.id,
                "127.0.0.1:9".parse().unwrap(),
                "http://127.0.0.1:9/",
                Duration::from_millis(50),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        assert!(matches!(result.result, HttpProbeResult::SetupFailure(_)));
        assert!(result.observation.is_none());
        assert!(
            captured.lock().unwrap().is_none(),
            "invalid node reached TCP dial"
        );
    }
}

#[tokio::test]
async fn c27_udp_rejects_invalid_nodes_without_data_path() {
    for node in invalid_probe_nodes() {
        let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(&[udp_test_node()]).unwrap(),
        )));
        let captured = Arc::new(std::sync::Mutex::new(None));
        let handler = Arc::new(UdpTestHandler {
            mode: UdpTestMode::UdpCaptureTarget(captured.clone()),
        });
        let mut registry = ProxyRegistry::new();
        registry.register(
            honk_outbound::proxy::ProtocolEntry::new(node.protocol(), handler.clone())
                .with_packet(handler),
        );
        let config = Config {
            nodes: vec![node.clone()],
            ..Config::default()
        };
        let manager = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            &[],
            &[],
        ))));
        let target: SocketAddr = "127.0.0.1:5301".parse().unwrap();
        let published = PublishedGenerationHandle::fixture(
            Arc::new(config),
            Arc::new(Router::new(&[], "direct").unwrap()),
            manager.read().clone(),
            generation.read().clone(),
        );
        let prober = ProxyUdpProber::new(
            published.downgrade(),
            Arc::new(registry),
            Arc::new(StatsManager::new()),
            UdpDnsProbeTarget::new(vec![target.to_string()], None),
            None,
        );
        let result = prober
            .probe_udp(
                node.id,
                UdpProbeDomains::BOTH,
                Duration::from_millis(50),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        assert!(result.dns.is_none());
        assert!(result.data_path.is_none());
        assert!(result.observations.iter().all(Option::is_none));
        assert!(
            captured.lock().unwrap().is_none(),
            "invalid node reached UDP dial"
        );
    }
}

#[tokio::test]
async fn udp_capability_and_policy_gates_skip_target_resolution_and_health_feedback() {
    for udp_disabled in [false, true] {
        let mut node = udp_test_node();
        node.name = "vision-vless".into();
        node.outbound = honk_config::node::OutboundConfig::Vless(honk_config::node::VlessConfig {
            uuid: Some("00000000-0000-4000-8000-000000000001".into()),
            network: udp_disabled.then(|| "tcp".into()),
            flow: Some("xtls-rprx-vision".into()),
            multiplex: honk_config::node::VlessMultiplex::xray(
                -1,
                -1,
                honk_config::node::Udp443Policy::Reject,
            ),
            tls: honk_config::node::TlsOptions {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        });
        node.id = node.derive_id();
        let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(&[udp_test_node()]).unwrap(),
        )));
        let captured = Arc::new(std::sync::Mutex::new(None));
        let handler = Arc::new(UdpTestHandler {
            mode: UdpTestMode::UdpCaptureTarget(captured.clone()),
        });
        let mut registry = ProxyRegistry::new();
        registry.register(
            honk_outbound::proxy::ProtocolEntry::new(node.protocol(), handler.clone())
                .with_packet(handler),
        );
        let config = Config {
            nodes: vec![node.clone()],
            ..Config::default()
        };
        let manager = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            &[],
            std::slice::from_ref(&node),
        ))));
        let resolver: crate::outbound::ResolveHook = Arc::new(|_, _| {
            panic!("policy-denied DNS target must not be resolved");
        });
        let published = PublishedGenerationHandle::fixture(
            Arc::new(config),
            Arc::new(Router::new(&[], "direct").unwrap()),
            manager.read().clone(),
            generation.read().clone(),
        );
        let prober = ProxyUdpProber::new(
            published.downgrade(),
            Arc::new(registry),
            Arc::new(StatsManager::new()),
            UdpDnsProbeTarget::new(vec!["denied.example:443".into()], Some(resolver.clone())),
            Some(Arc::new(QuicScoreProbeTarget::new(
                "https://denied.example/".into(),
                Some(resolver),
                Arc::default(),
                true,
            ))),
        );

        let outcome = prober
            .probe_udp(
                node.id,
                UdpProbeDomains::BOTH,
                Duration::from_millis(50),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;

        assert!(outcome.dns.is_none());
        assert!(outcome.data_path.is_none());
        assert!(captured.lock().unwrap().is_none());
    }
}

/// The configured chain must have an eligible framing exit before local resolution.
#[tokio::test]
async fn a_chain_whose_exit_cannot_carry_udp_is_not_probed_for_udp() {
    let front = udp_test_node();
    let mut exit = udp_test_node();
    exit.name = "xudp-exit".into();
    exit.outbound = honk_config::node::OutboundConfig::Vless(honk_config::node::VlessConfig {
        uuid: Some("00000000-0000-4000-8000-000000000001".into()),
        udp_encoding: honk_config::node::VlessUdpEncoding::Xudp,
        ..Default::default()
    });
    exit.id = exit.derive_id();
    let chain = Node::chain_from_nodes("via", &[&front, &exit]).unwrap();
    let nodes = [chain.clone(), front, exit];
    let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(&nodes).unwrap(),
    )));
    let registry = ProxyRegistry::default_resolver().unwrap();
    let config = Config {
        nodes: nodes.to_vec(),
        ..Config::default()
    };
    let manager = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
        &[],
        &nodes,
    ))));
    let resolver: crate::outbound::ResolveHook = Arc::new(|_, _| {
        panic!("a chain without UDP must not resolve a probe target");
    });
    let published = PublishedGenerationHandle::fixture(
        Arc::new(config),
        Arc::new(Router::new(&[], "direct").unwrap()),
        manager.read().clone(),
        generation.read().clone(),
    );
    let prober = ProxyUdpProber::new(
        published.downgrade(),
        Arc::new(registry),
        Arc::new(StatsManager::new()),
        UdpDnsProbeTarget::new(vec!["probe.example:53".into()], Some(resolver.clone())),
        Some(Arc::new(QuicScoreProbeTarget::new(
            "https://probe.example/".into(),
            Some(resolver),
            Arc::default(),
            true,
        ))),
    );

    let outcome = prober
        .probe_udp(
            chain.id,
            UdpProbeDomains::BOTH,
            Duration::from_millis(50),
            honk_outbound::alive::ProbeCancellation::default(),
        )
        .await;

    assert!(outcome.dns.is_none());
    assert!(outcome.data_path.is_none());
    assert!(outcome.observations.iter().all(Option::is_none));
}

#[tokio::test]
async fn missing_udp_probe_handler_skips_resolution_and_health_samples() {
    let node = udp_test_node();
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(
        node.protocol(),
        Arc::new(LoopbackOutbound),
    ));
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
            .unwrap(),
    );
    let config = Config {
        nodes: vec![node.clone()],
        ..Default::default()
    };
    let resolver: crate::outbound::ResolveHook = Arc::new(|_, _| {
        panic!("a missing packet handler must refuse before target resolution");
    });
    let published = PublishedGenerationHandle::fixture(
        Arc::new(config),
        Arc::new(Router::new(&[], "direct").unwrap()),
        Arc::new(GroupManager::new(&[], std::slice::from_ref(&node))),
        generation,
    );
    let prober = ProxyUdpProber::new(
        published.downgrade(),
        Arc::new(registry),
        Arc::new(StatsManager::new()),
        UdpDnsProbeTarget::new(vec!["probe.example:53".into()], Some(resolver)),
        None,
    );
    let outcome = prober
        .probe_udp(
            node.id,
            UdpProbeDomains::BOTH,
            Duration::from_secs(1),
            Default::default(),
        )
        .await;
    assert!(outcome.dns.is_none());
    assert!(outcome.data_path.is_none());
    assert!(outcome.observations.iter().all(Option::is_none));
}

#[tokio::test]
async fn c27_urltest_propagates_admission_before_dial() {
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(&[udp_test_node()]).unwrap(),
    );
    let captured = Arc::new(std::sync::Mutex::new(None));
    let handler = UdpTestHandler {
        mode: UdpTestMode::TcpCaptureTarget(captured.clone()),
    };
    for node in invalid_probe_nodes() {
        let result = honk_outbound::urltest::urltest_node_in_generation_with_feedback(
            &generation,
            &node,
            &handler,
            None::<&honk_outbound::RegisteredProtocol>,
            "http://127.0.0.1:9/",
            Duration::from_millis(50),
            &GroupManager::new(&[], &[]),
            Default::default(),
        )
        .await;
        assert!(
            result
                .unwrap_err()
                .downcast_ref::<honk_outbound::runtime::RuntimeRegistryError>()
                .is_some()
        );
        assert!(captured.lock().unwrap().is_none());
    }
}

#[tokio::test]
async fn quic_target_refusal_is_retried_by_later_udp_probe() {
    use honk_outbound::fault::{LocalRefusal, local_refusal};
    use honk_outbound::proxy::PacketRejection;
    use std::sync::atomic::{AtomicUsize, Ordering};

    for rejection in [
        PacketRejection::Policy.into(),
        PacketRejection::Capacity.into(),
        LocalRefusal::Capability,
    ] {
        let node = udp_test_node();
        let group = Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: vec![node.id],
            ..Default::default()
        };
        let manager = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            std::slice::from_ref(&group),
            std::slice::from_ref(&node),
        ))));
        let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
                .unwrap(),
        )));
        let dials = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(UdpTestHandler {
            mode: UdpTestMode::CountDialError {
                dials: dials.clone(),
            },
        });
        let mut registry = ProxyRegistry::new();
        registry
            .register(ProtocolEntry::new(node.protocol(), handler.clone()).with_packet(handler));
        let resolutions = Arc::new(AtomicUsize::new(0));
        let resolver: crate::outbound::ResolveHook = {
            let resolutions = resolutions.clone();
            Arc::new(move |_, port| {
                let attempt = resolutions.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if attempt < 2 {
                        Err(anyhow::Error::new(rejection).context("target resolution refused"))
                    } else {
                        Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
                    }
                })
            })
        };
        let target = QuicScoreProbeTarget::new(
            "https://quic.example:9443/".into(),
            Some(resolver),
            Arc::default(),
            true,
        );
        let error = target.resolve().await.err().expect("initial refusal");
        assert_eq!(local_refusal(error.as_ref()), Some(rejection));
        let published = PublishedGenerationHandle::fixture(
            Arc::new(Config {
                nodes: vec![node.clone()],
                groups: vec![group],
                ..Default::default()
            }),
            Arc::new(Router::new(&[], "direct").unwrap()),
            manager.read().clone(),
            generation.read().clone(),
        );
        let prober = ProxyUdpProber::new(
            published.downgrade(),
            Arc::new(registry),
            Arc::new(StatsManager::new()),
            UdpDnsProbeTarget::new(vec!["127.0.0.1:53".into()], None),
            Some(Arc::new(target)),
        );

        let first = prober
            .probe_udp(
                node.id,
                UdpProbeDomains::BOTH,
                Duration::from_secs(1),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        let error = first
            .data_path
            .expect("refusal must propagate")
            .unwrap_err();
        assert_eq!(local_refusal(error.as_ref()), Some(rejection));
        assert_eq!(dials.load(Ordering::SeqCst), 1, "only DNS was dialed");
        assert!(first.observations[1].is_none());

        let second = prober
            .probe_udp(
                node.id,
                UdpProbeDomains::BOTH,
                Duration::from_secs(1),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        let error = second.data_path.expect("QUIC must be retried").unwrap_err();
        assert_eq!(local_refusal(error.as_ref()), None);
        assert_eq!(resolutions.load(Ordering::SeqCst), 3);
        assert_eq!(dials.load(Ordering::SeqCst), 3, "DNS and QUIC were dialed");
        for (sample, expected) in second.observations.into_iter().zip([
            HealthMeasurement::DnsRoundTrip,
            HealthMeasurement::QuicHandshake,
        ]) {
            let sample = sample.unwrap();
            assert_eq!(sample.measurement, expected);
            assert_eq!(sample.latency, None);
            assert_eq!(sample.state, honk_outbound::alive::HealthState::Unavailable);
        }
    }
}

#[tokio::test]
async fn native_health_distinguishes_connect_and_http_for_duplicate_names() {
    use honk_outbound::alive::{AliveDialerSet, HealthState, HealthWarmth};
    struct NodeEndpoint;
    #[async_trait::async_trait]
    impl TcpOutbound for NodeEndpoint {
        async fn dial(
            &self,
            node: &Node,
            target: SocketAddr,
            _: Option<&str>,
            _: Duration,
        ) -> anyhow::Result<ProxyStream> {
            Ok(ProxyStream::new(
                Box::new(tokio::net::TcpStream::connect(&node.address).await?),
                target,
                None,
            ))
        }
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut prober, _, published) = test_prober("HEAD");
    let mut node = prober.published.upgrade().unwrap().config.clone().nodes[0].clone();
    node.address = addr.to_string();
    node.port = addr.port();
    node.id = node.derive_id();
    let mut duplicate = node.clone();
    duplicate.port = other.local_addr().unwrap().port();
    duplicate.address = other.local_addr().unwrap().to_string();
    duplicate.id = duplicate.derive_id();
    let nodes = vec![duplicate, node.clone()];
    published.update_for_test(|g| {
        g.runtime_registry =
            Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&nodes).unwrap());
        g.config = Arc::new(Config {
            nodes,
            ..Default::default()
        });
    });
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(node.protocol(), Arc::new(NodeEndpoint)));
    prober.proxy_registry = Arc::new(registry);
    let alive = AliveDialerSet::new();
    alive.enable_health_history();
    alive.register_node(node.id, node.name.clone(), Some(node.address.clone()));
    let before = std::time::SystemTime::now();
    assert!(alive.probe_node(node.id, Duration::from_secs(1)).await);
    drop(listener.accept().await.unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for _ in 0..2 {
            read_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }
    });
    alive
        .set_http_probe(Arc::new(prober), format!("http://{addr}/"), "HEAD".into())
        .await;
    assert!(alive.probe_node(node.id, Duration::from_secs(1)).await);
    finish_server(server).await;
    let samples = alive.health_observations(node.id);
    assert_eq!(samples.len(), 2);
    for sample in &samples {
        assert_eq!(sample.ip_version, IpVersion::V4);
        assert_eq!(sample.state, HealthState::Healthy);
        assert!(sample.latency.is_some());
        assert!(sample.observed_at >= before);
    }
    assert!(
        samples
            .iter()
            .any(|sample| sample.measurement == HealthMeasurement::TcpConnect
                && sample.warmth == HealthWarmth::Cold)
    );
    assert!(samples.iter().any(
        |sample| sample.measurement == HealthMeasurement::HttpHeaders
            && sample.warmth == HealthWarmth::Unknown
    ));
    assert_eq!(alive.health_observations(node.id), samples);
    assert!(!alive.probe_node(node.id, Duration::from_millis(50)).await);
    let failed = alive
        .health_observations(node.id)
        .into_iter()
        .find(|sample| sample.measurement == HealthMeasurement::HttpHeaders)
        .unwrap();
    assert_eq!(failed.state, HealthState::Unavailable);
    assert_eq!(failed.latency, None);
    assert_eq!(failed.error, Some("probe_failed"));
}

#[tokio::test]
async fn native_udp_dns_records_only_the_actual_target_family() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let mut buf = [0; 512];
        let (len, source) = server.recv_from(&mut buf).await.unwrap();
        buf[2] |= 0x80;
        server.send_to(&buf[..len], source).await.unwrap();
    });
    let node = Config::builtin_direct_node();
    let handler = Arc::new(honk_outbound::proxy::direct::DirectHandler::new());
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(node.protocol(), handler.clone()).with_packet(handler));
    let published = PublishedGenerationHandle::fixture(
        Arc::new(Config {
            nodes: vec![node.clone()],
            ..Config::default()
        }),
        Arc::new(Router::new(&[], "direct").unwrap()),
        Arc::new(GroupManager::new(&[], std::slice::from_ref(&node))),
        Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
                .unwrap(),
        ),
    );
    let prober = ProxyUdpProber::new(
        published.downgrade(),
        Arc::new(registry),
        Arc::new(StatsManager::new()),
        UdpDnsProbeTarget::new(vec![target.to_string()], None),
        None,
    );
    let before = std::time::SystemTime::now();
    let result = prober
        .probe_udp(
            node.id,
            UdpProbeDomains::BOTH,
            Duration::from_secs(1),
            honk_outbound::alive::ProbeCancellation::default(),
        )
        .await;
    finish_server(peer).await;
    let sample = result.observations[0].unwrap();
    assert_eq!(sample.measurement, HealthMeasurement::DnsRoundTrip);
    assert_eq!(sample.ip_version, IpVersion::V4);
    assert!(sample.observed_at >= before);
    assert!(sample.latency.unwrap() <= result.dns.unwrap().unwrap());
    assert!(result.observations[1].is_none());
}

#[tokio::test]
async fn health_shutdown_closes_real_http_probe_without_failure_evidence() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (prober, node, _published) = test_prober("HEAD");
        let alive = Arc::new(AliveDialerSet::new());
        alive.enable_health_history();
        alive.register_node(node, "probe".into(), Some(addr.to_string()));
        alive
            .set_http_probe(Arc::new(prober), format!("http://{addr}/"), "HEAD".into())
            .await;
        let request = tokio::spawn({
            let alive = Arc::clone(&alive);
            async move { alive.probe_node(node, Duration::from_secs(30)).await }
        });
        let (mut peer, _) = listener.accept().await.unwrap();
        read_request_head(&mut peer).await;
        alive.shutdown_health_checks().await.unwrap();
        assert!(!request.await.unwrap());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(alive.health_observations(node).is_empty());
        assert!(
            !alive
                .store()
                .has_probe_sample(node, ProbeDomain::Tcp, IpVersion::V4)
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disabled_quic_probes_are_reported_while_a_score_group_needs_them() {
    use crate::degradations::{Component, Degradations};
    let degradations = Arc::new(Degradations::default());
    let reason = || {
        degradations
            .get(Component::QuicProbe)
            .map(|issue| issue.reason)
    };

    let plain = QuicScoreProbeTarget::new(
        "http://quic.example/".into(),
        None,
        Arc::clone(&degradations),
        true,
    );
    assert_eq!(reason(), Some("unsupported_url"));
    // A reload that drops the last Score group clears it; one that adds a
    // Score group back reports it again.
    plain.set_needed(false);
    assert_eq!(reason(), None);
    plain.set_needed(true);
    assert_eq!(reason(), Some("unsupported_url"));
    drop(plain);

    let unresolved: crate::outbound::ResolveHook =
        Arc::new(|_, _| Box::pin(async { Err(anyhow::anyhow!("no answer")) }));
    let target = QuicScoreProbeTarget::new(
        "https://quic.example/".into(),
        Some(unresolved),
        Arc::clone(&degradations),
        true,
    );
    assert!(target.resolve().await.unwrap().is_none());
    assert_eq!(reason(), Some("resolution_failed"));
    target.set_needed(false);
    assert_eq!(reason(), None);
    assert!(target.resolve().await.unwrap().is_none());
    assert_eq!(reason(), None, "an unneeded target stays unlisted");

    let literal = QuicScoreProbeTarget::new(
        "https://127.0.0.1:9443/".into(),
        None,
        Arc::clone(&degradations),
        true,
    );
    assert!(literal.resolve().await.unwrap().is_some());
    assert_eq!(reason(), None);
}

#[tokio::test]
async fn score_quic_handshake_excludes_cleanup_latency() {
    use honk_outbound::proxy::{PacketOutbound, PacketTransport};
    use honk_outbound::quic::{ConnectionError, testutil::server_endpoint};
    use std::{sync::OnceLock, time::Instant};

    #[derive(Debug)]
    struct ProbeTiming {
        started: Instant,
        dial: OnceLock<Duration>,
        before_cleanup: OnceLock<Duration>,
    }

    #[derive(Debug)]
    struct Carrier {
        socket: tokio::net::UdpSocket,
        peer: SocketAddr,
        task: tokio::task::Id,
        timing: Arc<ProbeTiming>,
    }
    impl Drop for Carrier {
        fn drop(&mut self) {
            let before_cleanup = self.timing.started.elapsed();
            self.timing.before_cleanup.set(before_cleanup).unwrap();
            // Force teardown alone to exceed the whole pre-teardown interval.
            std::thread::sleep(before_cleanup + Duration::from_millis(1));
        }
    }
    impl PacketTransport for Carrier {
        fn relay_addr(&self) -> SocketAddr {
            self.peer
        }
        fn start_send<'a>(
            &'a self,
            send: honk_outbound::proxy::PacketSend<'a>,
        ) -> honk_outbound::proxy::SendUdpFuture<'a> {
            if send.current.is_some() {
                return honk_outbound::proxy::SendUdpFuture::Rejected(
                    honk_outbound::proxy::PacketRejection::Policy,
                );
            }
            honk_outbound::proxy::SendUdpFuture::stateful(async move {
                let buf = send.data;
                assert_eq!(tokio::task::id(), self.task);
                self.socket.send_to(buf, self.peer).await?;
                Ok(())
            })
        }
        fn receive<'a>(
            &'a self,
            mut slots: honk_outbound::proxy::PacketSlots<'a>,
        ) -> honk_outbound::proxy::RecvUdpFuture<'a> {
            honk_outbound::proxy::RecvUdpFuture::new(async move {
                assert_eq!(tokio::task::id(), self.task);
                let mut buf = tokio::io::ReadBuf::new(slots.first()?);
                let peer =
                    std::future::poll_fn(|cx| self.socket.poll_recv_from(cx, &mut buf)).await?;
                let packet = (buf.filled().len(), peer);
                Ok(slots.filled(packet))
            })
        }
    }
    struct Handler {
        peer: SocketAddr,
        task: tokio::task::Id,
        timing: Arc<ProbeTiming>,
    }
    #[async_trait::async_trait]
    impl PacketOutbound for Handler {
        async fn dial_udp_transport(
            &self,
            _: &Node,
            target: SocketAddr,
            _: Option<&str>,
            _: Duration,
        ) -> anyhow::Result<Arc<dyn PacketTransport>> {
            assert_eq!(target, self.peer);
            let dial_started = Instant::now();
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            self.timing.dial.set(dial_started.elapsed()).unwrap();
            Ok(Arc::new(Carrier {
                socket,
                peer: target,
                task: self.task,
                timing: Arc::clone(&self.timing),
            }))
        }
    }
    let probe = tokio::spawn(async {
        let (endpoint, addr) = server_endpoint(&[b"h3"], false).unwrap();
        let peer = tokio::spawn(async move {
            // The final handshake flight and CONNECTION_CLOSE can arrive in the same batch.
            match endpoint.accept().await.unwrap().await {
                Ok(connection) => connection.closed().await,
                Err(error) => error.downcast::<ConnectionError>().unwrap(),
            }
        });
        let node = udp_test_node();
        let generation = Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
                .unwrap(),
        );
        let target = resolve_quic_score_target(&format!("https://{addr}/"), None)
            .await
            .unwrap()
            .unwrap();
        let timing = Arc::new(ProbeTiming {
            started: Instant::now(),
            dial: OnceLock::new(),
            before_cleanup: OnceLock::new(),
        });
        let handler = Handler {
            peer: addr,
            task: tokio::task::id(),
            timing: Arc::clone(&timing),
        };
        let mut observation = None;
        let timeout = Duration::from_secs(2);
        let sample = quic_data_probe(
            &handler,
            &generation,
            generation.get(&node.id).unwrap(),
            &target,
            timeout,
            timeout,
            &mut observation,
            &Default::default(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!sample.is_zero());
        let (observation, _) = observation.unwrap();
        assert_eq!(observation.measurement, HealthMeasurement::QuicHandshake);
        let handshake = observation.latency.unwrap();
        let before_cleanup = *timing.before_cleanup.get().unwrap();
        assert!(
            handshake <= before_cleanup,
            "health included carrier cleanup"
        );
        assert!(sample >= handshake + *timing.dial.get().unwrap());
        assert!(
            sample <= before_cleanup,
            "Score latency {sample:?} included carrier cleanup after {before_cleanup:?}"
        );
        let reason = peer.await.unwrap();
        assert!(
            matches!(reason, ConnectionError::ApplicationClosed { error_code: 0, reason } if reason.as_ref() == b"probe")
        );
    });
    tokio::time::timeout(Duration::from_secs(5), probe)
        .await
        .unwrap()
        .unwrap();
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn quic_resolution_interrupted_by_network_change_is_health_neutral() {
    use honk_outbound::alive::{AliveDialerSet, HealthState};
    use honk_outbound::proxy::direct::DirectHandler;
    use tokio::sync::{mpsc, oneshot};

    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "control::probers::tests::quic_resolution_interrupted_by_network_change_is_health_neutral",
    ) {
        return;
    }
    let node = udp_test_node();
    let mut config = Config::default();
    config.global.nfqueue_enable = false;
    config.nodes.push(node.clone());
    let cp = crate::control::tests::support::control_plane(config);
    let mut registry = ProxyRegistry::new();
    let direct = Arc::new(DirectHandler::new());
    registry.register(ProtocolEntry::new(node.protocol(), direct.clone()).with_packet(direct));
    let (requests, mut pending) = mpsc::unbounded_channel();
    let resolve: crate::outbound::ResolveHook = Arc::new(move |_, _| {
        let (answer, receive) = oneshot::channel();
        requests.send(answer).unwrap();
        Box::pin(async move { Ok(vec![receive.await.unwrap()]) })
    });
    let alive = AliveDialerSet::new();
    alive.enable_health_history();
    alive.set_udp_probe(Arc::new(ProxyUdpProber::new(
        cp.published().downgrade(),
        Arc::new(registry),
        cp.stats_handle(),
        UdpDnsProbeTarget::new(Vec::new(), None),
        Some(Arc::new(QuicScoreProbeTarget::new(
            "https://quic.example/".into(),
            Some(resolve),
            Arc::default(),
            true,
        ))),
    )));
    let probe = || {
        alive.probe_node_udp_domains(node.id, UdpProbeDomains::DATA_ONLY, Duration::from_secs(2))
    };
    // Without registration there is no startup grace to hide a failure.
    // With registration, an erroneous observation could also enter history.
    for registered in [false, true] {
        if registered {
            alive.register_node(node.id, node.name.clone(), None);
        }
        let mut attempt = std::pin::pin!(probe());
        assert!(futures::poll!(&mut attempt).is_pending());
        let answer = pending.try_recv().unwrap();
        honk_outbound::util::advance_network_epoch();
        answer.send("127.0.0.1:9443".parse().unwrap()).unwrap();
        assert!(!attempt.await);
        for family in [IpVersion::V4, IpVersion::V6] {
            assert_eq!(
                alive
                    .store()
                    .failure_counts(node.id, ProbeDomain::DataUdp, family),
                (0, 0)
            );
        }
        assert!(!alive.store().has_udp_state(node.id));
        assert!(alive.health_observations(node.id).is_empty());
    }

    let (server, addr) = honk_outbound::quic::testutil::server_endpoint(&[b"h3"], false).unwrap();
    let mut retry = std::pin::pin!(probe());
    assert!(futures::poll!(&mut retry).is_pending());
    pending.try_recv().unwrap().send(addr).unwrap();
    let (healthy, _peer) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(retry, async { server.accept().await.unwrap().await })
    })
    .await
    .unwrap();
    assert!(healthy);
    let history = alive.health_observations(node.id);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].measurement, HealthMeasurement::QuicHandshake);
    assert_eq!(history[0].state, HealthState::Healthy);
}

#[tokio::test]
async fn split_udp_probe_domains_run_independently_without_score_observer() {
    use honk_outbound::alive::{UdpProbeDomains, UdpProber as _};

    let node = udp_test_node();
    let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
            .unwrap(),
    )));
    let registry = ProxyRegistry::default_resolver().unwrap();
    let config = Arc::new(RwLock::new(Arc::new(Config {
        nodes: vec![node.clone()],
        ..Config::default()
    })));
    let groups = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
        &[],
        std::slice::from_ref(&node),
    ))));

    let resolved = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls = Arc::clone(&resolved);
    let quic_resolver: crate::outbound::ResolveHook = Arc::new(move |_, _| {
        calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Box::pin(async { Err(honk_outbound::proxy::PacketRejection::Capacity.into()) })
    });
    let dns_resolver: crate::outbound::ResolveHook = Arc::new(|_, _| {
        Box::pin(async {
            Err(anyhow::Error::new(
                honk_outbound::proxy::PacketRejection::Capacity,
            ))
        })
    });
    let published = PublishedGenerationHandle::fixture(
        config.try_read().unwrap().clone(),
        Arc::new(Router::new(&[], "direct").unwrap()),
        groups.read().clone(),
        generation.read().clone(),
    );
    let prober = ProxyUdpProber::new(
        published.downgrade(),
        Arc::new(registry),
        Arc::new(StatsManager::new()),
        UdpDnsProbeTarget::new(vec!["dns.example:53".into()], Some(dns_resolver)),
        Some(Arc::new(QuicScoreProbeTarget::new(
            "https://quic.example/".into(),
            Some(quic_resolver),
            Arc::default(),
            true,
        ))),
    );
    let outcome = prober
        .probe_udp(
            node.id,
            UdpProbeDomains::DNS_ONLY,
            Duration::from_millis(50),
            Default::default(),
        )
        .await;
    assert!(outcome.dns.is_none());
    assert!(outcome.data_path.is_none());
    assert_eq!(resolved.load(std::sync::atomic::Ordering::Relaxed), 0);
    let data = prober
        .probe_udp(
            node.id,
            UdpProbeDomains::DATA_ONLY,
            Duration::from_secs(1),
            Default::default(),
        )
        .await;
    assert!(data.dns.is_none());
    assert!(honk_outbound::proxy::is_packet_rejection(
        &data.data_path.unwrap().unwrap_err()
    ));
    assert_eq!(resolved.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[tokio::test]
async fn wave_udp_does_not_join_an_earlier_external_dns_or_data_probe() {
    use honk_outbound::alive::AliveDialerSet;
    use honk_outbound::proxy::{PacketOutbound, PacketRejection, PacketTransport};
    use tokio::sync::{mpsc, oneshot};
    struct Held(mpsc::UnboundedSender<(u16, oneshot::Sender<()>)>);
    #[async_trait::async_trait]
    impl PacketOutbound for Held {
        async fn dial_udp_transport(
            &self,
            _: &Node,
            target: SocketAddr,
            _: Option<&str>,
            _: Duration,
        ) -> anyhow::Result<Arc<dyn PacketTransport>> {
            let (finish, wait) = oneshot::channel();
            self.0.send((target.port(), finish)).unwrap();
            wait.await.unwrap();
            Err(PacketRejection::Capacity.into())
        }
    }
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut registry = ProxyRegistry::new();
    registry.register(
        ProtocolEntry::new(NodeProtocol::Socks5, Arc::new(LoopbackOutbound))
            .with_packet(Arc::new(Held(tx))),
    );
    let node = udp_test_node();
    let config = Arc::new(Config {
        nodes: vec![node.clone()],
        groups: vec![Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: vec![node.id],
            ..Default::default()
        }],
        ..Default::default()
    });
    let alive = Arc::new(AliveDialerSet::new());
    alive.register_node(node.id, node.name.clone(), None);
    let gm = Arc::new(GroupManager::with_alive_set(
        &config.groups,
        &config.nodes,
        Some(alive.clone()),
    ));
    let generation =
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap());
    let published = PublishedGenerationHandle::fixture(
        config,
        Arc::new(Router::new(&[], "direct").unwrap()),
        gm,
        generation,
    );
    let quic = Arc::new(QuicScoreProbeTarget::new(
        "https://127.0.0.1:9443/".into(),
        None,
        Arc::default(),
        true,
    ));
    assert!(quic.resolve().await.unwrap().is_some());
    alive.set_udp_probe(Arc::new(ProxyUdpProber::new(
        published.downgrade(),
        Arc::new(registry),
        Arc::new(StatsManager::new()),
        UdpDnsProbeTarget::new(vec!["127.0.0.1:53".into()], None),
        Some(quic),
    )));
    let timeout = Duration::from_secs(4);
    let mut external = std::pin::pin!(alive.probe_node_udp(node.id, timeout));
    assert!(futures::poll!(&mut external).is_pending());
    let earlier = [rx.try_recv().unwrap(), rx.try_recv().unwrap()];
    let cycle = tokio::spawn({
        let alive = alive.clone();
        async move { alive.run_health_check_cycle(timeout).await }
    });
    let mut ports = Vec::new();
    for _ in 0..2 {
        let (port, reply) = tokio::time::timeout(timeout / 2, rx.recv())
            .await
            .expect("wave inherited an external UDP flight")
            .unwrap();
        ports.push(port);
        reply.send(()).unwrap();
    }
    ports.sort_unstable();
    assert_eq!(ports, [53, 9443]);
    cycle.await.unwrap();
    for (_, reply) in earlier {
        reply.send(()).unwrap();
    }
    assert!(!external.await);
    assert!(rx.is_empty());
}
