use super::*;

async fn scored_dial(
    handle: &ControlPlaneHandle,
    generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    manager: &GroupManager,
    row: &ResolvedCandidate,
    target: SocketAddr,
    connect: Duration,
    overall: Duration,
) -> anyhow::Result<Option<dial::TcpDialWinner>> {
    handle
        .race_candidates(
            std::slice::from_ref(row),
            target,
            None,
            "score",
            crate::stats::OutboundKind::Group,
            None,
            connect,
            tokio::time::Instant::now() + overall,
            generation,
            manager,
            IpVersion::V4,
            Default::default(),
            false,
            &ConnectionObservation::default(),
        )
        .await
        .map(|(winner, _)| winner)
}

#[tokio::test]
async fn dns_wait_timeout_remains_retryable_with_free_admission() {
    // Bootstrap DNS is process-global; isolate it from parallel core tests.
    if crate::test_support::run_exact_in_child(
        "HONK_DIAL_DNS_TIMEOUT_CHILD",
        "control::connection::tcp::dial_permit_scope_tests::dns_wait_timeout_remains_retryable_with_free_admission",
    ) {
        return;
    }

    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let mut node = Node {
        name: "dns-wait".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: "pending.invalid".into(),
        port: 1080,
        ..Default::default()
    };
    node.id = node.derive_id();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[node.clone()], 1, None)
            .unwrap()
            .0,
    );
    let control = crate::control::tests::support::control_plane(Config {
        nodes: vec![node.clone()],
        ..Default::default()
    });
    let handle = control.spawn_handle();
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    honk_outbound::bootstrap::set_global(honk_outbound::bootstrap::BootstrapResolver::parse(
        &dns.local_addr().unwrap().to_string(),
    ));
    let score_group = honk_config::group::Group {
        name: "score".into(),
        policy: honk_config::group::GroupPolicy::Score,
        nodes: vec![node.id],
        ..Default::default()
    };
    let manager = crate::group::GroupManager::new(&[score_group], std::slice::from_ref(&node));
    let scored = ResolvedCandidate {
        feedback: manager.score_route_for_group(
            "score",
            node.id,
            tcp_score_context(target, None, IpVersion::V4),
        ),
        ..ResolvedCandidate::unscored(OwnedTarget::node(node.clone()))
    };
    assert!(scored.feedback.is_some());
    let (result, ()) = tokio::join!(
        scored_dial(
            &handle,
            &generation,
            &manager,
            &scored,
            target,
            Duration::from_millis(100),
            Duration::from_secs(10)
        ),
        async {
            let mut packet = [0; 512];
            tokio::time::timeout(Duration::from_secs(1), dns.recv_from(&mut packet))
                .await
                .expect("the candidate must reach bootstrap DNS")
                .unwrap();
            assert_eq!(manager.score_state().root_business_starts(), 1);
            assert_eq!(
                manager
                    .score_budget_counters("score", SelectionNetwork::Tcp)
                    .business_starts,
                1
            );
            let permit =
                tokio::time::timeout(Duration::from_millis(100), generation.acquire_dial_permit())
                    .await
                    .expect("physical admission must remain available during DNS");
            drop(permit);
        }
    );
    assert!(
        matches!(result, Ok(None)),
        "DNS timeout must remain an ordinary failed attempt, not terminal Capacity"
    );
}

#[tokio::test]
async fn ready_pool_hit_does_not_wait_for_physical_dial_permit() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });
    let tcp = tokio::net::TcpStream::connect(server_addr).await.unwrap();
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let mut node = Node {
        name: "ready-socks".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: server_addr.ip().to_string(),
        port: server_addr.port(),
        ..Default::default()
    };
    node.id = node.derive_id();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[node.clone()], 1, None)
            .unwrap()
            .0,
    );
    let _held = generation.acquire_dial_permit().await;
    let pool = ConnectionPool::new();
    let key = ConnectionPool::ready_key(generation.generation(), node.id, target, None);
    pool.deposit_ready(
        honk_outbound::util::current_network_epoch(),
        &key,
        crate::proxy::ProxyStream::new(Box::new(tcp), target, None),
    )
    .await;
    let registry = ProxyRegistry::default_resolver().unwrap();
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started_on_dial = Arc::clone(&started);

    let (stream, fresh) = tokio::time::timeout(
        Duration::from_millis(100),
        ControlPlaneHandle::dial_pooled(
            &registry,
            &pool,
            &generation,
            &node,
            (target, None),
            Duration::from_secs(1),
            None,
            &generation.dial_scope(move || {
                started_on_dial.store(true, std::sync::atomic::Ordering::Release)
            }),
        ),
    )
    .await
    .expect("ready stream must bypass an exhausted physical-dial gate")
    .unwrap();
    assert!(started.load(std::sync::atomic::Ordering::Acquire));
    assert!(
        !fresh,
        "a ready-pool acquire performs no network round trip"
    );

    drop(stream);
    server.abort();
}

#[tokio::test]
async fn feedback_does_not_start_while_waiting_for_dial_admission() {
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let mut node = Node {
        name: "blocked-socks".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: "127.0.0.1".into(),
        port: 9,
        ..Default::default()
    };
    node.id = node.derive_id();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[node.clone()], 1, None)
            .unwrap()
            .0,
    );
    let _held = generation.acquire_dial_permit().await;
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started_on_dial = Arc::clone(&started);

    let result = tokio::time::timeout(
        Duration::from_millis(20),
        ControlPlaneHandle::dial_pooled(
            &ProxyRegistry::default_resolver().unwrap(),
            &ConnectionPool::new(),
            &generation,
            &node,
            (target, None),
            Duration::from_secs(1),
            None,
            &generation.dial_scope(move || {
                started_on_dial.store(true, std::sync::atomic::Ordering::Release)
            }),
        ),
    )
    .await;

    assert!(result.is_err());
    assert!(!started.load(std::sync::atomic::Ordering::Acquire));

    let mut alternate = node.clone();
    alternate.name = "alternate".into();
    alternate.port += 1;
    alternate.id = alternate.derive_id();
    let nodes = [node.clone(), alternate];
    let group = honk_config::group::Group {
        name: "score".into(),
        policy: honk_config::group::GroupPolicy::Score,
        nodes: nodes.iter().map(|node| node.id).collect(),
        ..Default::default()
    };
    let control = crate::control::tests::support::control_plane(Config {
        nodes: nodes.to_vec(),
        groups: vec![group],
        ..Default::default()
    });
    let handle = control.spawn_handle();
    let manager = handle.published.load().group_manager.clone();
    let context = tcp_score_context(target, None, IpVersion::V4);
    for _ in 0..2 {
        let route = manager
            .score_route_for_node(node.id, context.clone())
            .unwrap();
        let scored = ResolvedCandidate {
            feedback: Some(route),
            ..ResolvedCandidate::unscored(OwnedTarget::node(node.clone()))
        };
        let result = scored_dial(
            &handle,
            &generation,
            &manager,
            &scored,
            target,
            Duration::from_millis(5),
            Duration::from_secs(1),
        )
        .await;
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("unstarted admission expiry must be terminal, not retryable"),
        };
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&error),
            Some(honk_outbound::proxy::PacketRejection::Capacity)
        );
    }
    assert!(
        !handle
            .alive_set
            .is_failure_demoted(node.id, ProbeDomain::Tcp, IpVersion::V4)
    );
    assert_eq!(
        manager.selection_plan_for_target("score", &context).entries[0]
            .node
            .id,
        node.id,
        "unstarted waits must not train failure evidence or explore an alternate"
    );
}

#[test]
fn retired_runtime_errors_are_neutral() {
    let generation = honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
        .unwrap()
        .0;
    generation.begin_retirement();

    assert_eq!(
        score_runtime_outcome(&generation, &anyhow::anyhow!("retired")),
        crate::group::ScoreOutcome::Shutdown
    );
}

#[test]
fn retired_generation_dial_failures_do_not_poison_health() {
    let live_generation =
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
            .unwrap()
            .0;
    let retired_generation =
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
            .unwrap()
            .0;
    retired_generation.begin_retirement();
    let live = honk_outbound::alive::AliveDialerSet::new();
    let retired = honk_outbound::alive::AliveDialerSet::new();
    let node_id = uuid::Uuid::new_v4();
    let error = std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into();

    for _ in 0..50 {
        report_dial_failure_origin_if_current(
            &live_generation,
            &live,
            node_id,
            ProbeDomain::DataUdp,
            IpVersion::V4,
            &error,
        );
        report_dial_failure_origin_if_current(
            &retired_generation,
            &retired,
            node_id,
            ProbeDomain::DataUdp,
            IpVersion::V4,
            &error,
        );
    }

    assert!(
        !live
            .store()
            .is_alive_for(node_id, ProbeDomain::DataUdp, IpVersion::V4)
    );
    assert!(
        retired
            .store()
            .is_alive_for(node_id, ProbeDomain::DataUdp, IpVersion::V4)
    );
    assert!(!retired.is_failure_demoted(node_id, ProbeDomain::DataUdp, IpVersion::V4));
}

#[test]
fn bare_dial_fanout_counts_one_failure_toward_demotion() {
    use honk_outbound::{SharedError, alive::AliveDialerSet, proxy::NodeFailure};

    let generation = honk_outbound::runtime::OutboundRuntimeRegistry::build(&[]).unwrap();
    let loss = || {
        SharedError::fanout(
            NodeFailure(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into()).into(),
        )
    };
    let first = loss();
    let independent = loss();
    for in_grace in [false, true] {
        let alive = AliveDialerSet::new();
        let node = uuid::Uuid::new_v4();
        if in_grace {
            alive.register_node(node, "proxy".into(), None);
        }
        for (domain, family) in [
            (ProbeDomain::Tcp, IpVersion::V4),
            (ProbeDomain::Tcp, IpVersion::V6),
            (ProbeDomain::DataUdp, IpVersion::V4),
        ] {
            let report = |cause: &SharedError| {
                report_dial_failure_origin_if_current(
                    &generation,
                    &alive,
                    node,
                    domain,
                    family,
                    &cause.clone().into(),
                )
            };
            let counts = || alive.store().failure_counts(node, domain, family).1;
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|threads| {
                threads.spawn(|| {
                    start.wait();
                    report(&first);
                });
                start.wait();
                report(&first);
            });
            assert!(
                !alive.is_failure_demoted(node, domain, family),
                "one carrier loss demoted the node"
            );
            assert_eq!(counts(), u32::from(!in_grace));
            report(&independent);
            assert!(
                alive.is_failure_demoted(node, domain, family),
                "two independent dial failures must demote"
            );
            report(&first);
            assert_eq!(counts(), 2 * u32::from(!in_grace));
            assert_eq!(
                alive.store().latency_sample_count(node, domain, family),
                1,
                "late fanout added another ranking strike"
            );
        }
    }
}

#[test]
fn settled_udp_loss_does_not_request_an_emergency_probe_on_dial_replay() {
    use honk_outbound::{
        FaultOrigin, FaultPhase, SharedError, alive::AliveDialerSet, proxy::NodeFailure,
    };

    let generation = honk_outbound::runtime::OutboundRuntimeRegistry::build(&[]).unwrap();
    let alive = AliveDialerSet::new();
    let mut probes = alive.take_trigger_rx().unwrap();
    let (node, domain, family) = (uuid::Uuid::new_v4(), ProbeDomain::DataUdp, IpVersion::V4);
    let error = SharedError::fanout(NodeFailure(anyhow::anyhow!("carrier lost")).into()).into();
    let effect = FaultOrigin::from_error(&error, FaultPhase::PostReply).bare_health_effect();
    alive.apply_bare_health_effect(node, domain, family, effect);
    let report = |error| {
        report_dial_failure_origin_if_current(&generation, &alive, node, domain, family, error)
    };
    report(&error);
    assert!(matches!(
        probes.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    let independent = std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into();
    report(&independent);
    assert_eq!(probes.try_recv(), Ok(node));
    assert!(
        !alive.is_failure_demoted(node, domain, family),
        "ordinary UDP failure is not a dial strike"
    );
    assert_eq!(alive.store().failure_counts(node, domain, family).1, 2);
}

struct HeldMarkedDirect {
    marks: tokio::sync::mpsc::UnboundedSender<u32>,
    release: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl honk_outbound::proxy::TcpOutbound for HeldMarkedDirect {
    async fn dial(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _domain: Option<&str>,
        _timeout: Duration,
    ) -> anyhow::Result<crate::proxy::ProxyStream> {
        anyhow::bail!("a routed direct flow must dial through its captured runtime")
    }

    async fn dial_runtime_marked(
        &self,
        _runtime: Arc<honk_outbound::runtime::NodeRuntime>,
        target: SocketAddr,
        _domain: Option<&str>,
        _timeout: Duration,
        mark: honk_outbound::proxy::DirectMark,
    ) -> anyhow::Result<crate::proxy::ProxyStream> {
        self.marks.send(mark.get()).unwrap();
        self.release.notified().await;
        Ok(crate::proxy::ProxyStream::new(
            Box::new(tokio::io::duplex(1).0),
            target,
            None,
        ))
    }
}

#[tokio::test]
async fn marked_direct_dial_skips_bare_pool_and_rejects_retired_completion() {
    let node = Config::builtin_direct_node();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(
            std::slice::from_ref(&node),
            1,
            None,
        )
        .unwrap()
        .0,
    );
    let (marks, mut dialed) = tokio::sync::mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let mut registry = ProxyRegistry::new();
    registry.register(honk_outbound::proxy::ProtocolEntry::new(
        NodeProtocol::Direct,
        Arc::new(HeldMarkedDirect {
            marks,
            release: Arc::clone(&release),
        }),
    ));
    let pool = ConnectionPool::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unmarked = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_peer, _) = listener.accept().await.unwrap();
    assert!(
        pool.deposit_tcp(
            honk_outbound::util::current_network_epoch(),
            &format!("{}:{}", node.host(), node.port),
            unmarked
        )
        .await
    );
    let scope = generation.dial_scope(|| {});

    let (result, ()) = tokio::join!(
        ControlPlaneHandle::dial_pooled(
            &registry,
            &pool,
            &generation,
            &node,
            ("192.0.2.1:443".parse().unwrap(), None),
            Duration::from_secs(1),
            honk_outbound::proxy::DirectMark::new(0x321),
            &scope,
        ),
        async {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), dialed.recv())
                    .await
                    .expect("a marked direct dial must reach the registered handler"),
                Some(0x321)
            );
            generation.begin_retirement();
            release.notify_one();
        }
    );
    assert!(
        result.is_err(),
        "a direct stream completed after retirement must not be published"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires Linux CAP_NET_ADMIN or CAP_NET_RAW for real SO_MARK"]
async fn direct_race_preserves_per_flow_marks() {
    let mut config = Config::default();
    config.ensure_builtin_nodes();
    let node = config
        .nodes
        .iter()
        .find(|node| node.protocol() == NodeProtocol::Direct)
        .unwrap()
        .clone();
    let control = crate::control::tests::support::control_plane(config);
    let handle = control.spawn_handle();
    let generation = handle.published.load().runtime_registry.clone();
    let manager = handle.published.load().group_manager.clone();
    for ip in ["127.0.0.1", "::1"] {
        let listener = tokio::net::TcpListener::bind(SocketAddr::new(ip.parse().unwrap(), 0))
            .await
            .unwrap();
        let target = listener.local_addr().unwrap();
        let mut live = Vec::new();
        for direct_mark in [
            honk_outbound::proxy::DirectMark::new(0x321),
            honk_outbound::proxy::DirectMark::new(0x456),
            None,
        ] {
            let winner = handle
                .race_candidates(
                    &[ResolvedCandidate::unscored(OwnedTarget::node(node.clone()))],
                    target,
                    None,
                    "direct",
                    crate::stats::OutboundKind::Builtin,
                    direct_mark,
                    Duration::from_secs(1),
                    tokio::time::Instant::now() + Duration::from_secs(2),
                    &generation,
                    &manager,
                    if target.is_ipv4() {
                        IpVersion::V4
                    } else {
                        IpVersion::V6
                    },
                    Default::default(),
                    false,
                    &ConnectionObservation::default(),
                )
                .await
                .unwrap()
                .0
                .unwrap();
            let stream = winner.stream.into_tcp_stream().unwrap();
            let socket = &stream;
            assert_eq!(
                socket2::SockRef::from(socket).mark().unwrap(),
                direct_mark.map_or_else(
                    honk_outbound::util::bypass_mark,
                    honk_outbound::proxy::DirectMark::socket_mark,
                )
            );
            let (peer, _) = listener.accept().await.unwrap();
            live.push((stream, peer));
        }
        let socket = &live[0].0;
        assert_eq!(
            socket2::SockRef::from(socket).mark().unwrap(),
            honk_ebpf_common::CLASSIFIED_MARK | 0x321
        );
    }
}

#[tokio::test]
async fn explicit_ech_excludes_preconnect_selector_refill_and_bare_checkout() {
    use crate::control::reload::{SelectorWarmResources, warm_selector_candidate};
    use honk_outbound::bootstrap::{NodeHostLookup, NodeHostResolver, set_node_host_resolver};
    use std::sync::atomic::{AtomicUsize, Ordering};
    if crate::test_support::run_exact_in_child(
        "HONK_BARE_ECH_CHILD",
        "control::connection::tcp::dial_permit_scope_tests::explicit_ech_excludes_preconnect_selector_refill_and_bare_checkout",
    ) {
        return;
    }
    struct Endpoints(AtomicUsize);
    impl NodeHostResolver for Endpoints {
        fn lookup(&self, host: &str) -> Option<NodeHostLookup> {
            assert_eq!(host, "edge.test");
            self.0.fetch_add(1, Ordering::SeqCst);
            Some(Box::pin(std::future::ready(Ok(vec![
                std::net::Ipv4Addr::LOCALHOST.into(),
            ]))))
        }
    }
    let resolutions = Arc::new(Endpoints(AtomicUsize::new(0)));
    set_node_host_resolver(Some(resolutions.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let addr = format!("edge.test:{}", server.port());
    let node =
        Node::from_share_link(&format!("trojan://p@{addr}?type=ws&ech=owner.test#edge")).unwrap();
    let mut config = Config::default();
    config.nodes.push(node.clone());
    config.groups.push(honk_config::group::Group {
        name: "pick".into(),
        policy: honk_config::group::GroupPolicy::Selector,
        nodes: vec![node.id],
        ..Default::default()
    });
    let startup = crate::control::tests::support::control_plane(config.clone());
    startup.start_preconnect().await;
    let startup_registry = startup.published.load().runtime_registry.clone();
    assert!(
        crate::control::preconnect_candidates(
            &config,
            &startup.published.load().group_manager,
            config.global.preconnect_node_count
        )
        .is_empty()
    );
    config.global.preconnect_node_count = 0;
    let cp = crate::control::tests::support::control_plane(config);
    let generation = cp.published.load().runtime_registry.clone();
    let timeout = Duration::from_secs(2);
    warm_selector_candidate(
        node.clone(),
        SelectorWarmResources {
            generation: generation.clone(),
            proxy_registry: cp.proxy_registry.clone(),
            connection_pool: cp.connection_pool.clone(),
            stats: cp.stats.clone(),
            selected_ids: cp.selector_warm_ids.clone(),
            bare_warm: cp.selector_bare_warm.clone(),
        },
        timeout,
    )
    .await;
    let target = "192.0.2.1:443".parse().unwrap();
    let losing = Arc::new(node.clone());
    dial::TcpPoolRefill {
        pool: cp.connection_pool.clone(),
        registry: cp.proxy_registry.clone(),
        generation: generation.clone(),
        target: (target, None),
        connect_timeout: timeout,
    }
    .deposit(losing.clone(), dial::PoolDemand::RaceLoser);
    // Wait until the deposit task drops its argument rather than sampling a timer.
    tokio::time::timeout(timeout, async {
        while Arc::strong_count(&losing) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!generation.tasks_failed());
    assert_eq!(
        resolutions.0.load(Ordering::SeqCst),
        0,
        "unexpected physical DNS"
    );
    assert_eq!(
        startup
            .stats
            .warm_snapshot(&startup_registry, &startup.connection_pool)
            .preconnect_nodes,
        0
    );
    assert_eq!(
        cp.stats
            .warm_snapshot(&generation, &cp.connection_pool)
            .selector_nodes,
        0
    );
    assert!(!cp.selector_bare_warm.lock().contains_key(&node.id));
    assert!(!cp.connection_pool.has_live_bare_entry(&addr));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );

    // A different node can have deposited a silent socket under the same host:port.
    let tcp = tokio::net::TcpStream::connect(server).await.unwrap();
    let (_peer, _) = tokio::time::timeout(timeout, listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(
        cp.connection_pool
            .deposit_tcp(honk_outbound::util::current_network_epoch(), &addr, tcp)
            .await
    );
    let err = ControlPlaneHandle::dial_pooled(
        &cp.proxy_registry,
        &cp.connection_pool,
        &generation,
        &node,
        (target, None),
        timeout,
        None,
        &generation.dial_scope(|| {}),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(
        honk_outbound::fault::local_refusal(err.as_ref()),
        Some(honk_outbound::fault::LocalRefusal::Capability)
    );
    assert!(cp.connection_pool.acquire_tcp(&addr).await.is_some());
    assert_eq!(resolutions.0.load(Ordering::SeqCst), 0);
    generation.stop_background_dials().await;
    startup_registry.stop_background_dials().await;
}
