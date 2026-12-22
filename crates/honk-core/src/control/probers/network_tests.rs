use super::*;
use honk_outbound::util::ProtectPolicy;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn host_udp_failure_is_not_default_dns_evidence() {
    use crate::control::tests::support::{
        UdpTestHandler, UdpTestMode, control_plane, udp_test_node,
    };
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "control::probers::network_tests::host_udp_failure_is_not_default_dns_evidence",
    ) {
        return;
    }
    let node = udp_test_node();
    let mut config = Config::default();
    config.global.nfqueue_enable = false;
    config.nodes.push(node.clone());
    let cp = control_plane(config);
    let raw = vec!["dns.example:5301".into()];
    let empty: crate::outbound::ResolveHook = Arc::new(|_, _| Box::pin(async { Ok(Vec::new()) }));
    assert_eq!(
        resolve_udp_check_target(&raw, Some(empty.clone()))
            .await
            .unwrap(),
        DEFAULT_UDP_CHECK_DNS
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    ProtectPolicy::set_engine_resolver(Some(Arc::new(move |_| {
        match count.fetch_add(1, Ordering::SeqCst) {
            0 => Err(std::io::ErrorKind::PermissionDenied.into()),
            1 => Ok(Vec::new()),
            _ => Ok(vec![[127, 0, 0, 7].into()]),
        }
    })));
    assert!(resolve_udp_check_target(&raw, Some(empty)).await.is_err());
    let resolver = {
        let dns = cp.dns_service();
        let hook: crate::outbound::ResolveHook = Arc::new(move |host, port| {
            let dns = dns.clone();
            Box::pin(async move {
                let ips = dns.resolve_name(&host).await?;
                Ok(ips
                    .ipv4
                    .into_iter()
                    .chain(ips.ipv6)
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect())
            })
        });
        hook
    };
    let dialed = Arc::new(parking_lot::Mutex::new(None));
    let handler = Arc::new(UdpTestHandler {
        mode: UdpTestMode::DnsResponseCaptureTarget(dialed.clone()),
    });
    let mut registry = ProxyRegistry::new();
    registry.register(
        honk_outbound::proxy::ProtocolEntry::new(node.protocol(), handler.clone())
            .with_packet(handler),
    );
    let prober = Arc::new(ProxyUdpProber::new(
        cp.published().downgrade(),
        Arc::new(registry),
        cp.stats_handle(),
        UdpDnsProbeTarget::new(raw, Some(resolver)),
        None,
    ));
    let alive = cp.alive_set();
    alive.enable_health_history();
    alive.register_node(node.id, node.name.clone(), Some("127.0.0.1:9".into()));
    alive.set_udp_probe(prober.clone());
    for _ in 0..2 {
        assert!(!alive.probe_node_udp(node.id, Duration::from_secs(1)).await);
        assert!(dialed.lock().is_none());
        assert!(prober.dns_probe.resolved.cached().is_none());
        assert!(!alive.store().has_udp_state(node.id));
        assert!(alive.health_observations(node.id).is_empty());
    }
    for _ in 0..2 {
        assert!(alive.probe_node_udp(node.id, Duration::from_secs(1)).await);
        assert_eq!(*dialed.lock(), Some("127.0.0.7:5301".parse().unwrap()));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[cfg(feature = "embedded")]
#[tokio::test]
async fn automatic_targets_follow_network_changed_including_quic_recovery() {
    use crate::degradations::{Component, Degradations};
    use crate::embed::{EmbedOptions, EmbeddedEngine, TunnelConfig};
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
    struct Protect;
    impl honk_outbound::util::SocketProtector for Protect {
        fn protect(&self, _: std::os::fd::RawFd) -> std::io::Result<()> {
            Ok(())
        }
    }
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "control::probers::network_tests::automatic_targets_follow_network_changed_including_quic_recovery",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("main.dae");
    std::fs::write(&path, format!("global {{\n nfqueue_enable: false\n data_dir: '{}'\n}}\nexperimental {{ native_api {{ enabled: true }} }}\nrouting {{ fallback: direct }}\n",dir.path().display())).unwrap();
    let mut options = EmbedOptions::new(dir.path(), path);
    options.max_udp_endpoints = 1;
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    options.network_resolver = Some(Arc::new(move |host| {
        if host != "probe.example" {
            return Ok(Vec::new());
        }
        match count.fetch_add(1, Ordering::SeqCst) {
            0 | 1 => Ok(Vec::new()),
            _ => Ok(vec![[127, 0, 0, 4].into()]),
        }
    }));
    let engine = EmbeddedEngine::open(options).await.unwrap();
    let issues = Arc::new(Degradations::default());
    let quic =
        QuicScoreProbeTarget::new("https://probe.example/".into(), None, issues.clone(), true);
    let dns = UdpDnsProbeTarget::new(vec!["probe.example:5301".into()], None);
    let literal =
        QuicScoreProbeTarget::new("https://127.0.0.1/".into(), None, Arc::default(), true);
    let fixed = literal.resolve().await.unwrap().unwrap();
    assert!(dns.resolve().await.is_err());
    for _ in 0..2 {
        assert!(quic.resolve().await.unwrap().is_none());
    }
    assert_eq!(
        issues.get(Component::QuicProbe).unwrap().reason,
        "resolution_failed"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let check = async |last| {
        let before = calls.load(Ordering::SeqCst);
        for _ in 0..2 {
            assert_eq!(
                dns.resolve().await.unwrap().0,
                SocketAddr::from(([127, 0, 0, last], 5301))
            );
            assert_eq!(
                quic.resolve().await.unwrap().unwrap().addr,
                SocketAddr::from(([127, 0, 0, last], 443))
            );
            assert!(Arc::ptr_eq(
                &fixed,
                &literal.resolve().await.unwrap().unwrap()
            ));
        }
        assert_eq!(calls.load(Ordering::SeqCst), before + 2);
        assert!(issues.get(Component::QuicProbe).is_none());
    };
    engine.network_changed(Vec::new()).await.unwrap();
    check(4).await;
    for last in [5, 6] {
        let (tun_fd, _peer) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .unwrap();
        let count = calls.clone();
        engine
            .start_tunnel(TunnelConfig {
                tun_fd,
                mtu: 1500,
                protector: Arc::new(Protect),
                fallback_dns: vec![],
                disable_ipv6: last == 6,
                virtual_dns_ips: Vec::new(),
                network_resolver: Some(Arc::new(move |host| {
                    // Do not count the engine's own background target lookups.
                    if host != "probe.example" {
                        return Ok(Vec::new());
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![[127, 0, 0, last].into()])
                })),
            })
            .await
            .unwrap();
        check(last).await;
        engine.stop_tunnel().await.unwrap();
    }
    check(4).await;
    assert_eq!(calls.load(Ordering::SeqCst), 10);
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn old_lookup_cannot_block_or_refill_a_new_target() {
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "control::probers::network_tests::old_lookup_cannot_block_or_refill_a_new_target",
    ) {
        return;
    }
    let gate = Arc::new(tokio::sync::Notify::new());
    let before = current_network_epoch();
    let wait = gate.clone();
    let hook: crate::outbound::ResolveHook = Arc::new(move |_, port| {
        let wait = wait.clone();
        Box::pin(async move {
            let last = if before.is_current() {
                wait.notified().await;
                1
            } else {
                2
            };
            Ok(vec![SocketAddr::from(([127, 0, 0, last], port))])
        })
    });
    let target = UdpDnsProbeTarget::new(vec!["probe.example".into()], Some(hook));
    let mut old = std::pin::pin!(target.resolve());
    assert!(futures::poll!(&mut old).is_pending());
    honk_outbound::util::advance_network_epoch();
    let fresh = tokio::time::timeout(Duration::from_secs(1), target.resolve())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fresh.0, "127.0.0.2:53".parse().unwrap());
    gate.notify_one();
    assert!(old.await.is_err());
    assert_eq!(target.resolve().await.unwrap(), fresh);
}

#[tokio::test]
async fn wrapped_protection_error_never_marks_nodes_dead_or_poisons_probe_cache() {
    use crate::control::tests::support::udp_test_node;
    use crate::degradations::{Component, Degradations};
    use honk_outbound::{
        alive::{
            AliveDialerSet, HttpProbeResult, HttpProber, RawProbeGuard, RawProbeOutcome,
            UdpProbeDomains, UdpProber,
        },
        fault::LocalRefusal,
        proxy::{PacketOutbound, PacketTransport, ProtocolEntry, ProxyStream, TcpOutbound},
        util::{SocketProtector, advance_network_epoch},
    };
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "control::probers::network_tests::wrapped_protection_error_never_marks_nodes_dead_or_poisons_probe_cache",
    ) {
        return;
    }

    fn wrapped_protection_io() -> std::io::Error {
        let stale = current_network_epoch();
        advance_network_epoch();
        let inner = stale.check().unwrap_err();
        std::io::Error::other(inner)
    }

    struct WrappedProtectionOutbound;
    #[async_trait::async_trait]
    impl TcpOutbound for WrappedProtectionOutbound {
        async fn dial(
            &self,
            _: &Node,
            _: SocketAddr,
            _: Option<&str>,
            _: Duration,
        ) -> anyhow::Result<ProxyStream> {
            Err(anyhow::Error::new(wrapped_protection_io()).context("http dial"))
        }
    }
    #[async_trait::async_trait]
    impl PacketOutbound for WrappedProtectionOutbound {
        async fn dial_udp_transport(
            &self,
            _: &Node,
            _: SocketAddr,
            _: Option<&str>,
            _: Duration,
        ) -> anyhow::Result<Arc<dyn PacketTransport>> {
            Err(anyhow::Error::new(wrapped_protection_io()).context("udp dial"))
        }
    }

    let node = udp_test_node();
    let group = Group {
        name: "score".into(),
        policy: GroupPolicy::Score,
        nodes: vec![node.id],
        ..Default::default()
    };
    let config = Arc::new(Config {
        nodes: vec![node.clone()],
        groups: vec![group],
        ..Default::default()
    });
    let manager = Arc::new(GroupManager::new(&config.groups, &config.nodes));
    let generation =
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap());
    let published = PublishedGenerationHandle::fixture(
        config,
        Arc::new(Router::new(&[], "direct").unwrap()),
        manager,
        generation,
    );
    let handler = Arc::new(WrappedProtectionOutbound);
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(node.protocol(), handler.clone()).with_packet(handler));
    let registry = Arc::new(registry);

    // 1. HTTP probe: wrapped ProtectionError -> LocalRefusal::SocketProtection, no observation.
    let http =
        super::http::ProxyHttpProber::new(published.downgrade(), registry.clone(), "HEAD".into());
    let http_outcome = http
        .probe_http(
            node.id,
            "127.0.0.1:80".parse().unwrap(),
            "http://127.0.0.1/",
            Duration::from_secs(1),
            Default::default(),
        )
        .await;
    assert_eq!(
        http_outcome.result,
        HttpProbeResult::LocalRefusal(LocalRefusal::SocketProtection)
    );
    assert!(http_outcome.observation.is_none());

    // 2 & 3. UDP DNS + QUIC probes (hook & resolver==None) with wrapped ProtectionError:
    // zero dead marks, zero observations, zero ProbeTargetCache "resolution_failed" lock.
    let refused_hook: crate::outbound::ResolveHook =
        Arc::new(|_, _| Box::pin(async { Err(anyhow::Error::new(wrapped_protection_io())) }));
    let issues = Arc::new(Degradations::default());
    let quic_hook = Arc::new(QuicScoreProbeTarget::new(
        "https://quic-hook.example/".into(),
        Some(refused_hook.clone()),
        issues.clone(),
        true,
    ));
    let dns_hook = UdpDnsProbeTarget::new(vec!["dns-hook.example:53".into()], Some(refused_hook));
    assert!(dns_hook.resolve().await.is_err());
    assert!(dns_hook.resolved.cached().is_none());
    assert!(quic_hook.resolve().await.is_err());
    assert!(quic_hook.resolved.cached().is_none());
    assert!(issues.get(Component::QuicProbe).is_none());

    // resolver == None path: NetworkResolver returning wrapped ProtectionError must NOT
    // poison QuicScoreProbeTarget's ProbeTargetCache with "resolution_failed".
    ProtectPolicy::set_engine_resolver(Some(Arc::new(|_| Err(wrapped_protection_io()))));
    let quic_none = Arc::new(QuicScoreProbeTarget::new(
        "https://quic-none.example/".into(),
        None,
        issues.clone(),
        true,
    ));
    assert!(quic_none.resolve().await.is_err());
    assert!(quic_none.resolved.cached().is_none());
    assert!(issues.get(Component::QuicProbe).is_none());
    let udp_none = ProxyUdpProber::new(
        published.downgrade(),
        registry.clone(),
        Arc::new(StatsManager::new()),
        UdpDnsProbeTarget::new(vec!["dns-none.example:53".into()], None),
        Some(quic_none.clone()),
    );
    let none_outcome = udp_none
        .probe_udp(
            node.id,
            UdpProbeDomains::BOTH,
            Duration::from_secs(1),
            Default::default(),
        )
        .await;
    assert!(none_outcome.dns.is_none());
    assert!(none_outcome.data_path.is_none());
    assert!(none_outcome.observations.iter().all(Option::is_none));
    assert!(quic_none.resolved.cached().is_none());
    assert!(issues.get(Component::QuicProbe).is_none());
    ProtectPolicy::set_engine_resolver(None);

    let udp = Arc::new(ProxyUdpProber::new(
        published.downgrade(),
        registry,
        Arc::new(StatsManager::new()),
        UdpDnsProbeTarget::new(vec!["127.0.0.1:53".into()], None),
        Some(Arc::new(QuicScoreProbeTarget::new(
            "https://127.0.0.1:443/".into(),
            None,
            issues.clone(),
            true,
        ))),
    ));
    let alive = AliveDialerSet::new();
    alive.enable_health_history();
    alive.register_node(node.id, node.name.clone(), Some("192.0.2.1:443".into()));
    alive.set_udp_probe(udp);
    for _ in 0..3 {
        assert!(!alive.probe_node_udp(node.id, Duration::from_secs(1)).await);
    }
    assert!(
        alive
            .store()
            .is_alive_for(node.id, ProbeDomain::DnsUdp, IpVersion::V4)
    );
    assert!(
        alive
            .store()
            .is_alive_for(node.id, ProbeDomain::DataUdp, IpVersion::V4)
    );
    assert_eq!(
        alive
            .store()
            .failure_counts(node.id, ProbeDomain::DnsUdp, IpVersion::V4),
        (0, 0)
    );
    assert_eq!(
        alive
            .store()
            .failure_counts(node.id, ProbeDomain::DataUdp, IpVersion::V4),
        (0, 0)
    );
    assert!(alive.health_observations(node.id).is_empty());

    // 4. Raw TCP probe: ProtectionError drops observer cleanly without finish() or dead mark.
    let finishes = Arc::new(AtomicUsize::new(0));
    struct CountGuard(Arc<AtomicUsize>);
    impl RawProbeGuard for CountGuard {
        fn finish(self: Box<Self>, _: RawProbeOutcome) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let finish_counter = Arc::clone(&finishes);
    alive.set_raw_probe_observer(move |_, _| {
        Some(Box::new(CountGuard(Arc::clone(&finish_counter))))
    });
    struct RefuseAll;
    impl SocketProtector for RefuseAll {
        fn protect(&self, _: std::os::fd::RawFd) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(libc::EPERM))
        }
    }
    ProtectPolicy::Active(Arc::new(RefuseAll)).install(None, false);
    for _ in 0..3 {
        assert!(!alive.probe_node(node.id, Duration::from_secs(1)).await);
    }
    ProtectPolicy::Inactive.install(None, false);
    assert_eq!(finishes.load(Ordering::SeqCst), 0);
    assert!(
        alive
            .store()
            .is_alive_for(node.id, ProbeDomain::Tcp, IpVersion::V4)
    );
    assert_eq!(
        alive
            .store()
            .failure_counts(node.id, ProbeDomain::Tcp, IpVersion::V4),
        (0, 0)
    );
    assert!(alive.health_observations(node.id).is_empty());
}
