use super::score::COLD_URLTEST_STAGGER;
use super::*;

#[tokio::test(start_paused = true)]
async fn cold_urltest_releases_candidates_progressively_and_cancels_waiters() {
    let started = std::sync::atomic::AtomicUsize::new(0);
    let deadline = tokio::time::Instant::now() + COLD_URLTEST_STAGGER * 4;
    let race = crate::control::race::race_staggered(
        3,
        deadline,
        |i| score::tcp_release(i, true),
        |_| true,
        |_| {
            Ok(async {
                started.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                std::future::pending::<()>().await
            })
        },
        |_, (), _| Ok(None::<()>),
        |_| {},
    );
    let mut race = Box::pin(race);
    for expected in [1, 2] {
        assert!(futures::poll!(&mut race).is_pending());
        assert_eq!(started.load(std::sync::atomic::Ordering::Relaxed), expected);
        if expected == 1 {
            tokio::time::advance(COLD_URLTEST_STAGGER).await;
        }
    }
    drop(race);
    tokio::time::advance(COLD_URLTEST_STAGGER * 2).await;
    assert_eq!(
        started.load(std::sync::atomic::Ordering::Relaxed),
        2,
        "unreleased loser must not start"
    );
}

#[cfg(feature = "rprx")]
#[tokio::test]
async fn tcp_carrier_capacity_is_terminal_without_health_demotion() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let blocked = Node::from_share_link(&format!(
        "vless://00000000-0000-4000-8000-000000000001@{server}?mux=h2mux#capacity"
    ))
    .unwrap();
    let alternate = Node::from_share_link(&format!("socks5://{server}#alternate")).unwrap();
    let nodes = [blocked.clone(), alternate.clone()];
    let config = honk_config::Config {
        nodes: nodes.to_vec(),
        ..Default::default()
    };
    let control = crate::control::tests::support::control_plane(config);
    let mut handle = control.spawn_handle();
    let manager = handle.published.load().group_manager.clone();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
            &nodes, 1, 4, 0, false, None,
        )
        .unwrap()
        .0,
    );
    let mut completed_refusal = None;
    for _ in 0..2 {
        let result = handle
            .race_candidates(
                &nodes
                    .clone()
                    .map(|n| ResolvedCandidate::unscored(OwnedTarget::node(n))),
                "192.0.2.1:443".parse().unwrap(),
                None,
                "proxy",
                crate::stats::OutboundKind::Group,
                None,
                Duration::from_millis(50),
                tokio::time::Instant::now() + Duration::from_secs(1),
                &generation,
                &manager,
                IpVersion::V4,
                Default::default(),
                true,
                &ConnectionObservation::default(),
            )
            .await;
        assert!(
            handle
                .alive_set
                .store()
                .is_alive_for(blocked.id, ProbeDomain::Tcp, IpVersion::V4)
        );
        let Err(error) = result else {
            panic!("local capacity must not become a retryable dial failure");
        };
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&error),
            Some(honk_outbound::proxy::PacketRejection::Capacity),
        );
        completed_refusal = Some(error);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
    struct CompletedRefusal(parking_lot::Mutex<Option<anyhow::Error>>);

    #[async_trait::async_trait]
    impl honk_outbound::proxy::TcpOutbound for CompletedRefusal {
        async fn dial(
            &self,
            _node: &Node,
            _target: SocketAddr,
            _target_domain: Option<&str>,
            _connect_timeout: Duration,
        ) -> anyhow::Result<crate::proxy::ProxyStream> {
            let mut yielded = false;
            std::future::poll_fn(|cx| {
                if std::mem::replace(&mut yielded, true) {
                    std::task::Poll::Ready(())
                } else {
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
            Err(self.0.lock().take().expect("one completed refusal"))
        }
    }

    let mut registry = ProxyRegistry::new();
    registry.register(honk_outbound::proxy::ProtocolEntry::new(
        blocked.protocol(),
        Arc::new(CompletedRefusal(parking_lot::Mutex::new(completed_refusal))),
    ));
    registry.register(honk_outbound::proxy::ProtocolEntry::new(
        alternate.protocol(),
        Arc::new(honk_outbound::proxy::socks5::Socks5Handler::new()),
    ));
    handle.proxy_registry = Arc::new(registry);
    let target = "192.0.2.1:443".parse().unwrap();
    let tcp = tokio::net::TcpStream::connect(server).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let key = ConnectionPool::ready_key(generation.generation(), alternate.id, target, None);
    handle
        .connection_pool
        .deposit_ready(
            honk_outbound::util::current_network_epoch(),
            &key,
            crate::proxy::ProxyStream::new(Box::new(tcp), target, None),
        )
        .await;
    // Poll the refusal first so it wakes behind the pooled alternate. The drain must
    // then veto the provisional winner and drop its stream, not start a new dial.
    let result = handle
        .race_candidates(
            &[blocked.clone(), alternate.clone()]
                .map(|n| ResolvedCandidate::unscored(OwnedTarget::node(n))),
            target,
            None,
            "proxy",
            crate::stats::OutboundKind::Group,
            None,
            Duration::from_millis(50),
            tokio::time::Instant::now() + Duration::from_secs(1),
            &generation,
            &manager,
            IpVersion::V4,
            Default::default(),
            false,
            &ConnectionObservation::default(),
        )
        .await;
    let Err(error) = result else {
        panic!("completed capacity refusal must veto a provisional ready winner");
    };
    assert_eq!(
        honk_outbound::proxy::packet_rejection(&error),
        Some(honk_outbound::proxy::PacketRejection::Capacity),
    );
    assert!(
        handle
            .alive_set
            .store()
            .is_alive_for(blocked.id, ProbeDomain::Tcp, IpVersion::V4)
    );
    assert!(handle.connection_pool.acquire_ready(&key).await.is_none());
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(1),
            tokio::io::AsyncReadExt::read(&mut peer, &mut [0; 1]),
        )
        .await
        .expect("vetoed provisional stream must close")
        .unwrap(),
        0,
    );
    let mut registry = ProxyRegistry::new();
    registry.register(honk_outbound::proxy::ProtocolEntry::new(
        alternate.protocol(),
        Arc::new(honk_outbound::proxy::socks5::Socks5Handler::new()),
    ));
    handle.proxy_registry = Arc::new(registry);
    let tcp = tokio::net::TcpStream::connect(server).await.unwrap();
    let (_peer, _) = listener.accept().await.unwrap();
    handle
        .connection_pool
        .deposit_ready(
            honk_outbound::util::current_network_epoch(),
            &key,
            crate::proxy::ProxyStream::new(Box::new(tcp), target, None),
        )
        .await;
    let rows = nodes.map(|n| ResolvedCandidate::unscored(OwnedTarget::node(n)));
    let winner = handle
        .race_candidates(
            &rows,
            target,
            None,
            "proxy",
            crate::stats::OutboundKind::Group,
            None,
            Duration::from_millis(100),
            tokio::time::Instant::now() + Duration::from_secs(2),
            &generation,
            &manager,
            IpVersion::V4,
            Default::default(),
            true,
            &ConnectionObservation::default(),
        )
        .await
        .unwrap()
        .0
        .expect("a missing handler must not veto the sibling");
    assert_eq!(winner.index, 1);
    drop(winner);
    generation.shutdown().await;
}
