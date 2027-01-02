use super::*;

#[tokio::test]
async fn relay_outcome_is_settled_once_even_when_retirement_fails() -> anyhow::Result<()> {
    use crate::control::tests::support::{canonical_socks5, test_dns_forwarder};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(10), async {
        for relay_fails in [false, true] {
            for retirement_fails in [false, true] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let destination = listener.local_addr()?;
                let proxies = [
                    tokio::net::TcpListener::bind("127.0.0.1:0").await?,
                    tokio::net::TcpListener::bind("127.0.0.1:0").await?,
                ];
                let nodes = [
                    canonical_socks5("seed", "127.0.0.1", proxies[0].local_addr()?.port(), None),
                    canonical_socks5("relay", "127.0.0.1", proxies[1].local_addr()?.port(), None),
                ];
                let mut config = Config::default();
                config.ensure_builtin_nodes();
                config.nodes.extend(nodes.iter().cloned());
                config.groups = vec![Group {
                    name: "score".into(),
                    policy: GroupPolicy::Score,
                    nodes: nodes.iter().map(|node| node.id).collect(),
                    ..Default::default()
                }];
                config.routing.default_outbound = "score".into();
                config.global.dial_mode = "ip".into();
                let router = Router::from_config(&config.routing)?;
                let plane = ControlPlane::new_with_dns(
                    config,
                    Box::new(crate::ebpf::mock::MockEbpfBackend::new()),
                    router,
                    Arc::new(ProxyRegistry::default_resolver()?),
                    test_dns_forwarder(),
                )?;
                let handle = plane.spawn_handle();
                let (fatal_tx, mut removal_errors) = mpsc::unbounded_channel();
                let removals = spawn_retirement_worker(
                    Arc::clone(&plane.udp_pool),
                    handle.tc_kernel.clone().unwrap(),
                    Arc::clone(&handle.connection_tracker),
                    fatal_tx,
                    Arc::clone(&handle.tcp_flow_pins),
                    Arc::clone(&handle.retirement),
                );
                let manager = handle.published.load().group_manager.clone();
                let seed = crate::observe::meter::CoreFlowMeter::admit(
                    &(manager
                        .score_route_for_node(
                            nodes[0].id,
                            crate::group::ScoreSelectionContext::aggregate(
                                SelectionNetwork::Tcp,
                                ProbeDomain::Tcp,
                                IpVersion::V4,
                            ),
                        )
                        .unwrap()),
                )
                .unwrap();
                seed.setup_succeeded();
                seed.tx(1);
                seed.rx(1);
                seed.finish(crate::group::ScoreOutcome::Success);
                let mut client = TcpStream::connect(destination).await?;
                let (accepted, source) = listener.accept().await?;
                crate::control::tests::store_active_tcp_flow(&handle, destination, source).await?;
                let worker = handle.clone();
                let serving =
                    tokio::spawn(async move { worker.serve_connection(accepted, source).await });
                let (mut upstream, _) = tokio::select! {
                    accepted = proxies[0].accept() => accepted?,
                    accepted = proxies[1].accept() => accepted?,
                };
                let mut greeting = [0; 3];
                upstream.read_exact(&mut greeting).await?;
                upstream.write_all(&[5, 0]).await?;
                let mut request = [0; 10];
                upstream.read_exact(&mut request).await?;
                upstream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await?;
                client.write_all(b"q").await?;
                assert_eq!(upstream.read_u8().await?, b'q');
                upstream.write_all(b"r").await?;
                assert_eq!(client.read_u8().await?, b'r');
                if retirement_fails {
                    let key = handle.tcp_flow_pins.snapshot().into_iter().next().unwrap();
                    assert_eq!(handle.tcp_flow_pins.release_for_test(key), Some(true));
                }
                if relay_fails {
                    socket2::SockRef::from(&upstream).set_linger(Some(Duration::ZERO))?;
                    drop(upstream);
                } else {
                    upstream.shutdown().await?;
                    client.shutdown().await?;
                }
                let result = serving.await?;
                assert_eq!(result.is_err(), retirement_fails);
                let counters = manager.score_budget_counters("score", SelectionNetwork::Tcp);
                assert_eq!(counters.business_starts, 2);
                assert_eq!(counters.trial_starts, 0);
                assert_eq!(handle.stats.snapshot()["score"].errors, 0);
                if retirement_fails {
                    assert!(
                        tokio::time::timeout(Duration::from_millis(20), async {
                            tokio::select! {
                                accepted = proxies[0].accept() => accepted,
                                accepted = proxies[1].accept() => accepted,
                            }
                        })
                        .await
                        .is_err(),
                        "failed retirement must not replenish the pool"
                    );
                }
                let runtime = handle.published.load().runtime_registry.clone();
                runtime.shutdown().await;
                plane.udp_pool.shutdown().await;
                handle.retirement.sink.lock().take();
                removals.await?;
                assert_eq!(removal_errors.try_recv().is_ok(), retirement_fails);
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn client_reset_preserves_score_availability_but_upstream_reset_revokes_target() {
    use crate::group::{ScoreOutcome, ScoreVerificationState};
    use std::sync::atomic::AtomicU64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        (client.unwrap(), server.unwrap().0)
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        for client_reset in [true, false] {
            let node = Node::from_share_link("socks5://127.0.0.1:1080#relay").unwrap();
            let group = honk_config::group::Group {
                name: "score".into(),
                policy: honk_config::group::GroupPolicy::Score,
                nodes: vec![node.id],
                ..Default::default()
            };
            let manager = crate::group::GroupManager::new(&[group], std::slice::from_ref(&node));
            let address = "127.0.0.1:443".parse().unwrap();
            let context = tcp_score_context(address, None, IpVersion::V4);
            let feedback = || {
                manager
                    .score_route_for_node(node.id, context.clone())
                    .unwrap()
            };
            crate::observe::meter::CoreFlowMeter::admit(&feedback())
                .unwrap()
                .finish(ScoreOutcome::Timeout);
            for _ in 0..4 {
                let seed = crate::observe::meter::CoreFlowMeter::admit(&feedback()).unwrap();
                seed.setup_succeeded();
                seed.tx(1);
                seed.rx(1);
                seed.finish(ScoreOutcome::Cancelled);
            }
            let snapshot = || {
                manager
                    .score_verification_for_network("score", SelectionNetwork::Tcp)
                    .unwrap()
                    .1
            };
            let before = snapshot();
            assert_eq!(before.state, ScoreVerificationState::ObservedUsable);
            drop(manager.selection_plan_for_target("score", &context));
            let before_counts = manager.score_verification_counters("score", SelectionNetwork::Tcp);
            assert_eq!(
                (
                    before_counts.usable_selections,
                    before_counts.provisional_selections
                ),
                (1, 0)
            );
            let reporter = crate::observe::meter::CoreFlowMeter::admit(&feedback()).unwrap();
            reporter.setup_succeeded();
            let progress = relay::RelayProgress {
                upload: Arc::new(AtomicU64::new(0)),
                download: Arc::new(AtomicU64::new(0)),
                outbound: None,
                first_response: None,
                on_transfer: Some(Arc::new({
                    let reporter = reporter.clone();
                    move |up, down| {
                        reporter.tx(up);
                        reporter.rx(down);
                    }
                })),
            };
            let (mut client, relay_client) = pair().await;
            let (relay_upstream, mut upstream) = pair().await;
            let running = tokio::spawn(relay::splice::relay_auto(
                relay_client,
                relay_upstream,
                address,
                address,
                Some(progress),
                None,
            ));
            client.write_all(b"q").await.unwrap();
            assert_eq!(upstream.read_u8().await.unwrap(), b'q');
            upstream.write_all(b"r").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'r');
            let reset = if client_reset { client } else { upstream };
            socket2::SockRef::from(&reset)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(reset);
            let error = running.await.unwrap().unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .unwrap()
                    .raw_os_error(),
                Some(libc::ECONNRESET)
            );
            let outcome = tcp_relay_score_outcome(&error);
            assert_eq!(
                outcome,
                if client_reset {
                    ScoreOutcome::Cancelled
                } else {
                    ScoreOutcome::Io(std::io::ErrorKind::ConnectionReset)
                }
            );
            reporter.finish(outcome);
            let after = snapshot();
            // A target reset cannot erase the node's factual aggregate RX.
            assert_eq!(after.state, ScoreVerificationState::ObservedUsable);
            drop(manager.selection_plan_for_target("score", &context));
            let after_counts = manager.score_verification_counters("score", SelectionNetwork::Tcp);
            assert_eq!(
                (
                    after_counts.usable_selections - before_counts.usable_selections,
                    after_counts.provisional_selections - before_counts.provisional_selections,
                ),
                (1, 0),
                "one target reset cannot invalidate factual node availability"
            );
        }
    })
    .await
    .expect("reset must terminate the relay without waiting for idle cleanup");
}

#[tokio::test]
async fn sniff_prefix_reports_accepted_bytes_before_write_failure() {
    use tokio::io::AsyncReadExt;
    let (mut writer, mut reader) = tokio::io::duplex(3);
    let mut accepted = 0;
    let (result, ()) = tokio::join!(
        write_sniff_prefix(&mut writer, b"prefix", |bytes| accepted += bytes),
        async move {
            let mut prefix = [0; 3];
            reader.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"pre");
            drop(reader);
        },
    );
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(accepted, 3);
}

#[test]
fn tcp_score_context_uses_target_family_not_health_family() {
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let context = tcp_score_context(target, Some("example.com"), IpVersion::V6);

    assert_eq!(context.target_family, Some(IpVersion::V4));
    assert_eq!(context.health_family, IpVersion::V6);
    assert_eq!(
        context.target,
        Some(crate::group::ScoreTarget::domain("example.com", 443))
    );
}

#[test]
fn tcp_candidates_keep_first_row_per_dial_path() {
    use crate::control::reload::{OutboundConstraint, resolve_outbound_plan_for_target};
    use honk_outbound::group::{DialKey, ScoreAttribution};

    let node = Node::from_share_link("socks5://127.0.0.1:1080#shared").unwrap();
    let exit = Node::from_share_link("socks5://127.0.0.1:1081#exit").unwrap();
    let mut groups = ["outer", "duplicate", "via"]
        .map(|name| Group {
            name: name.into(),
            policy: GroupPolicy::Score,
            final_outbound: Some("leaf".into()),
            exit: (name == "via").then(|| exit.name.clone()),
            ..Default::default()
        })
        .to_vec();
    groups.push(Group {
        name: "leaf".into(),
        policy: GroupPolicy::Score,
        nodes: vec![node.id],
        ..Default::default()
    });
    let config = Config {
        nodes: vec![node.clone(), exit.clone()],
        groups,
        ..Default::default()
    };
    let manager = GroupManager::new(&config.groups, &config.nodes);
    let context = tcp_score_context("192.0.2.1:443".parse().unwrap(), None, IpVersion::V4);
    let resolve = |name| {
        resolve_outbound_plan_for_target(&config, &manager, name, &context, OutboundConstraint::Any)
    };
    let mut plan = resolve("outer");
    plan.mode = SelectionPlanMode::ColdUrlTest;
    for name in ["via", "duplicate"] {
        let extra = resolve(name);
        assert_eq!(extra.candidates.len(), 1);
        plan.candidates.extend(extra.candidates);
    }
    assert_eq!(plan.candidates.len(), 3);
    let bare = DialKey::Node(node.id);
    assert_eq!(
        plan.candidates[2].target.key(),
        bare,
        "fixture must repeat the bare key"
    );

    retain_tcp_candidates(&mut plan.candidates, 3, None);
    assert_eq!(plan.candidates.len(), 2);
    assert_eq!(plan.mode, SelectionPlanMode::ColdUrlTest);
    assert_eq!(plan.health_family, IpVersion::V4);
    assert_eq!(plan.candidates[0].target.key(), bare);
    let via = plan.candidates[1].target.key();
    let DialKey::Route(route) = via else {
        panic!("the same leaf through the exit must keep its own dial key");
    };
    assert_eq!(plan.candidates[1].target.node.id, node.id);
    assert_eq!(route.leaf(), node.id);
    assert_eq!(route.hops(), [node.id, exit.id]);

    for (row, (key, root)) in plan.candidates.iter().zip([(bare, "outer"), (via, "via")]) {
        assert_eq!(row.target.key(), key);
        let attempt = row.feedback.as_ref().unwrap();
        assert_eq!(attempt.context(), &context);
        assert_eq!(
            attempt.attributions().cloned().collect::<Vec<_>>(),
            [root, "leaf"].map(|group| ScoreAttribution {
                group: group.into(),
                node_id: node.id,
            })
        );
        assert_eq!(row.selection_chain, [root, "leaf", "shared"]);
        assert_eq!(row.final_owners, [root]);
    }
}

#[test]
fn timeout_helper_finishes_started_reporter_before_abort_drop() {
    let nodes = [
        Node {
            id: uuid::Uuid::new_v4(),
            name: "a".into(),
            ..Default::default()
        },
        Node {
            id: uuid::Uuid::new_v4(),
            name: "b".into(),
            ..Default::default()
        },
    ];
    let group = honk_config::group::Group {
        name: "score".into(),
        policy: honk_config::group::GroupPolicy::Score,
        nodes: nodes.iter().map(|node| node.id).collect(),
        ..Default::default()
    };
    let manager = crate::group::GroupManager::new(&[group], &nodes);
    let context = tcp_score_context("192.0.2.1:443".parse().unwrap(), None, IpVersion::V4);
    let feedback = manager
        .score_route_for_node(nodes[0].id, context.clone())
        .unwrap();
    let fresh = || {
        manager
            .score_route_for_node(nodes[0].id, context.clone())
            .unwrap()
    };
    let reporters = vec![(
        crate::observe::meter::CoreFlowMeter::admit(&feedback).unwrap(),
        false,
    )];
    for _ in 0..2 {
        let f = crate::observe::meter::CoreFlowMeter::admit(&fresh()).unwrap();
        f.finish(crate::group::ScoreOutcome::Timeout);
    }
    timeout_started_score_reporters(reporters, false);

    assert_eq!(
        manager.selection_plan_for_target("score", &context).entries[0]
            .node
            .id,
        nodes[1].id
    );
}

async fn scored_deadline_attempt(
    node: &Node,
    registry: ProxyRegistry,
    generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    deadline: tokio::time::Instant,
) -> anyhow::Result<()> {
    let control = crate::control::tests::support::control_plane(Config {
        nodes: vec![node.clone()],
        groups: vec![Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: vec![node.id],
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut handle = control.spawn_handle();
    handle.proxy_registry = Arc::new(registry);
    let manager = handle.published.load().group_manager.clone();
    let target = "192.0.2.1:443".parse().unwrap();
    let context = tcp_score_context(target, None, IpVersion::V4);
    let mut row = ResolvedCandidate::unscored(OwnedTarget::node(node.clone()));
    row.feedback = Some(
        manager
            .score_route_for_group("score", node.id, context)
            .unwrap(),
    );
    let result = handle
        .race_candidates(
            &[row],
            target,
            None,
            "score",
            crate::stats::OutboundKind::Group,
            None,
            Duration::from_secs(3),
            deadline,
            generation,
            &manager,
            IpVersion::V4,
            Default::default(),
            false,
            &ConnectionObservation::default(),
        )
        .await;
    let report = manager.score_runtime_telemetry("score", std::time::Instant::now());
    assert_eq!(report.member(node.id).1.unwrap().fail_streak, 0);
    assert!(matches!(result?, (None, Some(dial::DialFailure::Deadline))));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn tcp_dns_ready_fence() {
    use honk_outbound::bootstrap::{self, NodeHostLookup, NodeHostResolver};
    use honk_outbound::proxy::{PacketRejection, packet_rejection};
    use tokio::time::{Instant, advance};
    if crate::test_support::run_exact_in_child(
        "HONK_DRAIN_DNS_CHILD",
        "control::connection::tcp::score_tests::tcp_dns_ready_fence",
    ) {
        return;
    }
    struct Resolver(parking_lot::Mutex<Option<NodeHostLookup>>);
    impl NodeHostResolver for Resolver {
        fn lookup(&self, host: &str) -> Option<NodeHostLookup> {
            assert_eq!(host, "ready.invalid");
            self.0.lock().take()
        }
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let node =
        Node::from_share_link(&format!("socks5://ready.invalid:{}#dns", addr.port())).unwrap();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
            .unwrap(),
    );
    for (budget, lag, refuse) in [
        (4000, 3, true),
        (4000, 3, false),
        (8998, 7, true),
        (8998, 7, false),
    ] {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let resolver = Arc::new(Resolver(parking_lot::Mutex::new(Some(Box::pin(
            async move { rx.await.unwrap() },
        )))));
        bootstrap::set_node_host_resolver(Some(resolver.clone()));
        let deadline = Instant::now() + Duration::from_millis(budget);
        let mut attempt = std::pin::pin!(scored_deadline_attempt(
            &node,
            ProxyRegistry::default_resolver().unwrap(),
            &generation,
            deadline
        ));
        assert!(futures::poll!(&mut attempt).is_pending());
        assert!(
            resolver.0.lock().is_none(),
            "must reach DNS before deadline"
        );
        advance(Duration::from_millis(budget - 1)).await;
        tx.send(if refuse {
            Err(PacketRejection::Policy.into())
        } else {
            Ok(vec![addr.ip()])
        })
        .unwrap();
        advance(Duration::from_millis(lag)).await;
        let result = attempt.await;
        if refuse {
            assert_eq!(
                packet_rejection(&result.unwrap_err()),
                Some(PacketRejection::Policy)
            );
        } else {
            result.unwrap();
        }
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "late DNS connect"
        );
    }
}

#[tokio::test]
async fn tcp_addr2_waiter_fence() {
    use honk_outbound::proxy::{PacketRejection, ProtocolEntry, TcpOutbound, packet_rejection};
    use honk_outbound::util::connect_marked_resolved;
    use tokio::sync::Notify;
    use tokio::time::{Instant, advance};
    struct Pair {
        first: SocketAddr,
        second: SocketAddr,
        queued: Notify,
        refuse: Notify,
    }
    #[async_trait::async_trait]
    impl TcpOutbound for Pair {
        async fn dial(
            &self,
            _: &Node,
            _: SocketAddr,
            _: Option<&str>,
            timeout: Duration,
        ) -> anyhow::Result<crate::proxy::ProxyStream> {
            let _first = connect_marked_resolved(&[self.first], None, timeout).await?;
            let addrs = [self.second];
            let mut second = std::pin::pin!(connect_marked_resolved(&addrs, None, timeout));
            assert!(futures::poll!(&mut second).is_pending());
            self.queued.notify_one();
            tokio::select! {
                biased;
                _ = &mut second => panic!("late addr2 connect completed"),
                _ = self.refuse.notified() => Err(PacketRejection::Policy.into()),
            }
        }
    }
    let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    second.set_nonblocking(true).unwrap();
    let pair = Arc::new(Pair {
        first: first.local_addr().unwrap(),
        second: second.local_addr().unwrap(),
        queued: Notify::new(),
        refuse: Notify::new(),
    });
    let node = Node::from_share_link("socks5://127.0.0.1:1080#dual").unwrap();
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(node.protocol(), pair.clone()));
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(
            std::slice::from_ref(&node),
            2,
            None,
        )
        .unwrap()
        .0,
    );
    let held = generation.acquire_dial_permit().await;
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut attempt = std::pin::pin!(scored_deadline_attempt(
        &node,
        registry,
        &generation,
        deadline
    ));
    tokio::select! {
        _ = pair.queued.notified() => (),
        _ = &mut attempt => panic!("second address never queued"),
    }
    tokio::time::pause();
    advance(deadline - Instant::now() + Duration::from_millis(1)).await;
    drop(held);
    pair.refuse.notify_one();
    advance(Duration::from_millis(1)).await;
    let result = attempt.await;
    assert!(
        matches!(second.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "late addr2 connect"
    );
    assert_eq!(
        packet_rejection(&result.unwrap_err()),
        Some(PacketRejection::Policy)
    );
}
#[tokio::test]
async fn deadline_fences_waiting_retry_but_drains_started_refusal() {
    use honk_outbound::proxy::{PacketRejection, ProtocolEntry, TcpOutbound};
    use tokio::time::{Instant, advance};
    struct Refuse(SocketAddr, tokio::sync::Notify);
    #[async_trait::async_trait]
    impl TcpOutbound for Refuse {
        async fn dial(
            &self,
            _: &Node,
            _: SocketAddr,
            _: Option<&str>,
            timeout: Duration,
        ) -> anyhow::Result<crate::proxy::ProxyStream> {
            let _socket =
                honk_outbound::util::connect_marked_resolved(&[self.0], None, timeout).await?;
            self.1.notified().await;
            Err(PacketRejection::Policy.into())
        }
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let refuse = Arc::new(Refuse(listener.local_addr().unwrap(), Default::default()));
    let nodes = [1080, 1081].map(|port| {
        Node::from_share_link(&format!("socks5://127.0.0.1:{port}#proxy-{port}")).unwrap()
    });
    let control = crate::control::tests::support::control_plane(Config {
        nodes: nodes.to_vec(),
        groups: vec![Group {
            name: "score".into(),
            nodes: nodes.iter().map(|n| n.id).collect(),
            policy: GroupPolicy::Score,
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut handle = control.spawn_handle();
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(nodes[0].protocol(), refuse.clone()));
    handle.proxy_registry = Arc::new(registry);
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&nodes, 2, None)
            .unwrap()
            .0,
    );
    let manager = handle.published.load().group_manager.clone();
    let target = "192.0.2.1:443".parse().unwrap();
    let context = tcp_score_context(target, None, IpVersion::V4);
    for (case, budget, lag) in [
        ("retry", 4000, 1),
        ("retry", 8998, 5),
        ("sibling", 4000, 1),
        ("capacity", 4000, 1),
    ] {
        let held = generation.acquire_dial_permit().await;
        let mut rows = Vec::new();
        let _other = if case == "sibling" {
            rows.push(ResolvedCandidate::unscored(OwnedTarget::node(
                nodes[0].clone(),
            )));
            None
        } else {
            Some(generation.acquire_dial_permit().await)
        };
        let mut retry = ResolvedCandidate::unscored(OwnedTarget::node(nodes[1].clone()));
        retry.feedback = Some(
            manager
                .score_route_for_group("score", nodes[1].id, context.clone())
                .unwrap(),
        );
        rows.push(retry);
        let native = ConnectionObservation::default();
        tokio::time::pause();
        let deadline = Instant::now() + Duration::from_millis(budget);
        let mut race = std::pin::pin!(handle.race_candidates(
            &rows,
            target,
            None,
            "score",
            crate::stats::OutboundKind::Group,
            None,
            Duration::from_secs(if case == "capacity" { 1 } else { 3 }),
            deadline,
            &generation,
            &manager,
            IpVersion::V4,
            Default::default(),
            false,
            &native,
        ));
        assert!(futures::poll!(&mut race).is_pending());
        if case == "sibling" {
            listener.accept().expect("sibling started before deadline");
            refuse.1.notify_one();
        }
        advance(Duration::from_millis(budget + 1)).await;
        drop(held);
        advance(Duration::from_millis(lag)).await;
        let result = race.await;
        tokio::time::resume();
        if case == "retry" {
            assert!(
                matches!(result, Ok((None, Some(dial::DialFailure::Deadline)))),
                "queued deadline: budget={budget}"
            );
        } else {
            let expected = if case == "capacity" {
                PacketRejection::Capacity
            } else {
                PacketRejection::Policy
            };
            assert_eq!(
                result
                    .err()
                    .as_ref()
                    .and_then(honk_outbound::proxy::packet_rejection),
                Some(expected)
            );
        }
        let report = manager.score_runtime_telemetry("score", std::time::Instant::now());
        assert_eq!(
            report.member(nodes[1].id).1.unwrap().fail_streak,
            0,
            "{case}"
        );
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "late physical start: {case}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn fresh_dial_only_promotes_the_selected_winner_not_a_drained_loser() {
    struct DelayedSuccess(Arc<std::sync::atomic::AtomicUsize>);
    #[async_trait::async_trait]
    impl honk_outbound::proxy::TcpOutbound for DelayedSuccess {
        async fn dial(
            &self,
            _: &Node,
            target: SocketAddr,
            _: Option<&str>,
            _: Duration,
        ) -> anyhow::Result<crate::proxy::ProxyStream> {
            tokio::task::yield_now().await;
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(crate::proxy::ProxyStream::new(
                Box::new(tokio::io::duplex(1).0),
                target,
                None,
            ))
        }
    }
    let nodes = [1080, 1081].map(|port| {
        Node::from_share_link(&format!("socks5://127.0.0.1:{port}#proxy-{port}")).unwrap()
    });
    let control = crate::control::tests::support::control_plane(Config {
        nodes: nodes.to_vec(),
        ..Default::default()
    });
    let mut handle = control.spawn_handle();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut registry = ProxyRegistry::new();
    registry.register(honk_outbound::proxy::ProtocolEntry::new(
        nodes[1].protocol(),
        Arc::new(DelayedSuccess(calls.clone())),
    ));
    handle.proxy_registry = Arc::new(registry);
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&nodes, 1, None)
            .unwrap()
            .0,
    );
    let group = Group {
        name: "score".into(),
        policy: GroupPolicy::Score,
        nodes: nodes.iter().map(|n| n.id).collect(),
        idle_timeout: Some(0),
        ..Default::default()
    };
    let manager = crate::group::GroupManager::new(&[group], &nodes);
    let target = "192.0.2.1:443".parse().unwrap();
    let context = tcp_score_context(target, None, IpVersion::V4);
    let winner = || {
        manager.selection_plan_for_target("score", &context).entries[0]
            .node
            .id
    };
    assert_eq!(winner(), nodes[0].id);
    for expired in [true, false] {
        let mut row = ResolvedCandidate::unscored(OwnedTarget::node(nodes[1].clone()));
        row.feedback = Some(
            manager
                .score_route_for_group("score", nodes[1].id, context.clone())
                .unwrap(),
        );
        let native = ConnectionObservation::default();
        let race = handle.race_candidates(
            std::slice::from_ref(&row),
            target,
            None,
            "score",
            crate::stats::OutboundKind::Group,
            None,
            Duration::from_secs(5),
            tokio::time::Instant::now() + Duration::from_secs(1),
            &generation,
            &manager,
            IpVersion::V4,
            Default::default(),
            false,
            &native,
        );
        let mut race = std::pin::pin!(race);
        assert!(futures::poll!(&mut race).is_pending());
        if expired {
            tokio::time::advance(Duration::from_secs(2)).await;
        }
        let (picked, _) = race.await.unwrap();
        assert_eq!(picked.is_some(), !expired);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::Relaxed),
            if expired { 1 } else { 2 }
        );
        assert_eq!(
            winner(),
            nodes[usize::from(!expired)].id,
            "expired={expired}"
        );
    }
}
