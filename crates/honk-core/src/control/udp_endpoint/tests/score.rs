use super::*;
use honk_config::group::{Group, GroupPolicy};
use honk_config::node::Node;
use honk_outbound::group::{
    GroupManager, ScoreSelectionContext, ScoreVerificationState, SelectionNetwork,
};

#[tokio::test]
async fn accepted_udp_progress_changes_selection_before_endpoint_finishes() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client.local_addr().unwrap();
    let outbound = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let outbound_addr = outbound.local_addr().unwrap();
    let nodes = [
        Node {
            name: "control".into(),
            id: OTHER_NODE_ID,
            ..Default::default()
        },
        Node {
            name: "live".into(),
            id: TEST_NODE_ID,
            ..Default::default()
        },
    ];
    let manager = GroupManager::new(
        &[Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        }],
        &nodes,
    );
    let context = ScoreSelectionContext {
        network: SelectionNetwork::Udp,
        probe_domain: honk_outbound::alive::ProbeDomain::DataUdp,
        target_family: Some(honk_outbound::alive::IpVersion::V4),
        health_family: honk_outbound::alive::IpVersion::V4,
        target: Some(target.into()),
    };
    let reporter = crate::observe::meter::CoreFlowMeter::admit(
        &(manager.score_route_for_node(TEST_NODE_ID, context).unwrap()),
    )
    .unwrap();
    reporter.setup_succeeded();
    let endpoint = Arc::new(UdpEndpoint::new_scored(
        transport(outbound, target),
        target,
        false,
        TEST_NODE_ID,
        honk_outbound::alive::IpVersion::V4,
        Some(reporter),
    ));
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let payload = vec![0x5a; 32 * 1024];
    let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let mut lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client_addr,
        target,
        &payload,
        permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("live flow must reserve a fresh endpoint"),
    };
    let mut driver = pool.spawn_driver(
        honk_datapath::ScopeId::HOST,
        client_addr,
        target,
        lease.generation(),
        lease.decision_token(),
        Arc::clone(&endpoint),
        lease.take_queue_receiver().unwrap(),
        ReplySocket::loopback(ScopeId::HOST).await,
        Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        Arc::clone(&stats),
        stats.outbound_tracker("live", crate::stats::OutboundKind::Node),
    );
    driver.wait_ready().await.unwrap();
    assert!(lease.commit_ready(Arc::clone(&endpoint)));
    driver.start(lease.take_first().unwrap()).unwrap();
    drop(lease);
    driver.wait_first_ack().await.unwrap();
    let mut buf = vec![0; payload.len()];
    for index in 0..4 {
        if index != 0 {
            let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
            assert!(matches!(
                pool.reserve_or_enqueue(
                    honk_datapath::ScopeId::HOST,
                    client_addr,
                    target,
                    &payload,
                    permit,
                    &stats
                ),
                EndpointReservation::Enqueued
            ));
        }
        let (len, peer) = tokio::time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, outbound_addr);
        assert_eq!(&buf[..len], payload);
    }
    server.send_to(b"r", outbound_addr).await.unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..len], b"r");
    let coverage = || {
        manager
            .score_verification_for_network("score", SelectionNetwork::Udp)
            .unwrap()
            .1
            .members
            .into_iter()
            .find(|m| m.node_id == TEST_NODE_ID)
            .unwrap()
            .usable
    };
    assert!(
        coverage(),
        "a delivered reply after committed sends is visible before retirement"
    );
    endpoint.finish_score(ScoreOutcome::Success);
    endpoint.finish_score(ScoreOutcome::Io(io::ErrorKind::ConnectionReset));
    assert!(coverage());
    assert!(pool.shutdown().await.joined);
}

#[tokio::test]
async fn delivered_udp_reply_restores_incumbent_protection_before_endpoint_finishes() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let mut clients = Vec::new();
    let mut endpoints = Vec::new();
    let mut drivers = Vec::new();
    let nodes = [
        Node {
            name: "live".into(),
            id: TEST_NODE_ID,
            ..Default::default()
        },
        Node {
            name: "challenger".into(),
            id: OTHER_NODE_ID,
            ..Default::default()
        },
    ];
    let manager = GroupManager::new(
        &[Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        }],
        &nodes,
    );
    let context = ScoreSelectionContext {
        network: SelectionNetwork::Udp,
        probe_domain: honk_outbound::alive::ProbeDomain::DataUdp,
        target_family: Some(honk_outbound::alive::IpVersion::V4),
        health_family: honk_outbound::alive::IpVersion::V4,
        target: Some(target.into()),
    };
    let aggregate = ScoreSelectionContext::aggregate(
        SelectionNetwork::Udp,
        honk_outbound::alive::ProbeDomain::DataUdp,
        honk_outbound::alive::IpVersion::V4,
    );
    assert_eq!(
        manager
            .selection_plan_for_target("score", &aggregate)
            .entries[0]
            .node
            .id,
        TEST_NODE_ID,
    );
    let feedback = || {
        manager
            .score_route_for_node(TEST_NODE_ID, context.clone())
            .unwrap()
    };
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
    for flow in 0..4 {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let outbound = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let outbound_addr = outbound.local_addr().unwrap();
        let reporter = crate::observe::meter::CoreFlowMeter::admit(&feedback()).unwrap();
        reporter.setup_succeeded();
        let endpoint = Arc::new(UdpEndpoint::new_scored(
            transport(outbound, target),
            target,
            false,
            TEST_NODE_ID,
            honk_outbound::alive::IpVersion::V4,
            Some(reporter),
        ));
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let mut lease = match pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client_addr,
            target,
            b"q",
            permit,
            &stats,
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("each recovery flow must reserve a distinct endpoint"),
        };
        let mut driver = pool.spawn_driver(
            honk_datapath::ScopeId::HOST,
            client_addr,
            target,
            lease.generation(),
            lease.decision_token(),
            Arc::clone(&endpoint),
            lease.take_queue_receiver().unwrap(),
            ReplySocket::loopback(ScopeId::HOST).await,
            Arc::clone(&alive),
            Arc::clone(&stats),
            stats.outbound_tracker("live", crate::stats::OutboundKind::Node),
        );
        tokio::time::timeout(Duration::from_secs(1), driver.wait_ready())
            .await
            .unwrap()
            .unwrap();
        assert!(lease.commit_ready(Arc::clone(&endpoint)));
        driver.start(lease.take_first().unwrap()).unwrap();
        drop(lease);
        tokio::time::timeout(Duration::from_secs(1), driver.wait_first_ack())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0; 8];
        let (len, peer) = tokio::time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, outbound_addr);
        assert_eq!(&buf[..len], b"q");

        if flow == 3 {
            for _ in 0..3 {
                crate::observe::meter::CoreFlowMeter::admit(&feedback())
                    .unwrap()
                    .finish(ScoreOutcome::NodeFailure);
            }
        }
        server.send_to(b"r", outbound_addr).await.unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..len], b"r");
        assert_eq!(endpoint.upload.load(Ordering::Relaxed), 1);
        assert_eq!(endpoint.download.load(Ordering::Relaxed), 1);
        assert!(!endpoint.dead.load(Ordering::Acquire));
        if flow == 3 {
            assert_eq!(
                manager.get_score_selection_for_network("score", SelectionNetwork::Udp),
                Some("challenger".into())
            );
            assert!(crate::observe::meter::CoreFlowMeter::admit(&feedback()).is_err());
        }
        clients.push(client);
        endpoints.push(endpoint);
        drivers.push(driver);
    }
    assert_eq!(pool.driver_count(), 4);
    assert!(
        endpoints
            .iter()
            .all(|endpoint| !endpoint.dead.load(Ordering::Acquire))
    );
    assert!(pool.shutdown().await.joined);
}

#[tokio::test]
async fn four_live_udp_drivers_establish_observed_usability_before_retirement() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let node = Node::from_share_link("socks5://127.0.0.1:1080#live").unwrap();
    let manager = GroupManager::new(
        &[Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: vec![node.id],
            ..Default::default()
        }],
        std::slice::from_ref(&node),
    );
    let context = ScoreSelectionContext {
        network: SelectionNetwork::Udp,
        probe_domain: honk_outbound::alive::ProbeDomain::DataUdp,
        target_family: Some(honk_outbound::alive::IpVersion::V4),
        health_family: honk_outbound::alive::IpVersion::V4,
        target: Some(target.into()),
    };
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
    let mut clients = Vec::new();
    let mut endpoints = Vec::new();
    let mut drivers = Vec::new();
    for flow in 0..4 {
        let request: &[u8] = if flow == 1 { b"" } else { b"q" };
        let reply: &[u8] = if flow == 2 { b"" } else { b"r" };
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let outbound = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let outbound_addr = outbound.local_addr().unwrap();
        let reporter = crate::observe::meter::CoreFlowMeter::admit(
            &(manager
                .score_route_for_group("score", node.id, context.clone())
                .unwrap()),
        )
        .unwrap();
        reporter.setup_succeeded();
        let endpoint = Arc::new(UdpEndpoint::new_scored(
            transport(outbound, target),
            target,
            false,
            node.id,
            honk_outbound::alive::IpVersion::V4,
            Some(reporter),
        ));
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let mut lease = match pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            client_addr,
            target,
            request,
            permit,
            &stats,
        ) {
            EndpointReservation::Initializing(lease) => lease,
            _ => panic!("each client must reserve a distinct scored endpoint"),
        };
        let mut driver = pool.spawn_driver(
            honk_datapath::ScopeId::HOST,
            client_addr,
            target,
            lease.generation(),
            lease.decision_token(),
            Arc::clone(&endpoint),
            lease.take_queue_receiver().unwrap(),
            ReplySocket::loopback(ScopeId::HOST).await,
            Arc::clone(&alive),
            Arc::clone(&stats),
            stats.outbound_tracker("live", crate::stats::OutboundKind::Node),
        );
        tokio::time::timeout(Duration::from_secs(1), driver.wait_ready())
            .await
            .unwrap()
            .unwrap();
        assert!(lease.commit_ready(Arc::clone(&endpoint)));
        driver.start(lease.take_first().unwrap()).unwrap();
        drop(lease);
        tokio::time::timeout(Duration::from_secs(1), driver.wait_first_ack())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0; 8];
        for packet in 0..if flow == 0 { 4 } else { 1 } {
            if packet != 0 {
                tokio::time::sleep(Duration::from_millis(1100)).await;
                let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
                assert!(matches!(
                    pool.reserve_or_enqueue(
                        honk_datapath::ScopeId::HOST,
                        client_addr,
                        target,
                        request,
                        permit,
                        &stats
                    ),
                    EndpointReservation::Enqueued
                ));
            }
            let (len, peer) =
                tokio::time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(peer, outbound_addr);
            assert_eq!(&buf[..len], request);
            server.send_to(reply, peer).await.unwrap();
            let (len, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..len], reply);
            assert!(
                endpoint.score_reporter.as_ref().unwrap().confirmed_reply(),
                "unconfirmed flow {flow}"
            );
            if flow < 3 {
                let (_, report) = manager
                    .score_verification_for_network("score", SelectionNetwork::Udp)
                    .unwrap();
                assert_eq!(report.state, ScoreVerificationState::ObservedUsable);
            }
        }
        clients.push(client);
        endpoints.push(endpoint);
        drivers.push(driver);
    }
    let counters = manager.score_verification_counters("score", SelectionNetwork::Udp);
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let (_, report) = manager
                .score_verification_for_network("score", SelectionNetwork::Udp)
                .unwrap();
            if report.state == ScoreVerificationState::ObservedUsable {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("four delivered live replies must establish public observed usability");
    assert_eq!(
        manager.score_verification_counters("score", SelectionNetwork::Udp),
        counters
    );
    assert_eq!(pool.driver_count(), 4);
    assert!(
        endpoints
            .iter()
            .all(|endpoint| !endpoint.dead.load(Ordering::Acquire))
    );
    assert!(pool.shutdown().await.joined);
}

#[tokio::test]
async fn quic_stall_terminal_invalidates_aggregate_without_changing_alive_congestion() {
    let target = make_addr("192.0.2.1", 443);
    let nodes = [
        Node {
            name: "stalled".into(),
            id: TEST_NODE_ID,
            ..Default::default()
        },
        Node {
            name: "survivor".into(),
            id: OTHER_NODE_ID,
            ..Default::default()
        },
    ];
    let manager = GroupManager::new(
        &[Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        }],
        &nodes,
    );
    let context = ScoreSelectionContext {
        network: SelectionNetwork::Udp,
        probe_domain: honk_outbound::alive::ProbeDomain::DataUdp,
        target_family: Some(honk_outbound::alive::IpVersion::V4),
        health_family: honk_outbound::alive::IpVersion::V4,
        target: Some(target.into()),
    };
    let aggregate = ScoreSelectionContext::aggregate(
        context.network,
        context.probe_domain,
        context.health_family,
    );
    assert_eq!(
        manager
            .selection_plan_for_target("score", &aggregate)
            .entries[0]
            .node
            .id,
        TEST_NODE_ID,
    );
    for _ in 0..2 {
        let route = manager
            .score_route_for_node(TEST_NODE_ID, context.clone())
            .unwrap();
        crate::observe::meter::CoreFlowMeter::admit(&route)
            .unwrap()
            .finish(ScoreOutcome::NodeFailure);
    }
    let reporter = crate::observe::meter::CoreFlowMeter::admit(
        &(manager.score_route_for_node(TEST_NODE_ID, context).unwrap()),
    )
    .unwrap();
    reporter.setup_succeeded();
    let transport = Arc::new(ScriptedPacketTransport::new(
        target,
        [DriverSendAction::Congestion],
    ));
    transport.stall_episode.set(42).unwrap();
    let endpoint = Arc::new(UdpEndpoint::new_scored(
        transport,
        target,
        false,
        TEST_NODE_ID,
        honk_outbound::alive::IpVersion::V4,
        Some(reporter),
    ));
    let pool = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
    let client = make_addr("127.0.0.1", 12345);
    let (first, queue_rx) = reserve_driver_packets(&pool, &stats, client, target, b"q", &[]);
    let (first_ack, ack) = oneshot::channel();
    let terminal = super::super::run_endpoint_driver(
        UdpDriverContext {
            bare_idle: None,
            endpoint: Arc::clone(&endpoint),
            queue_rx,
            reply_socket: ReplySocket::loopback(ScopeId::HOST).await,
            foreign_replies: ForeignReplySockets::for_one_endpoint(),
            client_addr: client,
            client_dst: target,
            alive_set: Arc::clone(&alive),
            outbound_tracker: stats.outbound_tracker("stalled", crate::stats::OutboundKind::Node),
            stats,
            health_family: honk_outbound::alive::IpVersion::V4,
        },
        UdpDriverStart {
            first,
            followers: Vec::new(),
        },
        |result| drop(first_ack.send(result)),
    )
    .await;
    endpoint.finish_score(terminal.outcome);
    assert_eq!(
        manager
            .peek_selection_plan_for_domain(
                "score",
                aggregate.probe_domain,
                aggregate.health_family,
            )
            .nodes[0]
            .id,
        OTHER_NODE_ID,
        "a proven shared carrier stall must invalidate the aggregate incumbent",
    );
    assert_eq!(terminal.outcome, ScoreOutcome::SharedNodeFailure(42));
    assert_eq!(
        terminal.result.unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        ack.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(!alive.store().has_probe_sample(
        TEST_NODE_ID,
        aggregate.probe_domain,
        aggregate.health_family,
    ));
}
