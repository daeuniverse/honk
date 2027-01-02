use super::*;
use honk_outbound::group::{GroupManager, ScoreVerificationState, SelectionNetwork};
use std::pin::Pin;
use std::task::Poll;

struct ScoreSourceFixture {
    events: mpsc::UnboundedReceiver<WireEvent>,
    wire_task: tokio::task::JoinHandle<()>,
    node: Node,
    generation: Arc<OutboundRuntimeRegistry>,
    runtime: Arc<honk_outbound::runtime::NodeRuntime>,
    client: UdpSocket,
    client_addr: SocketAddr,
    targets: [SocketAddr; 4],
    pool: Arc<UdpEndpointPool>,
    stats: Arc<StatsManager>,
    alive: Arc<honk_outbound::alive::AliveDialerSet>,
    manager: GroupManager,
}

impl ScoreSourceFixture {
    async fn new() -> Self {
        let (server, events, wire_task) = start_wire_peer().await;
        let (node, generation, runtime) = source_runtime(server, 4);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let sockets: [_; 4] =
            std::array::from_fn(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        let targets = sockets
            .each_ref()
            .map(|socket| socket.local_addr().unwrap());
        let pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
            4,
            Arc::new(SourceReplySocketFactory::new([ScopeId::HOST], sockets)),
        ));
        let stats = Arc::new(StatsManager::new());
        let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
        let manager = GroupManager::new(
            &[honk_config::group::Group {
                name: "score".into(),
                policy: honk_config::group::GroupPolicy::Score,
                nodes: vec![node.id],
                ..Default::default()
            }],
            std::slice::from_ref(&node),
        );
        Self {
            events,
            wire_task,
            node,
            generation,
            runtime,
            client,
            client_addr,
            targets,
            pool,
            stats,
            alive,
            manager,
        }
    }

    async fn prepare_flow(
        &self,
        target: SocketAddr,
    ) -> (
        Arc<UdpEndpoint>,
        Arc<SourceOwner>,
        impl Future<Output = super::super::driver::UdpDriverResult> + use<>,
        oneshot::Receiver<io::Result<()>>,
    ) {
        let mut lease = reserve_source(
            &self.pool,
            &self.stats,
            self.client_addr,
            target,
            self.node.id,
        );
        let attachment = attach_source(
            &self.pool,
            &self.generation,
            &self.runtime,
            self.client_addr,
            target,
            &self.alive,
            &self.stats,
        )
        .await;
        let owner = attachment.owner();
        let reporter = crate::observe::meter::CoreFlowMeter::admit(
            &(self
                .manager
                .score_route_for_group("score", self.node.id, score_context(target))
                .unwrap()),
        )
        .unwrap();
        reporter.setup_succeeded();
        let endpoint = source_endpoint(
            &self.pool,
            attachment,
            target,
            &self.stats,
            self.node.id,
            Some(reporter),
        );
        let queue_rx = lease.take_queue_receiver().unwrap();
        assert!(lease.commit_ready(Arc::clone(&endpoint)));
        let initial = UdpDriverStart {
            first: lease.take_first().unwrap(),
            followers: Vec::new(),
        };
        let (ack_tx, ack_rx) = oneshot::channel();
        let context = UdpDriverContext {
            bare_idle: None,
            reply_socket: Arc::clone(endpoint.source_reply_socket()),
            client_dst: endpoint.relay_addr,
            endpoint: Arc::clone(&endpoint),
            queue_rx,
            pool: Arc::new(UdpEndpointPool::with_capacity_limit(1)),
            client_addr: self.client_addr,
            alive_set: Arc::clone(&self.alive),
            outbound_tracker: self
                .stats
                .outbound_tracker("core-source-vless", crate::stats::OutboundKind::Node),
            stats: Arc::clone(&self.stats),
            health_family: honk_outbound::alive::IpVersion::V4,
        };
        (
            endpoint,
            owner,
            super::super::run_endpoint_driver(context, initial, |result| drop(ack_tx.send(result))),
            ack_rx,
        )
    }

    async fn shutdown(self) {
        assert!(self.pool.shutdown().await.joined);
        self.generation.shutdown().await;
        self.wire_task.abort();
        let _ = self.wire_task.await;
    }
}

async fn poll_once_pending<F: Future>(mut future: Pin<&mut F>) {
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

fn verification_state(manager: &GroupManager) -> ScoreVerificationState {
    manager
        .score_verification_for_network("score", SelectionNetwork::Udp)
        .unwrap()
        .1
        .state
}

#[tokio::test(flavor = "current_thread")]
async fn replies_before_send_ack_require_each_views_committed_send() {
    let mut fixture = ScoreSourceFixture::new().await;
    let mut replies = HashMap::new();
    let mut endpoints = Vec::new();
    let mut drivers = Vec::new();
    for target in fixture.targets {
        let (endpoint, _, driver, mut ack_rx) = fixture.prepare_flow(target).await;
        let mut driver = Box::pin(driver);
        poll_once_pending(driver.as_mut()).await;
        let frame = within(next_data_frame(&mut fixture.events, &mut replies)).await;
        assert_eq!(frame.target, Some(target));
        assert_eq!(frame.payload.as_deref(), Some(b"held".as_slice()));
        replies[&frame.connection]
            .send((target, b"r".to_vec()))
            .unwrap();
        let actual = receive_reply(&fixture.client).await;
        assert_eq!(actual, (b"r".to_vec(), target));
        assert_eq!(endpoint.download.load(Ordering::Relaxed), 1);
        assert_eq!(endpoint.upload.load(Ordering::Relaxed), 0);
        let observed = ack_rx.try_recv();
        assert!(matches!(observed, Err(oneshot::error::TryRecvError::Empty)));
        assert!(!endpoint.score_reporter.as_ref().unwrap().confirmed_reply());

        // The source receiver runs independently while this driver waits at writer ACK.
        poll_once_pending(driver.as_mut()).await;
        within(ack_rx).await.unwrap().unwrap();
        assert_eq!(endpoint.upload.load(Ordering::Relaxed), 4);
        assert!(endpoint.score_reporter.as_ref().unwrap().confirmed_reply());
        endpoints.push(endpoint);
        drivers.push(driver);
    }

    // No driver has completed, and no reporter has settled or lost its final handle.
    let observed = verification_state(&fixture.manager);
    assert_eq!(observed, ScoreVerificationState::ObservedUsable);
    for (index, endpoint) in endpoints.iter().enumerate() {
        endpoint.finish_score(if index % 2 == 0 {
            ScoreOutcome::Success
        } else {
            ScoreOutcome::Cancelled
        });
        endpoint.finish_score(ScoreOutcome::Success);
        endpoint.finish_score(ScoreOutcome::Cancelled);
    }
    let observed = verification_state(&fixture.manager);
    assert_eq!(observed, ScoreVerificationState::ObservedUsable);
    drop(drivers);
    drop(endpoints);
    fixture.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn reply_while_queued_for_source_gate_cannot_qualify_that_view() {
    let mut fixture = ScoreSourceFixture::new().await;
    let mut replies = HashMap::new();
    let mut endpoints: Vec<Arc<UdpEndpoint>> = Vec::new();
    let mut drivers = Vec::new();
    let mut connection = 0;
    for (index, target) in fixture.targets.into_iter().enumerate() {
        let (endpoint, _, driver, ack_rx) = fixture.prepare_flow(target).await;
        let mut driver = Box::pin(driver);
        let mut gate_send = (index == 3).then(|| {
            let gate_endpoint = Arc::clone(&endpoints[0]);
            Box::pin(async move { gate_endpoint.send_packet(b"gate", false).await })
        });
        if let Some(send) = &mut gate_send {
            poll_once_pending(send.as_mut()).await;
        }
        poll_once_pending(driver.as_mut()).await;
        let frame = within(next_data_frame(&mut fixture.events, &mut replies)).await;
        if index == 3 {
            assert_eq!(frame.target, Some(fixture.targets[0]));
            assert_eq!(frame.payload.as_deref(), Some(b"gate".as_slice()));
        } else {
            assert_eq!(frame.target, Some(target));
            assert_eq!(frame.payload.as_deref(), Some(b"held".as_slice()));
        }
        connection = frame.connection;
        replies[&connection].send((target, b"r".to_vec())).unwrap();
        let observed = receive_reply(&fixture.client).await;
        assert_eq!(observed, (b"r".to_vec(), target));
        assert_eq!(endpoint.download.load(Ordering::Relaxed), 1);
        assert_eq!(endpoint.upload.load(Ordering::Relaxed), 0);
        if let Some(send) = gate_send {
            // Keeping the sibling future unpolled holds the real source send gate.
            send.await.unwrap();
            poll_once_pending(driver.as_mut()).await;
            let frame = within(next_data_frame(&mut fixture.events, &mut replies)).await;
            assert_eq!(frame.target, Some(target));
            assert_eq!(frame.payload.as_deref(), Some(b"held".as_slice()));
        }
        poll_once_pending(driver.as_mut()).await;
        within(ack_rx).await.unwrap().unwrap();
        assert_eq!(endpoint.upload.load(Ordering::Relaxed), 4);
        assert_eq!(
            endpoint.score_reporter.as_ref().unwrap().confirmed_reply(),
            index < 3
        );
        endpoints.push(endpoint);
        drivers.push(driver);
    }

    for (index, endpoint) in endpoints[..3].iter().enumerate() {
        endpoint.finish_score(if index == 1 {
            ScoreOutcome::Cancelled
        } else {
            ScoreOutcome::Success
        });
        endpoint.finish_score(ScoreOutcome::Success);
        endpoint.finish_score(ScoreOutcome::Cancelled);
    }
    assert!(
        !endpoints[3]
            .score_reporter
            .as_ref()
            .unwrap()
            .confirmed_reply(),
        "live progress and repeated Success/neutral settlement cannot credit the same flow twice"
    );
    replies[&connection]
        .send((fixture.targets[3], b"fresh".to_vec()))
        .unwrap();
    let actual = receive_reply(&fixture.client).await;
    assert_eq!(actual, (b"fresh".to_vec(), fixture.targets[3]));
    assert!(
        endpoints[3]
            .score_reporter
            .as_ref()
            .unwrap()
            .confirmed_reply()
    );
    drop(drivers);
    drop(endpoints);
    fixture.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn unaccepted_source_send_cannot_reconcile_delivered_reply() {
    for disposition in ["accepted", "cancelled", "retired", "failed"] {
        let mut fixture = ScoreSourceFixture::new().await;
        let mut replies = HashMap::new();
        let mut endpoints = Vec::new();
        let mut drivers = Vec::new();
        for (index, target) in fixture.targets.into_iter().enumerate() {
            let (endpoint, owner, driver, ack_rx) = fixture.prepare_flow(target).await;
            let mut driver = Box::pin(driver);
            poll_once_pending(driver.as_mut()).await;
            let frame = within(next_data_frame(&mut fixture.events, &mut replies)).await;
            assert_eq!(frame.target, Some(target));
            assert_eq!(frame.payload.as_deref(), Some(b"held".as_slice()));
            replies[&frame.connection]
                .send((target, b"r".to_vec()))
                .unwrap();
            let observed = receive_reply(&fixture.client).await;
            assert_eq!(observed, (b"r".to_vec(), target));
            assert_eq!(endpoint.download.load(Ordering::Relaxed), 1);
            assert_eq!(endpoint.upload.load(Ordering::Relaxed), 0);
            if index < 3 || disposition == "accepted" {
                poll_once_pending(driver.as_mut()).await;
                within(ack_rx).await.unwrap().unwrap();
                assert_eq!(endpoint.upload.load(Ordering::Relaxed), 4);
                drivers.push(driver);
            } else {
                if disposition == "failed" {
                    owner.fail(&io::Error::other(honk_outbound::proxy::NodeFailure(
                        anyhow::anyhow!("source failed"),
                    )));
                } else {
                    endpoint.kill(true);
                }
                if disposition == "cancelled" {
                    drop(driver);
                    assert!(ack_rx.await.is_err());
                    endpoint.finish_score(ScoreOutcome::Cancelled);
                } else {
                    let result = within(driver).await;
                    let actual = result.result.unwrap_err().kind();
                    assert_eq!(actual, io::ErrorKind::ConnectionAborted);
                    let kind = ack_rx.await.unwrap().unwrap_err().kind();
                    assert_eq!(kind, io::ErrorKind::ConnectionAborted);
                    endpoint.finish_score(result.outcome);
                }
                endpoint.finish_score(ScoreOutcome::Success);
                endpoint.finish_score(ScoreOutcome::Cancelled);
                assert_eq!(
                    endpoint.upload.load(Ordering::Relaxed),
                    if disposition == "cancelled" { 0 } else { 4 },
                    "{disposition}: count completed transport acceptance, not Score credit"
                );
            }
            assert_eq!(
                endpoint.score_reporter.as_ref().unwrap().confirmed_reply(),
                index < 3 || disposition == "accepted",
                "{disposition} send must only contribute credit after successful acceptance"
            );
            endpoints.push(endpoint);
        }
        drop(drivers);
        drop(endpoints);
        fixture.shutdown().await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn source_retirement_fences_held_send_before_view_sweep() {
    let mut f = ScoreSourceFixture::new().await;
    let target = f.targets[0];
    let (view, owner, driver, ack) = f.prepare_flow(target).await;
    let mut driver = Box::pin(driver);
    poll_once_pending(driver.as_mut()).await;
    let mut replies = HashMap::new();
    let frame = within(next_data_frame(&mut f.events, &mut replies)).await;
    assert_eq!(frame.payload.as_deref(), Some(b"held".as_slice()));
    assert_eq!(frame.target, Some(target));
    let observed =
        f.pool
            .fast_path_enqueue(ScopeId::HOST, f.client_addr, target, b"tail", &f.stats);
    assert!(matches!(observed, Some(EndpointReservation::Enqueued)));
    replies[&frame.connection]
        .send((target, b"r".to_vec()))
        .unwrap();
    assert_eq!(receive_reply(&f.client).await, (b"r".to_vec(), target));
    let reporter = view.score_reporter.as_ref().unwrap();
    assert!(view.has_reply() && !reporter.confirmed_reply());
    assert_eq!(view.upload.load(Ordering::Acquire), 0);
    view.expire_for_test();
    let expiry = view.expires_at.load(Ordering::Acquire);
    let outcome = ScoreOutcome::Io(io::ErrorKind::ConnectionReset);
    assert!(owner.start_retiring(SourceRetirement::Failure(
        outcome,
        honk_outbound::proxy::DialFailureScope::Unattributed,
    )));
    // No scheduler turn between publishing the source terminal and the writer ACK.
    assert!(!view.dead.load(Ordering::Acquire));
    let Poll::Ready(result) = futures::poll!(&mut driver) else {
        panic!("retired source driver continued into the queued tail");
    };
    assert_eq!(view.upload.load(Ordering::Acquire), 4);
    assert!(view.has_sent_datagram.load(Ordering::Acquire));
    assert_eq!(f.stats.udp_snapshot().first_send_latency.count, 1);
    assert_eq!(f.stats.udp_snapshot().first_send_failures, 0);
    assert!(!reporter.confirmed_reply());
    assert_eq!(view.expires_at.load(Ordering::Acquire), expiry);
    let actual = result.result.unwrap_err().kind();
    assert_eq!(actual, io::ErrorKind::ConnectionAborted);
    let kind = ack.await.unwrap().unwrap_err().kind();
    assert_eq!(kind, io::ErrorKind::ConnectionAborted);
    assert_eq!(result.outcome, outcome);
    view.finish_score(result.outcome);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(30),
            next_data_frame(&mut f.events, &mut replies)
        )
        .await
        .is_err(),
        "sent a tail after source retirement"
    );
    drop((driver, view, owner));
    f.shutdown().await;
}

async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(2), f)
        .await
        .unwrap()
}
