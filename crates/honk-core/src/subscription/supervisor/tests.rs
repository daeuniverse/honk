use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod chain;

fn authorized(id: uuid::Uuid, revision: u64, url: String) -> AuthorizedSubscription {
    AuthorizedSubscription {
        subscription: Subscription {
            id,
            name: "provider".into(),
            url,
            download_detour: "direct".into(),
            update_interval: 0,
            ..Default::default()
        },
        revision,
    }
}

fn state() -> SupervisorState {
    SupervisorState::new(Arc::new(SubscriptionManager::new().unwrap()), None)
}

#[test]
fn an_interval_past_the_clock_range_is_never_due() {
    let mut subscription = authorized(uuid::Uuid::new_v4(), 1, "http://provider".into());
    subscription.subscription.update_interval = u64::MAX;
    let provider = Provider::new(subscription);
    assert!(matches!(
        provider.schedule,
        ProviderSchedule::RefreshEligible(None)
    ));
}

#[test]
fn rejected_publication_ends_pending_fetch_backoff() {
    let mut subscription = authorized(uuid::Uuid::new_v4(), 1, "http://provider".into());
    subscription.subscription.update_interval = 86400;
    let id = subscription.subscription.id;
    let mut state = state();
    state.reconcile(vec![subscription.clone()]);
    state.pending.clear();
    state.finish(id, Err("fetch_failed"));
    assert!(
        next_deadline(&state.providers[&id]).unwrap() < Instant::now() + Duration::from_secs(60)
    );

    state.schedule(id);
    state.pending.clear();
    let rejected_at = Instant::now();
    state.finish(
        id,
        Ok(SubscriptionMergeReply {
            outcome: ReloadOutcome::Rejected,
            node_count: 0,
            authorized: vec![subscription],
            rejection: Some("duplicate-node-id"),
        }),
    );
    assert!(
        next_deadline(&state.providers[&id]).unwrap() >= rejected_at + Duration::from_secs(86400)
    );
    let load = state.observations.read()[&id].load.clone();
    assert_eq!(load.error, Some("publication_rejected"));
    assert_eq!(load.rejection, Some("duplicate-node-id"));
}

fn next_deadline(provider: &Provider) -> Option<Instant> {
    match &provider.schedule {
        ProviderSchedule::RefreshEligible(next) => *next,
        #[cfg(feature = "native-api")]
        ProviderSchedule::Deferred => None,
    }
}

#[test]
fn retry_schedule_respects_interval_and_recovery() {
    let now = Instant::now();
    for (interval, delays) in [
        (0, &[0][..]),
        (10, &[10, 10][..]),
        (45, &[30, 45, 45][..]),
        (3600, &[30, 60, 120, 240, 480, 600, 600][..]),
        (u64::MAX, &[30, 60][..]),
    ] {
        let mut subscription = authorized(uuid::Uuid::new_v4(), 1, "http://provider".into());
        subscription.subscription.update_interval = interval;
        let mut provider = Provider::new(subscription);
        provider.reset_deadline(now);
        let periodic = next_deadline(&provider);
        provider.finished(now + Duration::from_secs(1), None);
        assert_eq!(next_deadline(&provider), periodic);
        for &seconds in delays {
            provider.finished(now, Some("fetch_failed"));
            assert_eq!(
                next_deadline(&provider),
                (seconds > 0).then(|| now + Duration::from_secs(seconds))
            );
        }
        let retry = next_deadline(&provider);
        provider.restart_deadline(now + Duration::from_secs(1));
        assert_eq!(next_deadline(&provider), retry);
        provider.finished(now, None);
        assert_eq!(next_deadline(&provider), periodic);
        provider.finished(now, Some("route_unavailable"));
        assert_eq!(
            next_deadline(&provider),
            (interval > 0).then(|| now + Duration::from_secs(interval.min(30)))
        );
    }
}

#[tokio::test]
async fn shutdown_joins_pending_fetch_socket_instead_of_detaching_it() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let subscription = authorized(
        uuid::Uuid::new_v4(),
        1,
        format!("http://{}", listener.local_addr().unwrap()),
    );
    let mut state = state();
    state.reconcile(vec![subscription]);
    state.start_pending(MAX_ACTIVE_FETCHES);
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(socket.read_u8().await.unwrap());
    }
    state.shutdown().await.unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), socket.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(state.owned_task_count(), 0);
}

#[tokio::test]
async fn replacement_during_fetch_keeps_original_revision_until_publication_fence() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id = uuid::Uuid::new_v4();
    let original = authorized(id, 1, format!("http://{}", listener.local_addr().unwrap()));
    let (commands, mut receiver) = mpsc::channel(4);
    let mut state = state();
    state.reconcile(vec![original]);
    state.start_pending(MAX_ACTIVE_FETCHES);
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(socket.read_u8().await.unwrap());
    }
    state.reconcile(vec![authorized(
        id,
        2,
        "http://127.0.0.1:9/replaced".into(),
    )]);
    let body = "socks5://127.0.0.1:1080#fetched";
    socket
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let completion = state.fetches.join_next().await.unwrap().unwrap();
    state.fetched(completion, &commands);
    let ControlCommand::MergeSubscription {
        revision, result, ..
    } = receiver.recv().await.unwrap()
    else {
        panic!("expected merge");
    };
    assert_eq!(
        revision, 1,
        "an old fetch must not acquire the replacement authorization"
    );
    result
        .send(SubscriptionMergeReply {
            outcome: ReloadOutcome::Rejected,
            node_count: 0,
            authorized: vec![state.providers[&id].authorized.clone()],
            rejection: None,
        })
        .unwrap();
    let (id, reply) = state.publications.join_next().await.unwrap().unwrap();
    state.finish(id, reply.map_err(|_| "publication_unavailable"));
    assert_eq!(state.flights[&id].authorized.revision, 2);
    assert!(state.observations.read()[&id].load.updated_at.is_none());
    assert!(state.observations.read()[&id].load.error.is_none());
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn daemon_prepare_failure_releases_queued_subscription() {
    use futures::FutureExt as _;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id = uuid::Uuid::new_v4();
    let provider = authorized(id, 1, format!("http://{}", listener.local_addr().unwrap()));
    let mut config = Config::default();
    config.ensure_builtin_nodes();
    let mut supervisor = SubscriptionSupervisor::prepare(&mut config, None, Vec::new())
        .await
        .unwrap();
    let observations = Arc::clone(&supervisor.prepared.as_ref().unwrap().observations);
    let plane = crate::control::tests::support::control_plane(config);
    let dns = plane.dns_service();
    assert!(dns.try_acquire_runtime().is_ok());
    let commands = plane.command_sender();
    supervisor.start(commands.clone());
    tokio::time::timeout(Duration::from_secs(2), async {
        supervisor.handle().reconcile(vec![provider]).await.unwrap();
        serve_once(listener, "socks5://127.0.0.1:1080").await;
        // This supervisor is the only command producer; leave its merge queued.
        while commands.capacity() == commands.max_capacity() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("subscription merge was not queued");

    let mut remaining = None;
    let teardown = crate::finish_daemon_run(
        "xdp",
        Some(plane),
        Err(anyhow::anyhow!("simulated prepare failure")),
        #[cfg(feature = "native-api")]
        None,
        std::array::from_fn(|_| tokio::spawn(std::future::pending())),
        supervisor
            .shutdown()
            .inspect(|result| remaining = Some(*result.as_ref().unwrap())),
    );
    let error = tokio::time::timeout(Duration::from_secs(2), teardown)
        .await
        .expect("teardown stalled on an unstarted command receiver")
        .unwrap_err();
    assert_eq!(error.to_string(), "simulated prepare failure");
    assert_eq!(remaining, Some(0));
    let load = &observations.read()[&id].load;
    assert_eq!(load.error, Some("publication_unavailable"));
    assert!(load.updated_at.is_none());
    assert!(dns.try_acquire_runtime().is_err());
}

#[tokio::test]
async fn daemon_prepare_failure_drains_preclose_command_permit() {
    let plane = crate::control::tests::support::control_plane(Config::default());
    let tx = plane.command_sender();
    let permit = tx.reserve().await.unwrap();
    let (result, reply) = tokio::sync::oneshot::channel();
    let mut finish = std::pin::pin!(crate::finish_daemon_run(
        "xdp",
        Some(plane),
        Err(anyhow::anyhow!("prepare failed")),
        #[cfg(feature = "native-api")]
        None,
        std::array::from_fn(|_| tokio::spawn(std::future::pending())),
        async {
            assert!(reply.await.is_err());
            Ok(0)
        },
    ));
    assert!(futures::poll!(&mut finish).is_pending());
    assert!(tx.is_closed());
    permit.send(ControlCommand::MergeSubscription {
        subscription_id: uuid::Uuid::nil(),
        revision: 1,
        nodes: vec![],
        diagnostics: vec![],
        result,
    });
    let error = tokio::time::timeout(Duration::from_secs(2), finish)
        .await
        .expect("pre-close command kept its reply")
        .unwrap_err();
    assert_eq!(error.to_string(), "prepare failed");
    assert!(tx.is_closed());
}

#[cfg(all(feature = "native-api", target_os = "linux"))]
#[tokio::test]
async fn driven_start_failure_reaches_daemon_finalization() {
    use crate::control::{
        EnginePhase,
        netstack::{PacketOwner, PacketScope},
        packet_endpoint::PacketEndpoints,
    };
    let mut plane = crate::control::tests::support::control_plane(Config::default());
    let phase = plane.observe_phase();
    let dns = plane.dns_service();
    let (plane, start) = PacketEndpoints::start_driven_reclaim(
        plane,
        Vec::<(PacketScope, PacketOwner)>::new(),
        1,
        None,
        honk_datapath::ScopeId::HOST,
    )
    .await;
    let error = start.err().expect("empty realm configuration must fail");
    let error = crate::finish_daemon_run(
        "tun",
        plane,
        Err(error),
        None,
        std::array::from_fn(|_| tokio::spawn(std::future::pending())),
        async { Ok(0) },
    )
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "invalid packet realm/owner count");
    assert_eq!(*phase.borrow(), EnginePhase::Failed);
    assert!(dns.try_acquire_runtime().is_err());
}

#[cfg(feature = "native-api")]
#[tokio::test]
async fn daemon_prepare_failure_publishes_failed_and_stops_native_listener() {
    use crate::control::{
        EnginePhase,
        client::{ControlError, ModeRequest},
    };
    use crate::native_api::{NativeRuntime, logs, observation::NativeObservation};
    use tokio::net::TcpStream;

    let mut config = Config::default();
    config.ensure_builtin_nodes();
    config.experimental.native_api.listen = "127.0.0.1:0".into();
    let mut supervisor = SubscriptionSupervisor::prepare(&mut config, None, Vec::new())
        .await
        .unwrap();
    let mut plane = crate::control::tests::support::control_plane(config);
    let mut phase = plane.observe_phase();
    let observation = NativeObservation::attach(&mut plane).await;
    let (_, binding) = logs::tracing_layer::<tracing_subscriber::Registry>();
    let native = NativeRuntime::start(
        &mut plane,
        observation,
        SystemTime::now(),
        std::time::Instant::now(),
        logs::EngineLevel::default(),
        &binding,
    )
    .await
    .unwrap();
    let addr = native.listen;
    drop(TcpStream::connect(addr).await.unwrap());
    supervisor.start(plane.command_sender());
    let client = plane.control_client();
    let mut waiter = std::pin::pin!(client.mode(ModeRequest::Native {
        mode: "rule".into(),
        target: None,
    }));
    assert!(futures::poll!(&mut waiter).is_pending());
    assert_eq!(*phase.borrow_and_update(), EnginePhase::Starting);

    let teardown = crate::finish_daemon_run(
        "tun",
        Some(plane),
        Err(anyhow::anyhow!("simulated prepare failure")),
        Some(native),
        std::array::from_fn(|_| tokio::spawn(std::future::pending())),
        supervisor.shutdown(),
    );
    let error = tokio::time::timeout(Duration::from_secs(2), teardown)
        .await
        .expect("native teardown stalled")
        .unwrap_err();
    assert_eq!(error.to_string(), "simulated prepare failure");
    assert_eq!(*phase.borrow(), EnginePhase::Failed);
    assert!(matches!(waiter.await, Err(ControlError::Unavailable)));
    assert_eq!(
        TcpStream::connect(addr).await.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionRefused
    );
}

#[tokio::test]
async fn shutdown_waits_for_admitted_merge_acknowledgement() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let subscription = authorized(
        uuid::Uuid::new_v4(),
        1,
        format!("http://{}", listener.local_addr().unwrap()),
    );
    let (commands, mut receiver) = mpsc::channel(4);
    let mut state = state();
    state.reconcile(vec![subscription.clone()]);
    state.start_pending(MAX_ACTIVE_FETCHES);
    let (mut socket, _) = listener.accept().await.unwrap();
    let body = "socks5://127.0.0.1:1080";
    socket
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let completion = state.fetches.join_next().await.unwrap().unwrap();
    state.fetched(completion, &commands);
    let ControlCommand::MergeSubscription { result, .. } = receiver.recv().await.unwrap() else {
        panic!("expected merge");
    };
    let shutdown = tokio::spawn(async move {
        state.shutdown().await.unwrap();
        state
    });
    tokio::task::yield_now().await;
    assert!(
        !shutdown.is_finished(),
        "publication ownership must survive shutdown while commit outcome is unknown"
    );
    result
        .send(SubscriptionMergeReply {
            outcome: ReloadOutcome::Committed { generation: 2 },
            node_count: 1,
            authorized: vec![subscription.clone()],
            rejection: None,
        })
        .unwrap();
    let state = shutdown.await.unwrap();
    assert!(
        state.observations.read()[&subscription.subscription.id]
            .load
            .updated_at
            .is_some()
    );
    assert_eq!(state.owned_task_count(), 0);
}

#[cfg(feature = "native-api")]
#[tokio::test]
async fn refresh_queue_refusal_wakes_idempotent_waiters_and_shutdown_settles_accepted_jobs() {
    use crate::native_api::{
        events::EventHub,
        operations::{OperationKind, OperationStore},
        providers::RefreshOperation,
    };
    use axum::response::IntoResponse;
    let mut state = state();
    let instance = uuid::Uuid::new_v4().to_string();
    let operations = Arc::new(OperationStore::new(
        instance.clone(),
        Arc::new(EventHub::new(instance.clone())),
    ));
    let mut accepted = Vec::new();
    for index in 0..=MAX_REFRESH_QUEUE {
        let authorized = authorized(
            uuid::Uuid::new_v4(),
            index as u64 + 1,
            "http://127.0.0.1:9".into(),
        );
        state.providers.insert(
            authorized.subscription.id,
            Provider::new(authorized.clone()),
        );
        let path = format!("/api/v1/providers/{}/refresh", authorized.subscription.id);
        let reservation = operations
            .reserve(
                "control",
                "POST",
                &path,
                Some("key"),
                b"",
                OperationKind::ProviderRefresh,
            )
            .unwrap();
        let replay = operations
            .reserve(
                "control",
                "POST",
                &path,
                Some("key"),
                b"",
                OperationKind::ProviderRefresh,
            )
            .unwrap();
        state.refresh(
            authorized.subscription.clone(),
            Box::new(RefreshOperation {
                display_name: authorized.subscription.name.clone(),
                display_url: authorized.subscription.url.clone(),
                display_user_agent: None,
                display_download: None,
                reservation,
                operations: Arc::clone(&operations),
                instance: instance.clone(),
            }),
        );
        if index == MAX_REFRESH_QUEUE {
            assert_eq!(
                replay
                    .admission()
                    .await
                    .unwrap_err()
                    .into_response()
                    .status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
        } else {
            accepted.push(replay.admission().await.unwrap().operation_id);
        }
    }
    state.shutdown().await.unwrap();
    for id in accepted {
        let response = operations.get(&id).unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["status"], "failed");
        assert_eq!(value["error"]["code"], "supervisor_stopped");
    }
}

#[tokio::test]
async fn shutdown_joins_fetches_and_keeps_the_accepted_load() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut periodic = authorized(
        uuid::Uuid::new_v4(),
        7,
        format!("http://{}", listener.local_addr().unwrap()),
    );
    periodic.subscription.update_interval = 1;
    let startup = authorized(uuid::Uuid::new_v4(), 8, periodic.subscription.url.clone());
    let (_commands, mut receiver) = mpsc::channel::<ControlCommand>(4);
    let mut state = state();
    state.reconcile(vec![periodic.clone(), startup]);
    let accepted_at = SystemTime::UNIX_EPOCH + Duration::from_secs(17);
    state
        .observations
        .write()
        .get_mut(&periodic.subscription.id)
        .unwrap()
        .load = ProviderLoad {
        updated_at: Some(accepted_at),
        userinfo: SubscriptionUserinfo::default(),
        format: Some(SubscriptionFormat::Uri),
        cached: true,
        error: Some("cache_load_failed"),
        rejection: None,
        fetch: None,
    };
    state.start_pending(MAX_ACTIVE_FETCHES);
    let mut sockets = Vec::new();
    for _ in 0..2 {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(socket.read_u8().await.unwrap());
        }
        sockets.push(socket);
    }
    state.shutdown().await.unwrap();
    for mut socket in sockets {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), socket.read_u8())
                .await
                .unwrap()
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }
    let load = state.observations.read()[&periodic.subscription.id]
        .load
        .clone();
    assert_eq!(load.updated_at, Some(accepted_at));
    assert!(load.cached);
    assert_eq!(load.error, Some("cache_load_failed"));
    assert!(receiver.try_recv().is_err());
    assert_eq!(state.owned_task_count(), 0);
}

#[test]
fn shutdown_joins_queued_blocking_persistence() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let directory = tempfile::tempdir().unwrap();
        let store = SubscriptionStore::in_dir(directory.path());
        let subscription = authorized(uuid::Uuid::new_v4(), 1, "http://127.0.0.1:9".into());
        let mut state = state();
        state.reconcile(vec![subscription.clone()]);
        state.pending.clear();
        let (entered, entered_rx) = oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            released.recv().unwrap();
        });
        entered_rx.await.unwrap();
        let (writing, writing_rx) = oneshot::channel();
        let cache = store.clone();
        let fetched = subscription.clone();
        let task = state.fetches.spawn(async move {
            let mut diagnostics = Vec::new();
            {
                let persist = SubscriptionManager::persist_content(
                    &fetched.subscription,
                    Some(&cache),
                    "socks5://127.0.0.1:1080#old".into(),
                    &mut diagnostics,
                    0,
                );
                tokio::pin!(persist);
                std::future::poll_fn(|cx| {
                    assert!(persist.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                writing.send(()).unwrap();
                persist.await;
            }
            FetchCompletion {
                authorized: fetched,
                result: Some(Ok((
                    ParsedSubscription {
                        nodes: Vec::new(),
                        format: SubscriptionFormat::Uri,
                    },
                    SubscriptionUserinfo::default(),
                ))),
                diagnostics,
            }
        });
        state
            .fetch_ids
            .insert(task.id(), subscription.subscription.id);
        writing_rx.await.unwrap();
        let shutdown = state.shutdown();
        tokio::pin!(shutdown);
        std::future::poll_fn(|cx| {
            assert!(
                shutdown.as_mut().poll(cx).is_pending(),
                "shutdown must retain the blocked cache writer"
            );
            std::task::Poll::Ready(())
        })
        .await;
        release.send(()).unwrap();
        shutdown.await.unwrap();
        blocker.await.unwrap();
        let cached = store
            .load_nodes(&subscription.subscription)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cached[0].name, "old");
    });
}

#[cfg(feature = "native-api")]
#[tokio::test]
async fn shutdown_cancels_periodic_and_explicit_fetches_without_losing_replay() {
    use crate::native_api::{
        events::EventHub,
        operations::{OperationKind, OperationStore},
        providers::RefreshOperation,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut periodic = authorized(
        uuid::Uuid::new_v4(),
        1,
        format!("http://{}", listener.local_addr().unwrap()),
    );
    periodic.subscription.update_interval = 1;
    let explicit = authorized(uuid::Uuid::new_v4(), 2, periodic.subscription.url.clone());
    let queued = authorized(uuid::Uuid::new_v4(), 3, periodic.subscription.url.clone());
    let mut state = state();
    state.reconcile(vec![periodic, explicit.clone(), queued.clone()]);
    for id in [explicit.subscription.id, queued.subscription.id] {
        state.pending.retain(|pending| *pending != id);
        state.flights.remove(&id);
    }
    let instance = uuid::Uuid::new_v4().to_string();
    let operations = Arc::new(OperationStore::new(
        instance.clone(),
        Arc::new(EventHub::new(instance.clone())),
    ));
    let mut admitted = Vec::new();
    for subscription in [&explicit, &queued] {
        let path = format!("/api/v1/providers/{}/refresh", subscription.subscription.id);
        let reservation = operations
            .reserve(
                "control",
                "POST",
                &path,
                Some("keep"),
                b"",
                OperationKind::ProviderRefresh,
            )
            .unwrap();
        let id = reservation.id.clone();
        state.refresh(
            subscription.subscription.clone(),
            Box::new(RefreshOperation {
                display_name: subscription.subscription.name.clone(),
                display_url: subscription.subscription.url.clone(),
                display_user_agent: None,
                display_download: None,
                reservation,
                operations: Arc::clone(&operations),
                instance: instance.clone(),
            }),
        );
        admitted.push((path, id));
        if subscription.subscription.id == explicit.subscription.id {
            state.start_pending(MAX_ACTIVE_FETCHES);
        }
    }
    let mut sockets = Vec::new();
    for _ in 0..2 {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(socket.read_u8().await.unwrap());
        }
        sockets.push(socket);
    }
    state.shutdown().await.unwrap();
    for mut socket in sockets {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), socket.read_u8())
                .await
                .unwrap()
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }
    for (path, id) in admitted {
        let replay = operations
            .reserve(
                "control",
                "POST",
                &path,
                Some("keep"),
                b"",
                OperationKind::ProviderRefresh,
            )
            .unwrap();
        assert!(!replay.fresh);
        assert_eq!(replay.admission().await.unwrap().operation_id, id);
        let response = operations.get(&id).unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["status"], "failed");
        assert_eq!(value["error"]["code"], "supervisor_stopped");
    }
    assert_eq!(state.owned_task_count(), 0);
}

#[tokio::test]
async fn shutdown_preserves_a_completed_http_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let subscription = authorized(
        uuid::Uuid::new_v4(),
        1,
        format!("http://{}", listener.local_addr().unwrap()),
    );
    let id = subscription.subscription.id;
    let mut state = state();
    state.reconcile(vec![subscription.clone()]);
    state.pending.clear();
    let fetch = fetch_once(
        Arc::clone(&state.manager),
        None,
        subscription,
        state.stop.subscribe(),
    );
    let (completed, completion) = oneshot::channel();
    let task = state.fetches.spawn(async move {
        let result = fetch.await;
        completed.send(()).unwrap();
        result
    });
    state.fetch_ids.insert(task.id(), id);
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(socket.read_u8().await.unwrap());
    }
    socket
        .write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    completion.await.unwrap();
    state.shutdown().await.unwrap();
    assert_eq!(
        state.observations.read()[&id].load.error,
        Some("fetch_failed")
    );
    assert_eq!(
        state.observations.read()[&id].load.fetch,
        Some(FetchFailure {
            stage: "http_status_rejected",
            via: None,
        })
    );
}

#[cfg(feature = "native-api")]
#[tokio::test]
async fn native_startup_backpressures_all_subscriptions_without_dropping_them() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let count = MAX_ACTIVE_FETCHES * 5;
    let mut config = Config::default();
    config.experimental.native_api.enabled = true;
    config.subscriptions = (0..count)
        .map(|index| authorized(uuid::Uuid::new_v4(), 1, format!("{url}/{index}")).subscription)
        .collect();
    let prepare = tokio::spawn(async move {
        let supervisor = SubscriptionSupervisor::prepare(&mut config, None, Vec::new())
            .await
            .unwrap();
        (config, supervisor)
    });
    let mut initial = Vec::new();
    for _ in 0..MAX_ACTIVE_FETCHES {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(socket.read_u8().await.unwrap());
        }
        initial.push(socket);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err(),
        "startup must not bypass the four-fetch ownership bound"
    );
    for index in 0..count {
        let mut socket = if let Some(socket) = initial.pop() {
            socket
        } else {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(socket.read_u8().await.unwrap());
            }
            socket
        };
        let body = format!("socks5://127.0.0.1:{}#startup-{index}", 10000 + index);
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    }
    let (config, supervisor) = prepare.await.unwrap();
    let fetched: HashSet<_> = config
        .nodes
        .iter()
        .filter_map(|node| node.subscription_id)
        .collect();
    let expected: HashSet<_> = config
        .subscriptions
        .iter()
        .map(|subscription| subscription.id)
        .collect();
    assert_eq!(
        fetched, expected,
        "backpressure must preserve every valid startup provider"
    );
    assert_eq!(supervisor.shutdown().await.unwrap(), 0);
}

#[cfg(feature = "native-api")]
#[tokio::test]
async fn deferred_provider_survives_same_revision_reconcile_until_replaced() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut provider = authorized(
        uuid::Uuid::new_v4(),
        1,
        format!("http://{}", listener.local_addr().unwrap()),
    );
    provider.subscription.update_interval = 1;
    let mut supervisor = SubscriptionSupervisor::prepare(&mut Config::default(), None, Vec::new())
        .await
        .unwrap();
    let (merge_tx, mut merges) = mpsc::channel(4);
    supervisor.start(merge_tx);
    let handle = supervisor.handle();
    handle
        .reconcile_managed(vec![provider.clone()], provider.subscription.id)
        .await
        .unwrap();
    handle.reconcile(vec![provider.clone()]).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1100), listener.accept())
            .await
            .is_err(),
        "neither a same-revision reconcile nor periodic ticks may activate a deferred provider"
    );
    let deferred = handle.deferred_subscriptions().await.unwrap();
    assert_eq!(deferred.len(), 1);
    assert!(same_worker_spec(&deferred[0], &provider.subscription));

    provider.revision += 1;
    provider.subscription.name = "replacement-with-same-fetch-identity".into();
    handle.reconcile(vec![provider.clone()]).await.unwrap();
    let (mut socket, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let body = "socks5://127.0.0.1:11088#replacement";
    socket
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let ControlCommand::MergeSubscription {
        revision,
        nodes,
        result,
        ..
    } = tokio::time::timeout(Duration::from_secs(1), merges.recv())
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected replacement publication");
    };
    assert_eq!(revision, 2);
    assert_eq!(nodes[0].name, "replacement");
    assert!(handle.deferred_subscriptions().await.unwrap().is_empty());
    result
        .send(SubscriptionMergeReply {
            outcome: ReloadOutcome::Committed { generation: 2 },
            node_count: nodes.len(),
            authorized: vec![provider.clone()],
            rejection: None,
        })
        .unwrap();
    supervisor.shutdown().await.unwrap();
    assert!(
        handle
            .observation(&provider.subscription)
            .updated_at
            .is_some()
    );
}

fn parsed(subscription: &Subscription, body: &str) -> Vec<Node> {
    super::super::parse_subscription_content(subscription, body).unwrap()
}

fn inline(body: &str) -> Vec<Node> {
    let mut nodes = parsed(&Subscription::default(), body);
    for node in &mut nodes {
        node.subscription_id = None;
    }
    nodes
}

async fn serve_once(listener: TcpListener, body: &'static str) {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(socket.read_u8().await.unwrap());
    }
    socket
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
}

fn node_names(config: &Config) -> Vec<&str> {
    config.nodes.iter().map(|node| node.name.as_str()).collect()
}

fn assert_rejected(state: &SupervisorState, id: uuid::Uuid) {
    let load = state.observations.read()[&id].load.clone();
    assert_eq!(load.error, Some("publication_rejected"));
    assert_eq!(load.rejection, Some("duplicate-node-id"));
}

#[tokio::test]
async fn startup_rejects_a_cached_provider_whose_node_duplicates_an_inline_node() {
    let temp = tempfile::tempdir().unwrap();
    let store = SubscriptionStore::in_dir(temp.path());
    // The fetch never gets a reply, so only the cached body is published.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider = authorized(
        uuid::Uuid::new_v4(),
        1,
        format!("http://{}", listener.local_addr().unwrap()),
    );
    store
        .store_content(
            &provider.subscription,
            "socks5://127.0.0.1:1080#cached\nsocks5://127.0.0.1:1082#cached-other".into(),
        )
        .await
        .unwrap();
    let mut config = Config {
        nodes: inline("socks5://127.0.0.1:1080#inline\nsocks5://127.0.0.1:1081#kept"),
        subscriptions: vec![provider.subscription.clone()],
        ..Default::default()
    };
    let mut state =
        SupervisorState::new(Arc::new(SubscriptionManager::new().unwrap()), Some(store));
    state.reconcile(vec![provider.clone()]);

    state.prepare_startup(&mut config, Vec::new()).await;

    config.validate_assembled().unwrap();
    assert_eq!(node_names(&config), ["inline", "kept"]);
    assert_rejected(&state, provider.subscription.id);
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn startup_drops_provider_nodes_another_provider_published() {
    for (second_body, expected) in [
        (
            "socks5://127.0.0.1:1080#second\nsocks5://127.0.0.1:1082#second-own",
            &["kept", "first", "second-own"][..],
        ),
        ("socks5://127.0.0.1:1080#second", &["kept", "first"][..]),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let store = SubscriptionStore::in_dir(temp.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let first = authorized(uuid::Uuid::new_v4(), 1, format!("{url}/first"));
        let second = authorized(uuid::Uuid::new_v4(), 1, format!("{url}/second"));
        for (provider, body) in [
            (&first, "socks5://127.0.0.1:1080#first"),
            (&second, second_body),
        ] {
            store
                .store_content(&provider.subscription, body.into())
                .await
                .unwrap();
        }
        let mut config = Config {
            nodes: inline("socks5://127.0.0.1:1081#kept"),
            subscriptions: vec![first.subscription.clone(), second.subscription.clone()],
            ..Default::default()
        };
        let mut state =
            SupervisorState::new(Arc::new(SubscriptionManager::new().unwrap()), Some(store));
        state.reconcile(vec![first.clone(), second.clone()]);

        state.prepare_startup(&mut config, Vec::new()).await;

        config.validate_assembled().unwrap();
        assert_eq!(node_names(&config), expected);
        for provider in [&first, &second] {
            let load = state.observations.read()[&provider.subscription.id]
                .load
                .clone();
            assert!(load.updated_at.is_some() && load.cached);
            assert_eq!((load.error, load.rejection), (None, None));
        }
        state.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn startup_rejects_a_first_fetch_whose_node_duplicates_an_inline_node() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider = authorized(
        uuid::Uuid::new_v4(),
        1,
        format!("http://{}", listener.local_addr().unwrap()),
    );
    let server = tokio::spawn(serve_once(listener, "socks5://127.0.0.1:1080#fetched"));
    let mut config = Config {
        nodes: inline("socks5://127.0.0.1:1080#inline\nsocks5://127.0.0.1:1081#kept"),
        subscriptions: vec![provider.subscription.clone()],
        ..Default::default()
    };
    let mut state = state();
    state.reconcile(vec![provider.clone()]);

    state.prepare_startup(&mut config, Vec::new()).await;

    server.await.unwrap();
    config.validate_assembled().unwrap();
    assert_eq!(node_names(&config), ["inline", "kept"]);
    assert_rejected(&state, provider.subscription.id);
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn startup_fetch_replaces_the_providers_own_nodes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider = authorized(
        uuid::Uuid::new_v4(),
        1,
        format!("http://{}", listener.local_addr().unwrap()),
    );
    let server = tokio::spawn(serve_once(listener, "socks5://127.0.0.1:1080#new"));
    // As if restored from the cache: the fetched body keeps one of these IDs.
    let mut nodes = inline("socks5://127.0.0.1:1081#kept");
    nodes.extend(parsed(
        &provider.subscription,
        "socks5://127.0.0.1:1080#old\nsocks5://127.0.0.1:1082#dropped",
    ));
    let mut config = Config {
        nodes,
        subscriptions: vec![provider.subscription.clone()],
        ..Default::default()
    };
    let mut state = state();
    state.reconcile(vec![provider.clone()]);
    state
        .observations
        .write()
        .get_mut(&provider.subscription.id)
        .unwrap()
        .load = ProviderLoad {
        updated_at: None,
        userinfo: SubscriptionUserinfo::default(),
        format: None,
        cached: true,
        error: Some("publication_rejected"),
        rejection: Some("duplicate-node-id"),
        fetch: None,
    };

    state.prepare_startup(&mut config, Vec::new()).await;

    server.await.unwrap();
    config.validate_assembled().unwrap();
    assert_eq!(node_names(&config), ["kept", "new"]);
    let load = state.observations.read()[&provider.subscription.id]
        .load
        .clone();
    assert!(load.updated_at.is_some());
    assert!(!load.cached);
    assert_eq!((load.error, load.rejection), (None, None));
    state.shutdown().await.unwrap();
}
