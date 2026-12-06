use super::*;

#[tokio::test]
async fn daemon_prepare_failure_publishes_failed_and_stops_native_listener() {
    use crate::control::{
        EnginePhase,
        client::{ControlError, NativeModeRequest},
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
    let mut waiter = std::pin::pin!(
        client.mode(
            NativeModeRequest {
                mode: "rule".into(),
                target: None,
            }
            .into()
        )
    );
    assert!(futures::poll!(&mut waiter).is_pending());
    assert_eq!(*phase.borrow_and_update(), EnginePhase::Starting);

    let teardown = crate::finish_daemon_run(
        "tun",
        Some(plane),
        Err(anyhow::anyhow!("simulated prepare failure")),
        async move |failed| native.shutdown(failed).await,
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
