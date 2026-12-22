use super::*;
use std::sync::atomic::AtomicUsize;

const BODY: &str = "socks5://127.0.0.1:1080#fetched";

struct Feed {
    listener: TcpListener,
    requests: AtomicUsize,
}

impl Feed {
    async fn new() -> Self {
        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            requests: AtomicUsize::new(0),
        }
    }

    fn provider(&self, seconds: u64) -> AuthorizedSubscription {
        let mut provider = authorized(
            uuid::Uuid::new_v4(),
            1,
            format!("http://{}/feed", self.listener.local_addr().unwrap()),
        );
        provider.subscription.update_interval = seconds;
        provider
    }

    async fn request(&self) -> tokio::net::TcpStream {
        let (mut socket, _) = self.listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"GET /feed "));
        self.requests.fetch_add(1, Ordering::Relaxed);
        socket
    }

    async fn settle(&self, state: &mut SupervisorState, success: bool) {
        let (tx, mut rx) = mpsc::channel(1);
        state.start_pending(1);
        // Join every started request, including one an incorrect resume scheduled.
        while !state.fetches.is_empty() {
            let mut socket = self.request().await;
            let status = if success { "200 OK" } else { "503 Unavailable" };
            socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}", BODY.len()).as_bytes()).await.unwrap();
            let (task, fetched) = state.fetches.join_next_with_id().await.unwrap().unwrap();
            state.fetch_ids.remove(&task);
            state.fetched(fetched, &tx);
            if success {
                let ControlCommand::MergeSubscription {
                    subscription_id,
                    nodes,
                    result,
                    ..
                } = rx.recv().await.unwrap()
                else {
                    panic!("expected a fetched body");
                };
                result
                    .send(SubscriptionMergeReply {
                        outcome: ReloadOutcome::Committed { generation: 1 },
                        node_count: nodes.len(),
                        authorized: vec![state.providers[&subscription_id].authorized.clone()],
                        rejection: None,
                    })
                    .unwrap();
                let (task, (id, result)) = state
                    .publications
                    .join_next_with_id()
                    .await
                    .unwrap()
                    .unwrap();
                state.publication_ids.remove(&task);
                state.finish(id, result.map_err(|_| "publication_unavailable"));
            }
            state.start_pending(1);
        }
    }
}

#[tokio::test]
async fn repeated_resume_preserves_refresh_and_retry_deadlines() {
    let feed = Feed::new().await;
    let provider = feed.provider(3600);
    let id = provider.subscription.id;
    let mut state = state();
    let (tx, _rx) = mpsc::channel(1);
    state.set_active(false, &tx).await;
    state.reconcile(vec![provider]);
    for (expire, success, expected) in [
        (false, true, 1),
        (false, true, 1),
        (false, true, 1),
        (true, false, 2),
        (false, false, 2),
        (true, true, 3),
    ] {
        if expire {
            let due = next_deadline(&state.providers[&id]).unwrap();
            tokio::time::pause();
            tokio::time::advance(due.saturating_duration_since(Instant::now())).await;
            tokio::time::resume();
        }
        let deadline = next_deadline(&state.providers[&id]);
        let before = feed.requests.load(Ordering::Relaxed);
        state.set_active(true, &tx).await;
        feed.settle(&mut state, success).await;
        assert_eq!(
            feed.requests.load(Ordering::Relaxed),
            expected,
            "resume issued an unexpected feed request"
        );
        if expected == before {
            assert_eq!(next_deadline(&state.providers[&id]), deadline);
        }
        state.set_active(false, &tx).await;
    }
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancelling_queued_automatic_refresh_clears_observed_state() {
    let feed = Feed::new().await;
    let provider = feed.provider(0);
    let id = provider.subscription.id;
    let mut state = state();
    let (tx, _rx) = mpsc::channel(1);
    state.reconcile(vec![provider.clone()]);
    let observed = |s: &SupervisorState| s.observations.loads.read()[&id].load.refresh;
    assert_eq!(observed(&state), Some(RefreshState::Automatic));
    state.set_active(false, &tx).await;
    assert_eq!(observed(&state), None);
    state.set_active(true, &tx).await;
    assert_eq!(observed(&state), Some(RefreshState::Automatic));
    state
        .observations
        .auto_update
        .store(false, Ordering::Release);
    state.start_pending(1);
    assert_eq!(observed(&state), None);
    state.reconcile(Vec::new());
    assert!(!state.observations.loads.read().contains_key(&id));
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn interrupted_uncached_first_fetch_resumes_even_at_zero_interval() {
    let feed = Feed::new().await;
    let mut state = state();
    let (tx, _rx) = mpsc::channel(1);
    state.set_active(false, &tx).await;
    state.reconcile(vec![feed.provider(0)]);
    state.set_active(true, &tx).await;
    state.start_pending(1);
    let mut first = feed.request().await;
    state.set_active(false, &tx).await;
    assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
    state.set_active(true, &tx).await;
    feed.settle(&mut state, true).await;
    state.set_active(false, &tx).await;
    state.set_active(true, &tx).await;
    feed.settle(&mut state, true).await;
    assert_eq!(feed.requests.load(Ordering::Relaxed), 2);
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn restored_body_is_not_a_missing_first_fetch() {
    let feed = Feed::new().await;
    let provider = feed.provider(3600);
    let dir = tempfile::tempdir().unwrap();
    let store = SubscriptionStore::in_dir(dir.path());
    store
        .store_content(&provider.subscription, BODY.into())
        .await
        .unwrap();
    let mut config = Config {
        subscriptions: vec![provider.subscription.clone()],
        ..Default::default()
    };
    let mut state =
        SupervisorState::new(Arc::new(SubscriptionManager::new().unwrap()), Some(store));
    let (tx, _rx) = mpsc::channel(1);
    state.set_active(false, &tx).await;
    state.reconcile(vec![provider]);
    state.prepare_startup_for(&mut config, vec![], false).await;
    assert_eq!(node_names(&config), ["fetched"]);
    state.set_active(true, &tx).await;
    feed.settle(&mut state, true).await;
    assert_eq!(feed.requests.load(Ordering::Relaxed), 0);
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn deferred_provider_waits_for_manual_refresh_across_activations() {
    use crate::native_api::{
        events::EventHub,
        operations::{OperationKind, OperationStore},
        providers::RefreshOperation,
    };
    let feed = Feed::new().await;
    let provider = feed.provider(0);
    let id = provider.subscription.id;
    let mut supervisor = SubscriptionSupervisor::prepare(&mut Config::default(), None, vec![])
        .await
        .unwrap();
    let (tx, mut merges) = mpsc::channel(1);
    supervisor.start(tx);
    let handle = supervisor.handle();
    handle.set_active(false).await.unwrap();
    handle
        .reconcile_managed(vec![provider.clone()], id)
        .await
        .unwrap();
    for _ in 0..2 {
        handle.set_active(true).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), feed.listener.accept())
                .await
                .is_err()
        );
        handle.set_active(false).await.unwrap();
    }
    let instance = id.to_string();
    let operations = Arc::new(OperationStore::new(
        instance.clone(),
        Arc::new(EventHub::new(instance.clone())),
    ));
    let reservation = operations
        .reserve(
            "control",
            "POST",
            &format!("/api/v1/providers/{id}/refresh"),
            None,
            b"",
            OperationKind::ProviderRefresh,
        )
        .unwrap();
    handle
        .refresh(
            provider.subscription.clone(),
            Box::new(RefreshOperation {
                display_name: provider.subscription.name.clone(),
                display_url: provider.subscription.url.clone(),
                display_user_agent: None,
                display_download: None,
                reservation,
                operations,
                instance,
            }),
        )
        .unwrap();
    let mut socket = feed.request().await;
    socket
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                BODY.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let ControlCommand::MergeSubscription { nodes, result, .. } = merges.recv().await.unwrap()
    else {
        panic!("expected manual publication");
    };
    assert_eq!(nodes[0].name, "fetched");
    result
        .send(SubscriptionMergeReply {
            outcome: ReloadOutcome::Committed { generation: 1 },
            node_count: nodes.len(),
            authorized: vec![provider.clone()],
            rejection: None,
        })
        .unwrap();
    supervisor.shutdown().await.unwrap();
    assert!(
        ProviderLoad::from((handle.as_ref(), &provider.subscription))
            .updated_at
            .is_some()
    );
    assert_eq!(feed.requests.load(Ordering::Relaxed), 1);
}
