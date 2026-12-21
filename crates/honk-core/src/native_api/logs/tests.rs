use super::*;
use crate::logging::{DIAL_TARGET, audit_dial_failure, dial_audit_at};
use axum::{body::Body, response::IntoResponse};
use futures::{FutureExt, Stream, StreamExt};
use std::{io, process::Command, sync::atomic::AtomicU64, time::Duration};
use tracing_subscriber::prelude::*;

// Cache rebuilds are process-global; a parallel test without a default Dispatch can
// cache NoSubscriber's interest even while this test retains a scoped subscriber.
const ISOLATED: &str = "HONK_NATIVE_LOG_ISOLATED";

pub(crate) fn run_isolated(test_name: &str) -> bool {
    if std::env::var_os(ISOLATED).is_some() {
        return false;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(ISOLATED, "1")
        .output()
        .expect("isolated native log test");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

fn store() -> Arc<LogStore> {
    Arc::new(LogStore::new("log-instance".into(), true, "trace"))
}

fn capture(store: &Arc<LogStore>) -> tracing::Dispatch {
    let (layer, binding) = tracing_layer();
    binding.bind(Arc::downgrade(store));
    tracing::Dispatch::new(tracing_subscriber::registry().with(layer))
}

fn response(store: &Arc<LogStore>, query: &str, cursor: Option<&str>) -> Response {
    request(store, query, cursor).unwrap()
}

fn request(store: &Arc<LogStore>, query: &str, cursor: Option<&str>) -> Result<Response, ApiError> {
    let mut request = Request::builder().uri(format!("/api/v1/logs{query}"));
    if let Some(cursor) = cursor {
        request = request.header("last-event-id", cursor);
    }
    store.response(
        &request.body(Body::empty()).unwrap(),
        &RequestId("test".into()),
    )
}

async fn next(stream: &mut (impl Stream<Item = Result<Bytes, axum::Error>> + Unpin)) -> String {
    let frame = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    String::from_utf8(frame.to_vec()).unwrap()
}

fn cursor(frame: &str) -> &str {
    frame
        .lines()
        .find_map(|line| line.strip_prefix("id: "))
        .unwrap()
}

fn data(frame: &str) -> Value {
    serde_json::from_str(
        frame
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap(),
    )
    .unwrap()
}

fn emit_nodes(dispatch: &tracing::Dispatch, nodes: u64) {
    tracing::dispatcher::with_default(dispatch, || {
        tracing::info!(target: "honk_core::control::runtime",
            message = "Publishing accepted subscription body", nodes);
    });
}

fn assert_expired(store: &Arc<LogStore>, query: &str, cursor: &str) {
    assert_eq!(
        request(store, query, Some(cursor))
            .unwrap_err()
            .into_response()
            .status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test(start_paused = true)]
async fn tracing_retains_during_grace_and_resume_ready_cannot_skip_replay() {
    if run_isolated(
        "native_api::logs::tests::tracing_retains_during_grace_and_resume_ready_cannot_skip_replay",
    ) {
        return;
    }
    let config = honk_config::Config::default();
    let owner = super::super::observation::NativeObservation::new(&config);
    let store = Arc::clone(&owner.logs);
    let dispatch = capture(&store);
    let _capture = tracing::dispatcher::set_default(&dispatch);
    owner
        .settings
        .renew(&owner, super::super::settings::Demand::NONE);
    emit_nodes(&dispatch, 39);
    owner
        .settings
        .renew(&owner, super::super::settings::Demand::DNS_LOG);
    owner
        .settings
        .renew(&owner, super::super::settings::Demand::FLOWS);
    emit_nodes(&dispatch, 40);
    assert_eq!(store.hub.buffered_kinds(), Vec::<&str>::new());
    owner
        .settings
        .renew(&owner, super::super::settings::Demand::LOGS);
    let mut stream = response(&store, "?level=info&target=honk_core::control", None)
        .into_body()
        .into_data_stream();
    let baseline = next(&mut stream).await;
    drop(stream);
    emit_nodes(&dispatch, 41);
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::debug!(target: "honk_core::control::runtime", "filtered severity");
        tracing::warn!(target: "Honk_core::control::runtime", "filtered case-sensitive target");
    });
    emit_nodes(&dispatch, 42);
    let mut resumed = response(
        &store,
        "?level=info&target=honk_core::control",
        Some(cursor(&baseline)),
    )
    .into_body()
    .into_data_stream();
    emit_nodes(&dispatch, 43);
    let ready = next(&mut resumed).await;
    assert!(ready.starts_with("event: stream.ready\n"));
    assert_eq!(cursor(&ready), cursor(&baseline));
    drop(resumed);

    // Disconnect immediately after ready must replay the same pending records.
    let mut resumed = response(
        &store,
        "?level=info&target=honk_core::control",
        Some(cursor(&ready)),
    )
    .into_body()
    .into_data_stream();
    next(&mut resumed).await;
    let first = next(&mut resumed).await;
    assert_eq!(data(&first)["fields"]["nodes"], 41);
    assert_eq!(data(&next(&mut resumed).await)["fields"]["nodes"], 42);
    assert_eq!(data(&next(&mut resumed).await)["fields"]["nodes"], 43);
    assert!(resumed.next().now_or_never().is_none());
    drop(resumed);
    let mut again = response(
        &store,
        "?level=info&target=honk_core::control",
        Some(cursor(&ready)),
    )
    .into_body()
    .into_data_stream();
    next(&mut again).await;
    assert_eq!(cursor(&next(&mut again).await), cursor(&first));
    assert_expired(
        &store,
        "?level=warn&target=honk_core::control",
        cursor(&ready),
    );
    assert_expired(&store, "?level=info&target=honk_core", cursor(&ready));
    assert_expired(
        &Arc::new(LogStore::new("other-instance".into(), true, "trace")),
        "?level=info&target=honk_core::control",
        cursor(&ready),
    );
    assert_expired(&store, "", "forged");
    drop(again);
    tokio::time::advance(Duration::from_secs(59)).await;
    owner
        .settings
        .renew(&owner, super::super::settings::Demand::FLOWS);
    owner
        .settings
        .renew(&owner, super::super::settings::Demand::DNS_LOG);
    tokio::time::advance(Duration::from_secs(1)).await;
    owner.settings.maintain(&owner);
    emit_nodes(&dispatch, 44);
    assert_eq!(store.hub.buffered_kinds(), Vec::<&str>::new());
    owner
        .settings
        .renew(&owner, super::super::settings::Demand::LOGS);
    let mut fresh = response(&store, "", None).into_body().into_data_stream();
    next(&mut fresh).await;
    emit_nodes(&dispatch, 45);
    assert_eq!(data(&next(&mut fresh).await)["fields"]["nodes"], 45);
}

#[tokio::test]
async fn dial_cooldown_is_shared_across_threads_and_protocols() {
    if run_isolated("native_api::logs::tests::dial_cooldown_is_shared_across_threads_and_protocols")
    {
        return;
    }
    let store = store();
    // Interest is process-global; every worker must see the same capture layer.
    let dispatch = capture(&store);
    tracing::dispatcher::set_global_default(dispatch.clone()).unwrap();
    let mut stream = response(&store, "", None).into_body().into_data_stream();
    next(&mut stream).await;
    let gate = AtomicU64::new(0);
    let error: anyhow::Error = io::Error::from(io::ErrorKind::ConnectionRefused).into();
    for (now, allowed) in [
        (0, true),
        (499_999_999, false),
        (500_000_000, true),
        (999_999_999, false),
        (1_000_000_000, true),
        (u64::MAX - 2, true),
        (u64::MAX - 1, false),
    ] {
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let (barrier, dispatch, gate, error) = (&barrier, &dispatch, &gate, &error);
            for protocol in ["tcp", "udp"].into_iter().cycle().take(8) {
                scope.spawn(move || {
                    tracing::dispatcher::with_default(dispatch, || {
                        barrier.wait();
                        dial_audit_at(now, gate, protocol, error);
                    })
                });
            }
        });
        if allowed {
            let row = data(&next(&mut stream).await);
            assert_eq!(row["message"], "Outbound dial failed");
            assert_eq!(row["fields"]["reason"], "refused");
            assert!(matches!(
                row["fields"]["protocol"].as_str(),
                Some("tcp" | "udp")
            ));
        }
        assert!(
            stream.next().now_or_never().is_none(),
            "excess dial audit at {now} ns"
        );
    }
    tracing::dispatcher::with_default(&dispatch, || {
        let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
        for _ in 0..1024 {
            dial_audit_at(u64::MAX - 1, &gate, "tcp", &error);
        }
        let delta = region.change();
        assert_eq!((delta.allocations, delta.reallocations), (0, 0));
        store.set_recording(false);
        let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
        dial_audit_at(2_000_000_000, &AtomicU64::new(0), "udp", &error);
        let delta = region.change();
        assert_eq!((delta.allocations, delta.reallocations), (0, 0));
    });
}

struct Unformattable;

impl fmt::Debug for Unformattable {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("native capture must not format arbitrary Debug values");
    }
}

impl fmt::Display for Unformattable {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("native capture must not format arbitrary Display values");
    }
}

#[tokio::test]
async fn routing_and_packet_failures_disclose_only_audited_labels() {
    if run_isolated(
        "native_api::logs::tests::routing_and_packet_failures_disclose_only_audited_labels",
    ) {
        return;
    }
    use crate::control::{
        packet_endpoint::report_tcp_completion, reload::transaction::warn_routing_reload,
    };
    const PRIVATE: &str = "/private/rules.dae domain(hidden.example) 192.0.2.42 key=secret-token";
    let store = store();
    let dispatch = capture(&store);
    let mut stream = response(&store, "", None).into_body().into_data_stream();
    next(&mut stream).await;
    let failed = tokio::spawn(async { panic!("{PRIVATE}") }).await;
    tracing::dispatcher::with_default(&dispatch, || {
        warn_routing_reload("build_router", &PRIVATE);
        warn_routing_reload("compile_plan", &Unformattable);
        let mut required = crate::routing::GeoRequirements::default();
        required.add_geosite("hidden.example");
        crate::routing::GeoSourceSet::from_bytes(vec![0xff], vec![]).assets(&required);
        report_tcp_completion(failed);
        tracing::error!(target: EMBED_TARGET, stage = "runtime_shutdown", message = "Embedded engine operation failed");
        tracing::error!(target: TUN_TARGET, cause = %Unformattable, message = "TUN owner failed closed");
        tracing::error!(target: PACKET_TARGET, reason = "direct_completion_panic", extra = ?Unformattable, error = %PRIVATE, message = "Packet endpoint worker failed");
        warn_routing_reload(PRIVATE, &Unformattable);
        tracing::warn!(target: RELOAD_TARGET, stage = "compile_plan", message = PRIVATE);
        tracing::warn!(target: PACKET_TARGET, stage = "build_router", message = "Routing reload stage failed");
    });
    for (target, level, message, fields) in [
        (
            RELOAD_TARGET,
            "warn",
            "Routing reload stage failed",
            json!({"stage":"build_router"}),
        ),
        (
            RELOAD_TARGET,
            "warn",
            "Routing reload stage failed",
            json!({"stage":"compile_plan"}),
        ),
        (
            GEO_TARGET,
            "warn",
            "Geo asset warning",
            json!({"reason":"invalid_geosite"}),
        ),
        (
            PACKET_TARGET,
            "error",
            "Packet endpoint worker failed",
            json!({"reason":"tcp_task_panic"}),
        ),
        (
            EMBED_TARGET,
            "error",
            "Embedded engine operation failed",
            json!({"stage":"runtime_shutdown"}),
        ),
        (TUN_TARGET, "error", "TUN owner failed closed", json!({})),
        (
            PACKET_TARGET,
            "error",
            "Packet endpoint worker failed",
            json!({"reason":"direct_completion_panic","native_withheld_fields":true}),
        ),
        (RELOAD_TARGET, "warn", WITHHELD, Value::Null),
        (RELOAD_TARGET, "warn", WITHHELD, Value::Null),
        (PACKET_TARGET, "warn", WITHHELD, Value::Null),
    ] {
        let frame = next(&mut stream).await;
        for hidden in ["/private", "hidden.example", "192.0.2.42", "secret-token"] {
            assert!(!frame.contains(hidden));
        }
        let row = data(&frame);
        assert_eq!(row["target"], target);
        assert_eq!(row["level"], level);
        assert_eq!(row["message"], message);
        assert_eq!(row["fields"], fields);
        assert!(row.to_string().len() < 512);
    }
}

#[tokio::test]
async fn actual_tracing_http_stream_withholds_untrusted_nested_messages_and_paths() {
    if run_isolated(
        "native_api::logs::tests::actual_tracing_http_stream_withholds_untrusted_nested_messages_and_paths",
    ) {
        return;
    }
    let store = store();
    let dispatch = capture(&store);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let router = axum::Router::new()
        .route(
            "/api/v1/logs",
            axum::routing::get(
                |axum::extract::State(store): axum::extract::State<Arc<LogStore>>,
                 request: Request| async move {
                    store
                        .response(&request, &RequestId("http-test".into()))
                        .unwrap_or_else(IntoResponse::into_response)
                },
            ),
        )
        .with_state(Arc::clone(&store));
    let server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut response = client
        .get(format!("http://{address}/api/v1/logs"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let mut received = String::new();
    while !received.contains("event: stream.ready") {
        received.push_str(std::str::from_utf8(&response.chunk().await.unwrap().unwrap()).unwrap());
    }
    let before = SystemTime::now();
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::error!(target: "honk_core::control::runtime",
            message = "Standalone DNS listener started", tcp = true, udp = false,
            password = "secret-credential", private_path = "/home/private/config.dae",
            nested = ?Unformattable, error = %Unformattable);
        tracing::warn!(target: "honk_core::control::runtime", nested = ?Unformattable,
            "token={} path={} nested={:?}", "secret-credential", "/home/private/config.dae", Unformattable);
        tracing::warn!(target: "foreign", message = "Standalone DNS listener started");
    });
    while received.matches("event: log\n").count() < 3 || !received.ends_with("\n\n") {
        let chunk = tokio::time::timeout(Duration::from_secs(1), response.chunk())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        received.push_str(std::str::from_utf8(&chunk).unwrap());
    }
    let records: Vec<_> = received
        .split("\n\n")
        .filter(|frame| frame.starts_with("event: log\n"))
        .map(data)
        .collect();
    assert_ne!(records[0]["message"], WITHHELD);
    assert_eq!(records[0]["fields"]["tcp"], true);
    assert_eq!(records[0]["fields"]["udp"], false);
    assert_eq!(records[0]["fields"]["native_withheld_fields"], true);
    assert_eq!(records[0]["target"], "honk_core::control::runtime");
    assert_eq!(records[0]["level"], "error");
    let observed =
        chrono::DateTime::parse_from_rfc3339(records[0]["ts"].as_str().unwrap()).unwrap();
    assert!(observed.timestamp() >= chrono::DateTime::<chrono::Utc>::from(before).timestamp());
    assert_eq!(records[1]["message"], WITHHELD);
    assert!(records[1]["fields"].is_null());
    assert_eq!(records[2]["message"], WITHHELD);
    assert!(!received.contains("secret-credential"));
    assert!(!received.contains("/home/private"));
    assert!(!received.contains("private_path"));
    let last = cursor(received.trim_end().rsplit("\n\n").next().unwrap()).to_owned();
    drop(response);
    tracing::dispatcher::with_default(&dispatch, || {
        let error = io::Error::from_raw_os_error(libc::ENETUNREACH);
        let error = honk_outbound::socket_error::PhysicalSocketError::annotate(
            "192.0.2.42".parse().unwrap(),
            error,
        );
        audit_dial_failure(
            "udp",
            &anyhow::Error::from(error).context("https://secret-credential.test/"),
        );
        tracing::warn!(target: SUBSCRIPTION_TARGET, stage="redirect_downgrade", code="fetch_failed", os_error="host_unreachable", subscription=%"private-feed-sentinel", cause=%"https://secret-credential.test/feed", message="Subscription refresh failed; keeping active nodes");
        tracing::warn!(target: GEO_TARGET, reason="duplicate_geosite", code="fetch_failed", dropped=7u64, message="Geo asset warning");
        tracing::warn!(target: GEO_UPDATE_TARGET, diagnostic_code="checksum_failed", details=%json!({"path":"/private/geo-sentinel","token":"secret-credential"}), hint="private-mirror-hint", message="Geodata update failed");
        tracing::error!(target: "honk_core::tun::linux", cause=?Unformattable, message="TUN owner failed closed");
        tracing::warn!(target: DIAL_TARGET, reason="https://secret-credential.test/", protocol=%Unformattable, message="Outbound dial failed");
        tracing::warn!(target: "foreign", protocol="tcp", reason="refused", message="Outbound dial failed");
        tracing::warn!(target: GEO_TARGET, reason="asset_missing", asset="/private/geo-sentinel", message="Geo asset warning");
        tracing::warn!(target: GEO_TARGET, reason="read_failed", path=%"/private/geo-sentinel", cause=%Unformattable, message="Geo asset warning");
    });
    let mut response = client
        .get(format!("http://{address}/api/v1/logs"))
        .header("last-event-id", &last)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut replay = String::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while replay.matches("event: log\n").count() < 9 || !replay.ends_with("\n\n") {
            replay
                .push_str(std::str::from_utf8(&response.chunk().await.unwrap().unwrap()).unwrap());
        }
    })
    .await
    .unwrap();
    let mut frames = replay.trim_end().split("\n\n");
    assert_eq!(cursor(frames.next().unwrap()), last);
    let rows: Vec<_> = frames
        .map(|frame| {
            assert!(
                frame
                    .lines()
                    .find_map(|l| l.strip_prefix("data: "))
                    .unwrap()
                    .len()
                    < 512
            );
            data(frame)
        })
        .collect();
    assert_eq!(
        rows[0]["fields"],
        json!({"protocol":"udp","reason":"os_error","os_error":"network_unreachable"})
    );
    assert_eq!(
        rows[1]["fields"],
        json!({"code":"fetch_failed","stage":"redirect_downgrade","os_error":"host_unreachable","native_withheld_fields":true})
    );
    assert_eq!(
        rows[2]["fields"],
        json!({"reason":"duplicate_geosite","native_withheld_fields":true})
    );
    assert_eq!(
        rows[3]["fields"],
        json!({"diagnostic_code":"checksum_failed","native_withheld_fields":true})
    );
    assert_eq!(rows[4]["message"], "TUN owner failed closed");
    assert_eq!(rows[5]["fields"], json!({"native_withheld_fields":true}));
    assert_eq!(rows[6]["message"], WITHHELD);
    assert_eq!(
        rows[1]["message"],
        "Subscription refresh failed; keeping active nodes"
    );
    assert_eq!(rows[2]["message"], "Geo asset warning");
    assert_eq!(rows[3]["message"], "Geodata update failed");
    assert_eq!(
        rows[7]["fields"],
        json!({"reason":"asset_missing","native_withheld_fields":true})
    );
    assert_eq!(
        rows[8]["fields"],
        json!({"reason":"read_failed","native_withheld_fields":true})
    );
    for secret in [
        "192.0.2.42",
        "secret-credential",
        "private-feed-sentinel",
        "/private/geo-sentinel",
        "private-mirror-hint",
    ] {
        assert!(
            !replay.contains(secret),
            "operational detail reached the SSE stream"
        );
    }
    store.shutdown();
    drop(response);
    stop.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn disabled_capture_skips_field_evaluation_and_dynamic_level_is_independent() {
    use std::sync::atomic::AtomicUsize;
    if run_isolated(
        "native_api::logs::tests::disabled_capture_skips_field_evaluation_and_dynamic_level_is_independent",
    ) {
        return;
    }
    let store = store();
    let (layer, binding) = tracing_layer();
    let dispatch = tracing::Dispatch::new(
        tracing_subscriber::registry()
            .with(crate::console_log_layer(
                false,
                false,
                io::sink,
                tracing_subscriber::EnvFilter::new("error"),
            ))
            .with(layer),
    );
    tracing::dispatcher::set_global_default(dispatch).unwrap();
    let evaluated = AtomicUsize::new(0);
    let emit = || {
        tracing::debug!(target: "honk_core::control::runtime",
            nodes = { evaluated.fetch_add(1, Ordering::SeqCst); 7u64 },
            nested = ?Unformattable, error = %Unformattable, "debug");
    };
    emit();
    assert_eq!(evaluated.load(Ordering::SeqCst), 0);
    assert_eq!(LevelFilter::current(), LevelFilter::ERROR);
    binding.bind(Arc::downgrade(&store));
    assert_eq!(LevelFilter::current(), LevelFilter::TRACE);
    let mut stream = response(&store, "", None).into_body().into_data_stream();
    let baseline = next(&mut stream).await;
    emit();
    assert_eq!(data(&next(&mut stream).await)["level"], "debug");
    assert_eq!(evaluated.load(Ordering::SeqCst), 1);
    store.set_level("error");
    assert_eq!(LevelFilter::current(), LevelFilter::ERROR);
    emit();
    assert_eq!(evaluated.load(Ordering::SeqCst), 1);
    store.set_level("trace");
    emit();
    assert_eq!(data(&next(&mut stream).await)["level"], "debug");
    store.set_recording(false);
    assert_eq!(LevelFilter::current(), LevelFilter::ERROR);
    emit();
    assert_eq!(evaluated.load(Ordering::SeqCst), 2);
    assert!(stream.next().await.unwrap().is_err());
    store.set_recording(true);
    assert_expired(&store, "", cursor(&baseline));
    drop(stream);
    store.shutdown();
    assert_eq!(LevelFilter::current(), LevelFilter::ERROR);
    emit();
    assert_eq!(evaluated.load(Ordering::SeqCst), 2);
    let weak = Arc::downgrade(&store);
    drop(store);
    assert!(weak.upgrade().is_none());
    emit();
    assert_eq!(evaluated.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn shrink_expires_evicted_cursors_and_queued_or_replaying_consumers() {
    if run_isolated(
        "native_api::logs::tests::shrink_expires_evicted_cursors_and_queued_or_replaying_consumers",
    ) {
        return;
    }
    let store = store();
    let dispatch = capture(&store);
    let mut live = response(&store, "", None).into_body().into_data_stream();
    let baseline = next(&mut live).await;
    drop(live);
    for nodes in 0..128 {
        emit_nodes(&dispatch, nodes);
    }
    let mut replay = response(&store, "", Some(cursor(&baseline)))
        .into_body()
        .into_data_stream();
    next(&mut replay).await;
    let first = next(&mut replay).await;
    store.set_limit(64);
    assert_expired(&store, "", cursor(&first));
    assert!(replay.next().await.unwrap().is_err());
    drop(replay);
    store.set_limit(128);
    let mut slow = response(&store, "?level=error", None)
        .into_body()
        .into_data_stream();
    next(&mut slow).await;
    tracing::dispatcher::with_default(&dispatch, || tracing::error!("queued error"));
    for nodes in 128..192 {
        emit_nodes(&dispatch, nodes);
    }
    store.set_limit(64);
    assert!(slow.next().await.unwrap().is_err());
    assert!(slow.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn log_expiry_heartbeat_capacity_and_overflow_use_shared_stream_rules() {
    if run_isolated(
        "native_api::logs::tests::log_expiry_heartbeat_capacity_and_overflow_use_shared_stream_rules",
    ) {
        return;
    }
    let store = store();
    let dispatch = capture(&store);
    let mut stream = response(&store, "", None).into_body().into_data_stream();
    let baseline = next(&mut stream).await;
    tokio::time::advance(Duration::from_secs(15)).await;
    assert_eq!(next(&mut stream).await, ": heartbeat\n\n");
    assert!(stream.next().now_or_never().is_none());
    let mut peers: Vec<_> = (0..15).map(|_| response(&store, "", None)).collect();
    assert_eq!(
        request(&store, "", None)
            .unwrap_err()
            .into_response()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    peers.pop();
    drop(response(&store, "", None));
    for nodes in 0..65 {
        emit_nodes(&dispatch, nodes);
    }
    assert!(stream.next().await.unwrap().is_err());
    drop(stream);
    for nodes in 65..513 {
        emit_nodes(&dispatch, nodes);
    }
    assert_expired(&store, "", cursor(&baseline));
    drop(peers);
    let mut fresh = response(&store, "", None).into_body().into_data_stream();
    let unexpired = next(&mut fresh).await;
    drop(fresh);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_expired(&store, "", cursor(&unexpired));
}

#[test]
fn log_request_rejects_ambiguous_unknown_or_invalid_filters_before_streaming() {
    let store = store();
    for query in [
        "?level=verbose",
        "?level=info&level=error",
        "?target=",
        "?target=a&target=b",
        "?unknown=true",
    ] {
        assert_eq!(
            request(&store, query, None)
                .unwrap_err()
                .into_response()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
}

#[test]
fn log_capability_advertises_the_replay_age_limit() {
    let capability = store().capability();
    assert_eq!(capability["retention_seconds"], 60);
    assert_eq!(capability["max_buffered_records"], 512);
}

#[test]
fn native_server_failures_are_admitted_at_their_emitting_module() {
    let project = |target, message| Projection {
        target,
        message: audited_message(message),
        ..Projection::default()
    };
    for message in [
        "native HTTP supervisor failed",
        "native HTTP sampler stopped unexpectedly",
        "native HTTP connection task failed",
        "native HTTP listener failed",
    ] {
        assert_eq!(
            project("honk_core::native_api::server", message).finish().0,
            message
        );
        assert_eq!(
            project("honk_core::native_api", message).finish().0,
            WITHHELD
        );
    }
}

#[tokio::test]
async fn only_a_request_line_with_a_known_refusal_reason_is_admitted() {
    if run_isolated(
        "native_api::logs::tests::only_a_request_line_with_a_known_refusal_reason_is_admitted",
    ) {
        return;
    }
    let owner = super::super::observation::NativeObservation::new(&honk_config::Config::default());
    owner
        .settings
        .renew(&owner, super::super::settings::Demand::LOGS);
    let store = Arc::clone(&owner.logs);
    let dispatch = capture(&store);
    let query = "?level=info&target=honk_core::native_api";
    let mut stream = response(&store, query, None).into_body().into_data_stream();
    let baseline = next(&mut stream).await;
    drop(stream);
    tracing::dispatcher::with_default(&dispatch, || {
        super::super::security::log_request(
            "PUT",
            "/api/v1/config/sources/{source_id}",
            403,
            1.5,
            "request-1",
            Some(WriteRefusal::WritesDisabled),
        );
        tracing::warn!(target: "honk_core::native_api::security", status = 403u16,
            reason = "not_a_refusal_reason", message = "native HTTP request");
        super::super::security::log_request("GET", "/api/v1/config", 404, 1.5, "request-2", None);
        tracing::warn!(target: "honk_core::native_api::server", status = 403u16,
            reason = "writes_disabled", message = "native HTTP request");
    });
    let mut resumed = response(&store, query, Some(cursor(&baseline)))
        .into_body()
        .into_data_stream();
    assert!(
        next(&mut resumed)
            .await
            .starts_with("event: stream.ready\n")
    );
    let known = data(&next(&mut resumed).await);
    assert_eq!(known["message"], "native HTTP request");
    assert_eq!(
        known["fields"],
        json!({"reason":"writes_disabled","status":403,"native_withheld_fields":true})
    );
    for _ in 0..2 {
        let withheld = data(&next(&mut resumed).await);
        assert_eq!(withheld["message"], WITHHELD);
        assert!(withheld["fields"].is_null(), "{withheld}");
    }
}

#[tokio::test]
async fn quiet_targets_are_not_captured() {
    if run_isolated("native_api::logs::tests::quiet_targets_are_not_captured") {
        return;
    }
    let owner = super::super::observation::NativeObservation::new(&honk_config::Config::default());
    owner
        .settings
        .renew(&owner, super::super::settings::Demand::LOGS);
    let store = Arc::clone(&owner.logs);
    let dispatch = capture(&store);
    let mut stream = response(&store, "", None).into_body().into_data_stream();
    let baseline = next(&mut stream).await;
    drop(stream);
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::warn!(target: "boringtun::noise::timers", "HANDSHAKE(REKEY_TIMEOUT)");
        tracing::error!(target: "honk_core::control::runtime", "after the WireGuard warning");
    });
    let mut resumed = response(&store, "", Some(cursor(&baseline)))
        .into_body()
        .into_data_stream();
    assert!(
        next(&mut resumed)
            .await
            .starts_with("event: stream.ready\n")
    );
    assert_eq!(
        data(&next(&mut resumed).await)["target"],
        "honk_core::control::runtime"
    );
}

#[test]
fn listener_ready_is_admitted_only_at_its_pinned_target() {
    // startup.rs pins `target: "honk_core"`; its module path is not audited.
    let project = |target| Projection {
        target,
        message: audited_message("native API listener ready"),
        ..Projection::default()
    };
    assert_eq!(project("honk_core").finish().0, "native API listener ready");
    assert_eq!(
        project("honk_core::native_api::startup").finish().0,
        WITHHELD
    );
}

#[test]
fn tun_handoff_and_retained_guards_logs_are_admitted() {
    let project = |target, message| {
        Projection {
            target,
            message: audited_message(message),
            ..Projection::default()
        }
        .finish()
        .0
    };
    let handoff = "TUN handoff reached capacity";
    assert_eq!(
        project("honk_core::tun::multiqueue::queue", handoff),
        handoff
    );
    assert_eq!(project("honk_core::other", handoff), WITHHELD);

    let retained = "TUN capture guards, policy rules and setup receipt retained; inspect and remove them before restarting";
    assert_eq!(project("honk_core::tun::setup", retained), retained);
    assert_eq!(project("honk_core::other", retained), WITHHELD);
}
