use super::*;
use axum::{
    body::{Body, to_bytes},
    http::Request as HttpRequest,
};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io::{Read, Write},
    os::{fd::RawFd, unix::net::UnixStream},
    path::Path,
    sync::atomic::AtomicUsize,
    thread::{self, ThreadId},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const REVS: &str = "/api/v1/x-honk/config/revisions";
pub(super) fn options(dir: &Path) -> EmbedOptions {
    let entry = dir.join("main.dae");
    if !entry.exists() {
        std::fs::write(&entry,format!("global {{\n nfqueue_enable: false\n data_dir: '{}'\n dial_mode: ip\n}}\nexperimental {{ native_api {{ enabled: true\n config_write: true }} }}\nrouting {{ fallback: direct }}\n",dir.display())).unwrap();
    }
    EmbedOptions::new(dir, &entry)
}
async fn send(
    router: &Router,
    method: Method,
    path: &str,
    data: Option<Value>,
    etag: Option<&str>,
) -> (StatusCode, Value) {
    let mut req = HttpRequest::builder().method(method).uri(path);
    if let Some(e) = etag {
        req = req.header("if-match", format!("\"{e}\""));
    }
    let body = if let Some(v) = data {
        req = req.header("content-type", "application/json");
        Body::from(v.to_string())
    } else {
        Body::empty()
    };
    let res = router
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let s = res.status();
    let b = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (
        s,
        serde_json::from_slice(&b)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&b).into())),
    )
}
pub(super) async fn ok(r: &Router, m: Method, p: &str, d: Option<Value>) -> Value {
    let (s, v) = send(r, m, p, d, None).await;
    assert!(s.is_success(), "{p}: {s} {v}");
    v
}
pub(super) async fn terminal(r: &Router, op: Value) -> Value {
    let href = op["href"].as_str().unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let v = ok(r, Method::GET, href, None).await;
            match v["status"].as_str() {
                Some("succeeded") => return v,
                Some("queued" | "running") => tokio::time::sleep(Duration::from_millis(5)).await,
                _ => panic!("operation did not succeed: {v}"),
            }
        }
    })
    .await
    .unwrap()
}
pub(super) async fn update(r: &Router, suffix: &str) {
    let config = ok(r, Method::GET, "/api/v1/config", None).await;
    let sources = config["sources"].as_array().unwrap();
    assert!(!sources.is_empty());
    assert!(
        sources.iter().all(|s| s["writable"] == true),
        "source was read-only: {sources:?}"
    );
    let s = &sources[0];
    let path = format!("/api/v1/config/sources/{}", s["id"].as_str().unwrap());
    let content = format!("{}\n# {}\n", s["content"].as_str().unwrap(), suffix);
    let (status, v) = send(
        r,
        Method::PUT,
        &path,
        Some(json!({"content":content})),
        s["content_sha256"].as_str(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{v}");
    terminal(r, v).await;
    let cfg = ok(r, Method::GET, "/api/v1/config", None).await;
    assert_eq!(cfg["sources"][0]["content"], content);
    assert_eq!(
        ok(r, Method::GET, REVS, None).await["revisions"][0]["principal"],
        "control"
    );
}
pub(super) struct Protect {
    ids: parking_lot::Mutex<Vec<ThreadId>>,
    entered: tokio::sync::Notify,
}
impl Protect {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            ids: Default::default(),
            entered: Default::default(),
        })
    }
}
impl honk_outbound::util::SocketProtector for Protect {
    fn protect(&self, _fd: RawFd) -> std::io::Result<()> {
        self.ids.lock().push(thread::current().id());
        self.entered.notify_one();
        thread::sleep(Duration::from_millis(50));
        Ok(())
    }
}
pub(super) fn pair(p: Arc<Protect>) -> (TunnelConfig, UnixStream) {
    let (a, b) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .unwrap();
    (
        TunnelConfig {
            tun_fd: a,
            mtu: 1500,
            protector: p,
            fallback_dns: vec![],
        },
        b.into(),
    )
}
async fn traffic(peer: UnixStream) -> UnixStream {
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = echo.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut b = [0; 40];
        let (n, from) = echo.recv_from(&mut b).await.unwrap();
        assert_eq!(&b[..n], b"bare-request");
        echo.send_to(b"bare-response", from).await.unwrap();
    });
    let peer = tokio::task::spawn_blocking(move || {
        let mut peer = peer;
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut b = [0; 1500];
        let n = honk_netstack::wire::udp::emit_packet(
            &mut b,
            "192.0.2.7:34211".parse().unwrap(),
            target,
            b"bare-request",
        )
        .unwrap();
        peer.write_all(&b[..n]).unwrap();
        let n = peer.read(&mut b).unwrap();
        assert!(b[..n].ends_with(b"bare-response"), "no bare reply: {n}");
        peer
    })
    .await
    .unwrap();
    task.await.unwrap();
    peer
}
async fn provider(r: &Router, label: &str) {
    let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/nodes", sock.local_addr().unwrap());
    let task = tokio::spawn(async move {
        loop {
            let (mut s, _) = sock.accept().await.unwrap();
            let mut b = [0; 2048];
            let _ = s.read(&mut b).await.unwrap();
            let body = "socks5://127.0.0.1:11081#local";
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(reply.as_bytes()).await;
        }
    });
    let saved = ok(
        r,
        Method::POST,
        "/api/v1/providers",
        Some(json!({"kind":"subscription","name":label,"url":url})),
    )
    .await;
    let id = saved["id"].as_str().unwrap();
    let refreshed = ok(
        r,
        Method::POST,
        &format!("/api/v1/providers/{id}/refresh"),
        None,
    )
    .await;
    assert_eq!(terminal(r, refreshed).await["result"]["node_count"], 1);
    task.abort();
    let _ = task.await;
}
async fn management(r: &Router, label: &str) {
    update(r, label).await;
    let settings = ok(
        r,
        Method::PATCH,
        "/api/v1/runtime/settings",
        Some(json!({"subscriptions":{"auto_update":false},"log":{"level":"debug"}})),
    )
    .await;
    assert_eq!(settings["log"]["level"], "debug");
    assert!(
        ok(
            r,
            Method::GET,
            "/api/v1/x-honk/config/export?kind=archive",
            None
        )
        .await
        .as_str()
        .unwrap()
        .contains(label)
    );
    provider(r, label).await;
    let op = ok(r, Method::POST, &format!("{REVS}/1/activate"), None).await;
    terminal(r, op).await;
    assert!(
        !ok(r, Method::GET, "/api/v1/config", None).await["sources"][0]["content"]
            .as_str()
            .unwrap()
            .contains(label)
    );
}
#[test]
fn management_survives_two_packet_epochs() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::management_survives_two_packet_epochs",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut opts = options(dir.path());
    let hooks = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let hook = |start| {
        let log = hooks.clone();
        Arc::new(move || {
            let t = thread::current();
            log.lock()
                .push((start, t.id(), t.name().unwrap_or("").to_owned()));
        }) as Arc<dyn Fn() + Send + Sync>
    };
    opts.thread_hooks = ThreadHooks {
        on_start: Some(hook(true)),
        on_stop: Some(hook(false)),
    };
    let runtime = EmbeddedRuntime::open(opts).unwrap();
    let e = runtime.engine();
    let router = e.api_router();
    let p = Protect::new();
    let uid = Arc::new(parking_lot::Mutex::new(Vec::new()));
    runtime.handle().block_on(async {
        tokio::time::timeout(Duration::from_secs(45), async {
            assert_eq!(e.state().await, "standby");
            let router = &router;
            assert_eq!(ok(router, Method::GET, REVS, None).await["active"], 1);
            let http = {
                let life = e.inner.life.lock().await;
                let Mode::Live(l) = &life.mode else { panic!() };
                native_api::router(l.state.clone())
            };
            assert!(
                send(
                    &http,
                    Method::PATCH,
                    "/api/v1/runtime/settings",
                    Some(json!({"subscriptions":{"auto_update":true}})),
                    None
                )
                .await
                .0
                .is_client_error()
            );
            assert_eq!(
                send(router, Method::GET, "/api/v1/config", Some(json!({})), None)
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                send(
                    router,
                    Method::PATCH,
                    "/api/v1/runtime/settings",
                    Some(json!({"x":"a".repeat(65536)})),
                    None
                )
                .await
                .0,
                StatusCode::PAYLOAD_TOO_LARGE
            );
            management(router, "standby-provider").await;
            let (bad, bad_peer) = pair(p.clone());
            let bad = TunnelConfig {
                tun_fd: std::fs::File::open("/dev/null").unwrap().into(),
                ..bad
            };
            assert!(matches!(
                e.start_tunnel(bad).await,
                Err(EmbedStartError::TunnelIo { .. })
            ));
            drop(bad_peer);
            assert_eq!(e.state().await, "standby");
            let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
            let record = uid.clone();
            e.set_uid_resolver(Some(Arc::new(move |_, _, _| {
                let t = thread::current();
                record.lock().push(t.id());
                assert_eq!(t.name(), Some("honk-uid"));
                let _ = tx.send(());
                Some(42)
            })))
            .await;
            let _track = e.enable_connection_tracking();
            for pass in 0..2 {
                let (cfg, peer) = pair(p.clone());
                e.start_tunnel(cfg).await.unwrap();
                assert_eq!(e.state().await, "running");
                let peer = traffic(peer).await;
                tokio::time::timeout(Duration::from_secs(3), seen.recv())
                    .await
                    .unwrap()
                    .unwrap();
                if pass == 0 {
                    let mut jobs = Vec::new();
                    for _ in 0..4 {
                        jobs.push(tokio::spawn(honk_outbound::util::udp_marked_bind(
                            "0.0.0.0:0".parse().unwrap(),
                        )));
                    }
                    p.entered.notified().await;
                    let since = Instant::now();
                    let _ = ok(router, Method::GET, "/api/v1/config", None).await;
                    assert!(
                        since.elapsed() < Duration::from_millis(50),
                        "API waited for blocking protect"
                    );
                    for j in jobs {
                        j.await.unwrap().unwrap();
                    }
                    e.network_changed(vec!["127.0.0.1:39535".parse().unwrap()])
                        .await
                        .unwrap();
                    management(router, "running-provider").await;
                }
                e.stop_tunnel().await.unwrap();
                let mut peer = peer;
                assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
                assert_eq!(e.state().await, "standby");
                assert!(
                    ok(router, Method::GET, "/api/v1/capabilities", None)
                        .await
                        .is_object()
                );
            }
        })
        .await
        .unwrap()
    });
    runtime.shutdown().unwrap();
    let hooks = hooks.lock();
    let entered: HashSet<_> = hooks.iter().filter(|r| r.0).map(|r| r.1).collect();
    let exited: HashSet<_> = hooks.iter().filter(|r| !r.0).map(|r| r.1).collect();
    assert_eq!(entered, exited);
    assert_eq!(2 * entered.len(), hooks.len());
    assert!(hooks.iter().all(|r| r.2 != "honk-tun-pump"));
    let uid = uid.lock();
    let protect = p.ids.lock();
    assert!(!uid.is_empty() && uid.iter().all(|t| entered.contains(t)));
    assert!(protect.len() >= 4 && protect.iter().all(|t| entered.contains(t)));
}

#[test]
fn failed_thread_entry_does_not_run_the_exit_hook() {
    let exits = Arc::new(AtomicUsize::new(0));
    let stopped = exits.clone();
    let hooks = ThreadHooks {
        on_start: Some(Arc::new(|| panic!("entry refused"))),
        on_stop: Some(Arc::new(move || {
            stopped.fetch_add(1, Ordering::SeqCst);
        })),
    };
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(hooks.enter()))).is_err()
    );
    assert_eq!(
        exits.load(Ordering::SeqCst),
        0,
        "exit hook ran after entry panicked"
    );
}

#[test]
fn reopen_uses_new_embedded_config_without_installing_a_process_mark() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::reopen_uses_new_embedded_config_without_installing_a_process_mark",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for (mark, ui) in [(0x111u32, "external"), (0x222, "embedded")] {
        let opts = options(dir.path());
        let source = format!(
            "global {{\n nfqueue_enable: false\n data_dir: '{}'\n so_mark_from_dae: {mark:#x}\n}}\n\
             experimental {{ native_api {{\n enabled: true\n password_auth: true\n ui: '{ui}'\n}} }}\n\
             routing {{ fallback: direct }}\n",
            dir.path().display()
        );
        std::fs::write(&opts.initial_config, source).unwrap();
        let rt = EmbeddedRuntime::open(opts)
            .unwrap_or_else(|e| panic!("embedded startup failed for {mark:#x}/{ui}: {e}"));
        rt.handle().block_on(async {
            let life = rt.engine().inner.life.lock().await;
            let Mode::Live(live) = &life.mode else {
                panic!("embedded startup failed to reach Standby")
            };
            let config = live.state.active_config().await;
            assert_eq!(config.global.so_mark_from_dae, mark);
            let listener = &config.experimental.native_api;
            assert!(
                !listener.enabled
                    && !listener.config_write
                    && !listener.password_auth
                    && listener.ui.is_empty(),
                "embedded startup failed to discard listener-only settings"
            );
        });
        rt.shutdown().unwrap();
        if ui == "external" {
            // A present database owns the configuration; the second seed needs a fresh revision 1.
            std::fs::rename(dir.path().join("state"), dir.path().join("first-state")).unwrap();
        }
    }
}

#[test]
fn fatal_tun_exit_withdraws_socket_protection() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::fatal_tun_exit_withdraws_socket_protection",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let rt = EmbeddedRuntime::open(options(dir.path())).unwrap();
    rt.handle().block_on(async {
        let engine = rt.engine();
        let (cfg, peer) = pair(Protect::new());
        engine.start_tunnel(cfg).await.unwrap();
        let admission = || {
            honk_outbound::util::open_outbound_socket(
                None,
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                None,
            )
        };
        assert!(admission().await.unwrap().1.uses_protector());
        drop(peer);
        tokio::time::timeout(Duration::from_secs(5), async {
            while engine.state().await != "failed" {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dead packet pump still reports running");
        assert!(
            !admission().await.unwrap().1.uses_protector(),
            "failed tunnel still protects new sockets"
        );
        assert!(
            engine.stop_tunnel().await.is_err(),
            "fatal packet read was acknowledged as a clean stop"
        );
        assert_eq!(engine.state().await, "standby");
    });
    rt.shutdown().unwrap();
}

#[test]
fn corrupt_head_recovers_without_reimport() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::corrupt_head_recovers_without_reimport",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let options = || options(dir.path());
    let first = EmbeddedRuntime::open(options()).unwrap();
    first
        .handle()
        .block_on(update(&first.engine().api_router(), "keep prior history"));
    first.shutdown().unwrap();
    let path = dir.path().join("state/honk.db");
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE revision SET sources='not-json' WHERE number=(SELECT active FROM head)",
            []
        )
        .unwrap(),
        1
    );
    drop(db);
    std::fs::write(
        dir.path().join("main.dae"),
        "private-marker-that-must-not-be-reimported",
    )
    .unwrap();
    let recovered = EmbeddedRuntime::open(options()).unwrap();
    recovered.handle().block_on(async {
        let e = recovered.engine();
        let r = e.api_router();
        assert_eq!(e.state().await, "recovery");
        let rows = ok(&r, Method::GET, REVS, None).await;
        assert_eq!(rows["active"], 2);
        assert_eq!(rows["revisions"].as_array().unwrap().len(), 2);
        assert_eq!(
            send(&r, Method::GET, "/api/v1/groups", None, None).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let valid = ok(
            &r,
            Method::POST,
            "/api/v1/config/validate",
            Some(json!({"mode":"syntax","sources":[{"content":"routing { fallback: direct }"}]})),
        )
        .await;
        assert_eq!(valid["valid"], true);
        let (cfg, mut peer) = pair(Protect::new());
        assert!(e.start_tunnel(cfg).await.is_err());
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
        terminal(
            &r,
            ok(&r, Method::POST, &format!("{REVS}/1/activate"), None).await,
        )
        .await;
        assert_eq!(e.state().await, "standby");
        assert_eq!(ok(&r, Method::GET, REVS, None).await["active"], 1);
        let (cfg, _peer) = pair(Protect::new());
        e.start_tunnel(cfg).await.unwrap();
        e.stop_tunnel().await.unwrap();
    });
    recovered.shutdown().unwrap();
    std::fs::write(path, b"not a SQLite file: classified-fixture").unwrap();
    let Err(error) = EmbeddedRuntime::open(options()) else {
        panic!("corrupt SQLite accepted")
    };
    let msg = serde_json::to_string(&error).unwrap();
    assert!(!msg.contains("classified-fixture"));
    assert!(matches!(error, EmbedStartError::Internal { .. }));
}
#[test]
fn embedded_diagnostics_never_echo_source() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::embedded_diagnostics_never_echo_source",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let opts = options(dir.path());
    std::fs::write(
        &opts.initial_config,
        "global { nfqueue_enable: 'secret-not-a-boolean' }",
    )
    .unwrap();
    let Err(e) = EmbeddedRuntime::open(opts) else {
        panic!("invalid config accepted")
    };
    assert!(
        !serde_json::to_string(&e)
            .unwrap()
            .contains("secret-not-a-boolean")
    );
    let EmbedStartError::ConfigInvalid { diagnostics, .. } = e else {
        panic!("missing diagnostic")
    };
    assert!(
        diagnostics
            .iter()
            .any(|d| d.file.as_deref() == Some(Path::new("main.dae"))
                && !d.code.is_empty()
                && !d.message.is_empty())
    );
}

#[test]
fn log_level_rebinds_file_ring_and_host_layer() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::log_level_rebinds_file_ring_and_host_layer",
    ) {
        return;
    }
    struct Extra(Arc<AtomicUsize>);
    impl tracing_subscriber::Layer<tracing_subscriber::Registry> for Extra {
        fn on_event(
            &self,
            e: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, tracing_subscriber::Registry>,
        ) {
            if e.metadata().target() == "mobile_test" {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
    fn marker() {
        tracing::debug!(target:"mobile_test","rebind-ring-witness");
    }
    let dir = tempfile::tempdir().unwrap();
    let prior = Arc::new(AtomicUsize::new(0));
    let current = Arc::new(AtomicUsize::new(0));
    for (i, counter) in [prior.clone(), current.clone()].into_iter().enumerate() {
        let mut opts = options(dir.path());
        opts.logging.initial_level = Some("warn".into());
        opts.logging.file_max_bytes = 600;
        opts.logging.extra_layer = Some(Box::new(Extra(counter.clone())));
        let rt = EmbeddedRuntime::open(opts).unwrap();
        let r = rt.engine().api_router();
        marker();
        assert_eq!(counter.load(Ordering::Acquire), 0);
        rt.handle().block_on(async {
            ok(
                &r,
                Method::PATCH,
                "/api/v1/runtime/settings",
                Some(json!({"record_logs":"on","log":{"level":"debug"}})),
            )
            .await;
        });
        rt.handle().block_on(async {
            use futures::StreamExt as _;
            let response = r
                .clone()
                .oneshot(
                    HttpRequest::get("/api/v1/logs?level=debug&target=mobile_test")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let mut stream = response.into_body().into_data_stream();
            for _ in 0..32 {
                marker();
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(Ok(data)) = stream.next().await {
                    if String::from_utf8_lossy(&data).contains("mobile_test") {
                        return;
                    }
                }
                panic!("native log ring ended without the hot-reloaded event");
            })
            .await
            .unwrap();
        });
        assert_eq!(counter.load(Ordering::Acquire), 32);
        let path = dir.path().join("logs/honk.log");
        for p in [path.with_file_name("honk.log.1"), path] {
            assert!(
                std::fs::read_to_string(p)
                    .unwrap()
                    .contains("rebind-ring-witness")
            );
        }
        if i == 1 {
            assert_eq!(prior.load(Ordering::Acquire), 32);
        }
        rt.shutdown().unwrap();
    }
}
