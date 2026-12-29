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

mod exit_ip;
mod geodata;
mod standby;
mod tcp;

const REVS: &str = "/api/v1/x-honk/config/revisions";
pub(super) fn options(dir: &Path) -> EmbedOptions {
    let entry = dir.join("main.dae");
    if !entry.exists() {
        std::fs::write(&entry,format!("global {{\n nfqueue_enable: false\n data_dir: '{}'\n dial_mode: ip\n}}\nexperimental {{ native_api {{ enabled: true\n config_write: true }} }}\nrouting {{ fallback: direct }}\n",dir.display())).unwrap();
    }
    let mut options = EmbedOptions::new(dir, &entry);
    // The lifecycle fixtures also run under small CI descriptor limits.
    let (soft, _) =
        nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE).unwrap();
    let available =
        crate::control::ResourceBudget::for_nofile(usize::try_from(soft).unwrap_or(usize::MAX));
    options.max_udp_endpoints = options.max_udp_endpoints.min(available.udp_endpoints);
    options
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
    call(router, req.body(body).unwrap()).await
}

async fn call(router: &Router, request: HttpRequest<Body>) -> (StatusCode, Value) {
    decode(router.clone().oneshot(request).await.unwrap()).await
}

async fn decode(res: Response) -> (StatusCode, Value) {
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
    let rules = ok(r, Method::GET, "/api/v1/rules", None).await;
    assert_eq!(
        rules["fallback"]["source"]["content_sha256"],
        cfg["sources"][0]["content_sha256"]
    );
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
            network_resolver: None,
            fallback_dns: vec![],
            disable_ipv6: false,
            virtual_dns_ips: Vec::new(),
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
async fn tun_dns(peer: &UnixStream, name: &str, qtype: u16) -> Vec<u8> {
    let mut peer = peer.try_clone().unwrap();
    let request = honk_dns::wire::build_dns_query(name, qtype);
    tokio::task::spawn_blocking(move || {
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0; 1500];
        let len = honk_netstack::wire::udp::emit_packet(
            &mut buf,
            "192.0.2.7:34211".parse().unwrap(),
            "198.51.100.53:53".parse().unwrap(),
            &request,
        )
        .unwrap();
        peer.write_all(&buf[..len]).unwrap();
        let n = peer.read(&mut buf).unwrap();
        let ip = honk_netstack::wire::parse_ip(&buf[..n]).unwrap();
        let udp = &buf[ip.payload];
        let (from, to, payload) = honk_netstack::wire::udp::parse(udp).unwrap();
        assert_eq!((from, to), (53, 34211));
        let reply = &udp[payload];
        assert_ne!(reply[2] & 0x80, 0);
        assert_eq!(&reply[12..request.len()], &request[12..]);
        reply.to_vec()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn embedded_aaaa_policy_is_owned_by_one_tunnel_epoch() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::embedded_aaaa_policy_is_owned_by_one_tunnel_epoch",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let opts = options(dir.path());
    std::fs::write(dir.path().join("hosts.rules"), "full:dual.test 192.0.2.19 2001:db8::19\nfull:alias.test dual.test\nfull:v6only.test 2001:db8::19\n").unwrap();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&opts.initial_config)
        .unwrap();
    writeln!(
        file,
        "dns {{ use_host: 'hosts.rules'\n routing {{ request {{ fallback: reject }} }} }}"
    )
    .unwrap();
    drop(file);
    let engine = EmbeddedEngine::open(opts).await.unwrap();
    let router = engine.api_router();
    let (mut cfg, peer) = pair(Protect::new());
    cfg.disable_ipv6 = true;
    cfg.tun_fd = std::fs::File::open("/dev/null").unwrap().into();
    assert!(matches!(
        engine.start_tunnel(cfg).await,
        Err(EmbedStartError::TunnelIo { .. })
    ));
    drop(peer);
    let flag = match &engine.inner.life.lock().await.mode {
        Mode::Live(live) => live.suppress_client_aaaa.clone(),
        _ => unreachable!(),
    };
    assert!(!flag.load(Ordering::Relaxed));
    let (mut cfg, peer) = pair(Protect::new());
    cfg.disable_ipv6 = true;
    engine.start_tunnel(cfg).await.unwrap();
    for name in ["dual.test", "alias.test"] {
        let reply = tun_dns(&peer, name, 28).await;
        assert_eq!((reply[3] & 15, &reply[6..8]), (0, &[0, 0][..]));
    }
    assert!(
        tun_dns(&peer, "dual.test", 1)
            .await
            .ends_with(&[192, 0, 2, 19])
    );
    let source = &ok(&router, Method::GET, "/api/v1/config", None).await["sources"][0];
    let content = source["content"].as_str().unwrap().replace(
        "fallback: direct",
        "dip(192.0.2.77) -> block\n fallback: direct",
    );
    let (status, op) = send(
        &router,
        Method::PUT,
        &format!("/api/v1/config/sources/{}", source["id"].as_str().unwrap()),
        Some(json!({"content":content})),
        source["content_sha256"].as_str(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{op}");
    terminal(&router, op).await;
    assert_eq!(&tun_dns(&peer, "dual.test", 28).await[6..8], &[0, 0]);
    let diagnostic = ok(
        &router,
        Method::POST,
        "/api/v1/dns/query?detail=full",
        Some(json!({"domain":"v6only.test","type":["AAAA"]})),
    )
    .await;
    assert_eq!(
        diagnostic["results"][0]["answers"][0]["data"], "2001:db8::19",
        "{diagnostic}"
    );
    engine.stop_tunnel().await.unwrap();
    drop(peer);
    let (cfg, peer) = pair(Protect::new());
    engine.start_tunnel(cfg).await.unwrap();
    let ip = "2001:db8::19"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    assert!(tun_dns(&peer, "alias.test", 28).await.ends_with(&ip));
    engine.stop_tunnel().await.unwrap();
    drop(peer);
    let (mut cfg, peer) = pair(Protect::new());
    cfg.disable_ipv6 = true;
    engine.start_tunnel(cfg).await.unwrap();
    let mut state = engine.subscribe_tunnel_state();
    drop(peer);
    tokio::time::timeout(
        Duration::from_secs(5),
        state.wait_for(|s| matches!(s, TunnelState::Failed { .. })),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!flag.load(Ordering::Relaxed));
    assert!(engine.stop_tunnel().await.unwrap_err().is::<WorkerExited>());
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn dns_log_demand_survives_reload_and_expires_on_the_next_read() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::dns_log_demand_survives_reload_and_expires_on_the_next_read",
    ) {
        return;
    }
    const LOG: &str = "/api/v1/dns/log";
    const SETTINGS: &str = "/api/v1/runtime/settings";
    let dir = tempfile::tempdir().unwrap();
    let opts = options(dir.path());
    let mut config = std::fs::OpenOptions::new()
        .append(true)
        .open(&opts.initial_config)
        .unwrap();
    writeln!(
        config,
        "dns {{ routing {{ request {{ fallback: reject }} }} }}"
    )
    .unwrap();
    drop(config);
    let engine = EmbeddedEngine::open(opts).await.unwrap();
    let router = engine.api_router();
    assert_eq!(
        ok(&router, Method::GET, SETTINGS, None).await["recording"]["dns_log"]["active"],
        false
    );
    assert_eq!(
        ok(&router, Method::GET, LOG, None).await["records"],
        json!([])
    );
    let (cfg, peer) = pair(Protect::new());
    engine.start_tunnel(cfg).await.unwrap();
    assert_eq!(&tun_dns(&peer, "before.test", 1).await[6..8], &[0, 0]);
    ok(
        &router,
        Method::PATCH,
        SETTINGS,
        Some(json!({"record_dns_log":"on"})),
    )
    .await;
    update(&router, "DNS demand crosses activation").await;
    let recorder = &ok(&router, Method::GET, SETTINGS, None).await["recording"]["dns_log"];
    assert_eq!(recorder["mode"], "auto");
    assert_eq!(recorder["active"], true);
    assert_eq!(&tun_dns(&peer, "after.test", 1).await[6..8], &[0, 0]);
    engine.stop_tunnel().await.unwrap();
    drop(peer);
    let page = ok(&router, Method::GET, LOG, None).await;
    let names: HashSet<_> = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["question"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, HashSet::from(["before.test.", "after.test."]));
    tokio::time::pause();
    let turns = crate::test_support::AUTONOMOUS_TURNS.load(Ordering::Relaxed);
    tokio::time::advance(Duration::from_secs(61)).await;
    assert_eq!(
        ok(&router, Method::GET, LOG, None).await["records"],
        json!([])
    );
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(
        ok(&router, Method::GET, SETTINGS, None).await["recording"]["dns_log"]["active"],
        true
    );
    assert_eq!(
        send(&router, Method::HEAD, LOG, None, None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&router, Method::GET, "/api/v1/dns/log?limit=0", None, None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        ok(&router, Method::GET, SETTINGS, None).await["recording"]["dns_log"]["active"],
        false
    );
    assert_eq!(
        crate::test_support::AUTONOMOUS_TURNS.load(Ordering::Relaxed),
        turns
    );
    tokio::time::resume();
    engine.shutdown().await.unwrap();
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
            .await
            .unwrap();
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

#[tokio::test]
async fn uid_resolver_install_reports_a_failed_worker_thread() {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    // The process limit is lowered in a child so that it cannot reach other tests.
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::uid_resolver_install_reports_a_failed_worker_thread",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
    let resolver: UidResolver = Arc::new(|_, _, _| None);
    let (soft, hard) = getrlimit(Resource::RLIMIT_NPROC).unwrap();
    setrlimit(Resource::RLIMIT_NPROC, 0, hard).unwrap();
    // Privileged processes are exempt from the limit and cannot force the failure.
    let limited = thread::Builder::new().spawn(|| {}).is_err();
    let installed = engine.set_uid_resolver(Some(resolver.clone())).await;
    let cleared = engine.set_uid_resolver(None).await;
    setrlimit(Resource::RLIMIT_NPROC, soft, hard).unwrap();
    if limited {
        assert!(installed.is_err());
    } else {
        eprintln!("not run: thread creation failure needs an unprivileged process");
    }
    cleared.unwrap();
    engine.set_uid_resolver(Some(resolver)).await.unwrap();
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn symlinked_open_saves_and_reloads_the_active_revision() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::symlinked_open_saves_and_reloads_the_active_revision",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
    let opts = options(&alias);
    let engine = EmbeddedEngine::open(opts).await.unwrap();
    assert_eq!(engine.state().await, "standby");
    let router = engine.api_router();
    update(&router, "saved through alias").await;
    engine.shutdown().await.unwrap();
    std::fs::remove_file(alias.join("main.dae")).unwrap();
    let engine = EmbeddedEngine::open(EmbedOptions::new(dir.path(), alias.join("main.dae")))
        .await
        .unwrap();
    assert_eq!(engine.state().await, "standby");
    let cfg = ok(&engine.api_router(), Method::GET, "/api/v1/config", None).await;
    assert!(
        cfg["sources"][0]["content"]
            .as_str()
            .unwrap()
            .contains("saved through alias")
    );
    engine.shutdown().await.unwrap();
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
        let error = engine.stop_tunnel().await.unwrap_err();
        assert!(error.is::<WorkerExited>(), "{error:#}");
        assert_eq!(engine.state().await, "standby");
    });
    rt.shutdown().unwrap();
}

fn reopen_with_corrupt_head(dir: &Path, before_reopen: impl FnOnce()) -> EmbeddedRuntime {
    let first = EmbeddedRuntime::open(options(dir)).unwrap();
    first
        .handle()
        .block_on(update(&first.engine().api_router(), "second revision"));
    first.shutdown().unwrap();
    let db = rusqlite::Connection::open(dir.join("state/honk.db")).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE revision SET sources='not-json' WHERE number=(SELECT active FROM head)",
            []
        )
        .unwrap(),
        1
    );
    drop(db);
    before_reopen();
    EmbeddedRuntime::open(options(dir)).unwrap()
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
    let path = dir.path().join("state/honk.db");
    let recovered = reopen_with_corrupt_head(dir.path(), || {
        std::fs::write(
            dir.path().join("main.dae"),
            "private-marker-that-must-not-be-reimported",
        )
        .unwrap();
    });
    recovered.handle().block_on(async {
        let e = recovered.engine();
        let r = e.api_router();
        assert_eq!(e.state().await, "recovery");
        let resolver: UidResolver = Arc::new(|_, _, _| None);
        assert!(e.set_uid_resolver(Some(resolver)).await.is_err());
        e.set_uid_resolver(None).await.unwrap();
        let rows = ok(&r, Method::GET, REVS, None).await;
        let preview_body = Some(json!({"text":"socks5://127.0.0.1:1234#edge"}));
        let preview = ok(
            &r,
            Method::POST,
            native_api::nodes_preview::PATH,
            preview_body.clone(),
        )
        .await;
        assert_eq!(preview["importable_count"], 1);
        assert_eq!(rows, ok(&r, Method::GET, REVS, None).await);
        assert_eq!(rows["active"], 2);
        assert_eq!(rows["revisions"].as_array().unwrap().len(), 2);
        assert!(
            rows["revisions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r.get("restored_from") == Some(&Value::Null))
        );
        let store = match &e.inner.life.lock().await.mode {
            Mode::Recovery(store, _) => store.clone(),
            _ => panic!("expected recovery"),
        };
        let activate = |n| HttpRequest::post(format!("{REVS}/{n}/activate"));
        for (tag, status, code) in [
            ("bad", StatusCode::BAD_REQUEST, "invalid_request"),
            ("W/\"2\"", StatusCode::PRECONDITION_FAILED, "stale_revision"),
            ("\"1\"", StatusCode::PRECONDITION_FAILED, "stale_revision"),
        ] {
            let (actual, body) = call(
                &r,
                activate(1)
                    .header("if-match", tag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!((actual, &body["error"]["code"]), (status, &json!(code)));
        }
        store
            .state()
            .strict()
            .execute("DELETE FROM head", [])
            .unwrap();
        let (status, body) = call(
            &r,
            activate(1)
                .header("if-match", "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            (status, &body["error"]["code"]),
            (StatusCode::PRECONDITION_FAILED, &json!("stale_revision"))
        );
        assert!(matches!(store.head(), Ok(None)));
        store
            .state()
            .strict()
            .execute("INSERT INTO head VALUES(1,2)", [])
            .unwrap();
        assert!(matches!(
            store.restore_head(Some(1), 1),
            Err(native_api::store::db::StoreError::HeadChanged)
        ));
        assert!(matches!(
            store.restore_head(Some(2), 99),
            Err(native_api::store::db::StoreError::NotFound)
        ));
        for request in [
            activate(99).header("idempotency-key", ""),
            activate(99)
                .header("idempotency-key", "a")
                .header("idempotency-key", "b"),
            activate(99).header(
                "idempotency-key",
                axum::http::HeaderValue::from_bytes(&[0xff]).unwrap(),
            ),
        ] {
            let (status, body) = call(&r, request.body(Body::empty()).unwrap()).await;
            assert_eq!(
                (status, &body["error"]["code"]),
                (StatusCode::BAD_REQUEST, &json!("invalid_request"))
            );
        }
        for (n, code, status) in [
            (99, "resource_not_found", StatusCode::NOT_FOUND),
            (
                2,
                "temporarily_unavailable",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let (actual, body) = call(&r, activate(n).body(Body::empty()).unwrap()).await;
            assert_eq!((actual, &body["error"]["code"]), (status, &json!(code)));
        }
        let (_, files) = store.revision_detail(1).unwrap().unwrap();
        for (doc, code) in [
            (
                files[0]
                    .content
                    .replace("nfqueue_enable: false", "nfqueue_enable: true"),
                "unsupported-embedded-tun-setting",
            ),
            (
                "global { nfqueue_enable: 'secret-sentinel' }".to_owned(),
                "invalid-config-value",
            ),
        ] {
            let mut files = files.clone();
            files[0].sha256 = crate::configuration::digest(doc.as_bytes());
            files[0].content = doc;
            let bytes = files.iter().map(|s| s.content.len()).sum::<usize>();
            let sources = serde_json::to_string(&files).unwrap();
            store
                .state()
                .strict()
                .execute(
                    "UPDATE revision SET sources=?1,content_sha256=?2,bytes=?3 WHERE number=2",
                    rusqlite::params![
                        sources,
                        crate::configuration::digest(sources.as_bytes()),
                        i64::try_from(bytes).unwrap()
                    ],
                )
                .unwrap();
            let (status, body) = call(&r, activate(2).body(Body::empty()).unwrap()).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert_eq!(body["error"]["code"], "unsupported_value");
            let diagnostics = body["error"]["details"]["diagnostics"].as_array().unwrap();
            let mut errors = diagnostics.iter().filter(|row| row["level"] == "error");
            let row = errors.next().unwrap();
            assert_eq!(row["source_id"], "source-1");
            assert_eq!(row["code"], code, "{body}");
            if code == "invalid-config-value" {
                assert_eq!(row["line"], 1);
            }
            assert!(
                errors.next().is_none(),
                "duplicated terminal diagnostic: {body}"
            );
            assert!(!body.to_string().contains("secret-sentinel"));
        }
        store
            .state()
            .strict()
            .execute(
                "INSERT OR REPLACE INTO subscription_settings (id, record) VALUES (1,'invalid')",
                [],
            )
            .unwrap();
        let (status, body) = call(&r, activate(1).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["error"]["code"], "temporarily_unavailable");
        assert_eq!(e.state().await, "recovery");
        assert_eq!(store.head().unwrap(), Some(2));
        store
            .state()
            .strict()
            .execute("DELETE FROM subscription_settings", [])
            .unwrap();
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
        let request = || {
            activate(1)
                .header("idempotency-key", "restore")
                .header("if-match", "W/\"2\", \"1\"")
                .header("if-match", "\"2\"")
                .body(Body::empty())
                .unwrap()
        };
        let lock = e.inner.life.lock().await;
        let mut first = std::pin::pin!(e.inner.clone().route(request()));
        let mut second = std::pin::pin!(e.inner.clone().route(request()));
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        drop(lock);
        let (first, second) = tokio::join!(first, second);
        let (status, first) = decode(first).await;
        let (replayed, second) = decode(second).await;
        assert_eq!(
            (status, replayed),
            (StatusCode::ACCEPTED, StatusCode::ACCEPTED)
        );
        assert!(first["operation_id"].is_string());
        assert_eq!(first["operation_id"], second["operation_id"]);
        terminal(&r, first).await;
        assert_eq!(e.state().await, "standby");
        assert_eq!(
            ok(
                &r,
                Method::POST,
                native_api::nodes_preview::PATH,
                preview_body
            )
            .await,
            preview
        );
        assert_eq!(ok(&r, Method::GET, REVS, None).await["active"], 1);
        let (cfg, _peer) = pair(Protect::new());
        e.start_tunnel(cfg).await.unwrap();
        e.stop_tunnel().await.unwrap();
    });
    recovered.shutdown().unwrap();
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        let (rows, restored): (u32, u32) = db
            .query_row(
                "SELECT count(*),count(restored_from) FROM revision",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((rows, restored), (2, 0));
    }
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

#[tokio::test]
async fn bare_udp_invalid_windows_precede_runtime_and_path_setup() {
    for duration in [Duration::ZERO, Duration::MAX] {
        for before_reply in [false, true] {
            let mut opts = EmbedOptions::new(".", "unused");
            if before_reply {
                opts.udp_unreplied_timeout = duration;
            } else {
                opts.udp_replied_timeout = duration;
            }
            assert!(
                matches!(EmbeddedEngine::open(opts).await, Err(EmbedStartError::ConfigInvalid { summary, .. }) if summary.contains("UDP reply-idle"))
            );
        }
    }
}

#[tokio::test]
async fn bare_udp_excess_request_is_not_silently_lowered_by_live() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::bare_udp_excess_request_is_not_silently_lowered_by_live",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut opts = options(dir.path());
    opts.max_udp_endpoints = usize::MAX;
    let engine = EmbeddedEngine::open(opts).await.unwrap();
    let (cfg, mut peer) = pair(Protect::new());
    let err = engine.start_tunnel(cfg).await.unwrap_err();
    assert!(
        matches!(err, EmbedStartError::ResourceBudget {ref summary, ..}
        if summary.contains(&usize::MAX.to_string()) && summary.contains("FD/resource")),
        "{err}"
    );
    assert_eq!(engine.state().await, "standby");
    assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn underlying_resolver_lifetime_tracks_engine_and_tunnel_rollback() {
    use std::net::IpAddr;
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::underlying_resolver_lifetime_tracks_engine_and_tunnel_rollback",
    ) {
        return;
    }
    let v4: IpAddr = "127.0.0.1".parse().unwrap();
    let v6: IpAddr = "::1".parse().unwrap();
    let default: NetworkResolver = Arc::new(move |_| Ok(vec![v6, v4]));
    let default_weak = Arc::downgrade(&default);
    let dir = tempfile::tempdir().unwrap();
    let mut opts = options(dir.path());
    opts.network_resolver = Some(default);
    let engine = EmbeddedEngine::open(opts).await.unwrap();
    let lookup = || bootstrap::resolve("resolver.invalid");
    assert_eq!(lookup().await.unwrap(), [v6, v4]);
    let (mut bad, _bad_peer) = pair(Protect::new());
    bad.tun_fd = std::fs::File::open("/dev/null").unwrap().into();
    bad.disable_ipv6 = true;
    bad.network_resolver = Some(Arc::new(|_| {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }));
    assert!(engine.start_tunnel(bad).await.is_err());
    assert_eq!(engine.state().await, "standby");
    assert_eq!(*engine.subscribe_tunnel_state().borrow(), TunnelState::Idle);
    assert_eq!(lookup().await.unwrap(), [v6, v4]);
    let (mut cfg, peer) = pair(Protect::new());
    cfg.disable_ipv6 = true;
    engine.start_tunnel(cfg).await.unwrap();
    assert_eq!(lookup().await.unwrap(), [v4]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = honk_outbound::util::connect_outbound(
        &format!("resolver.invalid:{}", listener.local_addr().unwrap().port()),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(stream.peer_addr().unwrap().ip(), v4);
    drop(stream);
    engine.stop_tunnel().await.unwrap();
    drop(peer);
    assert_eq!(lookup().await.unwrap(), [v6, v4]);
    let (mut cfg, peer) = pair(Protect::new());
    let override_resolver: NetworkResolver = Arc::new(move |_| Ok(vec![v6]));
    let capture_weak = Arc::downgrade(&override_resolver);
    cfg.network_resolver = Some(override_resolver);
    cfg.disable_ipv6 = true;
    engine.start_tunnel(cfg).await.unwrap();
    assert!(lookup().await.is_err());
    engine.network_changed(vec![]).await.unwrap();
    assert!(lookup().await.is_err());
    engine.stop_tunnel().await.unwrap();
    drop(peer);
    assert!(capture_weak.upgrade().is_none());
    assert_eq!(lookup().await.unwrap(), [v6, v4]);
    engine.shutdown().await.unwrap();
    assert!(default_weak.upgrade().is_none());
    assert!(
        bootstrap::network_lookup(
            "resolver.invalid",
            honk_config::dns::DnsStrategy::Both,
            None
        )
        .is_none()
    );
}

#[test]
fn process_lease_releases_ech_and_node_resolvers() {
    if crate::test_support::run_exact_in_child(
        "HONK_ECH_EMBED_DROP_CHILD",
        "embed::tests::process_lease_releases_ech_and_node_resolvers",
    ) {
        return;
    }
    let lease = ProcessLease::acquire().unwrap();
    let resources = crate::dns::DnsResources::for_config(&Default::default()).unwrap();
    let weak = Arc::downgrade(&resources);
    let service = crate::dns::DnsService::standalone(resources);
    bootstrap::set_node_host_resolver(Some(crate::dns::node_host::resolver(&service)));
    bootstrap::set_ech_resolver(Some(Arc::new(service)));
    assert!(weak.upgrade().is_some());
    drop(lease);
    assert!(weak.upgrade().is_none());
}
