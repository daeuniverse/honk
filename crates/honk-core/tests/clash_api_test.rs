//! Integration tests for the Clash-compatible REST API.
//!
//! Boots the real axum router on 127.0.0.1:0 with a lightweight ClashState
//! (no eBPF involved) and exercises auth, proxies, mode persistence,
//! connections, delay, and cache-flush endpoints over HTTP.

#![cfg(feature = "clash-api")]

use honk_config::Config;
use honk_config::dns::DnsConfig;
use honk_config::group::GroupPolicy;
use honk_config::node::{Group, Node};
use honk_config::types::NodeProtocol;
use honk_core::clash_api::{self, ClashState};
use honk_core::connection_tracker::ConnectionEntry;
use honk_core::mode::ModeState;
use honk_core::state::StateDb;
use honk_core::state::cache::CacheDb;
use honk_dns::wire::build_dns_query;
use honk_outbound::alive::HealthSignal::ProbeSuccess;
use honk_outbound::alive::{IpVersion, ProbeDomain};
use honk_outbound::proxy::ProxyRegistry;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};
use tracing_subscriber::prelude::*;

#[path = "clash_api_test/dns_stats.rs"]
mod dns_stats;

#[path = "clash_api_test/score_verification.rs"]
mod score_verification;

/// Each control plane replaces the process-wide URL-test resolver with a weak
/// reference to its own DNS service, so a test that needs a measurement to
/// succeed cannot share its process with the others. Returns false in the child.
fn run_in_own_process(name: &str) -> bool {
    const ISOLATED: &str = "HONK_CLASH_DELAY_ISOLATED";
    if std::env::var(ISOLATED).as_deref() == Ok(name) {
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(ISOLATED, name)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

fn make_node(name: &str) -> Node {
    let mut node = Node {
        name: name.into(),
        address: "127.0.0.1".into(),
        port: 1,
        outbound: honk_config::node::OutboundConfig::Socks5(honk_config::node::Socks5Config {
            username: Some(name.into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

/// Minimal config: one Selector group "proxy" with nodes node-a / node-b.
fn test_config() -> Config {
    let (a, b) = (make_node("node-a"), make_node("node-b"));
    let group = Group {
        name: "proxy".into(),
        policy: honk_config::group::GroupPolicy::Selector,
        nodes: vec![a.id, b.id],
        ..Default::default()
    };
    Config {
        nodes: vec![a, b],
        groups: vec![group],
        ..Default::default()
    }
}

struct TestApp {
    addr: SocketAddr,
    state: Arc<ClashState>,
    log_dispatch: tracing::Dispatch,
    data_dir: std::path::PathBuf,
    /// Every `set_datapath_flags` value the mock backend received.
    ebpf_datapath_flags_writes: std::sync::Arc<parking_lot::Mutex<Vec<u32>>>,
    control_task: tokio::task::JoinHandle<anyhow::Result<()>>,
    _tmp: tempfile::TempDir,
}

impl Drop for TestApp {
    fn drop(&mut self) {
        self.control_task.abort();
    }
}

impl TestApp {
    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

/// A-record response for example.com → `ip` with the given TTL.
fn a_record_response(ip: [u8; 4], ttl: u32) -> Vec<u8> {
    let ttl = ttl.to_be_bytes();
    vec![
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // header
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, // qname
        0x00, 0x01, 0x00, 0x01, // qtype A, qclass IN
        0xc0, 0x0c, // answer name (pointer to qname)
        0x00, 0x01, 0x00, 0x01, // type A, class IN
        ttl[0], ttl[1], ttl[2], ttl[3], // TTL
        0x00, 0x04, ip[0], ip[1], ip[2], ip[3], // rdlength + rdata
    ]
}

/// NXDOMAIN response for nx.example.com (ANCOUNT = 0, RCODE = 3).
fn nxdomain_response() -> Vec<u8> {
    vec![
        0x00, 0x00, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // header
        0x02, b'n', b'x', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm',
        0x00, // qname
        0x00, 0x01, 0x00, 0x01, // qtype A, qclass IN
    ]
}

async fn answering_dns(
    mut dns: DnsConfig,
    mut response: Vec<u8>,
) -> (honk_core::dns::DnsService, DnsConfig) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    dns.upstream[0].address = socket.local_addr().unwrap().to_string();
    dns.upstream[0].protocol = honk_config::types::DnsProtocol::Udp;
    dns.cache.ttl = 300;
    tokio::spawn(async move {
        let mut q = [0; 2048];
        while let Ok((n, peer)) = socket.recv_from(&mut q).await {
            if n >= 2 {
                response[..2].copy_from_slice(&q[..2]);
                socket.send_to(&response, peer).await.unwrap();
            }
        }
    });
    (
        honk_core::dns::DnsResolver::new(&dns)
            .unwrap()
            .service()
            .clone(),
        dns,
    )
}

async fn spawn_app(secret: &str, external_ui: &str) -> TestApp {
    spawn_app_with_config(test_config(), secret, external_ui).await
}

async fn spawn_app_with_config(config: Config, secret: &str, external_ui: &str) -> TestApp {
    spawn_app_with_diagnostics(config, secret, external_ui, None).await
}

async fn spawn_app_with_diagnostics(
    mut config: Config,
    secret: &str,
    external_ui: &str,
    diagnostics: Option<honk_core::config_diagnostics::DiagnosticBuckets>,
) -> TestApp {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().to_path_buf();
    config.experimental.cache_file.enabled = Some(true);
    config.global.nfqueue_enable = false;
    let (log_layer, log_handle) = clash_api::logs::layer();
    let log_dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(log_layer));
    let (service, dns) = answering_dns(
        config.dns.clone(),
        a_record_response([93, 184, 216, 34], 300),
    )
    .await;
    config.dns = dns;
    let forwarder = service.resources();
    let traffic_router =
        honk_core::routing::Router::new(&config.routing.rules, &config.routing.default_outbound)
            .unwrap();
    let ebpf_datapath_flags_writes = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut mock_ebpf = honk_core::ebpf::mock::MockEbpfBackend::new();
    mock_ebpf.datapath_flags_writes = ebpf_datapath_flags_writes.clone();
    let mode_state = Arc::new(parking_lot::RwLock::new(ModeState::new("Rule", "proxy")));
    let mut control = honk_core::control::ControlPlane::new_with_dns(
        config,
        Box::new(mock_ebpf),
        traffic_router,
        Arc::new(ProxyRegistry::default_resolver().unwrap()),
        forwarder,
    )
    .unwrap();
    control
        .init_cache_db(Some(Arc::new(StateDb::open(&data_dir).unwrap())), None)
        .await;
    control.set_mode_state(Arc::clone(&mode_state));
    control.start_datapath_flags_coordinator().unwrap();
    let datapath_flags = control.datapath_flags_handle().unwrap();
    datapath_flags.initialize(false, false).await.unwrap();
    if let Some(buckets) = diagnostics {
        for generation in 1..=7 {
            let mut candidate = control.published().load().config.as_ref().clone();
            candidate.global.check_tolerance_ms += 1;
            assert!(
                control
                    .reload_runtime_config(candidate, buckets.clone())
                    .await
            );
            assert_eq!(control.published().load().generation, generation);
        }
    }
    let stats = control.stats_handle();
    let connection_tracker = control.connection_tracker();
    let state = Arc::new(ClashState {
        published: control.published(),
        stats: Arc::clone(&stats),
        alive_set: control.alive_set(),

        cache_db: control.cache_db(),
        connection_tracker: Arc::clone(&connection_tracker),
        proxy_registry: control.proxy_registry(),

        mode_state,
        datapath_flags,
        control: Some(control.control_client()),
        ui_download: control.ui_download_handle(),

        secret: secret.to_string(),
        external_ui: external_ui.to_string(),

        log_handle,
        dns_service: control.dns_service(),
        connection_pool: control.connection_pool(),
        stream_samplers: Arc::new(clash_api::StreamSamplers::new()),
    });
    let control_task = tokio::spawn(async move { control.serve_control_commands().await });

    let app = clash_api::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("axum serve error: {e:#}");
        }
    });
    // Give the server a tick to bind.
    tokio::task::yield_now().await;

    TestApp {
        addr,
        state,
        log_dispatch,
        data_dir,
        ebpf_datapath_flags_writes,
        control_task,
        _tmp: tmp,
    }
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

#[tokio::test]
async fn test_auth_open_when_no_secret() {
    let app = spawn_app("", "").await;
    let resp = http_client().get(app.url("/proxies")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn test_auth_secret_enforced() {
    let app = spawn_app("topsecret", "").await;
    let client = http_client();

    // No header → 401 with the clash error shape.
    let resp = client.get(app.url("/proxies")).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["message"], "Unauthorized");

    // Wrong token → 401.
    let resp = client
        .get(app.url("/proxies"))
        .bearer_auth("wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // Correct Bearer token → 200.
    let resp = client
        .get(app.url("/proxies"))
        .bearer_auth("topsecret")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Non-Bearer scheme → 401.
    let resp = client
        .get(app.url("/proxies"))
        .header("Authorization", "Basic topsecret")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn test_rules_aggregate_simple_and_preserve_complex() {
    let config = honk_config::parser::parse_dae_config(
        r#"
group { proxy {} }
routing {
    sip(10.10.10.24/32,
        10.10.10.25/32
    ) -> direct
    pname(curl, wget) && l4proto(tcp) -> proxy
    dport(80, 443) -> proxy
    domain(suffix: example.com, keyword: tracker) -> proxy
    !dport(53) -> block
    dip(geoip: private) -> direct(must)
    fallback: direct
}
"#,
    )
    .unwrap();
    let app = spawn_app_with_config(config, "", "").await;

    let body: serde_json::Value = http_client()
        .get(app.url("/rules"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(
        body["rules"],
        serde_json::json!([
            {
                "type": "src-ip-cidr",
                "payload": "10.10.10.24/32,10.10.10.25/32",
                "proxy": "direct"
            },
            {
                "type": "complex",
                "payload": "pname(curl, wget) && l4proto(tcp) -> proxy",
                "proxy": "proxy"
            },
            {
                "type": "dst-port",
                "payload": "80,443",
                "proxy": "proxy"
            },
            {
                "type": "complex",
                "payload": "domain(suffix: example.com, keyword: tracker) -> proxy",
                "proxy": "proxy"
            },
            {
                "type": "complex",
                "payload": "!dport(53) -> block",
                "proxy": "block"
            },
            {
                "type": "complex",
                "payload": "dip(geoip: private) -> direct(must)",
                "proxy": "direct"
            }
        ])
    );
}

#[tokio::test]
async fn test_selector_switch_releases_the_group_manager_lock() {
    // The callbacks must run without the shared-manager guard: interrupt
    // handling reacquires it, which wedges behind a waiting reload writer.
    let app = spawn_app("", "").await;
    let observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let manager = app.state.published.load().group_manager.clone();
        let cell = app.state.published.downgrade();
        let observed = Arc::clone(&observed);
        manager.set_selector_change_callback(Some(Arc::new(move || {
            observed.store(
                cell.upgrade().is_some(),
                std::sync::atomic::Ordering::SeqCst,
            );
        })));
    }

    let resp = http_client()
        .put(app.url("/proxies/proxy"))
        .json(&serde_json::json!({"name": "node-b"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert!(
        observed.load(std::sync::atomic::Ordering::SeqCst),
        "the handler held the group manager lock across the selector callbacks"
    );
}

#[tokio::test]
async fn test_proxies_structure_and_selector_switch() {
    let app = spawn_app("", "").await;
    let client = http_client();
    *app.state.mode_state.write() = ModeState::new("Rule", "Proxy");

    let body: serde_json::Value = client
        .get(app.url("/proxies"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proxies = &body["proxies"];

    // The Selector group is present with both members.
    assert_eq!(proxies["proxy"]["type"], "selector");
    assert_eq!(
        proxies["proxy"]["all"],
        serde_json::json!(["node-a", "node-b"])
    );
    // Default selection falls back to the first member.
    assert_eq!(proxies["proxy"]["now"], "node-a");
    // Group members are ALSO listed as top-level entries (clash semantics):
    // dashboards resolve member names/delays through them.
    assert_eq!(proxies["node-a"]["name"], "node-a");
    assert_eq!(proxies["node-b"]["name"], "node-b");
    assert!(proxies["node-a"]["type"].is_string());
    assert!(proxies["node-a"]["history"].is_array());
    // GLOBAL synthetic group exists with the mode-state selection.
    assert_eq!(proxies["GLOBAL"]["type"], "selector");
    assert_eq!(proxies["GLOBAL"]["now"], "proxy");
    // Every GLOBAL member is concrete, unique, and resolves to a top-level
    // proxy document; stale virtual selections fall back to the first member.
    let global_all = proxies["GLOBAL"]["all"].as_array().unwrap();
    let unique: std::collections::HashSet<_> = global_all.iter().collect();
    assert_eq!(global_all.len(), unique.len());
    assert!(!global_all.iter().any(|name| name == "Proxy"));
    for member in global_all {
        assert!(proxies.get(member.as_str().unwrap()).is_some());
    }

    // Switch the selector to node-b.
    let resp = client
        .put(app.url("/proxies/proxy"))
        .json(&serde_json::json!({"name": "node-b"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    let body: serde_json::Value = client
        .get(app.url("/proxies"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["proxies"]["proxy"]["now"], "node-b");

    // Unknown member → 400.
    let resp = client
        .put(app.url("/proxies/proxy"))
        .json(&serde_json::json!({"name": "node-x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn node_alive_tracks_its_own_tcp_results_not_history_or_hops() {
    use IpVersion::{V4, V6};
    use ProbeDomain::Tcp;
    use honk_outbound::alive::HealthSignal::{ForceDown, TrafficSuccess};
    let mut config = test_config();
    let chain = Node::chain_from_nodes("via", &[&config.nodes[0], &config.nodes[1]]).unwrap();
    let (a, via) = (config.nodes[0].id, chain.id);
    config.nodes.push(chain);
    config.ensure_builtin_nodes();
    let app = spawn_app_with_config(config, "", "").await;
    let client = http_client();
    let get = async |path: &str| {
        client
            .get(app.url(path))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    };
    let set = &app.state.alive_set;
    assert_eq!(get("/proxies/node-a").await["alive"], true);
    set.apply_signal(ProbeSuccess(a, Tcp, V4, Duration::from_millis(7)));
    set.apply_signal(ForceDown(a, Tcp, V4));
    set.apply_signal(ForceDown(via, Tcp, V6));
    let list = get("/proxies").await;
    let proxies = &list["proxies"];
    for name in ["proxy", "GLOBAL"] {
        assert!(proxies[name].get("alive").is_none());
    }
    for name in ["direct", "block", "node-b"] {
        assert_eq!(proxies[name]["alive"], true);
    }
    assert_eq!(proxies["via"]["alive"], false);
    assert_eq!(proxies["node-a"]["alive"], false);
    assert_eq!(proxies["node-a"]["history"][0]["delay"], 7);
    let providers = get("/providers/proxies").await;
    assert_eq!(
        providers["providers"]["proxy"]["proxies"][0]["alive"],
        false
    );
    set.apply_signal(TrafficSuccess(a, Tcp, V6));
    assert_eq!(get("/proxies/node-a").await["alive"], true);
    assert_eq!(get("/proxies/via").await["alive"], false);
}

#[tokio::test]
async fn test_score_proxy_contract_and_put_rejection() {
    use honk_outbound::group::{
        ScoreOutcome, ScoreSelectionContext, ScoreTarget, SelectionNetwork,
    };

    let (a, b) = (make_node("node-a"), make_node("node-b"));
    let group = Group {
        name: "auto".into(),
        policy: honk_config::group::GroupPolicy::Score,
        nodes: vec![a.id, b.id],
        ..Default::default()
    };
    let app = spawn_app_with_config(
        Config {
            nodes: vec![a.clone(), b.clone()],
            groups: vec![group],
            ..Default::default()
        },
        "",
        "",
    )
    .await;
    let context = ScoreSelectionContext {
        network: SelectionNetwork::Tcp,
        probe_domain: ProbeDomain::Tcp,
        target_family: Some(IpVersion::V4),
        health_family: IpVersion::V4,
        target: Some(ScoreTarget::domain("seed.example", 443)),
    };
    let manager = app.state.published.load().group_manager.clone();
    let first = manager.selection_plan_for_target("auto", &context);
    assert_eq!(first.entries[0].node.id, a.id);
    for _ in 0..3 {
        let now = std::time::Instant::now();
        manager.selection_plan_for_target("auto", &context).entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .admit(now)
            .unwrap()
            .finish(ScoreOutcome::Timeout, false, false, now);
    }
    let second = manager.selection_plan_for_target("auto", &context);
    assert_eq!(second.entries[0].node.id, b.id);
    let client = http_client();
    let body: serde_json::Value = client
        .get(app.url("/proxies"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["proxies"]["auto"]["type"], "url_test");
    assert_eq!(
        body["proxies"]["auto"]["all"],
        serde_json::json!(["node-a", "node-b"])
    );
    assert_eq!(body["proxies"]["auto"]["now"], "node-b");
    assert!(body["proxies"]["auto"].get("alive").is_none());

    let response = client
        .put(app.url("/proxies/auto"))
        .json(&serde_json::json!({"name": "node-a"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    assert!(
        app.state
            .cache_db
            .as_ref()
            .unwrap()
            .load_network_selector("auto", honk_outbound::group::SelectionNetwork::Tcp)
            .is_none()
    );
    let body: serde_json::Value = client
        .get(app.url("/proxies/auto"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["now"], "node-b");
}

#[tokio::test]
async fn test_automatic_group_pin_is_reported_as_now() {
    use honk_outbound::group::{SelectorMember, SelectorNetworks};

    let (a, b) = (make_node("node-a"), make_node("node-b"));
    for policy in [
        GroupPolicy::URLTest,
        GroupPolicy::Fallback,
        GroupPolicy::LoadBalance,
        GroupPolicy::Score,
    ] {
        let app = spawn_app_with_config(
            Config {
                nodes: vec![a.clone(), b.clone()],
                groups: vec![Group {
                    name: "auto".into(),
                    policy,
                    nodes: vec![a.id, b.id],
                    ..Default::default()
                }],
                ..Default::default()
            },
            "",
            "",
        )
        .await;
        let client = http_client();
        let now = || async {
            let body: serde_json::Value = client
                .get(app.url("/proxies"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let single: serde_json::Value = client
                .get(app.url("/proxies/auto"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(body["proxies"]["auto"]["now"], single["now"], "{policy:?}");
            single["now"].clone()
        };
        let before = now().await;
        let manager = app.state.published.load().group_manager.clone();
        manager
            .publish_override("auto", &SelectorMember::Node(b.id), SelectorNetworks::Both)
            .unwrap()
            .run_callbacks();
        assert_eq!(now().await, "node-b", "{policy:?}");
        manager
            .clear_override("auto", SelectorNetworks::Both)
            .unwrap()
            .run_callbacks();
        assert_eq!(now().await, before, "{policy:?}");
    }
}

#[tokio::test]
async fn score_stats_are_authenticated_deterministic_and_private() {
    use honk_outbound::group::{ScoreSelectionContext, ScoreTarget, SelectionNetwork};

    let fixture = include_str!("fixtures/score_stats_manual.dae");

    let data_dir = tempfile::tempdir().unwrap();
    let config = honk_config::parser::parse_dae_config(&fixture.replace(
        "__HONK_SCORE_QA_DATA_DIR__",
        data_dir.path().to_str().unwrap(),
    ))
    .unwrap();
    assert_eq!(
        config.experimental.clash_api.external_controller,
        "127.0.0.1:19090"
    );
    assert_eq!(config.experimental.clash_api.secret, "score-review-secret");
    assert_eq!(config.global.lan_interface, ["lo"]);
    assert_eq!(config.global.wan_interface, ["lo"]);
    assert_eq!(config.global.log_level, "info");
    assert!(!config.global.auto_config_kernel_parameter);
    assert!(!config.global.nfqueue_enable);
    assert_eq!(config.routing.default_outbound, "direct");
    assert_eq!(
        config
            .groups
            .iter()
            .map(|group| group.name.as_str())
            .collect::<Vec<_>>(),
        ["z-score", "a-score"]
    );
    assert!(
        config
            .groups
            .iter()
            .all(|group| group.policy == GroupPolicy::Score)
    );
    assert_eq!(
        config
            .nodes
            .iter()
            .map(|node| {
                let socks = node.socks5().unwrap();
                (
                    node.name.as_str(),
                    node.protocol(),
                    node.address.as_str(),
                    node.port,
                    socks.username.as_deref(),
                    socks.password.as_deref(),
                )
            })
            .collect::<Vec<_>>(),
        [
            (
                "private-node-alpha",
                NodeProtocol::Socks5,
                "private-node-alpha.invalid:16543",
                16543,
                Some("private-user"),
                Some("private-pass"),
            ),
            (
                "private-node-beta",
                NodeProtocol::Socks5,
                "203.0.113.88:26543",
                26543,
                Some("private-user-2"),
                Some("private-pass-2"),
            ),
        ]
    );
    let expected_members: std::collections::HashSet<_> =
        config.nodes.iter().map(|node| node.id).collect();
    for group in &config.groups {
        assert_eq!(
            group
                .nodes
                .iter()
                .copied()
                .collect::<std::collections::HashSet<_>>(),
            expected_members,
            "{} must resolve exactly the two fixture nodes",
            group.name
        );
    }

    let selector = spawn_app("", "").await;
    let selector_stats: serde_json::Value = http_client()
        .get(selector.url("/stats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(selector_stats["score"]["groups"], serde_json::json!([]));

    let app = spawn_app_with_config(config.clone(), "score-review-secret", "").await;
    let client = http_client();
    let no_auth_status = client.get(app.url("/stats")).send().await.unwrap().status();
    assert_eq!(no_auth_status, 401);
    let wrong_auth_status = client
        .get(app.url("/stats"))
        .bearer_auth("wrong")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(wrong_auth_status, 401);

    let context = ScoreSelectionContext {
        network: SelectionNetwork::Tcp,
        probe_domain: ProbeDomain::Tcp,
        target_family: Some(IpVersion::V4),
        health_family: IpVersion::V4,
        target: Some(ScoreTarget::domain("private-target.example", 443)),
    };
    let manager = app.state.published.load().group_manager.clone();
    for group in ["z-score", "a-score"] {
        assert!(
            !manager
                .selection_plan_for_target(group, &context)
                .entries
                .is_empty()
        );
    }

    let first_response = client
        .get(app.url("/stats"))
        .bearer_auth("score-review-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(first_response.status(), 200);
    let first: serde_json::Value = first_response.json().await.unwrap();
    let score = first["score"].clone();
    let assert_keys = |value: &serde_json::Value, expected: &[&str]| {
        assert_eq!(
            value
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            expected
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
        );
    };
    assert_keys(&score, &["businessStarts", "cache", "groups"]);
    assert_keys(
        &score["cache"],
        &[
            "exactCells",
            "aggregateCells",
            "exactEvictions",
            "aggregateEvictions",
            "comparisonCells",
            "comparisonLogicalBytes",
            "comparisonLogicalCapacity",
            "comparisonEvictions",
            "comparisonExpired",
            "comparisonRejected",
        ],
    );
    assert!(
        score["cache"]
            .as_object()
            .unwrap()
            .values()
            .all(serde_json::Value::is_u64)
    );
    assert_eq!(score["businessStarts"], 0);
    let groups = score["groups"].as_array().unwrap();
    assert_eq!(
        groups
            .iter()
            .map(|group| group["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["a-score", "z-score"]
    );
    for group in groups {
        assert_keys(group, &["name", "tcp", "udp", "verification", "budget"]);
        assert_keys(&group["verification"], &["tcp", "udp"]);
        assert_keys(&group["budget"], &["tcp", "udp"]);
        for network in ["tcp", "udp"] {
            let reasons = &group[network];
            assert_keys(
                reasons,
                &[
                    "coldExplore",
                    "periodicExplore",
                    "reliabilityWinner",
                    "performanceWinner",
                    "incumbentHeld",
                    "insufficientEvidenceHeld",
                    "directionalTradeoffHeld",
                    "incumbentIneligible",
                    "freshFailureBypass",
                    "deadFiltered",
                    "ordinarySwitch",
                    "switchFlap",
                    "failStreakExcluded",
                    "exploreBackedOff",
                    "carrierPressure",
                    "carrierRttPressure",
                    "carrierLossPressure",
                    "carrierValidation",
                ],
            );
            assert!(
                reasons
                    .as_object()
                    .unwrap()
                    .values()
                    .all(serde_json::Value::is_u64)
            );
            let verification = &group["verification"][network];
            assert_keys(
                verification,
                &[
                    "provisionalSelections",
                    "usableSelections",
                    "validationSelections",
                ],
            );
            assert!(
                verification
                    .as_object()
                    .unwrap()
                    .values()
                    .all(serde_json::Value::is_u64)
            );
            let budget = &group["budget"][network];
            assert_keys(
                budget,
                &[
                    "businessStarts",
                    "sources",
                    "trialStarts",
                    "reserved",
                    "spent",
                    "budgetBlocked",
                    "inFlightBlocked",
                    "refunded",
                    "expired",
                    "coldAllowance",
                    "coldAvailable",
                    "earnedAvailable",
                    "earningPeriod",
                    "scopes",
                    "trialSuccess",
                    "trialFailure",
                    "trialCancelled",
                    "trialSetupHistogram",
                    "trialSetupMillis",
                    "trialElapsedMillis",
                ],
            );
            assert_keys(&budget["sources"], &["cold", "periodic", "recovery"]);
            assert!(
                budget["sources"]
                    .as_object()
                    .unwrap()
                    .values()
                    .all(serde_json::Value::is_u64)
            );
            let histogram = budget["trialSetupHistogram"].as_array().unwrap();
            assert_eq!(histogram.len(), 8);
            assert!(histogram.iter().all(serde_json::Value::is_u64));
            assert!(
                budget
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter(|(key, _)| !matches!(key.as_str(), "sources" | "trialSetupHistogram"))
                    .all(|(_, value)| value.is_u64())
            );
        }
        // A fresh group has no selection evidence yet, so its first plan funds no exploration.
        assert_eq!(group["tcp"]["coldExplore"], 0);
        assert_eq!(group["tcp"]["ordinarySwitch"], 0);
        let budget = &group["budget"]["tcp"];
        assert_eq!(budget["businessStarts"], 0);
        assert_eq!(budget["trialStarts"], 0);
        assert_eq!(budget["reserved"], 0);
        assert_eq!(budget["refunded"], 0);
        assert_eq!(group["verification"]["tcp"]["validationSelections"], 0);
    }
    assert!(first["outbounds"].is_array());
    let connections = client
        .get(app.url("/connections"))
        .bearer_auth("score-review-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(connections.status(), 200);

    let mut private_values: Vec<String> = [
        "private-target.example",
        "443",
        "private-node-alpha",
        "private-node-beta",
        "private-user",
        "private-pass",
        "private-user-2",
        "private-pass-2",
        "private-node-alpha.invalid",
        "203.0.113.88",
        "16543",
        "26543",
        "score-review-secret",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    private_values.extend(config.nodes.iter().map(|node| node.id.to_string()));
    let encoded_score = score.to_string();
    assert!(
        private_values
            .iter()
            .all(|value| !encoded_score.contains(value))
    );

    let proxies = client
        .get(app.url("/proxies"))
        .bearer_auth("score-review-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(proxies.status(), 200);
    let second: serde_json::Value = client
        .get(app.url("/stats"))
        .bearer_auth("score-review-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(second["score"], score);
    println!(
        "score_stats status=no_auth:{no_auth_status} wrong_auth:{wrong_auth_status} correct:200 schema={score}"
    );
}

/// Dashboards (metacubexd/zashboard) send PUT/PATCH without a JSON
/// Content-Type; the API must still accept them (mihomo parity).
#[tokio::test]
async fn test_put_and_patch_without_content_type() {
    let app = spawn_app("", "").await;
    let client = http_client();

    let resp = client
        .put(app.url("/proxies/proxy"))
        .body(r#"{"name":"node-b"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    let resp = client
        .patch(app.url("/configs"))
        .body(r#"{"mode":"global"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    let body: serde_json::Value = client
        .get(app.url("/configs"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["mode"], "Global");
}

#[tokio::test]
async fn test_configs_reports_accepted_tun_device_and_address_families() {
    // Required socket-mark enforcement is fixed for the process at startup.
    const CHILD: &str = "HONK_CLASH_TUN_CONFIG_TEST";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "test_configs_reports_accepted_tun_device_and_address_families",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    for (addresses, capture, ipv6) in [
        ("address4: 198.18.0.1/32", "0.0.0.0/0", false),
        ("address6: fd00:686f:6e6b:100::1/128", "::/0", true),
        (
            "address4: 198.18.0.1/32\naddress6: fd00:686f:6e6b:100::1/128",
            "0.0.0.0/0\n::/0",
            true,
        ),
    ] {
        let parsed = honk_config::parser::parse_dae_config(&format!(
            "datapath {{\n tun {{\n\
             name: honk-test\n mtu: 1420\n {addresses}\n table: 202\n\
             rule_priority: 10000\n capture {{\n {capture}\n }}\n }}\n }}"
        ))
        .unwrap();
        let mut config = test_config();
        config.global.nfqueue_enable = parsed.global.nfqueue_enable;
        config.datapath = parsed.datapath;
        config.validate_assembled().unwrap();
        let app = spawn_app_with_config(config, "", "").await;

        let body: serde_json::Value = http_client()
            .get(app.url("/configs"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            body["tun"],
            serde_json::json!({
                "enable": true,
                "device": "honk-test",
                "mtu": 1420,
                "stack": "honk",
            })
        );
        assert_eq!(body["ipv6"], ipv6);
    }
}

#[tokio::test]
async fn test_configs_reports_no_tun_on_other_backends() {
    for block in [None, Some("tc {}"), Some("xdp { wan: eth-test }")] {
        let mut config = test_config();
        if let Some(block) = block {
            let parsed =
                honk_config::parser::parse_dae_config(&format!("datapath {{ {block} }}")).unwrap();
            config.global.nfqueue_enable = parsed.global.nfqueue_enable;
            config.datapath = parsed.datapath;
        }
        config.validate_assembled().unwrap();
        let app = spawn_app_with_config(config, "", "").await;
        let body: serde_json::Value = http_client()
            .get(app.url("/configs"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body["tun"], serde_json::json!({"enable": false}));
        assert_eq!(body["ipv6"], true);
    }
}

#[tokio::test]
async fn test_configs_additive_safe_diagnostics_snapshot() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private-input.dae");
    std::fs::write(
        &path,
        "global {\n    check_tolerance: private-raw-scalar\n}\n",
    )
    .unwrap();
    let mut file_diagnostics = Vec::new();
    let mut config =
        Config::from_file_with_detailed_diagnostics(path.to_str().unwrap(), &mut file_diagnostics)
            .unwrap();
    let provider = honk_config::subscription::Subscription {
        name: "private-provider-name".into(),
        url: "http://127.0.0.1/private-provider-url".into(),
        ..Default::default()
    };
    let mut provider_diagnostics = Vec::new();
    config.nodes = honk_core::subscription::parse_subscription_content_with_diagnostics(
        &provider,
        "socks5://127.0.0.1:1080#private-node-name\nprivate-raw-provider-line",
        &mut provider_diagnostics,
    )
    .unwrap();
    config.subscriptions.push(provider.clone());
    let mut buckets = honk_core::config_diagnostics::DiagnosticBuckets {
        static_diagnostics: file_diagnostics,
        ..Default::default()
    };
    buckets.replace_provider(provider.id, provider_diagnostics);
    let app = spawn_app_with_diagnostics(config, "", "", Some(buckets)).await;

    let body: serde_json::Value = http_client()
        .get(app.url("/configs"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["mode"], "Rule");
    assert_eq!(body["log-level"], "info");
    let snapshot = &body["honk-diagnostics"];
    assert_eq!(snapshot["generation"], 7);
    let diagnostics = snapshot["diagnostics"].as_array().unwrap();
    assert!(
        diagnostics
            .iter()
            .any(|row| row["setting"] == "global.check_tolerance")
    );
    let sources = snapshot["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 2);
    assert!(diagnostics.iter().any(|row| row["source"] == 1));
    for row in diagnostics {
        assert!(sources.iter().any(|source| source["id"] == row["source"]));
    }
    let serialized = body.to_string();
    assert!(!serialized.contains("private-"), "{serialized}");
    assert!(!serialized.contains(path.to_str().unwrap()), "{serialized}");
    assert!(
        !serialized.contains(&provider.id.to_string()),
        "{serialized}"
    );
}

/// Nested Selector membership is layer-local; reachable leaves are not direct members.
#[tokio::test]
async fn test_nested_group_selector_via_api() {
    let (a, b, c) = (
        make_node("node-a"),
        make_node("node-b"),
        make_node("node-c"),
    );
    let sub = Group {
        name: "sub".into(),
        policy: honk_config::group::GroupPolicy::Selector,
        nodes: vec![b.id, c.id],
        ..Default::default()
    };
    let parent = Group {
        name: "parent".into(),
        policy: honk_config::group::GroupPolicy::Selector,
        nodes: vec![a.id],
        groups: vec!["sub".into()],
        ..Default::default()
    };
    let config = Config {
        nodes: vec![a, b, c],
        groups: vec![parent, sub],
        ..Default::default()
    };
    let app = spawn_app_with_config(config.clone(), "", "").await;
    let client = http_client();

    // `all` lists member tags: the direct node and the sub-group tag.
    let body: serde_json::Value = client
        .get(app.url("/proxies/parent"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["all"], serde_json::json!(["node-a", "sub"]));
    assert_eq!(body["now"], "node-a");

    // Select the sub-group tag.
    let resp = client
        .put(app.url("/proxies/parent"))
        .json(&serde_json::json!({"name": "sub"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    let body: serde_json::Value = client
        .get(app.url("/proxies/parent"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["now"], "sub");
    // The chain resolves through the sub-group to its own selection.
    assert_eq!(
        app.state
            .published
            .load()
            .group_manager
            .selection_chain("parent"),
        vec!["parent", "sub", "node-b"]
    );

    // A leaf inside the sub-group is NOT a direct member: sing-box drills
    // down layer by layer, so this must be rejected.
    let resp = client
        .put(app.url("/proxies/parent"))
        .json(&serde_json::json!({"name": "node-b"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn test_global_selection_and_mode_persisted() {
    let app = spawn_app("", "").await;
    let client = http_client();

    // Select a group as the GLOBAL target.
    let resp = client
        .put(app.url("/proxies/GLOBAL"))
        .json(&serde_json::json!({"name": "proxy"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert_eq!(app.state.mode_state.read().global_selection(), "proxy");

    // Virtual and unknown GLOBAL targets do not resolve.
    for invalid in ["Proxy", "nope"] {
        let resp = client
            .put(app.url("/proxies/GLOBAL"))
            .json(&serde_json::json!({"name": invalid}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
    }

    // Switch mode to Global (case-insensitive).
    let resp = client
        .patch(app.url("/configs"))
        .json(&serde_json::json!({"mode": "global"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert_eq!(app.state.mode_state.read().mode, "Global");

    // GET /configs reflects the new mode; GET /proxies reflects GLOBAL.now.
    let body: serde_json::Value = client
        .get(app.url("/configs"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["mode"], "Global");
    let body: serde_json::Value = client
        .get(app.url("/proxies"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["proxies"]["GLOBAL"]["now"], "proxy");

    // Invalid mode → 400.
    let resp = client
        .patch(app.url("/configs"))
        .json(&serde_json::json!({"mode": "bogus"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Point writes are acknowledged from the in-memory pending map and become
    // crash-durable on the bounded background flush.
    let reopened = CacheDb::open(Arc::new(StateDb::open(&app.data_dir).unwrap())).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    loop {
        if reopened.load_clash_mode().as_deref() == Some("Global")
            && reopened.load_clash_global().as_deref() == Some("proxy")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "state db point-write durability bound exceeded"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A mode switch over PATCH /configs rewrites the datapath offload flags:
/// Rule offloads direct-routed flows, Direct offloads every
/// non-must/non-block flow, Global keeps only must-direct offload.  The
/// static NO_DOMAIN_RULES bit rides along unchanged.
#[tokio::test]
async fn test_mode_switch_updates_datapath_flags() {
    let app = spawn_app("", "").await;
    let client = http_client();

    use honk_ebpf_common::{
        DATAPATH_FLAG_OFFLOAD_ALL as OFFLOAD_ALL, DATAPATH_FLAG_OFFLOAD_RULE_DIRECT as OFFLOAD_RULE,
    };

    let writes = || app.ebpf_datapath_flags_writes.lock().clone();
    assert_eq!(writes(), vec![OFFLOAD_RULE]);

    for (mode, expect_flags) in [
        ("global", 0),
        ("direct", OFFLOAD_ALL),
        ("rule", OFFLOAD_RULE),
    ] {
        let resp = client
            .patch(app.url("/configs"))
            .json(&serde_json::json!({"mode": mode}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 204);
        assert_eq!(writes().last().copied(), Some(expect_flags));
    }
    assert_eq!(writes(), vec![OFFLOAD_RULE, 0, OFFLOAD_ALL, OFFLOAD_RULE]);

    // An invalid mode must not touch the datapath flags.
    let resp = client
        .patch(app.url("/configs"))
        .json(&serde_json::json!({"mode": "bogus"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    assert_eq!(writes(), vec![OFFLOAD_RULE, 0, OFFLOAD_ALL, OFFLOAD_RULE]);
}

#[tokio::test]
async fn test_connections_snapshot_and_delete() {
    let app = spawn_app("", "").await;
    let client = http_client();

    // Inject one tracked connection with process attribution (as the eBPF
    // handoff provides for locally-originated flows).
    let id = app.state.connection_tracker.register(ConnectionEntry {
        id: uuid::uuid!("00000000-0000-0000-0000-000000000007"),
        source: "10.0.0.2:12345".parse().unwrap(),
        src_mac: None,
        destination: "142.250.72.14:443".parse().unwrap(),
        proxy: "proxy".into(),
        routed_outbound: None,
        has_flow: false,
        rule_traffic: None,
        rule: "suffix".into(),
        rule_payload: "example.com".into(),
        chains: vec!["node-a".into(), "hk".into(), "proxy".into()],
        upload: std::sync::Arc::new(AtomicU64::new(100)),
        download: std::sync::Arc::new(AtomicU64::new(200)),
        start_time: Instant::now(),
        started_at: std::time::SystemTime::now(),
        owner_uid: honk_core::connection_tracker::NO_UID.into(),
        domain: Some("example.com".into()),
        network: "tcp",
        process: Some("curl".into()),
        process_path: Some("/usr/bin/curl".into()),
    });
    // A LAN-forwarded flow carries no process attribution.
    app.state.connection_tracker.register(ConnectionEntry {
        id: uuid::uuid!("00000000-0000-0000-0000-000000000008"),
        source: "[2001:db8::10]:4321".parse().unwrap(),
        src_mac: None,
        destination: "[2001:db8::20]:443".parse().unwrap(),
        proxy: "proxy".into(),
        routed_outbound: None,
        has_flow: false,
        rule_traffic: None,
        rule: "Match".into(),
        rule_payload: String::new(),
        chains: vec!["node-a".into(), "proxy".into()],
        upload: std::sync::Arc::new(AtomicU64::new(0)),
        download: std::sync::Arc::new(AtomicU64::new(0)),
        start_time: Instant::now(),
        started_at: std::time::SystemTime::now(),
        owner_uid: honk_core::connection_tracker::NO_UID.into(),
        domain: None,
        network: "udp",
        process: None,
        process_path: None,
    });

    let body: serde_json::Value = client
        .get(app.url("/connections"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conns = body["connections"].as_array().unwrap();
    assert_eq!(conns.len(), 2);
    let c = conns.iter().find(|c| c["id"] == id.to_string()).unwrap();
    assert_eq!(c["metadata"]["sourceIP"], "10.0.0.2");
    assert_eq!(c["metadata"]["destinationIP"], "142.250.72.14");
    assert_eq!(c["metadata"]["sourcePort"], "12345");
    assert_eq!(c["metadata"]["host"], "example.com");
    assert_eq!(c["metadata"]["process"], "curl");
    assert_eq!(c["metadata"]["processPath"], "/usr/bin/curl");
    assert_eq!(c["upload"], 100);
    assert_eq!(c["download"], 200);
    assert_eq!(c["rule"], "suffix");
    assert_eq!(c["rulePayload"], "example.com");
    assert_eq!(
        c["chains"],
        serde_json::json!(["node-a", "hk", "proxy"]),
        "chains must be the selection path, leaf-first"
    );
    // RFC3339 start timestamp.
    let start = c["start"].as_str().unwrap();
    assert!(chrono::DateTime::parse_from_rfc3339(start).is_ok());
    // A flow without process attribution emits both keys with empty values
    // (mihomo semantics; zashboard reads processPath unguarded).
    let c2 = conns
        .iter()
        .find(|c| c["id"] == "00000000-0000-0000-0000-000000000008")
        .unwrap();
    assert_eq!(c2["metadata"]["process"], "");
    assert_eq!(c2["metadata"]["processPath"], "");
    assert_eq!(c2["metadata"]["sourceIP"], "2001:db8::10");
    assert_eq!(c2["metadata"]["destinationIP"], "2001:db8::20");
    assert_eq!(c2["metadata"]["sourcePort"], "4321");
    assert_eq!(c2["metadata"]["destinationPort"], "443");
    assert_eq!(body["uploadTotal"], 100);
    assert_eq!(body["downloadTotal"], 200);

    // Metadata without an owning transport cannot claim successful closure.
    let resp = client
        .delete(app.url(&format!("/connections/{}", id)))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
    let body: serde_json::Value = client
        .get(app.url("/connections"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let remaining = body["connections"].as_array().unwrap();
    assert_eq!(remaining.len(), 2);
    assert!(remaining.iter().any(|row| row["id"] == id.to_string()));
}

/// Plaintext HTTP server answering 204 to everything.
async fn spawn_mock_http_server() -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn test_group_delay_omits_failed_members() {
    let app = spawn_app("", "").await;
    let client = http_client();
    let http_addr = spawn_mock_http_server().await;

    // A lone transient failure must preserve the existing latency history.
    app.state.alive_set.apply_signal(ProbeSuccess(
        make_node("node-a").id,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(123),
    ));

    // The URL is https but the server speaks plaintext HTTP: the TLS
    // handshake fails, so both members are omitted from the result.
    let url = format!("https://{}/", http_addr);
    let resp = client
        .get(app.url(&format!("/group/proxy/delay?url={}&timeout=3000", url)))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    let map = body.as_object().unwrap();
    assert!(
        !map.contains_key("node-a") && !map.contains_key("node-b"),
        "failed members must be omitted, got: {map:?}"
    );

    assert_eq!(
        app.state.alive_set.store().get_last_latency(
            make_node("node-a").id,
            ProbeDomain::Tcp,
            IpVersion::V4
        ),
        Some(Duration::from_millis(123))
    );

    // Unknown group → 404.
    let resp = client
        .get(app.url("/group/nope/delay"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn delay_owner_errors_distinguish_saturation_stop_and_failure() {
    use honk_outbound::alive::HealthCheckError;

    // State-db setup fsyncs; under disk pressure it alone can exceed the owner deadline.
    let app = spawn_app("", "").await;
    let failed = spawn_app("", "").await;
    // Longer than shutdown_health_checks' own 5s drain deadline, so a stalled drain
    // reports its typed error instead of racing this one.
    tokio::time::timeout(Duration::from_secs(10), async {
        let owner = &app.state.alive_set;
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let mut jobs = Vec::new();
        for _ in 0..10 {
            let owner = Arc::clone(owner);
            let started = started.clone();
            jobs.push(tokio::spawn(async move {
                owner
                    .run_external_probe(move |cancel| async move {
                        started.send(()).unwrap();
                        cancel.cancelled().await;
                    })
                    .await
            }));
            starts.recv().await.unwrap();
        }
        let client = http_client();
        for path in ["/group/proxy/delay", "/proxies/node-a/delay"] {
            let response = client.get(app.url(path)).send().await.unwrap();
            assert_eq!(response.status(), 503);
            let body: serde_json::Value = response.json().await.unwrap();
            assert_eq!(body["message"], HealthCheckError::Busy.to_string());
        }
        owner.shutdown_health_checks().await.unwrap();
        for job in jobs {
            job.await.unwrap().unwrap();
        }
        for path in ["/group/proxy/delay", "/proxies/node-a/delay"] {
            let response = client.get(app.url(path)).send().await.unwrap();
            assert_eq!(response.status(), 503);
            let body: serde_json::Value = response.json().await.unwrap();
            assert_eq!(body["message"], HealthCheckError::Stopped.to_string());
        }
        let permit = failed.state.alive_set.acquire_health_probe().unwrap();
        permit.cancellation().report_cleanup_failure();
        drop(permit);
        for path in ["/group/proxy/delay", "/proxies/node-a/delay"] {
            let response = client.get(failed.url(path)).send().await.unwrap();
            assert_eq!(response.status(), 503);
            let body: serde_json::Value = response.json().await.unwrap();
            assert_eq!(body["message"], HealthCheckError::WorkerFailed.to_string());
        }
    })
    .await
    .expect("delay owner section exceeded its deadline");
}

#[tokio::test]
async fn test_score_group_delay_returns_current_winner_latency() {
    if run_in_own_process("test_score_group_delay_returns_current_winner_latency") {
        return;
    }
    use honk_outbound::group::{ScoreOutcome, ScoreSelectionContext, SelectionNetwork};

    let direct = Config::builtin_direct_node();
    let unreachable = make_node("unreachable");
    let group = Group {
        name: "auto-delay".into(),
        policy: honk_config::group::GroupPolicy::Score,
        nodes: vec![unreachable.id, direct.id],
        ..Default::default()
    };
    let app = spawn_app_with_config(
        Config {
            nodes: vec![unreachable.clone(), direct.clone()],
            groups: vec![group],
            ..Default::default()
        },
        "",
        "",
    )
    .await;
    let manager = app.state.published.load().group_manager.clone();
    let aggregate =
        ScoreSelectionContext::aggregate(SelectionNetwork::Tcp, ProbeDomain::Tcp, IpVersion::V4);
    for _ in 0..3 {
        let now = std::time::Instant::now();
        manager
            .score_route_for_group("auto-delay", unreachable.id, aggregate.clone())
            .unwrap()
            .admit(now)
            .unwrap()
            .finish(ScoreOutcome::Timeout, false, false, now);
    }
    assert_eq!(
        manager.get_score_selection_for_network("auto-delay", SelectionNetwork::Tcp),
        Some(Config::BUILTIN_DIRECT_NODE.into())
    );

    let http_addr = spawn_mock_http_server().await;
    let response = http_client()
        .get(app.url(&format!(
            "/proxies/auto-delay/delay?url=http://{http_addr}/&timeout=1000"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let delay = response.json::<serde_json::Value>().await.unwrap()["delay"]
        .as_u64()
        .unwrap();
    assert!(delay < 1000);
}

#[tokio::test]
async fn test_group_delay_returns_member_results_for_zashboard_core_mode() {
    if run_in_own_process("test_group_delay_returns_member_results_for_zashboard_core_mode") {
        return;
    }
    let direct = Config::builtin_direct_node();
    let group = Group {
        name: "proxy".into(),
        policy: honk_config::group::GroupPolicy::Selector,
        nodes: vec![direct.id],
        ..Default::default()
    };
    let app = spawn_app_with_config(
        Config {
            nodes: vec![direct],
            groups: vec![group],
            ..Default::default()
        },
        "",
        "",
    )
    .await;
    let http_addr = spawn_mock_http_server().await;

    let response = http_client()
        .get(app.url(&format!(
            "/group/proxy/delay?url=http://{http_addr}/&timeout=1000"
        )))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    assert!(body[Config::BUILTIN_DIRECT_NODE].as_u64().is_some());

    let proxies: serde_json::Value = http_client()
        .get(app.url("/proxies"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        proxies["proxies"][Config::BUILTIN_DIRECT_NODE]["history"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn node_delay_failures_return_503_without_advancing_real_dial_streaks() {
    let app = spawn_app("", "").await;
    let client = http_client();
    let node_id = make_node("node-a").id;
    for _ in 0..3 {
        let response = client
            .get(app.url("/proxies/node-a/delay?url=https://127.0.0.1:1/&timeout=1000"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 503);
    }
    assert!(
        app.state
            .alive_set
            .store()
            .is_alive_for(node_id, ProbeDomain::Tcp, IpVersion::V4)
    );
    assert!(
        !app.state
            .alive_set
            .is_failure_demoted(node_id, ProbeDomain::Tcp, IpVersion::V4)
    );
    app.state
        .alive_set
        .record_dial_failure(node_id, ProbeDomain::Tcp, IpVersion::V4);
    assert!(
        !app.state
            .alive_set
            .is_failure_demoted(node_id, ProbeDomain::Tcp, IpVersion::V4)
    );
    app.state
        .alive_set
        .record_dial_failure(node_id, ProbeDomain::Tcp, IpVersion::V4);
    assert!(
        app.state
            .alive_set
            .is_failure_demoted(node_id, ProbeDomain::Tcp, IpVersion::V4)
    );

    let response = client
        .get(app.url("/proxies/nope/delay"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
}

#[tokio::test]
async fn node_delay_resolver_refusal_does_not_demote_node() {
    const ISOLATED: &str = "HONK_CLASH_REFUSAL_ISOLATED";
    if std::env::var_os(ISOLATED).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "node_delay_resolver_refusal_does_not_demote_node",
                "--nocapture",
            ])
            .env(ISOLATED, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let app = spawn_app("", "").await;
    honk_outbound::urltest::set_urltest_resolver(Arc::new(|host, port| {
        Box::pin(async move {
            if host == "packet-refusal.invalid" {
                return Err(honk_outbound::proxy::PacketRejection::Policy.into());
            }
            Ok(tokio::net::lookup_host((host.as_str(), port))
                .await?
                .collect())
        })
    }));
    app.state.alive_set.apply_signal(ProbeSuccess(
        make_node("node-a").id,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(123),
    ));
    let client = http_client();
    for _ in 0..2 {
        let response = client
            .get(app.url("/proxies/node-a/delay?url=https://packet-refusal.invalid/&timeout=1000"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 503);
    }
    assert!(!app.state.alive_set.is_failure_demoted(
        make_node("node-a").id,
        ProbeDomain::Tcp,
        IpVersion::V4,
    ));
}

/// Nested delay endpoints preserve member identity and real traffic history.
#[tokio::test]
async fn test_nested_group_delay_endpoints() {
    let (a, b) = (make_node("node-a"), make_node("node-b"));
    let sub = Group {
        name: "sub".into(),
        policy: honk_config::group::GroupPolicy::Selector,
        nodes: vec![b.id],
        ..Default::default()
    };
    let parent = Group {
        name: "parent".into(),
        policy: honk_config::group::GroupPolicy::Selector,
        nodes: vec![a.id],
        groups: vec!["sub".into()],
        ..Default::default()
    };
    let config = Config {
        nodes: vec![a, b],
        groups: vec![parent, sub],
        ..Default::default()
    };
    let app = spawn_app_with_config(config, "", "").await;
    let client = http_client();

    app.state.alive_set.apply_signal(ProbeSuccess(
        make_node("node-b").id,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(55),
    ));

    let resp = client
        .get(app.url("/group/parent/delay?url=https://127.0.0.1:1/&timeout=1000"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    let map = body.as_object().unwrap();
    assert!(
        !map.contains_key("node-a") && !map.contains_key("sub"),
        "failed members must be omitted, got: {map:?}"
    );
    assert_eq!(
        app.state.alive_set.store().get_last_latency(
            make_node("node-b").id,
            ProbeDomain::Tcp,
            IpVersion::V4
        ),
        Some(Duration::from_millis(55)),
        "a measurement failure must preserve the leaf's latency"
    );

    // The sub-group tag itself is a valid delay target (group branch):
    // its member fails the measurement → 503, not 404.
    let resp = client
        .get(app.url("/proxies/sub/delay?url=https://127.0.0.1:1/&timeout=1000"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
    assert_eq!(
        app.state.alive_set.store().get_last_latency(
            make_node("node-b").id,
            ProbeDomain::Tcp,
            IpVersion::V4
        ),
        Some(Duration::from_millis(55)),
        "repeated measurements must not synthesize real dial failures"
    );
    assert!(!app.state.alive_set.is_failure_demoted(
        make_node("node-b").id,
        ProbeDomain::Tcp,
        IpVersion::V4,
    ));
}

#[tokio::test]
async fn test_cache_flush_endpoints() {
    let app = spawn_app("", "").await;
    let client = http_client();

    let db = app.state.cache_db.as_ref().unwrap();
    db.save_clash_global("node-a");

    // Nothing persists FakeIP mappings; the flush is accepted and touches nothing.
    let resp = client
        .post(app.url("/cache/fakeip/flush"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert_eq!(db.load_clash_global().as_deref(), Some("node-a"));

    // DNS cache flush clears both the in-memory cache and persisted answers.
    let now = honk_core::dns::persist::unix_now();
    let sqlite = rusqlite::Connection::open(app.data_dir.join("state/honk.db")).unwrap();
    sqlite
        .execute(
            "INSERT INTO dns_answer (key, expire_at, entry) VALUES ('k', ?1, x'00')",
            [now as i64 + 300],
        )
        .unwrap();
    let persisted = || -> i64 {
        sqlite
            .query_row("SELECT count(*) FROM dns_answer", [], |row| row.get(0))
            .unwrap()
    };
    let wire = build_dns_query("example.com", 1);
    let cache = app.state.dns_service.cache();
    app.state
        .dns_service
        .resolve(&wire, honk_dns::query::IngressProfile::Api)
        .await
        .unwrap();
    assert!(!cache.snapshot(|_, _| true, 1).is_empty());
    assert_eq!(persisted(), 1);

    let resp = client
        .post(app.url("/cache/dns/flush"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert!(cache.snapshot(|_, _| true, 1).is_empty());
    assert_eq!(persisted(), 0);
    // Clash state is untouched by the DNS flush.
    assert_eq!(db.load_clash_global().as_deref(), Some("node-a"));
}

#[tokio::test]
async fn test_external_ui_static_hosting() {
    let ui_tmp = tempfile::tempdir().unwrap();
    std::fs::write(ui_tmp.path().join("index.html"), "<html>honk-ui</html>").unwrap();

    let app = spawn_app("", ui_tmp.path().to_str().unwrap()).await;
    let client = http_client();

    // /ui → 301 to /ui/.
    let resp = client.get(app.url("/ui")).send().await.unwrap();
    assert_eq!(resp.status(), 301);
    assert_eq!(resp.headers()["location"], "/ui/");

    // /ui/ serves index.html.
    let resp = client.get(app.url("/ui/")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.text().await.unwrap().contains("honk-ui"));

    // Missing file → 404 (no panic).
    let resp = client.get(app.url("/ui/nope.txt")).send().await.unwrap();
    assert_eq!(resp.status(), 404);

    // Browser-style GET / redirects to the UI; JSON clients get hello.
    let resp = client.get(app.url("/")).send().await.unwrap();
    assert_eq!(resp.status(), 302);
    let resp = client
        .get(app.url("/"))
        .header("Accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["hello"], "clash");
}

/// /traffic pushes per-second deltas; WS auth accepts `?token=<secret>`.
#[tokio::test]
async fn test_traffic_ws_with_token_auth() {
    let app = spawn_app("topsecret", "").await;

    let ws_url = format!("ws://{}/traffic?token=topsecret", app.addr);
    let (mut ws, resp) = tokio_tungstenite::connect_async(ws_url).await.unwrap();
    assert_eq!(resp.status().as_u16(), 101);

    // Let the WS task take its baseline, then add traffic: the next
    // per-second frame must report exactly this delta.
    tokio::time::sleep(Duration::from_millis(200)).await;
    {
        let stats = &app.state.stats;
        stats.record_bytes("proxy", honk_core::stats::OutboundKind::Node, 500, 1500);
    }

    use futures::StreamExt;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let msg = tokio::time::timeout_at(deadline, ws.next())
            .await
            .expect("traffic frame within 5s")
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
        if v["up"] == 500 && v["down"] == 1500 {
            break;
        }
        // Ticks before the record landed report 0/0 — keep waiting.
    }

    // WS with a wrong token → 401 during the handshake.
    let bad_url = format!("ws://{}/traffic?token=nope", app.addr);
    let err = tokio_tungstenite::connect_async(bad_url).await;
    assert!(err.is_err());
}

/// /memory streams per-second inuse/oslimit frames (chunked HTTP here).
#[tokio::test]
async fn test_memory_chunked_reports_rss() {
    let app = spawn_app("", "").await;
    let client = http_client();

    let mut resp = client.get(app.url("/memory")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["transfer-encoding"], "chunked");

    let chunk = tokio::time::timeout(Duration::from_secs(5), resp.chunk())
        .await
        .expect("memory frame within 5s")
        .unwrap()
        .expect("non-empty first chunk");
    let text = String::from_utf8(chunk.to_vec()).unwrap();
    let v: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert!(v["inuse"].as_u64().unwrap() > 0);
    assert_eq!(v["oslimit"], 0);
}

/// WS auth percent-decodes `?token=` before comparing to the secret, so
/// secrets containing reserved characters (`+`, `=`) authenticate both in
/// their percent-encoded form (what WS clients should send) and raw form.
#[tokio::test]
async fn test_ws_token_percent_decoded() {
    let secret = "s3+cr=t";
    let app = spawn_app(secret, "").await;

    // Percent-encoded form: %2B = '+', %3D = '='.
    let (mut ws, resp) =
        tokio_tungstenite::connect_async(format!("ws://{}/traffic?token=s3%2Bcr%3Dt", app.addr))
            .await
            .unwrap();
    assert_eq!(resp.status().as_u16(), 101);
    // The stream is live: a per-second traffic frame arrives.
    use futures::StreamExt;
    let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("traffic frame within 5s")
        .unwrap();
    assert!(msg.is_ok());
    drop(ws);

    // Raw form: '+' and '=' need no encoding inside a query value.
    let (_, resp) =
        tokio_tungstenite::connect_async(format!("ws://{}/traffic?token=s3+cr=t", app.addr))
            .await
            .unwrap();
    assert_eq!(resp.status().as_u16(), 101);

    // A token decoding to a different value is still rejected.
    let err =
        tokio_tungstenite::connect_async(format!("ws://{}/traffic?token=s3%2Bcr%3Du", app.addr))
            .await;
    assert!(err.is_err());
}

/// /connections streams the same JSON shape as plain GET.
#[tokio::test]
async fn test_connections_ws_stream() {
    let app = spawn_app("", "").await;
    app.state.connection_tracker.register(ConnectionEntry {
        id: uuid::uuid!("00000000-0000-0000-0000-000000000009"),
        source: "10.0.0.3:5555".parse().unwrap(),
        src_mac: None,
        destination: "1.1.1.1:443".parse().unwrap(),
        proxy: "proxy".into(),
        routed_outbound: None,
        has_flow: false,
        rule_traffic: None,
        rule: "Match".into(),
        rule_payload: String::new(),
        chains: vec!["node-a".into(), "proxy".into()],
        upload: std::sync::Arc::new(AtomicU64::new(1)),
        download: std::sync::Arc::new(AtomicU64::new(2)),
        start_time: Instant::now(),
        started_at: std::time::SystemTime::now(),
        owner_uid: honk_core::connection_tracker::NO_UID.into(),
        domain: None,
        network: "tcp",
        process: None,
        process_path: None,
    });

    let ws_url = format!("ws://{}/connections?interval=200", app.addr);
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url).await.unwrap();

    use futures::StreamExt;
    let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("connections frame within 5s")
        .unwrap()
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
    let conns = v["connections"].as_array().unwrap();
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0]["id"], "00000000-0000-0000-0000-000000000009");
}

/// Plain GET /traffic returns a chunked JSON stream with per-second frames.
#[tokio::test]
async fn test_traffic_chunked_fallback() {
    let app = spawn_app("", "").await;
    let client = http_client();

    let mut resp = client.get(app.url("/traffic")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/json");
    // Streaming bodies have no known length → chunked transfer encoding.
    assert_eq!(resp.headers()["transfer-encoding"], "chunked");

    // The first frame arrives after the first 1s tick.
    let chunk = tokio::time::timeout(Duration::from_secs(5), resp.chunk())
        .await
        .expect("traffic frame within 5s")
        .unwrap()
        .expect("non-empty first chunk");
    let text = String::from_utf8(chunk.to_vec()).unwrap();
    let first_line = text.lines().next().unwrap();
    let v: serde_json::Value = serde_json::from_str(first_line).unwrap();
    assert!(v.get("up").is_some() && v.get("down").is_some());
}

/// Traffic counted while no /traffic subscriber is attached must not be
/// reported as a one-second spike on the first tick after reconnecting.
#[tokio::test]
async fn test_traffic_resets_baseline_after_idle_subscribers() {
    async fn next_traffic_frame(resp: &mut reqwest::Response) -> serde_json::Value {
        let chunk = tokio::time::timeout(Duration::from_secs(5), resp.chunk())
            .await
            .expect("traffic frame within 5s")
            .unwrap()
            .expect("non-empty traffic chunk");
        let text = String::from_utf8(chunk.to_vec()).unwrap();
        let line = text.lines().next().unwrap();
        serde_json::from_str(line).unwrap()
    }

    let app = spawn_app("", "").await;
    let client = http_client();

    let mut first = client
        .get(app.url("/traffic"))
        .header("connection", "close")
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let _ = next_traffic_frame(&mut first).await;
    drop(first);

    // Wait past at least one 1s sampler tick with zero subscribers, then
    // count traffic while idle before reconnecting.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    app.state.stats.record_bytes(
        "proxy",
        honk_core::stats::OutboundKind::Node,
        50_000,
        150_000,
    );

    let mut second = client
        .get(app.url("/traffic"))
        .header("connection", "close")
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), 200);
    let first_after_idle = next_traffic_frame(&mut second).await;
    assert_eq!(first_after_idle["up"], 0);
    assert_eq!(first_after_idle["down"], 0);

    // Subsequent live traffic is still reported on the following tick.
    app.state
        .stats
        .record_bytes("proxy", honk_core::stats::OutboundKind::Node, 700, 1_300);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let frame = tokio::time::timeout_at(deadline, next_traffic_frame(&mut second))
            .await
            .expect("live traffic delta within 5s");
        if frame["up"] == 700 && frame["down"] == 1_300 {
            break;
        }
        assert_eq!(frame["up"], 0);
        assert_eq!(frame["down"], 0);
    }
}

/// Plain GET /logs streams one JSON document per log event.
#[tokio::test]
async fn test_logs_chunked_fallback() {
    let app = spawn_app("", "").await;
    let client = http_client();

    let mut resp = client.get(app.url("/logs")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/json");

    tracing::dispatcher::with_default(&app.log_dispatch, || {
        tracing::info!("chunked-log-line");
    });

    let chunk = tokio::time::timeout(Duration::from_secs(5), resp.chunk())
        .await
        .expect("log line within 5s")
        .unwrap()
        .expect("non-empty first chunk");
    let text = String::from_utf8(chunk.to_vec()).unwrap();
    let v: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(v["type"], "info");
    assert_eq!(v["payload"], "chunked-log-line");
}

#[tokio::test]
async fn test_dns_query_from_cache() {
    let app = spawn_app("", "").await;
    let client = http_client();

    let wire = build_dns_query("example.com", 1);
    app.state
        .dns_service
        .resolve(&wire, honk_dns::query::IngressProfile::Api)
        .await
        .unwrap();
    assert_eq!(
        app.state.dns_service.cache().snapshot(|_, _| true, 1).len(),
        1
    );

    let body: serde_json::Value = client
        .get(app.url("/dns/query?name=example.com&type=A"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["Status"], 0);
    assert_eq!(body["Question"][0]["name"], "example.com");
    assert_eq!(body["Question"][0]["type"], 1);
    assert_eq!(body["Answer"][0]["name"], "example.com");
    assert_eq!(body["Answer"][0]["type"], 1);
    assert_eq!(body["Answer"][0]["TTL"], 300);
    assert_eq!(body["Answer"][0]["data"], "93.184.216.34");
}

#[tokio::test]
async fn test_dns_query_upstream_and_nxdomain() {
    let app = spawn_app("", "").await;
    let client = http_client();

    // Cache miss → the mock upstream answers with the canned A response.
    let body: serde_json::Value = client
        .get(app.url("/dns/query?name=example.com"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["Status"], 0);
    assert_eq!(body["Answer"][0]["data"], "93.184.216.34");

    // NXDOMAIN: swap in a forwarder whose upstream returns RCODE 3.
    let (nx_service, _) = answering_dns(DnsConfig::default(), nxdomain_response()).await;
    let state = Arc::new(ClashState {
        published: app.state.published.clone(),
        stats: app.state.stats.clone(),
        alive_set: app.state.alive_set.clone(),

        cache_db: app.state.cache_db.clone(),
        connection_tracker: app.state.connection_tracker.clone(),
        proxy_registry: app.state.proxy_registry.clone(),

        mode_state: app.state.mode_state.clone(),
        datapath_flags: app.state.datapath_flags.clone(),
        control: app.state.control.clone(),
        ui_download: app.state.ui_download.clone(),

        secret: String::new(),
        external_ui: String::new(),

        log_handle: app.state.log_handle.clone(),
        dns_service: nx_service,
        connection_pool: app.state.connection_pool.clone(),
        stream_samplers: app.state.stream_samplers.clone(),
    });
    let nx_app = clash_api::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, nx_app).await;
    });

    // Fresh name so the negative cache from earlier queries does not apply.
    let body: serde_json::Value = client
        .get(format!("http://{}/dns/query?name=nx.example.com", addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["Status"], 3, "NXDOMAIN maps to Status 3");
    assert_eq!(body["Answer"].as_array().unwrap().len(), 0);

    // The NXDOMAIN is now in the negative cache; the same query again is
    // answered from it with the same proper NXDOMAIN Status 3 (a negative
    // hit must not degrade into SERVFAIL).
    let body: serde_json::Value = client
        .get(format!("http://{}/dns/query?name=nx.example.com", addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["Status"], 3);
    assert_eq!(body["Answer"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_dns_query_missing_name_is_400() {
    let app = spawn_app("", "").await;
    let client = http_client();

    let resp = client.get(app.url("/dns/query")).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["message"].as_str().unwrap().contains("name"));

    let resp = client
        .get(app.url("/dns/query?name=&type=A"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    let resp = client
        .get(app.url("/dns/query?name=example.com&type=bogus"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn test_proxy_providers_structure() {
    let app = spawn_app("", "").await;
    let client = http_client();

    let body: serde_json::Value = client
        .get(app.url("/providers/proxies"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let provider = &body["providers"]["proxy"];
    assert_eq!(provider["name"], "proxy");
    assert_eq!(provider["type"], "Proxy");
    assert_eq!(provider["vehicleType"], "Compatible");
    assert!(provider["updatedAt"].is_null());

    let proxies = provider["proxies"].as_array().unwrap();
    assert_eq!(proxies.len(), 2);
    assert_eq!(proxies[0]["name"], "node-a");
    assert_eq!(proxies[0]["type"], "Socks5");
    assert_eq!(proxies[0]["udp"], true);
    assert_eq!(proxies[1]["name"], "node-b");

    // Rule providers stay an empty list.
    let body: serde_json::Value = client
        .get(app.url("/providers/rules"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["providers"], serde_json::json!([]));
}

#[tokio::test]
async fn test_store_dns_persister_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Arc::new(CacheDb::open(Arc::new(StateDb::open(tmp.path()).unwrap())).unwrap());

    use honk_dns::query::IngressProfile;
    let (service, dns) =
        answering_dns(DnsConfig::default(), a_record_response([1, 2, 3, 4], 300)).await;
    let persister = honk_core::dns::persist::DnsCachePersister::spawn(db.clone());
    assert_eq!(
        persister
            .restore(service.cache(), service.resources().compiled().clone())
            .await
            .unwrap(),
        0
    );
    service
        .cache()
        .set_positive_publication(Some(Box::new(persister.clone())));
    let query = build_dns_query("example.com", 1);
    assert_eq!(
        service
            .resolve(&query, IngressProfile::Internal)
            .await
            .unwrap(),
        a_record_response([1, 2, 3, 4], 300)
    );
    persister.shutdown().await.unwrap();
    assert_eq!(persister.counters().written, 1);
    let fresh = honk_core::dns::DnsResolver::new(&dns)
        .unwrap()
        .service()
        .clone();
    let restart = honk_core::dns::persist::DnsCachePersister::spawn(db);
    assert_eq!(
        restart
            .restore(fresh.cache(), fresh.resources().compiled().clone())
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        fresh
            .resolve(&query, IngressProfile::Internal)
            .await
            .unwrap(),
        a_record_response([1, 2, 3, 4], 300)
    );
    restart.shutdown().await.expect("restart shutdown");
}

#[tokio::test]
async fn stats_exposes_udp_metrics() {
    let app = spawn_app("", "").await;
    app.state.stats.record_udp_endpoint_hit();
    app.state.stats.record_udp_slow_permit_accepted();
    app.state.stats.record_udp_nfqueue_received();
    app.state.stats.increment_udp_nfqueue_active_flows();
    app.state
        .stats
        .record_udp_nfqueue_direct_accepted(Duration::from_millis(1));
    app.state.stats.record_udp_nfqueue_proxy_copied();
    app.state
        .stats
        .record_udp_nfqueue_proxy_dropped(Duration::from_millis(2));
    app.state
        .stats
        .record_udp_nfqueue_block(Duration::from_millis(3));
    app.state
        .stats
        .record_udp_nfqueue_cancel(Duration::from_millis(4));
    app.state
        .stats
        .record_udp_nfqueue_drop(Duration::from_millis(5));
    app.state.stats.record_udp_nfqueue_token_mismatch();
    app.state.stats.record_udp_nfqueue_token_exhaustion();
    app.state.stats.record_udp_nfqueue_token_rollover();
    app.state.stats.record_udp_nfqueue_verdict_error();

    let body: serde_json::Value = http_client()
        .get(app.url("/stats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // UDP is additive: existing dashboard keys retain their shapes.
    assert!(body["outbounds"].is_array());
    assert!(body["pool"].is_object());
    assert!(body["quic"].is_object());
    assert!(body["quic"]["activeConnections"].is_u64());
    for key in [
        "srttUs",
        "cwndBytes",
        "flowReceivedBytes",
        "flowSentBytes",
        "receiveWindowBytes",
        "receiveWindowAvailableBytes",
        "streamReceiveWindowBytes",
        "sendWindowBytes",
        "sendWindowAvailableBytes",
        "lossRatePpm",
        "sentPackets",
        "ackFrames",
        "lostPackets",
        "sentPlpmtudProbes",
        "lostPlpmtudProbes",
        "currentMtu",
        "blackHoles",
        "congestionEvents",
        "txBytes",
        "rxBytes",
        "txDatagrams",
        "rxDatagrams",
        "txIos",
        "rxIos",
        "transportTxWouldBlock",
        "transportTxDrops",
        "transportRxDrops",
        "sessionRxDrops",
        "sendTimeouts",
        "pathStalls",
    ] {
        assert!(body["quic"][key].is_u64(), "missing QUIC stat {key}");
    }

    for (section, field) in [
        ("socketAdmission", "refused"),
        ("socketAdmission", "timeouts"),
        ("proxyAdmission", "timeouts"),
        ("pressure", "retiredUdpPools"),
        ("pressure", "retiredTransports"),
    ] {
        assert!(
            body["dns"][section][field].is_u64(),
            "missing DNS stat {section}.{field}"
        );
    }

    let tcp = &body["tcp"];
    assert!(tcp["activeFlows"].is_u64());
    assert!(tcp["limit"].is_u64());
    assert_eq!(tcp["capacity"]["rejected"], 0);

    let udp = &body["udp"];
    assert_eq!(udp["endpoint"]["hits"], 1);
    assert_eq!(udp["endpoint"]["misses"], 0);
    assert_eq!(udp["slowPermit"]["accepted"], 1);
    assert_eq!(udp["slowPermit"]["rejected"], 0);
    assert_eq!(udp["slowPermit"]["closed"], 0);
    // Endpoint-driver queue metrics are defined now but are Task 3-owned.
    assert_eq!(udp["queue"]["accepted"], 0);
    assert_eq!(udp["queue"]["full"], 0);
    assert_eq!(udp["queue"]["closed"], 0);
    assert_eq!(udp["capacity"]["rejected"], 0);
    assert_eq!(udp["firstSend"]["failures"], 0);
    assert_eq!(udp["latency"]["route"]["count"], 0);
    assert_eq!(udp["latency"]["dial"]["count"], 0);
    assert_eq!(udp["latency"]["replyReady"]["count"], 0);
    assert_eq!(udp["latency"]["firstSend"]["count"], 0);
    assert_eq!(udp["latency"]["firstReply"]["count"], 0);
    assert_eq!(udp["stagger"]["attempts"], 0);
    assert_eq!(udp["stagger"]["winners"], 0);
    assert_eq!(udp["stagger"]["cancellations"], 0);
    assert_eq!(udp["warm"]["attempts"], 0);
    assert_eq!(udp["warm"]["successes"], 0);
    assert_eq!(udp["warm"]["failures"], 0);

    let nfqueue = &udp["nfqueue"];
    assert_eq!(nfqueue["received"], 1);
    assert_eq!(nfqueue["activeFlows"], 1);
    assert_eq!(nfqueue["kernelQueueDepth"], 0);
    assert_eq!(nfqueue["kernelStatsAvailable"], false);
    assert_eq!(nfqueue["kernelStatsReadErrors"], 0);
    assert_eq!(nfqueue["kernelDropped"], 0);
    assert_eq!(nfqueue["kernelUserDropped"], 0);
    assert_eq!(nfqueue["heldPackets"], 0);
    assert_eq!(nfqueue["heldPeak"], 0);
    assert_eq!(nfqueue["socketReceiveBufferBytes"], 0);
    assert_eq!(nfqueue["actorQueueFull"], 0);
    assert_eq!(nfqueue["correlatorFull"], 0);
    assert_eq!(nfqueue["actorQueueDepth"], 0);
    assert_eq!(nfqueue["actorQueuedBytes"], 0);
    assert_eq!(nfqueue["actorOldestAgeNanos"], 0);
    assert_eq!(nfqueue["directAccepted"], 1);
    assert_eq!(nfqueue["proxyCopied"], 1);
    assert_eq!(nfqueue["proxyDropped"], 1);
    assert_eq!(nfqueue["block"], 1);
    assert_eq!(nfqueue["cancel"], 1);
    assert_eq!(nfqueue["drop"], 1);
    assert_eq!(nfqueue["tokenMismatch"], 1);
    assert_eq!(nfqueue["tokenExhaustion"], 1);
    assert_eq!(nfqueue["tokenRollovers"], 1);
    assert_eq!(nfqueue["verdictErrors"], 1);
    assert_eq!(nfqueue["receiptToVerdict"]["count"], 5);

    // Top-level warm gauges: nodes by reason and per-protocol retained
    // sessions/clients, all zero before any warm-up runs.
    let warm = &body["warm"];
    assert_eq!(warm["nodes"]["preconnect"], 0);
    assert_eq!(warm["nodes"]["health"], 0);
    assert_eq!(warm["nodes"]["udp"], 0);
    assert_eq!(warm["nodes"]["selector"], 0);
    assert_eq!(warm["nodes"]["traffic"], 0);
    assert_eq!(warm["sessions"]["anytls"], 0);
    assert_eq!(warm["sessions"]["vless"], 0);
    assert_eq!(warm["sessions"]["tuic"], 0);
    assert_eq!(warm["sessions"]["juicity"], 0);
    assert_eq!(warm["sessions"]["hysteria2"], 0);
}

#[tokio::test]
async fn group_delay_uses_the_manual_width_clamped_by_generation_budget() {
    if run_in_own_process("group_delay_uses_the_manual_width_clamped_by_generation_budget") {
        return;
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (limit, width) in [(64, 32), (3, 3)] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = Config::default();
        cfg.global.max_concurrent_dials = limit;
        for n in 0..=width {
            let mut node = make_node(&format!("member-{n}"));
            node.port = listener.local_addr().unwrap().port();
            node.id = node.derive_id();
            cfg.nodes.push(node);
        }
        cfg.groups.push(Group {
            name: "batch".into(),
            policy: GroupPolicy::Selector,
            nodes: cfg.nodes.iter().map(|n| n.id).collect(),
            ..Default::default()
        });
        let app = spawn_app_with_config(cfg, "", "").await;
        let request = http_client()
            .get(app.url("/group/batch/delay?url=http://127.0.0.1:80/&timeout=5000"))
            .send();
        let serve = async {
            let mut held = Vec::new();
            for _ in 0..width {
                let (mut stream, _) = listener.accept().await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), 5);
                held.push(stream);
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(75), listener.accept())
                    .await
                    .is_err()
            );
            // One finished measurement releases exactly one waiting member.
            held.pop().unwrap().write_all(&[5, 0xff]).await.unwrap();
            let (mut last, _) = listener.accept().await.unwrap();
            assert_eq!(last.read_u8().await.unwrap(), 5);
            drop((last, held));
        };
        let (response, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(request, serve)
        })
        .await
        .unwrap();
        let response = response.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap(),
            serde_json::json!({})
        );
    }
}
