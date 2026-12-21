use super::*;
use crate::control::retirement_worker::RetirementWorker;
use crate::control::tests::{
    store_active_tcp_flow,
    support::{canonical_socks5, test_dns_forwarder},
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[path = "tcp_native_flow_tests/accounting.rs"]
mod accounting;
#[path = "tcp_native_flow_tests/closure.rs"]
mod closure;
#[path = "tcp_native_flow_tests/recording.rs"]
mod recording;

#[path = "tcp_rule_bytes_tests.rs"]
mod rule_traffic_tests;

#[tokio::test]
async fn native_mode_http_reports_owner_state_and_refuses_conflicting_phase() {
    use crate::control::connection::handoff::mode_decision;
    use crate::control::tests::support::{canonical_socks5, control_plane};
    use crate::native_api::{NativeServer, NativeState};
    use reqwest::{Method, RequestBuilder};
    use serde_json::{Value, json};
    use std::sync::atomic::Ordering;

    async fn response(request: RequestBuilder, status: u16) -> Value {
        let reply = request.send().await.unwrap();
        let actual = reply.status().as_u16();
        let body: Value = reply.json().await.unwrap();
        assert_eq!(actual, status, "{body}");
        body
    }
    let refused = async |request, status, code: &str| {
        assert_eq!(response(request, status).await["error"]["code"], code);
    };

    const SECRET: &str = "native-mode-test-secret";
    const PATH: &str = "/api/v1/x-honk/runtime/mode";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let node = canonical_socks5(SECRET, "127.0.0.1", 1080, None);
    let mut config = Config::default();
    config.experimental.native_api.enabled = true;
    config.experimental.native_api.secret = SECRET.into();
    config.experimental.native_api.record_flows = false;
    config.experimental.native_api.listen = address.to_string();
    config.global.nfqueue_enable = false;
    config
        .nodes
        .push(canonical_socks5(SECRET, "127.0.0.1", 1081, None));
    config.nodes.push(node.clone());
    config.ensure_builtin_nodes();
    let direct_id = honk_config::config::DIRECT_NODE_ID;
    config.groups.push(Group {
        name: "Egress".into(),
        nodes: vec![direct_id],
        ..Default::default()
    });
    let mut plane = control_plane(config);
    let state = NativeState::new(
        &mut plane,
        address,
        std::time::SystemTime::now(),
        std::time::Instant::now(),
    )
    .await
    .unwrap();
    let catalog = Arc::clone(&state.observation.core.catalog);
    let group_id = catalog.snapshot().groups["Egress"].clone();
    let server = NativeServer::start(listener, Arc::new(state));
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let request = |method, path: &str| {
        http.request(method, format!("http://{address}{path}"))
            .bearer_auth(SECRET)
    };
    let get_mode = || request(Method::GET, PATH);
    let put = |body: Value| request(Method::PUT, PATH).json(&body);
    let runtime = || request(Method::GET, "/api/v1/runtime");
    let capability = async || {
        response(request(Method::GET, "/api/v1/capabilities"), 200).await["resources"]["x-honk"]["runtime_mode"].clone()
    };
    assert_eq!(
        response(runtime(), 200).await.get("mode"),
        Some(&Value::Null)
    );
    refused(get_mode(), 404, "capability_not_supported").await;

    let flags = plane.ensure_datapath_flags_coordinator().unwrap();
    let handle = plane.spawn_handle();
    let phase = plane.phase.as_ref().unwrap().clone();
    let healthy = plane.datapath_health_handle();
    let commands = plane.command_sender();
    let publication = plane.published();
    let backend = plane.policy_backend_handle();
    let rule = || put(json!({"mode":"rule"}));
    assert_eq!(
        capability().await,
        json!({"available":true,"writable":false})
    );
    refused(rule(), 409, "state_conflict").await;
    plane.publish_phase(EnginePhase::Running);
    refused(rule(), 503, "temporarily_unavailable").await;
    flags.initialize(false, false).await.unwrap();
    let reserved = commands.try_reserve_many(commands.max_capacity()).unwrap();
    refused(rule(), 503, "temporarily_unavailable").await;
    drop(reserved);
    let control = plane.control_client();
    let serving = tokio::spawn(async move {
        plane.serve_control_commands().await.unwrap();
        plane
    });
    let initial =
        json!({"mode":"rule","source":"config","revision":0,"writable":true,"target":null});
    assert_eq!(response(get_mode(), 200).await, initial);
    assert_eq!(
        capability().await,
        json!({"available":true,"writable":true})
    );
    let head = request(Method::HEAD, PATH).send().await.unwrap();
    assert_eq!(head.status(), 200);
    assert!(head.bytes().await.unwrap().is_empty());
    refused(
        request(Method::GET, &format!("{PATH}?extra=1")),
        400,
        "invalid_request",
    )
    .await;
    refused(
        request(Method::PUT, PATH).body("{}"),
        415,
        "unsupported_media_type",
    )
    .await;
    refused(
        request(Method::PUT, PATH)
            .header("content-type", "application/json")
            .body("{"),
        400,
        "invalid_request",
    )
    .await;
    for body in [
        json!({"mode":"rule","extra":true}),
        json!({"mode":"global","target":{"kind":"group","id":group_id,"extra":true}}),
    ] {
        refused(put(body), 400, "invalid_request").await;
    }
    for body in [
        json!({"mode":"Direct"}),
        json!({"mode":"global","target":{"kind":"node","id":"missing"}}),
        json!({"mode":"global","target":{"kind":"group","id":node.id}}),
    ] {
        refused(put(body), 422, "unsupported_value").await;
    }
    assert_eq!(response(get_mode(), 200).await, initial);
    let direct = response(put(json!({"mode":"direct"})), 200).await;
    assert_eq!(
        direct,
        json!({"mode":"direct","source":"runtime","revision":1,"writable":true,"target":null})
    );
    assert_eq!(response(runtime(), 200).await["mode"], "direct");

    for (kind, id, name, display, leaf, revision) in [
        ("group", group_id, "Egress", "Egress", direct_id, 2),
        (
            "node",
            node.id.to_string(),
            SECRET,
            "<redacted>",
            node.id,
            3,
        ),
    ] {
        let published = response(
            put(json!({"mode":"global","target":{"kind":kind,"id":id}})),
            200,
        )
        .await;
        assert_eq!(
            published,
            json!({"mode":"global","source":"runtime","revision":revision,"writable":true,"target":{"kind":kind,"id":id,"name":display,"available":true}})
        );
        assert_eq!(
            response(put(json!({"mode":"global","target":null})), 200).await,
            published
        );
        assert_eq!(response(runtime(), 200).await["mode"], "global");
        let active = publication.load().config.clone();
        let identity = catalog.snapshot();
        let snapshot = flags.snapshot();
        let packet = |name: &str, must| {
            mode_decision(Some(&snapshot), &active, Some(&identity), name.into(), must)
        };
        for (name, must, expected) in [
            ("ordinary", false, name),
            ("ordinary", true, "ordinary"),
            ("block", false, "block"),
        ] {
            let mut route = crate::control::connection::routing::RoutingDecision {
                outbound: name.into(),
                must,
                ..Default::default()
            };
            let handoff = handle.apply_mode_override(
                &handle.published.load(),
                &mut route,
                OutboundConstraint::Any,
            );
            for routed in [packet(name, must), handoff] {
                assert_eq!(
                    routed.name, expected,
                    "{kind} target, route {name}, must={must}"
                );
                if !must && name != "block" {
                    let context = crate::group::ScoreSelectionContext::aggregate(
                        honk_outbound::group::SelectionNetwork::Tcp,
                        ProbeDomain::Tcp,
                        IpVersion::V4,
                    );
                    let plan = resolve_outbound_plan_for_target(
                        &active,
                        &handle.published.load().group_manager.clone(),
                        &routed.name,
                        &context,
                        routed.constraint,
                    );
                    assert_eq!(
                        plan.candidates.first().map(|row| row.target.node.id),
                        Some(leaf)
                    );
                }
            }
        }
    }
    let pinned = response(get_mode(), 200).await;
    for conflicting in [
        EnginePhase::Starting,
        EnginePhase::Draining,
        EnginePhase::Failed,
    ] {
        phase.send_replace(conflicting);
        refused(rule(), 409, "state_conflict").await;
        assert_eq!(response(get_mode(), 200).await["writable"], false);
    }
    phase.send_replace(EnginePhase::Running);
    healthy.store(false, Ordering::Release);
    refused(rule(), 503, "temporarily_unavailable").await;
    healthy.store(true, Ordering::Release);
    backend
        .write()
        .await
        .arm_datapath_flags_write_fault(1)
        .unwrap();
    refused(rule(), 503, "temporarily_unavailable").await;
    assert_eq!(response(get_mode(), 200).await, pinned);
    let accepted = publication.load().config.clone();
    publication.update_for_test(|g| {
        let active = &mut g.config;
        let active = Arc::make_mut(active);
        active.experimental.clash_api.secret = "active-only-mode-key".into();
        active
            .nodes
            .iter_mut()
            .find(|member| member.id == node.id)
            .unwrap()
            .name = "node-active-only-mode-key".into();
    });
    assert_eq!(
        response(get_mode(), 200).await["target"]["name"],
        "node-<redacted>"
    );
    publication.update_for_test(|g| {
        let active = &mut g.config;
        Arc::make_mut(active)
            .nodes
            .retain(|member| member.id != node.id);
        catalog.install(active);
        g.catalog = Some(catalog.snapshot());
    });
    let missing = response(get_mode(), 200).await;
    assert_eq!(missing["target"]["available"], false);
    assert_eq!(missing["target"]["name"], "<redacted>");
    refused(put(json!({"mode":"global"})), 422, "unsupported_value").await;
    publication.update_for_test(|g| {
        let active = &mut g.config;
        *active = Arc::clone(&accepted);
        catalog.install(active);
        g.catalog = Some(catalog.snapshot());
    });
    let runtime_rule = response(rule(), 200).await;
    assert_eq!(runtime_rule["mode"], "rule");
    assert_eq!(runtime_rule["source"], "runtime");
    assert_eq!(runtime_rule["revision"], 4);
    let activate = async |request_id, config| {
        let (result, receipt) = tokio::sync::oneshot::channel();
        commands
            .send(ControlCommand::ReloadConfig {
                request_id,
                config: Box::new(config),
                diagnostics: Vec::new(),
                sources: None,
                expected_group_revision: None,
                result,
            })
            .await
            .unwrap();
        assert!(receipt.await.unwrap().outcome.accepted());
    };
    activate(1, (*accepted).clone()).await;
    assert_eq!(response(get_mode(), 200).await, runtime_rule);
    let pin = response(put(json!({"mode":"global","target":{"kind":"group","id":catalog.snapshot().groups["Egress"]}})), 200).await;
    let mut events = request(Method::GET, "/api/v1/events?kinds=runtime.updated")
        .header("accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(events.status(), 200);
    let mut frames = String::new();
    let next = async |events: &mut reqwest::Response, frames: &mut String, kind: &str| {
        while !frames.contains("\n\n") {
            let chunk = events.chunk().await.unwrap().unwrap();
            frames.push_str(std::str::from_utf8(&chunk).unwrap());
        }
        let end = frames.find("\n\n").unwrap() + 2;
        assert!(frames.drain(..end).collect::<String>().starts_with(kind));
    };
    next(&mut events, &mut frames, "event: stream.ready").await;
    let mut removed = (*accepted).clone();
    removed.groups.clear();
    activate(2, removed).await;
    next(&mut events, &mut frames, "event: runtime.updated").await;
    drop(events);
    let mut stopped = response(get_mode(), 200).await;
    assert_eq!(stopped["mode"], "rule");
    assert!(stopped["target"].is_null());
    assert!(stopped["revision"].as_u64().unwrap() > pin["revision"].as_u64().unwrap());
    control.shutdown().await.unwrap();
    let _plane = serving.await.unwrap();
    refused(rule(), 503, "temporarily_unavailable").await;
    stopped["writable"] = json!(false);
    assert_eq!(response(get_mode(), 200).await, stopped);
    server.shutdown().await;
}

struct Fixture {
    plane: ControlPlane,
    handle: ControlPlaneHandle,
    server: crate::native_api::NativeServer,
    http: reqwest::Client,
    api: String,
    listener: tokio::net::TcpListener,
    client: TcpStream,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    removals: Option<RetirementWorker>,
    removal_errors: mpsc::UnboundedReceiver<anyhow::Error>,
}

impl Fixture {
    async fn new(selected: &str, dial_mode: &str) -> anyhow::Result<Self> {
        Self::with_recording(selected, dial_mode, true).await
    }

    async fn with_recording(
        selected: &str,
        dial_mode: &str,
        recording: bool,
    ) -> anyhow::Result<Self> {
        Self::with_config(selected, dial_mode, recording, |_| {}).await
    }

    async fn with_config(
        selected: &str,
        dial_mode: &str,
        recording: bool,
        configure: impl FnOnce(&mut Config),
    ) -> anyhow::Result<Self> {
        Self::start(selected, dial_mode, recording, None, configure).await
    }

    async fn start(
        selected: &str,
        dial_mode: &str,
        recording: bool,
        mac: Option<[u8; 6]>,
        configure: impl FnOnce(&mut Config),
    ) -> anyhow::Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let destination = listener.local_addr()?;
        let client = TcpStream::connect(destination).await?;
        let (accepted, source) = listener.accept().await?;
        let mut config = Config::default();
        config.ensure_builtin_nodes();
        config.nodes.push(canonical_socks5(
            "peer",
            "127.0.0.1",
            destination.port(),
            None,
        ));
        config.global.dial_mode = dial_mode.into();
        config.global.nfqueue_enable = false;
        config.global.store_subscribe = false;
        config.global.connect_timeout_ms = 5_000;
        config.routing.default_outbound = "outer".into();
        config.groups = vec![
            Group {
                name: "outer".into(),
                groups: vec!["inner".into()],
                ..Default::default()
            },
            Group {
                name: "inner".into(),
                nodes: config.nodes.iter().map(|node| node.id).collect(),
                default: Some(selected.into()),
                ..Default::default()
            },
        ];
        config.experimental.native_api.enabled = true;
        config.experimental.native_api.record_flows = recording;
        config.experimental.native_api.allow_anonymous_loopback = true;
        configure(&mut config);
        let router = Router::new(&config.routing.rules, &config.routing.default_outbound)?;
        let backend = crate::ebpf::mock::MockEbpfBackend::new();
        if let Some(mac) = mac {
            use crate::control::tests::support::bytes_of;
            use honk_ebpf_common::{RoutingHandoffEntry, RoutingResult};
            let key = build_tuples_key(
                destination.ip(),
                destination.port(),
                source.ip(),
                source.port(),
                6,
            );
            backend.routing_handoffs.lock().insert(
                bytes_of(&key).try_into().unwrap(),
                RoutingHandoffEntry {
                    result: RoutingResult {
                        outbound: OutboundIndex::ControlPlaneRouting as u8,
                        mac,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
        }
        let mut plane = ControlPlane::new_with_dns(
            config,
            Box::new(backend),
            router,
            Arc::new(ProxyRegistry::default_resolver()?),
            test_dns_forwarder(),
        )?;
        let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = api_listener.local_addr()?;
        let state = crate::native_api::NativeState::new(
            &mut plane,
            address,
            std::time::SystemTime::now(),
            std::time::Instant::now(),
        )
        .await?;
        let server = crate::native_api::NativeServer::start(api_listener, Arc::new(state));
        let http = reqwest::Client::builder().no_proxy().build()?;
        http.get(format!("http://{address}/api/v1/flows"))
            .send()
            .await?
            .error_for_status()?;
        let handle = plane.spawn_handle();
        handle.connection_tracker.disable_api();
        store_active_tcp_flow(&handle, destination, source).await?;
        let (fatal_tx, removal_errors) = mpsc::unbounded_channel();
        let removals = spawn_retirement_worker(
            Arc::clone(&plane.udp_pool),
            handle.tc_kernel.clone().unwrap(),
            Arc::clone(&handle.connection_tracker),
            fatal_tx,
            Arc::clone(&handle.tcp_flow_pins),
            Arc::clone(&handle.retirement),
        );
        let worker = handle.clone();
        let task = tokio::spawn(async move { worker.serve_connection(accepted, source).await });
        Ok(Self {
            plane,
            handle,
            server,
            http,
            api: format!("http://{address}/api/v1"),
            listener,
            client,
            task,
            removals: Some(removals),
            removal_errors,
        })
    }

    async fn finish_removals(&mut self) -> anyhow::Result<()> {
        self.plane.udp_pool.shutdown().await;
        self.handle.retirement.sink.lock().take();
        if let Some(task) = self.removals.take() {
            task.await?;
        }
        assert!(self.removal_errors.try_recv().is_err());
        Ok(())
    }

    async fn flow(&self, state: &str) -> anyhow::Result<Value> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let list: Value = self
                    .http
                    .get(format!("{}/flows", self.api))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                if let Some(row) = list["flows"].as_array().and_then(|rows| rows.first())
                    && row["state"] == state
                {
                    let id = row["id"].as_str().unwrap();
                    return self
                        .http
                        .get(format!("{}/flows/{id}", self.api))
                        .send()
                        .await?
                        .error_for_status()?
                        .json::<Value>()
                        .await
                        .map_err(anyhow::Error::from);
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
    }
}

fn steps(flow: &Value, stage: &str) -> Vec<Value> {
    flow["trace"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|step| step["stage"] == stage)
        .cloned()
        .collect()
}

fn leaf_attempts(flow: &Value) -> Vec<Value> {
    steps(flow, "outbound")
        .into_iter()
        .filter(|step| step["data"]["kind"] == "leaf")
        .collect()
}
