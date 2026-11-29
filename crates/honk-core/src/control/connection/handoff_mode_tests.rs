use super::*;

#[tokio::test]
async fn native_mode_http_reports_owner_state_and_refuses_conflicting_phase() {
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
    let config = plane.config_handle();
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
        let active = Arc::clone(&*config.read().await);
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
            let handoff = handle
                .mode_override(name.into(), must, OutboundConstraint::Any)
                .await;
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
                        &handle.group_manager.read(),
                        &routed.name,
                        &context,
                        routed.constraint,
                    );
                    assert_eq!(
                        plan.targets.first().map(|target| target.node.id),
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
    let accepted = Arc::clone(&*config.read().await);
    {
        let mut active = config.write().await;
        let active = Arc::make_mut(&mut *active);
        active.experimental.clash_api.secret = "active-only-mode-key".into();
        active
            .nodes
            .iter_mut()
            .find(|member| member.id == node.id)
            .unwrap()
            .name = "node-active-only-mode-key".into();
    }
    assert_eq!(
        response(get_mode(), 200).await["target"]["name"],
        "node-<redacted>"
    );
    {
        let mut active = config.write().await;
        Arc::make_mut(&mut *active)
            .nodes
            .retain(|member| member.id != node.id);
        catalog.install(&active);
    }
    let missing = response(get_mode(), 200).await;
    assert_eq!(missing["target"]["available"], false);
    assert_eq!(missing["target"]["name"], "<redacted>");
    refused(put(json!({"mode":"global"})), 422, "unsupported_value").await;
    {
        let mut active = config.write().await;
        *active = Arc::clone(&accepted);
        catalog.install(&active);
    }
    let runtime_rule = response(rule(), 200).await;
    assert_eq!(runtime_rule["mode"], "rule");
    assert_eq!(runtime_rule["source"], "runtime");
    assert_eq!(runtime_rule["revision"], 4);
    let (result, receipt) = tokio::sync::oneshot::channel();
    commands
        .send(ControlCommand::ReloadConfig {
            request_id: 1,
            config: Box::new((*accepted).clone()),
            diagnostics: Vec::new(),
            sources: None,
            expected_group_revision: None,
            result,
        })
        .await
        .unwrap();
    assert!(receipt.await.unwrap().outcome.accepted());
    let mut reset = initial;
    reset["revision"] = json!(5);
    assert_eq!(response(get_mode(), 200).await, reset);
    control.shutdown().await.unwrap();
    let _plane = serving.await.unwrap();
    refused(rule(), 503, "temporarily_unavailable").await;
    reset["writable"] = json!(false);
    assert_eq!(response(get_mode(), 200).await, reset);
    server.shutdown().await;
}

#[test]
fn native_mode_rule_and_direct_do_not_blackhole_without_catalog_and_global_direct_is_builtin() {
    let mut cfg = Config::default();
    cfg.ensure_builtin_nodes();
    let rule = crate::mode::ModeState::native();
    let mut direct = crate::mode::ModeState::native();
    direct.mode = "Direct".into();
    let mut global_direct = crate::mode::ModeState::native();
    global_direct.mode = "Global".into();
    global_direct.selection = crate::mode::Selection::Target(Some(crate::mode::ModeTarget::Node {
        id: honk_config::config::DIRECT_NODE_ID,
        name: "direct".into(),
    }));
    let catalog = crate::observe::catalog::Catalog::new(&cfg).snapshot();

    let r = mode_decision(Some(&rule), &cfg, None, "Proxy".into(), false);
    assert_eq!(r.name, "Proxy");
    assert!(matches!(r.constraint, OutboundConstraint::Any));

    let d = mode_decision(Some(&direct), &cfg, None, "Proxy".into(), false);
    assert_eq!(d.name, "direct");
    assert_eq!(
        d.builtin_outbound(),
        Some(honk_ebpf_common::OutboundIndex::Direct)
    );

    let gd = mode_decision(
        Some(&global_direct),
        &cfg,
        Some(&catalog),
        "Proxy".into(),
        false,
    );
    assert_eq!(gd.name, "direct");
    assert!(matches!(gd.constraint, OutboundConstraint::Any));
    assert_eq!(
        gd.builtin_outbound(),
        Some(honk_ebpf_common::OutboundIndex::Direct)
    );
}
