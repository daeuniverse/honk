use super::*;
use honk_outbound::alive::HealthSignal::ForceDown;

#[tokio::test]
async fn connections_filter_before_combined_limit_and_preserve_full_width_live_bytes() {
    let app = TestApp::new(|_| {}).await;
    let tracker = app.control.connection_tracker();
    let now = Instant::now();
    for row in [
        entry(
            "00000000-0000-0000-0000-000000000004",
            "tcp",
            "192.0.2.1:4000",
            now - Duration::from_secs(1),
        ),
        entry(
            "00000000-0000-0000-0000-000000000001",
            "udp",
            "[::ffff:192.0.2.1]:4001",
            now,
        ),
        entry(
            "00000000-0000-0000-0000-000000000002",
            "tcp",
            "192.0.2.1:4002",
            now,
        ),
        entry(
            "00000000-0000-0000-0000-000000000003",
            "tcp",
            "192.0.2.1:4003",
            now,
        ),
        entry(
            "00000000-0000-0000-0000-000000000005",
            "tcp",
            "192.0.2.2:4000",
            now + Duration::from_secs(1),
        ),
    ] {
        tracker.register(row);
    }
    let big = u64::from(u32::MAX) + 123;
    tracker.update_bytes(
        &uuid::uuid!("00000000-0000-0000-0000-000000000001"),
        big,
        u64::MAX,
    );
    let summary = response_json(
        app.get("/api/v1/connections?src=192.0.2.1&limit=1")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        (summary["total_tcp"].as_u64(), summary["total_udp"].as_u64()),
        (Some(3), Some(1))
    );
    assert_eq!(summary["tcp"], json!([]));
    assert_eq!(
        summary["udp"][0]["id"],
        "00000000-0000-0000-0000-000000000001"
    );
    assert_eq!(summary["truncated"], true);
    assert_eq!(summary["visibility"], "partial");
    let row = &summary["udp"][0];
    assert_eq!(row["upload_bytes"], big.to_string());
    assert_eq!(row["download_bytes"], u64::MAX.to_string());
    assert_eq!(row["started_at"], "1970-01-01T00:00:42.000Z");
    for key in ["src", "src_mac", "dst", "domain"] {
        assert!(row.get(key).is_none());
    }
    for key in [
        "flow_id",
        "owner_uid",
        "pname",
        "rule_id",
        "rule_expression",
        "ingress",
        "domain_source",
        "upload_bytes_per_second",
        "download_bytes_per_second",
    ] {
        assert_eq!(row.get(key), Some(&Value::Null), "{key}");
    }
    assert_eq!(row["outbound"], "routed-group");
    assert_eq!(row["chain"], json!([]));
    assert_eq!(row["chain_source"], "unknown");
    assert_eq!(row["rule_source"], "unknown");
    assert!(!summary.to_string().contains("private-"));
    let udp_id = uuid::uuid!("00000000-0000-0000-0000-000000000001");
    tracker.update_owner_uid(&udp_id, u32::MAX - 1);
    tracker.update_owner_uid(&udp_id, u32::MAX);
    assert!(!summary.to_string().contains("current-leaf"));
    let full = response_json(
        app.get("/api/v1/connections?src=%3A%3Affff%3A192.0.2.1&limit=3&detail=full")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        full["tcp"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "00000000-0000-0000-0000-000000000002",
            "00000000-0000-0000-0000-000000000003"
        ]
    );
    assert_eq!(full["udp"][0]["id"], "00000000-0000-0000-0000-000000000001");
    assert_eq!(full["udp"][0]["owner_uid"], u32::MAX - 1);
    assert_eq!(full["udp"][0]["src"], "[::ffff:192.0.2.1]:4001");
    assert_eq!(full["udp"][0]["dst"], "198.51.100.10:443");
    assert_eq!(full["udp"][0].get("domain"), Some(&Value::Null));
    assert_eq!(full["udp"][0].get("src_mac"), Some(&Value::Null));
    let tcp = response_json(
        app.get("/api/v1/connections?type=tcp&src=192.0.2.1&limit=1000")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(tcp["total_udp"], 0);
    assert_eq!(tcp["udp"], json!([]));
    assert_eq!(tcp["truncated"], false);
    assert_eq!(
        tcp["tcp"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "00000000-0000-0000-0000-000000000002",
            "00000000-0000-0000-0000-000000000003",
            "00000000-0000-0000-0000-000000000004"
        ]
    );
    let latest = response_json(app.get("/api/v1/connections?limit=1").send().await.unwrap()).await;
    assert_eq!(
        latest["tcp"][0]["id"],
        "00000000-0000-0000-0000-000000000005"
    );
    tracker.remove(&uuid::uuid!("00000000-0000-0000-0000-000000000001"));
    let removed = response_json(
        app.get("/api/v1/connections?type=udp")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(removed["total_udp"], 0);
    assert_eq!(removed["udp"], json!([]));
    app.shutdown().await;
}

#[tokio::test]
async fn connections_mac_filters_before_totals_and_never_exposes_summary_mac() {
    let app = TestApp::new(|_| {}).await;
    let tracker = app.control.connection_tracker();
    let path = "/api/v1/connections";
    let now = Instant::now();
    let mac = Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    for (i, (network, src, src_mac)) in [
        ("tcp", "[2001:db8::1]:1", mac),
        ("udp", "[::ffff:192.0.2.1]:2", mac),
        ("tcp", "192.0.2.1:3", Some([2; 6])),
        ("udp", "192.0.2.1:4", None),
    ]
    .into_iter()
    .enumerate()
    {
        let id = uuid::Uuid::from_u128(i as u128).to_string();
        let mut row = entry(&id, network, src, now + Duration::from_secs(i as u64));
        row.src_mac = src_mac;
        tracker.register(row);
    }
    let get = async |query: &str| {
        response_json(app.get(&format!("{path}?{query}")).send().await.unwrap()).await
    };
    for query in ["mac=AA:BB:CC:DD:EE:FF", "mac=aabb.ccdd.eeff&detail=summary"] {
        let page = get(&format!("{query}&limit=1")).await;
        assert_eq!(page["total_tcp"], 1);
        assert_eq!(page["total_udp"], 1);
        assert_eq!(page["truncated"], true);
        assert_eq!(page["udp"][0]["id"], uuid::Uuid::from_u128(1).to_string());
        assert!(page["udp"][0].get("src_mac").is_none());
    }
    let full = get("mac=AA-BB-CC-DD-EE-FF&detail=full").await;
    for network in ["tcp", "udp"] {
        assert_eq!(full[network][0]["src_mac"], "aa:bb:cc:dd:ee:ff");
    }
    let narrowed = get("mac=aabbccddeeff&src=192.0.2.1").await;
    assert_eq!(narrowed["total_tcp"], 0);
    assert_eq!(narrowed["total_udp"], 1);
    let delete = async |suffix: &str| {
        app.client
            .request(Method::DELETE, app.url(&format!("{path}{suffix}")))
            .bearer_auth(SECRET)
            .send()
            .await
            .unwrap()
    };
    for suffix in [
        "?mac=aa-bb:cc-dd-ee-ff&all=true",
        "?mac=aabbccddeeff&limit=1",
        "?mac=aabbccddeeff&detail=full",
        "/00000000-0000-0000-0000-000000000000?mac=aabbccddeeff",
    ] {
        error_response(
            delete(suffix).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        )
        .await;
    }
    for (query, skipped) in [
        ("?mac=aabbccddeeff", 2),
        ("?mac=aabb.ccdd.eeff&type=tcp&all=true", 1),
        ("?mac=AA-BB-CC-DD-EE-FF&src=2001:db8::1", 1),
        ("?mac=000000000000&all=true", 0),
    ] {
        assert_eq!(
            response_json(delete(query).await).await,
            json!({"closed":0, "skipped":skipped}),
            "{query}"
        );
    }
    app.shutdown().await;
}

/// Reads the next named event and checks its data against the contract.
pub(super) async fn next_event(
    response: &mut Response,
    pending: &mut String,
) -> (String, String, Value) {
    loop {
        if let Some(end) = pending.find("\n\n") {
            let frame = pending[..end].to_owned();
            pending.drain(..end + 2);
            let field = |key: &str| {
                frame
                    .lines()
                    .find_map(|line| line.strip_prefix(key))
                    .map(str::trim)
                    .unwrap_or("")
                    .to_owned()
            };
            let kind = field("event:");
            if kind.is_empty() {
                continue;
            }
            let data = serde_json::from_str(&field("data:")).unwrap();
            contract::check_event(response.url(), &kind, &data);
            return (kind, field("id:"), data);
        }
        let chunk = timeout(IO_TIMEOUT, response.chunk())
            .await
            .unwrap()
            .unwrap()
            .expect("event stream ended");
        pending.push_str(std::str::from_utf8(&chunk).unwrap());
        assert!(pending.len() < 65536);
    }
}

#[tokio::test]
async fn socket_errors_reach_plain_sse_with_auto_or_disabled_flow_recording() {
    let peer: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let fact = honk_outbound::socket_error::PhysicalSocketError {
        dialed_ip: peer,
        os_error: honk_outbound::socket_error::SocketOsError::HostUnreachable,
    };
    let auto = TestApp::new(|c| c.experimental.native_api.record_flows = true).await;
    let off = TestApp::new(|c| c.experimental.native_api.record_flows = true).await;
    let settings = "/api/v1/runtime/settings";
    let response = off
        .client
        .patch(off.url(settings))
        .bearer_auth(SECRET)
        .json(&json!({"record_flows": "off"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    for (app, mode) in [(&auto, "auto"), (&off, "off")] {
        let mut stream = app.get("/api/v1/events").send().await.unwrap();
        let mut pending = String::new();
        let (kind, _, ready) = next_event(&mut stream, &mut pending).await;
        assert_eq!(kind, "stream.ready");
        let state = response_json(app.get(settings).send().await.unwrap()).await;
        assert_eq!(state["recording"]["flows"]["mode"], mode);
        assert_eq!(state["recording"]["flows"]["active"], false);
        app.control
            .published()
            .load()
            .runtime_registry
            .wireguard_socket_errors()
            .report(fact);
        let data = timeout(IO_TIMEOUT, async {
            loop {
                let (kind, _, data) = next_event(&mut stream, &mut pending).await;
                if kind == "x-honk.socket_error" {
                    break data;
                }
            }
        })
        .await
        .expect("socket error missing from the unfiltered stream");
        assert_eq!(data["instance_id"], ready["instance_id"]);
        assert_eq!(data["dialed_ip"], "192.0.2.1");
        assert_eq!(data["os_error"], "host_unreachable");
        assert_eq!(data.as_object().unwrap().len(), 4);
    }
    auto.shutdown().await;
    off.shutdown().await;
}

#[tokio::test]
async fn native_events_replay_actual_commits_after_ready_and_reject_changed_filters() {
    let app = TestApp::new(|_| {}).await;
    let path = "/api/v1/events?kinds=generation.changed";
    let mut fresh = app
        .get(path)
        .header("accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(fresh.status(), StatusCode::OK);
    assert!(
        fresh.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    api_headers(&fresh);
    let mut pending = String::new();
    let (kind, cursor, initial) = next_event(&mut fresh, &mut pending).await;
    assert_eq!(kind, "stream.ready");
    let mut config = app.control.published().load().config.as_ref().clone();
    config.routing.default_outbound = "block".into();
    assert!(
        app.control
            .reload_runtime_config(config.clone(), Default::default())
            .await
    );
    let (kind, committed_cursor, committed) = next_event(&mut fresh, &mut pending).await;
    assert_eq!(kind, "generation.changed");
    assert_eq!(committed["instance_id"], initial["instance_id"]);
    assert_ne!(
        committed["previous_generation_id"],
        committed["generation_id"]
    );
    drop(fresh);
    let mut resumed = app
        .get(path)
        .header("accept", "text/event-stream")
        .header("last-event-id", &cursor)
        .send()
        .await
        .unwrap();
    let mut pending = String::new();
    let ready = next_event(&mut resumed, &mut pending).await;
    assert_eq!(ready.0, "stream.ready");
    assert_eq!(ready.1, cursor);
    let replay = next_event(&mut resumed, &mut pending).await;
    assert_eq!(replay.0, "generation.changed");
    assert_eq!(replay.1, committed_cursor);
    assert_eq!(replay.2, committed);
    drop(resumed);
    error_response(
        app.get("/api/v1/events?kinds=flow.updated")
            .header("accept", "text/event-stream")
            .header("last-event-id", cursor)
            .send()
            .await
            .unwrap(),
        StatusCode::CONFLICT,
        "event_cursor_expired",
    )
    .await;
    let runtime = response_json(app.get("/api/v1/runtime").send().await.unwrap()).await;
    config.experimental.native_api.secret = "rejected".into();
    assert!(
        !app.control
            .reload_runtime_config(config, Default::default())
            .await
    );
    let after = response_json(app.get("/api/v1/runtime").send().await.unwrap()).await;
    assert_eq!(
        after["generation"]["active_id"],
        runtime["generation"]["active_id"]
    );
    app.shutdown().await;
}

#[tokio::test]
async fn native_userspace_backend_matches_datapath_contract_without_kernel_claims() {
    use honk_core::ebpf::userspace::UserspaceBackend;
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut app = TestApp::new(|_| {}).await;
    let flags = app.control.ensure_datapath_flags_coordinator().unwrap();
    let admission = Arc::new(AtomicBool::new(false));
    *app.control.policy_backend_handle().write().await = Box::new(UserspaceBackend::new(
        Arc::clone(&admission),
        Arc::new(parking_lot::RwLock::new(
            honk_core::ebpf::PnameSupport::Unavailable,
        )),
    ));
    flags.initialize(false, false).await.unwrap();
    let capabilities = response_json(app.get("/api/v1/capabilities").send().await.unwrap()).await;
    assert!(
        capabilities["resources"]["datapath"]["kinds"]
            .as_array()
            .unwrap()
            .contains(&json!("userspace"))
    );

    let check = async |states: [&str; 2], generation: Option<u64>| {
        for (admitted, expected) in [false, true].into_iter().zip(states) {
            admission.store(admitted, Ordering::Release);
            for query in ["", "?detail=summary", "?detail=full"] {
                let runtime = response_json(
                    app.get(&format!("/api/v1/runtime{query}"))
                        .send()
                        .await
                        .unwrap(),
                )
                .await;
                let datapath = response_json(
                    app.get(&format!("/api/v1/datapath{query}"))
                        .send()
                        .await
                        .unwrap(),
                )
                .await;
                assert!(datapath["x-honk"].get("tcp_admission").is_none());
                assert_eq!(
                    runtime["datapath"],
                    json!({"kind":"userspace", "state":expected, "visibility":"partial", "ebpf":null})
                );
                for field in ["kind", "state", "visibility", "ebpf"] {
                    assert_eq!(datapath.get(field), runtime["datapath"].get(field));
                }
                let instance = runtime["instance_id"].as_str().unwrap();
                assert_eq!(
                    datapath["x-honk"]["routing"],
                    json!({
                        "state": if generation.is_some() { "published" } else { "not_published" },
                        "generation_id": generation.map(|n| format!("{instance}:datapath:{n}")),
                    })
                );
                assert!(datapath["x-honk"].get("xdp").is_some());
                assert_eq!(datapath["errors"], json!([]));
                assert_eq!(admission.load(Ordering::Acquire), admitted);
            }
        }
    };
    check(["disabled", "unknown"], None).await;

    let original = app.control.published().load().config.as_ref().clone();
    let mut candidate = original.clone();
    candidate.routing.default_outbound = "block".into();
    assert!(
        app.control
            .reload_runtime_config(candidate, Default::default())
            .await
    );
    let backend = app.control.policy_backend_handle();
    let generation = backend
        .read()
        .await
        .observe_datapath()
        .routing_generation
        .unwrap();
    check(["disabled", "active"], Some(generation)).await;

    // Failure to restore the disabled flags owner leaves the published route in degraded health.
    flags.disable().await.unwrap();
    assert!(
        !app.control
            .reload_runtime_config(original, Default::default())
            .await
    );
    assert!(!app.control.is_datapath_healthy());
    check(["degraded", "degraded"], Some(generation)).await;
    app.shutdown().await;
}

#[tokio::test]
async fn native_catalog_capabilities_and_recording_disable_are_honest() {
    let app = TestApp::new(|config| config.experimental.native_api.record_flows = false).await;
    let capabilities = response_json(app.get("/api/v1/capabilities").send().await.unwrap()).await;
    assert_eq!(capabilities["resources"]["flows"]["recording"], "off");
    let flows = response_json(app.get("/api/v1/flows?detail=full").send().await.unwrap()).await;
    assert_eq!(flows["flows"], serde_json::json!([]));
    assert_eq!(flows["coverage"]["userspace_tcp"], "none");
    let settings = response_json(app.get("/api/v1/runtime/settings").send().await.unwrap()).await;
    assert_eq!(settings["recording"]["flows"]["active"], false);
    let nodes = response_json(app.get("/api/v1/nodes?limit=1").send().await.unwrap()).await;
    assert_eq!(nodes["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(nodes["nodes"][0]["health"], serde_json::json!([]));
    let groups = response_json(app.get("/api/v1/groups").send().await.unwrap()).await;
    assert!(groups.is_array());
    error_response(
        app.get("/api/v1/flows/unknown").send().await.unwrap(),
        StatusCode::NOT_FOUND,
        "resource_not_found",
    )
    .await;
    app.shutdown().await;
}

#[tokio::test]
async fn only_node_detail_reports_recent_successes_for_its_health_key() {
    use honk_outbound::alive::{HealthMeasurement, HealthObservation, IpVersion, ProbeDomain};
    let node = honk_config::node::Node::from_share_link("socks5://127.0.0.1:24321#probe").unwrap();
    let id = node.id;
    let app = TestApp::new(move |config| {
        config.nodes.push(node);
        config.groups.push(honk_config::group::Group {
            name: "probe group".into(),
            nodes: vec![id],
            ..Default::default()
        });
    })
    .await;
    let alive = app.control.alive_set();
    let ticket = alive.probe_ticket(id);
    for n in 1..=2 {
        assert!(alive.complete_probe(
            &ticket,
            None,
            HealthObservation::probe(
                ProbeDomain::Tcp,
                HealthMeasurement::TcpConnect,
                IpVersion::V4,
                Some(Duration::from_millis(n)),
                SystemTime::UNIX_EPOCH + Duration::from_secs(n)
            )
        ));
    }
    let get = async |path: &str| response_json(app.get(path).send().await.unwrap()).await;
    let detail = get(&format!("/api/v1/nodes/{id}")).await;
    let history = detail["health"][0]["history"].as_array().unwrap();
    assert_eq!(history.len(), 2);
    for (row, n) in history.iter().zip([1, 2]) {
        assert_eq!(row["latency_ms"].as_f64(), Some(n as f64));
        assert_eq!(
            chrono::DateTime::parse_from_rfc3339(row["observed_at"].as_str().unwrap())
                .unwrap()
                .timestamp(),
            n
        );
    }
    let list = get("/api/v1/nodes").await;
    let summary = list["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id.to_string())
        .unwrap();
    assert_eq!(summary["health"][0]["latency_ms"].as_f64(), Some(2.0));
    assert!(summary["health"][0].get("history").is_none());
    let groups = get("/api/v1/groups").await;
    let group = groups
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "probe group")
        .unwrap();
    assert!(group.get("runtime").is_none());
    let detail = get(&format!("/api/v1/groups/{}", group["id"].as_str().unwrap())).await;
    let health = &detail["runtime"]["health"][0];
    assert_eq!(health["latency_ms"].as_f64(), Some(2.0));
    assert!(health.get("history").is_none());
    app.shutdown().await;
}

#[tokio::test]
async fn history_limits_and_score_member_identity_match_the_http_contract() {
    use honk_config::{
        group::{Group, GroupPolicy},
        node::Node,
    };
    use honk_outbound::{
        alive::{IpVersion, ProbeDomain},
        group::{ScoreOutcome, ScoreSelectionContext, ScoreTarget, SelectionNetwork},
    };

    let nodes = [24001, 24002, 24003]
        .map(|port| Node::from_share_link(&format!("socks5://127.0.0.1:{port}#twin")).unwrap());
    let [first, trained, nested] = nodes.each_ref().map(|node| node.id);
    let app = TestApp::new(move |config| {
        config.assets.subscription.ua = Some(format!("ua-{SECRET}"));
        config.nodes.extend(nodes);
        config.groups.push(Group {
            name: "parent".into(),
            policy: GroupPolicy::Score,
            idle_timeout: Some(0),
            nodes: vec![first, trained],
            groups: vec!["child".into(), "alias".into(), "mixed".into()],
            ..Default::default()
        });
        for name in ["child", "alias"] {
            config.groups.push(Group {
                name: name.into(),
                nodes: vec![nested],
                ..Default::default()
            });
        }
        config.groups.push(Group {
            name: "mixed".into(),
            nodes: vec![trained, nested],
            ..Default::default()
        });
    })
    .await;
    let get = async |path: &str| response_json(app.get(path).send().await.unwrap()).await;
    let caps = get("/api/v1/capabilities").await;
    assert_eq!(
        caps["resources"]["providers"]["create_options"]["user_agent"],
        "ua-<redacted>"
    );
    for (kind, limit) in [("traffic", 3600), ("memory", 600)] {
        let cap = &caps["resources"][format!("{kind}_history")];
        assert_eq!(cap["max_window_seconds"], limit);
        assert_eq!(cap["max_points"], 600);
        let path = format!("/api/v1/runtime/{kind}/history");
        assert_eq!(get(&path).await["window_seconds"], limit);
        error_response(
            app.get(&format!("{path}?window_seconds={}", limit + 1))
                .send()
                .await
                .unwrap(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        )
        .await;
    }

    let list = get("/api/v1/groups").await;
    let group_id = |name: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
    };
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .all(|g| g.get("runtime").is_none() && g.get("members").is_none())
    );
    let child = get(&format!("/api/v1/groups/{}", group_id("child"))).await;
    assert!(
        child["runtime"].get("score").is_none() && child["members"][0].get("coverage").is_none()
    );
    const METRICS: [&str; 5] = [
        "probe_rtt_ms",
        "fail_streak",
        "sustained_tx_bps",
        "sustained_rx_bps",
        "avoided_targets",
    ];
    assert!(
        METRICS
            .iter()
            .all(|k| child["members"][0].get(*k).is_none())
    );
    let config_view = get(&format!("/api/v1/groups/{}/config", group_id("parent"))).await;
    assert!(config_view.get("members").is_none() && config_view.get("runtime").is_none());

    let manager = app.control.published().load().group_manager.clone();
    let ctx = ScoreSelectionContext {
        network: SelectionNetwork::Tcp,
        probe_domain: ProbeDomain::Tcp,
        health_family: IpVersion::V4,
        target_family: Some(IpVersion::V4),
        target: Some(ScoreTarget::domain("evidence.example", 443)),
    };
    for _ in 0..8 {
        let now = std::time::Instant::now();
        let flow = manager
            .score_route_for_group("parent", trained, ctx.clone())
            .unwrap()
            .admit(now)
            .unwrap();
        flow.replied(now);
        flow.finish(ScoreOutcome::Success, true, true, now);
    }
    let path = format!("/api/v1/groups/{}", group_id("parent"));
    let detail = get(&path).await;
    let score = &detail["runtime"]["score"];
    assert_eq!(score["connections_started"], "8");
    assert_eq!(
        score["coverage"],
        json!({"candidates":3,"evaluated":3,"unevaluated":0,"pending":0})
    );
    let member = |id: &str| {
        &detail["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == id)
            .unwrap()["coverage"]
    };
    let pending = json!({"state":"evaluated","usable":false,"question":"none"});
    assert_eq!(member(&first.to_string()), &pending);
    assert_eq!(
        member(&trained.to_string()),
        &json!({"state":"evaluated","usable":true,"question":"none"})
    );
    assert_eq!(member(group_id("child")), &pending);
    assert_eq!(member(group_id("alias")), &pending);
    assert_eq!(
        member(group_id("mixed")),
        &json!({"state":"evaluated","usable":true,"question":"none"})
    );

    let initial = manager.selection_plan_for_target("parent", &ctx).entries[0]
        .node
        .id;
    let canary = if initial == trained { first } else { trained };
    let now = std::time::Instant::now();
    let admit = |id, ctx: &ScoreSelectionContext, at| {
        manager
            .score_route_for_group("parent", id, ctx.clone())
            .unwrap()
            .admit(at)
            .unwrap()
    };
    admit(initial, &ctx, now).fresh_dial(Duration::from_millis(80), now);
    admit(canary, &ctx, now).fresh_dial(Duration::from_millis(5), now);
    let promoted = get(&path).await;
    assert_eq!(
        promoted["runtime"]["score"]["last_switch_reason"],
        "dial_promotion"
    );
    assert_eq!(promoted["runtime"]["score"]["canary_rollbacks"], "0");
    admit(canary, &ctx, now).finish(ScoreOutcome::NodeFailure, false, false, now);
    let rolled = get(&path).await;
    let event = &rolled["runtime"]["score"];
    assert_eq!(event["last_switch_reason"], "canary_rollback");
    assert_eq!(event["canary_rollbacks"], "1");
    let stamp = event["last_switch_at"].as_str().unwrap();
    assert!(stamp.ends_with('Z') && chrono::DateTime::parse_from_rfc3339(stamp).is_ok());
    manager.publish_score_membership();
    assert_eq!(
        get(&path).await["runtime"]["score"]["last_switch_at"],
        stamp
    );

    const HOST: &str = "secret-leak-target.invalid";
    const IP: &str = "198.51.100.77";
    // A random catalog UUID can coincidentally contain port digits.
    let baseline = rolled.to_string();
    let port = (49151_u16..=u16::MAX)
        .find(|p| !baseline.contains(&p.to_string()))
        .unwrap();
    let socket = ScoreTarget::from(
        format!("{IP}:{port}")
            .parse::<std::net::SocketAddr>()
            .unwrap(),
    );
    for (target, count, at) in [
        (ScoreTarget::domain(HOST, port), 2, now),
        (socket, 1, now),
        (
            ScoreTarget::domain("expired.invalid", port),
            2,
            now - Duration::from_secs(600),
        ),
    ] {
        let tagged = ScoreSelectionContext {
            target: Some(target),
            ..ctx.clone()
        };
        for _ in 0..count {
            admit(trained, &tagged, at).finish(ScoreOutcome::TargetFailure, true, false, at);
        }
    }
    let transfer = admit(trained, &ctx, now);
    transfer.rate_dir(0, 70000, now);
    transfer.rate_dir(1, 90000, now);
    let evidence = get(&path).await;
    fn row<'a>(detail: &'a Value, id: &str) -> &'a Value {
        detail["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == id)
            .unwrap()
    }
    let trained_id = trained.to_string();
    let leaf = row(&evidence, &trained_id);
    assert_eq!(leaf["avoided_targets"], 1);
    assert_eq!(leaf["sustained_tx_bps"], "560000");
    assert_eq!(leaf["sustained_rx_bps"], "720000");
    assert_eq!(leaf.get("probe_rtt_ms"), Some(&Value::Null));
    for tag in ["child", "alias", "mixed"] {
        let subgroup = row(&evidence, group_id(tag));
        for field in METRICS {
            assert_eq!(subgroup.get(field), Some(&Value::Null), "{tag}.{field}");
        }
    }
    fn assert_private(value: &Value, sentinels: &[&str], port: u16) {
        let check = |s: &str| {
            assert!(
                !sentinels.iter().any(|v| s.contains(v)),
                "private Score input in response"
            )
        };
        match value {
            Value::Object(obj) => {
                for (k, v) in obj {
                    check(k);
                    assert_private(v, sentinels, port);
                }
            }
            Value::Array(items) => {
                for v in items {
                    assert_private(v, sentinels, port);
                }
            }
            Value::String(s) => check(s),
            Value::Number(n) => assert_ne!(n.as_u64(), Some(u64::from(port))),
            _ => (),
        }
    }
    assert_private(&evidence, &[HOST, IP, &port.to_string()], port);

    let alive = app.control.alive_set();
    for id in [first, trained, nested] {
        alive.apply_signal(ForceDown(id, ProbeDomain::Tcp, IpVersion::V4));
    }
    // A UDP observation distinguishes this leaf's still-live DataUdp from TCP liveness fallback.
    alive.apply_signal(ForceDown(trained, ProbeDomain::DnsUdp, IpVersion::V4));
    let udp_view = get(&path).await;
    assert_eq!(row(&udp_view, &trained_id)["avoided_targets"], 0);
    assert_eq!(
        row(&udp_view, &trained_id).get("sustained_rx_bps"),
        Some(&Value::Null)
    );
    assert_eq!(
        get(&path).await["runtime"]["score"]["coverage"],
        json!({"candidates":1,"evaluated":1,"unevaluated":0,"pending":0})
    );
    alive.apply_signal(ForceDown(trained, ProbeDomain::DataUdp, IpVersion::V4));
    let empty = get(&path).await;
    assert_eq!(
        empty["runtime"]["score"]["coverage"],
        json!({"candidates":0,"evaluated":0,"unevaluated":0,"pending":0})
    );
    assert_eq!(empty["runtime"]["score"]["last_switch_at"], stamp);
    assert_eq!(
        empty["runtime"]["score"]["last_switch_reason"],
        "canary_rollback"
    );
    assert_eq!(empty["runtime"]["score"]["canary_rollbacks"], "1");
    assert_eq!(row(&empty, &canary.to_string())["fail_streak"], 1);
    assert_eq!(row(&empty, &trained_id)["avoided_targets"], 1);
    assert_private(&empty, &[HOST, IP, &port.to_string()], port);
    assert!(
        empty["members"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["coverage"]
                == json!({"state":"unevaluated","usable":false,"question":"none"}))
    );
    app.shutdown().await;
}

#[tokio::test]
async fn node_share_link_matches_node_and_refuses_virtual_nodes() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use honk_config::node::Node;

    const CLASH: &str = "share+\"%:token";
    let good = Node::from_share_link("socks5://u%3A:p%25%40@[2001:db8::1]:1080#正常节点").unwrap();
    let vmess = |name: &str, sni: &str| {
        Node::from_share_link(&format!("vmess://{}", STANDARD.encode(json!({
        "add":"peer.example", "port":8443, "id":"b831381d-6324-4d53-ad4f-8cda48b30811", "net":"ws", "path":"/t", "tls":"tls", "sni":sni, "ps":name
    }).to_string()))).unwrap()
    };
    let masked = vmess(&format!("node-{SECRET}"), "clean.example");
    let forbidden = [
        vmess("sensitive-vmess", CLASH),
        Node::from_share_link(&format!(
            "ss://{}@ss.example:443#sensitive-ss",
            STANDARD.encode(format!("aes-128-gcm:{SECRET}"))
        ))
        .unwrap(),
        Node::from_share_link("anytls://share%2B%22%25%3Atoken@any.example:443#sensitive-uri")
            .unwrap(),
    ];
    let mut headers =
        Node::from_share_link("trojan://PRIVATE-pw@bad.example:443?type=ws#ws-headers").unwrap();
    headers
        .transport_mut()
        .unwrap()
        .ws_headers
        .insert("x-custom".into(), "PRIVATE".into());
    headers.id = headers.derive_id();
    let mut plaintext = Node::from_share_link("trojan://PRIVATE-pw@plain.example:443").unwrap();
    plaintext.tls_mut().unwrap().enabled = false;
    let chain = Node::chain_from_nodes("two-hop", &[&good, &headers]).unwrap();
    let app = TestApp::new(|config| {
        config.experimental.clash_api.secret = CLASH.into();
        config
            .nodes
            .extend([good.clone(), masked.clone(), headers.clone(), chain.clone()]);
        config.nodes.push(plaintext.clone());
        config.nodes.extend(forbidden.iter().cloned());
    })
    .await;
    let path = |id| format!("/api/v1/x-honk/nodes/{id}/share-link");
    for (expected, name) in [(&good, good.name.as_str()), (&masked, "node-<redacted>")] {
        let result = response_json(app.get(&path(expected.id)).send().await.unwrap()).await;
        let link = result["link"].as_str().unwrap();
        assert!(!link.contains(SECRET) && !link.contains(CLASH));
        let actual = Node::from_share_link(link).unwrap();
        assert_eq!(actual.name, name);
        assert_eq!(actual.outbound, expected.outbound);
        assert_eq!(actual.derive_id(), expected.derive_id());
    }
    for node in forbidden {
        let res = app.get(&path(node.id)).send().await.unwrap();
        error_response_details(
            res,
            StatusCode::FORBIDDEN,
            "permission_denied",
            json!({"reason":"listener_secret_in_content"}),
        )
        .await;
    }
    for id in [
        Config::builtin_direct_node().id,
        Config::builtin_block_node().id,
        chain.id,
        headers.id,
        plaintext.id,
    ] {
        error_response(
            app.get(&path(id)).send().await.unwrap(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        )
        .await;
    }
    for id in ["not-a-uuid", "00000000-0000-0000-0000-000000000000"] {
        error_response(
            app.get(&format!("/api/v1/x-honk/nodes/{id}/share-link"))
                .send()
                .await
                .unwrap(),
            StatusCode::NOT_FOUND,
            "resource_not_found",
        )
        .await;
    }
    let url = app.url(&path(good.id));
    error_response(
        app.get(&format!("{}?extra=PRIVATE", path(good.id)))
            .send()
            .await
            .unwrap(),
        StatusCode::BAD_REQUEST,
        "invalid_request",
    )
    .await;
    error_response(
        app.client.get(&url).send().await.unwrap(),
        StatusCode::UNAUTHORIZED,
        "authentication_required",
    )
    .await;
    let head = app
        .client
        .head(&url)
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    api_headers(&head);
    assert!(head.bytes().await.unwrap().is_empty());
    error_response(
        app.client
            .post(&url)
            .bearer_auth(SECRET)
            .send()
            .await
            .unwrap(),
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
    )
    .await;
    app.shutdown().await;
}

#[tokio::test]
async fn catalog_reports_protocol_tls_endpoints_chain_hops_and_group_exit() {
    use base64::Engine as _;
    use honk_config::{group::Group, node::Node};

    let vmess = format!(
        "vmess://{}",
        base64::engine::general_purpose::STANDARD.encode(
            r#"{"v":"2","ps":"vmess","add":"proxy.example","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","net":"tcp"}"#,
        )
    );
    let physical = [
        ("hy2://p@proxy.example:443#hy2", true),
        ("tuic://b831381d-6324-4d53-ad4f-8cda48b30811:p@proxy.example:443#tuic", true),
        ("juicity://b831381d-6324-4d53-ad4f-8cda48b30811:p@proxy.example:443#juicity", true),
        ("anytls://p@proxy.example:443#anytls", true),
        ("vless://b831381d-6324-4d53-ad4f-8cda48b30811@proxy.example:443?security=tls#tls", true),
        ("vless://b831381d-6324-4d53-ad4f-8cda48b30811@proxy.example:443?security=reality&pbk=jHkr1EmJCyQxjU0HXJlNblVdXB4Z7yODHJhgJ5lqmzc#reality", true),
        ("vless://b831381d-6324-4d53-ad4f-8cda48b30811@proxy.example:443?security=none#plain", false),
        (vmess.as_str(), false),
        ("ss://YWVzLTEyOC1nY206cGFzcw@proxy.example:443#ss", false),
        ("wireguard://AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=@proxy.example:443/?publickey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI%3D&address=10.0.0.2/32#wg", false),
    ].map(|(link, tls)| (Node::from_share_link(link).unwrap(), tls));
    let app = TestApp::new(|config| {
        let front = Node::from_share_link("socks5://[2001:db8::1]:1080#front").unwrap();
        let mut exit = Node::from_share_link("trojan://p@[2001:db8::2]:8443").unwrap();
        exit.name = format!("exit-{SECRET}");
        exit.host = "2001:db8::2".into();
        exit.id = exit.derive_id();
        config.groups.push(Group {
            name: "via-exit".into(),
            nodes: vec![front.id],
            exit: Some(exit.name.clone()),
            ..Default::default()
        });
        let chain = Node::chain("two-hop", vec![front.name.clone(), exit.name.clone()]);
        config.nodes.extend([front, exit, chain]);
        config
            .nodes
            .extend(physical.iter().map(|(node, _)| node.clone()));
    })
    .await;

    let list = response_json(app.get("/api/v1/nodes").send().await.unwrap()).await;
    let rows = list["nodes"].as_array().unwrap();
    let check_node = async |name: &str, expected: Value| {
        let row = rows.iter().find(|row| row["name"] == name).unwrap();
        let fields = ["server", "port", "tls", "hops"].map(|key| row.get(key).unwrap());
        assert_eq!(json!(fields), expected, "{name}");
        let path = format!("/api/v1/nodes/{}", row["id"].as_str().unwrap());
        let detail = response_json(app.get(&path).send().await.unwrap()).await;
        assert_eq!(&detail, row);
    };
    for (node, tls) in &physical {
        check_node(&node.name, json!(["proxy.example", 443, tls, null])).await;
    }
    check_node("front", json!(["2001:db8::1", 1080, false, null])).await;
    check_node("exit-<redacted>", json!(["2001:db8::2", 8443, true, null])).await;
    for name in ["direct", "block"] {
        check_node(name, json!([null, null, null, null])).await;
    }
    check_node(
        "two-hop",
        json!([null, null, null, ["front", "exit-<redacted>"]]),
    )
    .await;

    let groups = response_json(app.get("/api/v1/groups").send().await.unwrap()).await;
    let group = &groups[0];
    assert_eq!(group["exit"], "exit-<redacted>");
    let path = format!("/api/v1/groups/{}", group["id"].as_str().unwrap());
    for path in [&path, &format!("{path}/config")] {
        let detail = response_json(app.get(path).send().await.unwrap()).await;
        assert_eq!(detail["config"]["exit"], group["exit"]);
    }
    app.shutdown().await;
}

#[tokio::test]
async fn native_catalog_masks_listener_secrets_without_changing_membership_or_cursors() {
    use honk_config::{group::Group, node::Node, subscription::Subscription};
    use honk_core::stats::OutboundKind;

    const CLASH_SECRET: &str = "clash-observation-secret";
    let display = format!("{SECRET}-{CLASH_SECRET}");
    let subscription = Subscription {
        name: format!("provider-{display}"),
        url: "https://example.invalid/nodes".into(),
        ..Default::default()
    };
    let mut nodes: Vec<_> = (1080..1083)
        .map(|port| Node::from_share_link(&format!("socks5://{display}.example:{port}")).unwrap())
        .collect();
    nodes.sort_unstable_by_key(|node| node.id);
    for (index, node) in nodes.iter_mut().enumerate() {
        node.name = if index == 2 {
            "ordinary-node".into()
        } else {
            format!("node-{index}-{display}")
        };
        node.subscription_id = Some(subscription.id);
    }
    let parent_name = format!("parent-{display}");
    let child_name = format!("child-{display}");
    let app = TestApp::new(|config| {
        config.experimental.clash_api.secret = CLASH_SECRET.into();
        config.subscriptions.push(subscription.clone());
        config.nodes.extend(nodes.clone());
        config.groups = vec![
            Group {
                name: parent_name.clone(),
                groups: vec![child_name.clone()],
                default: Some(child_name.clone()),
                ..Default::default()
            },
            Group {
                name: child_name.clone(),
                nodes: nodes.iter().map(|node| node.id).collect(),
                default: Some(nodes[1].name.clone()),
                icon: Some(format!("https://example.invalid/{display}.svg")),
                check_url: Some(format!("https://example.invalid/{display}/check")),
                final_outbound: Some(nodes[0].name.clone()),
                ..Default::default()
            },
        ];
    })
    .await;
    let stats = app.control.stats_handle();
    let _named = stats.track_connection(&nodes[0].name, OutboundKind::Node);
    stats.record_bytes(&nodes[0].name, OutboundKind::Node, 17, 29);
    let _ordinary = stats.track_connection("ordinary-node", OutboundKind::Node);
    let clean = |value: &Value| {
        let body = value.to_string();
        assert!(!body.contains(SECRET), "{body}");
        assert!(!body.contains(CLASH_SECRET), "{body}");
    };

    let groups = response_json(app.get("/api/v1/groups").send().await.unwrap()).await;
    clean(&groups);
    let rows = groups.as_array().unwrap();
    let parent = rows
        .iter()
        .find(|row| row["name"] == "parent-<redacted>-<redacted>")
        .unwrap();
    let child = rows
        .iter()
        .find(|row| row["name"] == "child-<redacted>-<redacted>")
        .unwrap();
    let child_id = child["id"].as_str().unwrap();
    assert_eq!(parent["selection"]["tcp_member_id"], child["id"]);
    assert_eq!(child["selection"]["tcp_member_id"], nodes[1].id.to_string());
    assert_eq!(child["member_count"], 3);
    assert_eq!(
        child["icon"],
        "https://example.invalid/<redacted>-<redacted>.svg"
    );

    let first = response_json(
        app.get(&format!("/api/v1/nodes?group_id={child_id}&limit=1"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    clean(&first);
    assert_eq!(first["nodes"][0]["id"], nodes[0].id.to_string());
    assert_eq!(first["nodes"][0]["name"], "node-0-<redacted>-<redacted>");
    assert_eq!(first["nodes"][0]["server"], "<redacted>-<redacted>.example");
    assert_eq!(
        first["nodes"][0]["subscription_tag"],
        "provider-<redacted>-<redacted>"
    );
    assert_eq!(
        first["nodes"][0]["provider_id"],
        subscription.id.to_string()
    );
    assert_eq!(first["nodes"][0]["group_ids"], json!([child_id]));
    let cursor = first["next_cursor"].as_str().unwrap();
    let resume = |cursor: String| {
        let request = app.get(&format!(
            "/api/v1/nodes?group_id={child_id}&limit=1&cursor={cursor}"
        ));
        async move { response_json(request.send().await.unwrap()).await }
    };
    let resumed = resume(cursor.to_owned()).await;
    clean(&resumed);
    assert_eq!(resumed["observed_at"], first["observed_at"]);
    assert_eq!(resumed["nodes"][0]["id"], nodes[1].id.to_string());
    assert_eq!(resumed["nodes"][0]["name"], "node-1-<redacted>-<redacted>");
    let last = resume(resumed["next_cursor"].as_str().unwrap().to_owned()).await;
    assert_eq!(last["nodes"][0]["id"], nodes[2].id.to_string());
    assert_eq!(last["nodes"][0]["name"], "ordinary-node");
    assert!(last["next_cursor"].is_null());
    for (query, status, code) in [
        (
            format!("group_id={child_id}&limit=100&cursor={cursor}"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            format!("limit=1&cursor={cursor}"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            format!(
                "group_id={child_id}&limit=1&cursor={}:1",
                uuid::Uuid::new_v4()
            ),
            StatusCode::GONE,
            "snapshot_expired",
        ),
        (
            "cursor=bad".to_owned(),
            StatusCode::GONE,
            "snapshot_expired",
        ),
    ] {
        error_response(
            app.get(&format!("/api/v1/nodes?{query}"))
                .send()
                .await
                .unwrap(),
            status,
            code,
        )
        .await;
    }

    let single = response_json(
        app.get(&format!("/api/v1/nodes/{}", nodes[0].id))
            .send()
            .await
            .unwrap(),
    )
    .await;
    clean(&single);
    assert_eq!(single, first["nodes"][0]);
    for unknown in ["00000000-0000-4000-8000-000000000000", "not-a-node"] {
        error_response(
            app.get(&format!("/api/v1/nodes/{unknown}"))
                .send()
                .await
                .unwrap(),
            StatusCode::NOT_FOUND,
            "resource_not_found",
        )
        .await;
    }

    for summary in [parent, child] {
        let path = format!("/api/v1/groups/{}", summary["id"].as_str().unwrap());
        let response = app.get(&path).send().await.unwrap();
        assert!(response.headers().get("etag").is_none());
        let detail = response_json(response).await;
        clean(&detail);
        let response = app.get(&format!("{path}/config")).send().await.unwrap();
        assert_eq!(
            response.headers()["etag"].to_str().unwrap(),
            format!("\"{}\"", summary["config_revision"].as_str().unwrap())
        );
        let document = response_json(response).await;
        clean(&document);
        assert_eq!(document["config"], detail["config"]);
        assert_eq!(detail["id"], summary["id"]);
        assert_eq!(detail["config_revision"], summary["config_revision"]);
        assert_eq!(
            detail["config"]["default_member_id"],
            summary["selection"]["tcp_member_id"]
        );
        assert_eq!(
            detail["runtime"]["selection"]["tcp"]["member_id"],
            summary["selection"]["tcp_member_id"]
        );
        assert_eq!(
            detail["runtime"]["selection"]["tcp"]["resolved_leaf_node_id"],
            nodes[1].id.to_string()
        );
        if summary["id"] == child["id"] {
            assert_eq!(detail["members"][0]["id"], nodes[0].id.to_string());
            assert_eq!(detail["members"][0]["name"], "node-0-<redacted>-<redacted>");
            assert_eq!(detail["members"][2]["name"], "ordinary-node");
            assert_eq!(
                detail["config"]["final_outbound"],
                "node-0-<redacted>-<redacted>"
            );
            assert_eq!(
                detail["config"]["check_url"],
                "https://example.invalid/<redacted>-<redacted>/check"
            );
        } else {
            assert_eq!(detail["members"][0]["id"], child["id"]);
            assert_eq!(detail["members"][0]["name"], child["name"]);
        }
    }
    let outbounds = response_json(app.get("/api/v1/runtime/outbounds").send().await.unwrap()).await;
    clean(&outbounds);
    let counters = outbounds["outbounds"].as_array().unwrap();
    let masked = counters
        .iter()
        .find(|row| row["name"] == "node-0-<redacted>-<redacted>")
        .unwrap();
    assert_eq!(masked["active_connections"], 1);
    assert_eq!(masked["total_connections"], "1");
    assert_eq!(masked["upload_bytes"], "17");
    assert_eq!(masked["download_bytes"], "29");
    assert!(counters.iter().any(|row| row["name"] == "ordinary-node"));
    app.shutdown().await;
}

#[tokio::test]
async fn native_head_disposes_event_stream_without_consuming_client_capacity() {
    let app = TestApp::new(|_| {}).await;
    let path = "/api/v1/events?kinds=generation.changed";
    for _ in 0..17 {
        let response = app
            .client
            .head(app.url(path))
            .bearer_auth(SECRET)
            .header("accept", "text/event-stream")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        assert!(response.bytes().await.unwrap().is_empty());
        let settings =
            response_json(app.get("/api/v1/runtime/settings").send().await.unwrap()).await;
        assert_eq!(settings["recording"]["events"]["active"], false);
    }
    let mut response = app
        .get(path)
        .header("accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        next_event(&mut response, &mut String::new()).await.0,
        "stream.ready"
    );
    drop(response);
    app.shutdown().await;
}

#[tokio::test]
async fn native_sse_heartbeat_survives_connection_lifetime_and_shutdown_releases_state() {
    let app = TestApp::new(|_| {}).await;
    let client = contract::ContractClient(Client::builder().no_proxy().build().unwrap());
    let mut response = client
        .get(app.url("/api/v1/events?kinds=generation.changed"))
        .bearer_auth(SECRET)
        .header("accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    let mut pending = String::new();
    assert_eq!(
        next_event(&mut response, &mut pending).await.0,
        "stream.ready"
    );
    for _ in 0..3 {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(16)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        let chunk = timeout(IO_TIMEOUT, response.chunk())
            .await
            .unwrap()
            .unwrap()
            .expect("healthy SSE closed");
        assert!(std::str::from_utf8(&chunk).unwrap().contains(": heartbeat"));
    }
    let weak = app.state.clone();
    app.shutdown().await;
    let ended = timeout(IO_TIMEOUT, response.chunk()).await.unwrap();
    assert!(matches!(ended, Ok(None) | Err(_)));
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn native_recorder_modes_reject_forbidden_mixed_patches_atomically() {
    let app = TestApp::new(|config| config.experimental.native_api.record_logs = false).await;
    let path = "/api/v1/runtime/settings";
    let initial = response_json(app.get(path).send().await.unwrap()).await;
    assert_eq!(initial["recording"]["logs"]["allowed"], false);
    for (mode, active) in [("on", Some(true)), ("off", Some(false)), ("auto", None)] {
        let response = app
            .client
            .patch(app.url(path))
            .bearer_auth(SECRET)
            .json(&json!({"record_flows": mode}))
            .send()
            .await
            .unwrap();
        let value = response_json(response).await;
        assert_eq!(value["recording"]["flows"]["mode"], mode);
        if let Some(active) = active {
            assert_eq!(value["recording"]["flows"]["active"], active);
        }
        let capabilities =
            response_json(app.get("/api/v1/capabilities").send().await.unwrap()).await;
        assert_eq!(capabilities["resources"]["flows"]["recording"], mode);
    }
    let before = response_json(app.get(path).send().await.unwrap()).await;
    for patch in [
        json!({"record_flows": "on", "record_logs": "on"}),
        json!({"log": {"level": "debug"}}),
    ] {
        error_response(
            app.client
                .patch(app.url(path))
                .bearer_auth(SECRET)
                .json(&patch)
                .send()
                .await
                .unwrap(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        )
        .await;
        let after = response_json(app.get(path).send().await.unwrap()).await;
        assert_eq!(after["recording"], before["recording"]);
    }
    for (patch, details) in [
        (
            json!({"record_logs": "on", "dns_log": {"max_records": 1}}),
            Value::Null,
        ),
        (json!({"record_flows": null}), Value::Null),
        (
            json!({"record_flows": true}),
            json!({"field":"record_flows","kind":"invalid_value"}),
        ),
        (
            json!({"recording": {"events": {"active": true}}}),
            json!({"field":"body","kind":"unknown_field"}),
        ),
    ] {
        error_response_details(
            app.client
                .patch(app.url(path))
                .bearer_auth(SECRET)
                .json(&patch)
                .send()
                .await
                .unwrap(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            details,
        )
        .await;
        let after = response_json(app.get(path).send().await.unwrap()).await;
        assert_eq!(after["recording"], before["recording"]);
    }
    app.shutdown().await;
}

#[tokio::test]
async fn native_only_successful_observation_gets_attach() {
    for poll in ["/api/v1/flows", "/api/v1/dns/log"] {
        let app = TestApp::new(|_| {}).await;
        for (method, path, status) in [
            (Method::GET, "/api/v1/runtime/settings", StatusCode::OK),
            (Method::GET, "/api/v1/capabilities", StatusCode::OK),
            (Method::HEAD, "/api/v1/flows", StatusCode::OK),
            (Method::HEAD, "/api/v1/dns/log", StatusCode::OK),
            (Method::HEAD, "/api/v1/logs", StatusCode::OK),
            (
                Method::HEAD,
                "/api/v1/events?kinds=flow.updated",
                StatusCode::OK,
            ),
            (Method::GET, "/api/v1/runtime", StatusCode::OK),
            (
                Method::GET,
                "/api/v1/flows?limit=0",
                StatusCode::BAD_REQUEST,
            ),
            (Method::GET, "/api/v1/flows?cursor=bad", StatusCode::GONE),
            (Method::GET, "/api/v1/flows/unknown", StatusCode::NOT_FOUND),
            (Method::GET, "/api/v1/dns/log?cursor=bad", StatusCode::GONE),
            (
                Method::GET,
                "/api/v1/events?kinds=invalid",
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::GET,
                "/api/v1/logs?level=invalid",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = app
                .client
                .request(method, app.url(path))
                .bearer_auth(SECRET)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{path}");
            drop(response);
            let settings =
                response_json(app.get("/api/v1/runtime/settings").send().await.unwrap()).await;
            for recorder in ["flows", "logs", "dns_log", "events"] {
                assert_eq!(
                    settings["recording"][recorder]["active"], false,
                    "{path}: {recorder}"
                );
            }
        }
        let preflight = app
            .client
            .request(Method::OPTIONS, app.url(poll))
            .header("origin", app.url(""))
            .header("access-control-request-method", "GET")
            .send()
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            app.client.get(app.url(poll)).send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let settings =
            response_json(app.get("/api/v1/runtime/settings").send().await.unwrap()).await;
        assert_eq!(settings["recording"]["events"]["active"], false);
        assert_eq!(app.get(poll).send().await.unwrap().status(), StatusCode::OK);
        let settings =
            response_json(app.get("/api/v1/runtime/settings").send().await.unwrap()).await;
        for recorder in ["flows", "logs", "dns_log", "events"] {
            assert_eq!(
                settings["recording"][recorder]["active"],
                recorder == "events"
                    || (recorder == "flows" && poll == "/api/v1/flows")
                    || (recorder == "dns_log" && poll == "/api/v1/dns/log"),
                "{poll}: {recorder}"
            );
        }
        assert!(
            settings["recording"]["grace_remaining_seconds"]
                .as_u64()
                .unwrap()
                > 0
        );
        app.shutdown().await;
    }
}

#[tokio::test]
async fn native_sse_recorders_require_their_own_diagnostics() {
    for (path, flow_demand) in [
        ("/api/v1/events", false),
        (
            "/api/v1/events?kinds=runtime.updated,operation.updated,generation.changed",
            false,
        ),
        ("/api/v1/events?flow_id=%20", false),
        (
            "/api/v1/events?kinds=runtime.updated&flow_id=example",
            false,
        ),
        ("/api/v1/logs", false),
        ("/api/v1/events?kinds=flow.updated", true),
        ("/api/v1/events?kinds=flow.gap", true),
        ("/api/v1/events?flow_id=example", true),
    ] {
        let app = TestApp::new(|_| {}).await;
        let mut stream = app
            .get(path)
            .header("accept", "text/event-stream")
            .send()
            .await
            .unwrap();
        assert_eq!(stream.status(), StatusCode::OK, "{path}");
        assert_eq!(
            next_event(&mut stream, &mut String::new()).await.0,
            "stream.ready"
        );
        let settings =
            response_json(app.get("/api/v1/runtime/settings").send().await.unwrap()).await;
        assert_eq!(
            settings["recording"]["flows"]["active"], flow_demand,
            "{path}"
        );
        assert_eq!(
            settings["recording"]["logs"]["active"],
            path == "/api/v1/logs",
            "{path}"
        );
        assert_eq!(settings["recording"]["dns_log"]["active"], false, "{path}");
        assert_eq!(settings["recording"]["events"]["active"], true, "{path}");
        // The response precedes this GET's renewal, so it observes the SSE demand.
        let flows = response_json(app.get("/api/v1/flows").send().await.unwrap()).await;
        assert_eq!(
            flows["coverage"]["userspace_tcp"],
            if flow_demand { "partial" } else { "none" },
            "{path}"
        );
        let enabled = response_json(app.get("/api/v1/flows").send().await.unwrap()).await;
        assert_eq!(enabled["coverage"]["userspace_tcp"], "partial");
        let settings =
            response_json(app.get("/api/v1/runtime/settings").send().await.unwrap()).await;
        assert_eq!(
            settings["recording"]["logs"]["active"],
            path == "/api/v1/logs",
            "{path}"
        );
        assert_eq!(settings["recording"]["dns_log"]["active"], false, "{path}");
        drop(stream);
        app.shutdown().await;
    }
}

#[tokio::test]
async fn native_rejected_flow_streams_cannot_activate_capture() {
    let app = TestApp::new(|_| {}).await;
    let path = "/api/v1/events?kinds=flow.updated";
    for (header, value, status) in [
        ("accept", "application/json", StatusCode::BAD_REQUEST),
        ("last-event-id", "bad", StatusCode::CONFLICT),
    ] {
        assert_eq!(
            app.get(path)
                .header(header, value)
                .send()
                .await
                .unwrap()
                .status(),
            status
        );
        let settings =
            response_json(app.get("/api/v1/runtime/settings").send().await.unwrap()).await;
        assert_eq!(settings["recording"]["flows"]["active"], false);
        assert_eq!(settings["recording"]["events"]["active"], false);
    }
    let stream_client = contract::ContractClient(
        Client::builder()
            .no_proxy()
            .local_address("127.0.0.2".parse::<std::net::IpAddr>().unwrap())
            .timeout(IO_TIMEOUT)
            .build()
            .unwrap(),
    );
    let mut streams = Vec::new();
    for _ in 0..16 {
        let mut stream = stream_client
            .get(app.url("/api/v1/events?kinds=runtime.updated"))
            .bearer_auth(SECRET)
            .header("accept", "text/event-stream")
            .send()
            .await
            .unwrap();
        assert_eq!(stream.status(), StatusCode::OK);
        next_event(&mut stream, &mut String::new()).await;
        streams.push(stream);
    }
    let full = app.get(path).send().await.unwrap();
    assert!(full.headers().contains_key("retry-after"));
    error_response(
        full,
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
    )
    .await;
    let settings = response_json(app.get("/api/v1/runtime/settings").send().await.unwrap()).await;
    assert_eq!(settings["recording"]["flows"]["active"], false);
    assert_eq!(settings["recording"]["events"]["active"], true);
    drop(streams);
    drop(stream_client);
    app.shutdown().await;
}

#[tokio::test]
async fn native_admitted_anonymous_loopback_get_attaches() {
    let app = TestApp::new(|config| {
        config.experimental.native_api.secret.clear();
        config.experimental.native_api.allow_anonymous_loopback = true;
    })
    .await;
    assert_eq!(
        app.client
            .get(app.url("/api/v1/flows"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let settings = response_json(
        app.client
            .get(app.url("/api/v1/runtime/settings"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(settings["recording"]["flows"]["active"], true);
    app.shutdown().await;
}

#[tokio::test]
async fn x_honk_mode_and_usage_match_openapi_contract() {
    use honk_config::{group::Group, node::Node};
    use honk_core::native_api::{NativeServer, NativeState};
    use honk_core::state::StateDb;

    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Node::from_share_link("socks5://127.0.0.1:24180#edge").unwrap();
    let mut config = Config::default();
    config.global.data_dir = dir.path().to_string_lossy().into_owned();
    config.global.nfqueue_enable = false;
    config.global.store_subscribe = false;
    config.global.tcp_check_url.clear();
    config.global.udp_check_dns = Some(vec!["127.0.0.1:9".into()]);
    config.global.preconnect_node_count = 0;
    config.global.udp_warm_node_count = 0;
    config.experimental.native_api.enabled = true;
    config.experimental.native_api.listen = addr.to_string();
    config.experimental.native_api.secret = SECRET.into();
    config.nodes.push(node.clone());
    config.ensure_builtin_nodes();
    config.groups.push(Group {
        name: "Proxy".into(),
        nodes: vec![node.id],
        ..Default::default()
    });
    let mut plane = control_plane(config);
    plane
        .init_cache_db(Some(Arc::new(StateDb::open(dir.path()).unwrap())), None)
        .await;
    plane
        .alive_set()
        .set_direct_check_addr("127.0.0.1:9".into());
    let state = Arc::new(
        NativeState::new(&mut plane, addr, SystemTime::now(), Instant::now())
            .await
            .unwrap(),
    );
    let server = NativeServer::start(listener, Arc::clone(&state));
    let (endpoints, owner) = start_packet_owner(plane).await;
    state.sample_usage_now().await.unwrap();
    state.flush_usage().await.unwrap();

    let client = contract::ContractClient(
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(IO_TIMEOUT)
            .build()
            .unwrap(),
    );
    let url = |path: &str| format!("http://{addr}{path}");
    let get = async |path: &str| {
        response_json(
            client
                .get(url(path))
                .bearer_auth(SECRET)
                .send()
                .await
                .unwrap(),
        )
        .await
    };
    let put = async |path: &str, body: Value| {
        response_json(
            client
                .request(Method::PUT, url(path))
                .bearer_auth(SECRET)
                .json(&body)
                .send()
                .await
                .unwrap(),
        )
        .await
    };

    let caps = get("/api/v1/capabilities").await;
    assert_eq!(
        caps["resources"]["x-honk"]["runtime_mode"]["available"],
        true
    );
    assert_eq!(
        caps["resources"]["x-honk"]["runtime_usage"]["available"],
        true
    );

    let usage = get("/api/v1/x-honk/runtime/usage?granularity=day&tz_offset_minutes=480").await;
    assert_eq!(usage["granularity"], "day");

    let groups = get("/api/v1/groups").await;
    let group_id = groups[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(get("/api/v1/x-honk/runtime/mode").await["mode"], "rule");
    for (body, expected) in [
        (json!({"mode":"direct"}), "direct"),
        (
            json!({"mode":"global","target":{"kind":"group","id":group_id}}),
            "global",
        ),
        (
            json!({"mode":"global","target":{"kind":"node","id":node.id}}),
            "global",
        ),
        (json!({"mode":"rule"}), "rule"),
    ] {
        assert_eq!(
            put("/api/v1/x-honk/runtime/mode", body).await["mode"],
            expected
        );
        assert_eq!(get("/api/v1/runtime").await["mode"], expected);
    }
    endpoints.close();
    owner.run().await.unwrap();
    server.shutdown().await;
}
