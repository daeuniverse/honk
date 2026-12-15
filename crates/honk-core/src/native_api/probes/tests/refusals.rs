use super::*;

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn raw_ipv6_disabled_is_a_local_refusal_not_node_evidence() {
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "native_api::probes::tests::refusals::raw_ipv6_disabled_is_a_local_refusal_not_node_evidence",
    ) {
        return;
    }
    use honk_outbound::util::{ProtectPolicy, SocketProtector};
    struct Unexpected;
    impl SocketProtector for Unexpected {
        fn protect(&self, _: std::os::fd::RawFd) -> std::io::Result<()> {
            panic!("IPv6 must be refused before creating a socket")
        }
    }
    let leaf = node("[2001:db8::7]:443".parse().unwrap());
    let mut config = Config::default();
    config.nodes.push(leaf.clone());
    let state = state(config).await;
    ProtectPolicy::Active(Arc::new(Unexpected)).install(None, true);
    let input = request(
        json!({"type":"node", "node_id":leaf.id}),
        "tcp_connect",
        json!(["tcp"]),
        "ipv6",
    );
    let mut plan = prepare(
        capture(&state, serde_json::from_value(input).unwrap())
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    let (_stop, cancel) = watch::channel(false);
    execute(&state, &mut plan, Instant::now() + DEADLINE, cancel)
        .await
        .unwrap();
    let row = &plan.result.results[0];
    assert_eq!(row.error, Some("local_refusal"));
    assert_eq!(row.state, "unknown");
    assert!(!row.health_updated && row.socket_error.is_none());
    assert!(state.alive_set.health_observations(leaf.id).is_empty());
}

#[tokio::test]
async fn refusals_name_the_request_field_or_setting_but_not_the_target() {
    let mut proxy = Node::from_share_link("socks5://127.0.0.1:1080").unwrap();
    proxy.name = "front".into();
    let proxy_id = proxy.id.to_string();
    let mut land = Node::from_share_link("socks5://127.0.0.1:1081").unwrap();
    land.name = "land".into();
    let chain = Node::chain_from_nodes("via", &[&proxy, &land]).unwrap();
    let chain_id = chain.id.to_string();
    let mut config = Config::default();
    config.nodes.extend([proxy, land, chain]);
    config.global.tcp_check_url = vec!["http://127.0.0.1:8080/PRIVATE".into()];
    config.global.udp_check_dns = Some(Vec::new());
    let state = state(config).await;
    let direct = state
        .published
        .load()
        .config
        .nodes
        .iter()
        .find(|node| node.protocol() == honk_config::types::NodeProtocol::Direct)
        .unwrap()
        .id
        .to_string();
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let node = |id: &str| json!({"type":"node","node_id":id});
    for (index, (input, message, details)) in [
        (
            request(node(&direct), "tcp_connect", json!(["tcp"]), "ipv4"),
            "TCP connect probes do not apply to direct or block nodes",
            json!({"field":"kind","allowed":["http","dns"]}),
        ),
        (
            request(node(&chain_id), "tcp_connect", json!(["tcp"]), "ipv4"),
            "TCP connect probes need a node address, which chain nodes do not have",
            json!({"field":"kind","allowed":["http","dns"]}),
        ),
        (
            request(node(&proxy_id), "dns", json!(["tcp"]), "ipv4"),
            "No usable DNS check target is configured",
            json!({"field":"kind","settings":["udp_check_dns"]}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let error = refusal(&state, &input, index).await;
        assert_eq!(error["error"]["code"], "unsupported_value", "{error}");
        assert_eq!(error["error"]["message"], message);
        assert_eq!(error["error"]["details"], details);
        for private in ["PRIVATE", "10.9.8.7", "8080", "127.0.0.1"] {
            assert!(!error.to_string().contains(private), "{error}");
        }
    }
    stop.send(true).unwrap();
    worker.await.unwrap();
}

#[tokio::test]
async fn malformed_requests_name_the_field_but_not_the_value() {
    let state = state(Config::default()).await;
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let input = request(json!({"type":"node"}), "http", json!(["tcp"]), "ipv4");
    let key = "malformed".to_owned();
    let error = create(&state, http_request(&input, &key), &RequestId(key))
        .await
        .unwrap_err();
    let body = serde_json::to_value(&error).unwrap();
    assert_eq!(error.into_response().status(), StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_request");
    assert_eq!(
        body["error"]["details"],
        json!({"field":"target.node_id","kind":"missing"})
    );
    let legal = request(
        json!({"type":"node","node_id":"retained"}),
        "http",
        json!(["tcp"]),
        "ipv4",
    );
    let retained = state
        .observation
        .operations
        .reserve(
            state.principal(),
            "POST",
            "/api/v1/probes",
            Some("conflict"),
            legal.to_string().as_bytes(),
            OperationKind::Probe,
        )
        .unwrap();
    let mut empty_transport = legal.clone();
    empty_transport["transport"] = json!([]);
    let malformed_requests = [input, empty_transport];
    for malformed in &malformed_requests {
        let error = create(
            &state,
            http_request(malformed, "conflict"),
            &RequestId("conflict".into()),
        )
        .await
        .unwrap_err();
        assert_eq!(error.into_response().status(), StatusCode::BAD_REQUEST);
    }
    let mut reservations = vec![retained];
    loop {
        match state.observation.operations.reserve(
            state.principal(),
            "POST",
            "/api/v1/probes",
            None,
            legal.to_string().as_bytes(),
            OperationKind::Probe,
        ) {
            Ok(reservation) => reservations.push(reservation),
            Err(error) => {
                assert_eq!(
                    error.into_response().status(),
                    StatusCode::SERVICE_UNAVAILABLE
                );
                break;
            }
        }
    }
    for malformed in &malformed_requests {
        let error = create(
            &state,
            http_request(malformed, "fresh"),
            &RequestId("fresh".into()),
        )
        .await
        .unwrap_err();
        assert_eq!(error.into_response().status(), StatusCode::BAD_REQUEST);
    }
    drop(reservations);
    stop.send(true).unwrap();
    worker.await.unwrap();
}

#[tokio::test]
async fn unsupported_kind_pairings_name_the_field() {
    let state = state(Config::default()).await;
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let node = json!({"type":"node","node_id":"node"});
    for (index, (input, field)) in [(
        request(node, "tcp_connect", json!(["udp"]), "ipv4"),
        "transport",
    )]
    .into_iter()
    .enumerate()
    {
        let key = format!("pairing-{index}");
        let error = create(&state, http_request(&input, &key), &RequestId(key))
            .await
            .unwrap_err();
        let body = serde_json::to_value(&error).unwrap();
        assert_eq!(
            error.into_response().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(body["error"]["code"], "unsupported_value", "{body}");
        assert_eq!(body["error"]["details"]["field"], field, "{body}");
    }
    stop.send(true).unwrap();
    worker.await.unwrap();
}

/// The admission error, or the operation's terminal error when planning passed.
async fn refusal(state: &Arc<NativeState>, input: &Value, index: usize) -> Value {
    let key = format!("refusal-{index}");
    match create(state, http_request(input, &key), &RequestId(key)).await {
        Ok(accepted) => {
            let accepted = body(accepted).await;
            terminal(state, accepted["operation_id"].as_str().unwrap()).await
        }
        Err(error) => serde_json::to_value(error).unwrap(),
    }
}

#[tokio::test]
async fn http_check_refusals_separate_a_missing_url_a_bad_url_and_a_bad_method() {
    let proxy = Node::from_share_link("socks5://127.0.0.1:1080").unwrap();
    let proxy_id = proxy.id.to_string();
    let urls = json!({"field":"kind","settings":["check_url","tcp_check_url"]});
    for (index, (url, method, message, details)) in [
        (
            None,
            "HEAD",
            "No HTTP check URL is configured",
            urls.clone(),
        ),
        (
            Some("ftp://PRIVATE.example/"),
            "HEAD",
            "The configured HTTP check URL is not usable",
            urls,
        ),
        (
            Some("http://example.test/"),
            "PRIVATE METHOD",
            "The configured HTTP check method is not usable",
            json!({"field":"kind","settings":["tcp_check_http_method"]}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut config = Config::default();
        config.nodes.push(proxy.clone());
        config.global.tcp_check_url = url.into_iter().map(String::from).collect();
        config.global.tcp_check_http_method = method.into();
        let state = state(config).await;
        let (stop, receiver) = watch::channel(false);
        let worker = state.observation.probes.start(Arc::clone(&state), receiver);
        let input = request(
            json!({"type":"node","node_id":proxy_id}),
            "http",
            json!(["tcp"]),
            "ipv4",
        );
        let error = refusal(&state, &input, index).await;
        assert_eq!(error["error"]["code"], "unsupported_value", "{error}");
        assert_eq!(error["error"]["message"], message);
        assert_eq!(error["error"]["details"], details);
        assert!(!error.to_string().contains("PRIVATE"), "{error}");
        stop.send(true).unwrap();
        worker.await.unwrap();
    }
}

#[test]
fn probe_request_rejects_explicit_null_members_and_caller_urls() {
    let input = request(
        json!({"type":"node","node_id":"node"}),
        "http",
        json!(["tcp"]),
        "ipv4",
    );
    let mut null_members = input.clone();
    null_members["members"] = Value::Null;
    assert!(serde_json::from_value::<ProbeRequest>(null_members).is_err());
    let mut arbitrary_url = input;
    arbitrary_url["url"] = json!("http://169.254.169.254/");
    assert!(serde_json::from_value::<ProbeRequest>(arbitrary_url).is_err());
}

#[tokio::test]
async fn probe_request_has_no_purpose_because_the_kind_fixes_it() {
    let state = state(Config::default()).await;
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let mut input = request(
        json!({"type":"node","node_id":"node"}),
        "dns",
        json!(["udp"]),
        "ipv4",
    );
    input["purpose"] = json!("dns");
    let key = "purpose".to_owned();
    let error = create(&state, http_request(&input, &key), &RequestId(key))
        .await
        .unwrap_err();
    let body = serde_json::to_value(&error).unwrap();
    assert_eq!(error.into_response().status(), StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_request");
    assert_eq!(
        body["error"]["details"],
        json!({"field":"body","kind":"unknown_field"})
    );
    assert!(state.observation.probes.capability()["purposes"].is_null());
    stop.send(true).unwrap();
    worker.await.unwrap();
}

#[tokio::test]
async fn batch_shape_projection_and_attempt_timeout_are_checked_before_dispatch() {
    let mut config = Config::default();
    let nodes: Vec<_> = (1..=257)
        .map(|port| node(([127, 0, 0, 1], port).into()))
        .collect();
    let ids: Vec<_> = nodes.iter().map(|node| node.id).collect();
    config.nodes.extend(nodes);
    let state = state(config).await;
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let batch = |list: Value| {
        request(
            json!({"type":"nodes","node_ids":list}),
            "tcp_connect",
            json!(["tcp"]),
            "ipv4",
        )
    };
    let mut mixed = batch(json!([ids[0]]));
    mixed["members"] = json!("direct");
    let mut over = batch(json!(&ids[..129]));
    over["ip_version"] = json!("any");
    let mut unknown_field = batch(json!([ids[0]]));
    unknown_field["target"]["node_id"] = json!(ids[1]);
    for (i, (input, status)) in [
        (batch(json!([])), 400),
        (batch(json!(["invalid"])), 400),
        (batch(json!([ids[0], ids[0]])), 400),
        (batch(json!([Uuid::new_v4()])), 404),
        (mixed, 400),
        (unknown_field, 400),
        (batch(json!(ids)), 413),
        (over, 413),
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("shape-{i}");
        let err = create(&state, http_request(&input, &key), &RequestId(key))
            .await
            .unwrap_err();
        assert_eq!(err.status.as_u16(), status, "{i}");
    }
    for ms in [-1, 0, 499, 15001, 90000] {
        let mut input = batch(json!([ids[0]]));
        input["attempt_timeout_ms"] = json!(ms);
        let err = create(
            &state,
            http_request(&input, "range"),
            &RequestId("range".into()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            err.into_details().unwrap(),
            json!({"field":"attempt_timeout_ms","minimum":500,"maximum":15000})
        );
    }
    for (count, family, ms) in [(256, "ipv4", 500), (128, "any", 15000)] {
        let mut input = batch(json!(&ids[..count]));
        input["attempt_timeout_ms"] = json!(ms);
        input["ip_version"] = json!(family);
        let request = serde_json::from_value(input).unwrap();
        planning::validate(&request).unwrap();
        let plan = capture(&state, request).await.unwrap();
        assert_eq!(plan.result.results.len(), 256);
        assert_eq!(plan.context.spec.attempt_timeout, Duration::from_millis(ms));
    }
    assert!(state.observation.probes.targets.lock().is_empty());
    stop.send(true).unwrap();
    worker.await.unwrap();
}

#[tokio::test]
async fn oversized_member_reports_masked_child_not_parent() {
    let mut config = Config::default();
    let secret = "listener-credential";
    config.experimental.clash_api.secret = secret.into();
    let name = format!("child-{secret}");
    let nodes: Vec<_> = (1..=257)
        .map(|port| node(([127, 0, 0, 1], port).into()))
        .collect();
    let ids: Vec<_> = nodes.iter().map(|n| n.id).collect();
    config.nodes.extend(nodes);
    for group in [
        json!({"name":"small","nodes":[ids[0]]}),
        json!({"name":name,"policy":"urltest","nodes":ids}),
        json!({"name":"parent","groups":["small",name]}),
    ] {
        config.groups.push(serde_json::from_value(group).unwrap());
    }
    let state = state(config).await;
    let identity = state.observation.core.catalog.snapshot();
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    for members in [
        json!("direct"),
        json!("leaves"),
        json!([identity.groups[&name]]),
    ] {
        let mut input = request(
            json!({"type":"group","group_id":identity.groups["parent"]}),
            "tcp_connect",
            json!(["tcp"]),
            "ipv4",
        );
        input["members"] = members;
        let err = create(
            &state,
            http_request(&input, "large"),
            &RequestId("large".into()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
        let response = body(err.into_response()).await;
        assert!(!response.to_string().contains(secret));
        assert_eq!(
            response["error"]["details"],
            json!({"group_id":identity.groups[&name],"group_name":"child-<redacted>","max_results":256})
        );
    }
    stop.send(true).unwrap();
    worker.await.unwrap();
}

#[tokio::test]
async fn probe_rate_is_profile_scoped_and_always_bounded() {
    use crate::native_api::AdmissionProfile;
    for (profile, quota) in [
        (AdmissionProfile::Daemon, 30),
        #[cfg(all(feature = "embedded", packet_datapath))]
        (AdmissionProfile::EmbeddedBareTun, 180),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = node(listener.local_addr().unwrap());
        let input = request(
            json!({"type":"nodes","node_ids":[node.id]}),
            "tcp_connect",
            json!(["tcp"]),
            "ipv4",
        );
        let mut config = Config::default();
        config.nodes.push(node);
        let (state, _control) = profiled(config, profile).await;
        let state = Arc::new(state);
        let service = &state.observation.probes;
        let (stop, receiver) = watch::channel(false);
        let worker = service.start(Arc::clone(&state), receiver);
        let limits = &service.capability()["limits"];
        assert_eq!(limits["global_requests_per_minute"], quota);
        assert_eq!(limits["per_principal_requests_per_minute"], quota);
        for n in 0..quota {
            let key = format!("rate-{n}");
            let accepted = body(
                create(&state, http_request(&input, &key), &RequestId(key))
                    .await
                    .unwrap(),
            )
            .await;
            let operation = terminal(&state, accepted["operation_id"].as_str().unwrap()).await;
            assert_eq!(operation["result"]["results"][0]["state"], "healthy");
            drop(listener.accept().await.unwrap());
        }
        let err = create(
            &state,
            http_request(&input, "limit"),
            &RequestId("limit".into()),
        )
        .await
        .unwrap_err()
        .into_response();
        assert_eq!(err.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(err.headers().contains_key("retry-after"));
        stop.send(true).unwrap();
        worker.await.unwrap();
    }
}
