use super::*;

#[tokio::test]
async fn queue_and_target_refusals_wake_all_same_body_waiters_with_exact_error() {
    let state = state(Config::default()).await;
    let service = &state.observation.probes;
    service.gate.lock().state = WorkerState::Running;
    for index in 0..MAX_QUEUED {
        let input = request(
            json!({"type":"node","node_id":honk_config::config::DIRECT_NODE_ID.to_string()}),
            "http",
            json!(["tcp"]),
            "ipv4",
        );
        let mut plan = capture(&state, serde_json::from_value(input).unwrap())
            .await
            .unwrap();
        plan.result.target = ProbeTarget::Node {
            node_id: index.to_string(),
        };
        let reservation = service
            .operations
            .reserve(
                "anonymous",
                "POST",
                "/api/v1/probes",
                Some(&index.to_string()),
                b"{}",
                OperationKind::Probe,
            )
            .unwrap();
        service
            .enqueue(Job {
                reservation,
                plan,
                deadline: Instant::now() + DEADLINE,
            })
            .unwrap();
    }
    for (target, status) in [
        ("0", StatusCode::TOO_MANY_REQUESTS),
        ("overflow", StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let input = request(
            json!({"type":"node","node_id":honk_config::config::DIRECT_NODE_ID.to_string()}),
            "http",
            json!(["tcp"]),
            "ipv4",
        );
        let mut plan = capture(&state, serde_json::from_value(input).unwrap())
            .await
            .unwrap();
        plan.result.target = ProbeTarget::Node {
            node_id: target.into(),
        };
        let key = format!("refused-{target}");
        let reservation = service
            .operations
            .reserve(
                "anonymous",
                "POST",
                "/api/v1/probes",
                Some(&key),
                b"{}",
                OperationKind::Probe,
            )
            .unwrap();
        let waiter = service
            .operations
            .reserve(
                "anonymous",
                "POST",
                "/api/v1/probes",
                Some(&key),
                b"{}",
                OperationKind::Probe,
            )
            .unwrap();
        let error = service
            .enqueue(Job {
                reservation,
                plan,
                deadline: Instant::now() + DEADLINE,
            })
            .unwrap_err();
        assert_eq!(error.into_response().status(), status);
        assert_eq!(
            waiter
                .admission()
                .await
                .unwrap_err()
                .into_response()
                .status(),
            status
        );
    }
    service.gate.lock().state = WorkerState::Stopped;
}

#[tokio::test]
async fn deadline_drains_started_socket_and_keeps_unstarted_rows_neutral() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.global.tcp_check_url = vec![format!("http://{address}/check")];

    let state = state(config).await;
    let input = request(
        json!({"type":"node","node_id":honk_config::config::DIRECT_NODE_ID.to_string()}),
        "http",
        json!(["tcp"]),
        "any",
    );
    let plan = capture(&state, serde_json::from_value(input).unwrap())
        .await
        .unwrap();
    let mut plan = prepare(plan).await.unwrap();
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.starts_with(b"HEAD /check HTTP/1.1\r\n"));
    });
    let (_stop, receiver) = watch::channel(false);
    execute(
        &state,
        &mut plan,
        Instant::now() + Duration::from_millis(50),
        receiver,
    )
    .await
    .unwrap();
    assert_eq!(plan.result.results[0].error, Some("deadline"));
    assert!(
        plan.result
            .results
            .iter()
            .all(|row| row.state == "unknown" && !row.health_updated && row.latency_ms.is_none())
    );
    tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert!(
        state
            .alive_set
            .health_observations(honk_config::config::DIRECT_NODE_ID)
            .is_empty()
    );
}

#[tokio::test]
async fn four_active_jobs_bound_wire_work_and_fifth_request_is_answered_as_queued() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.global.tcp_check_url = vec![format!("http://{address}/check")];

    for index in 0..5 {
        config.groups.push(serde_json::from_value(json!({"name":format!("group-{index}"),"nodes":[honk_config::config::DIRECT_NODE_ID]})).unwrap());
    }
    let state = state(config).await;
    let identity = state.observation.core.catalog.snapshot();
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let mut held = Vec::new();
    for index in 0..4 {
        let input = request(
            json!({"type":"group","group_id":identity.groups[&format!("group-{index}")]}),
            "http",
            json!(["tcp"]),
            "ipv4",
        );
        create(
            &state,
            http_request(&input, &format!("active-{index}")),
            &RequestId("active".into()),
        )
        .await
        .unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        receive_headers(&mut socket).await;
        held.push(socket);
    }
    let input = request(
        json!({"type":"group","group_id":identity.groups["group-4"]}),
        "http",
        json!(["tcp"]),
        "ipv4",
    );
    // The fifth job waits for a worker, but its request is answered at once.
    let queued = body(
        tokio::time::timeout(
            Duration::from_secs(1),
            create(
                &state,
                http_request(&input, "queued"),
                &RequestId("queued".into()),
            ),
        )
        .await
        .expect("queued probe must not hold the request")
        .unwrap(),
    )
    .await;
    assert_eq!(queued["status"], "queued");
    let operation = queued["operation_id"].as_str().unwrap();
    assert_eq!(
        body(state.observation.operations.get(operation).unwrap()).await["status"],
        "queued"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
    for mut socket in held {
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
    }
    let (mut fifth, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    receive_headers(&mut fifth).await;
    fifth
        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
    let replay = body(
        create(
            &state,
            http_request(&input, "queued"),
            &RequestId("replay".into()),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(replay["operation_id"], operation);
    let result = terminal(&state, operation).await;
    assert_eq!(result["result"]["results"][0]["state"], "healthy");
    stop.send(true).unwrap();
    worker.await.unwrap();
}

async fn socks_member(slow: bool) -> Node {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = node(listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            if slow {
                held.push(socket);
                continue;
            }
            tokio::spawn(async move {
                let mut greeting = [0; 3];
                socket.read_exact(&mut greeting).await.unwrap();
                socket.write_all(&[5, 0]).await.unwrap();
                let mut connect = [0; 10];
                socket.read_exact(&mut connect).await.unwrap();
                socket
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                    .await
                    .unwrap();
                receive_headers(&mut socket).await;
                socket
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .unwrap();
            });
        }
    });
    node
}

async fn group_plan(members: &[Node]) -> (Arc<NativeState>, PreparedPlan) {
    let mut config = Config::default();
    let hosts = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(hosts.path(), "authority.example 1.1.1.1\n").unwrap();
    config.dns.hosts = vec![hosts.path().to_string_lossy().into_owned()];
    config.nodes.extend(members.iter().cloned());
    let ids: Vec<_> = members.iter().map(|node| node.id).collect();
    config
        .groups
        .push(serde_json::from_value(json!({"name":"members","nodes":ids})).unwrap());
    config.global.tcp_check_url = vec!["http://authority.example:8443/check".into()];
    let state = state(config).await;
    let identity = state.observation.core.catalog.snapshot();
    let input = request(
        json!({"type":"group","group_id":identity.groups["members"]}),
        "http",
        json!(["tcp"]),
        "ipv4",
    );
    let plan = capture(&state, serde_json::from_value(input).unwrap())
        .await
        .unwrap();
    let plan = prepare(plan).await.unwrap();
    (state, plan)
}

#[tokio::test]
async fn a_slow_member_does_not_starve_later_members_of_the_deadline() {
    let mut members = vec![socks_member(true).await];
    for _ in 0..3 {
        members.push(socks_member(false).await);
    }
    let (state, mut plan) = group_plan(&members).await;
    let (_stop, receiver) = watch::channel(false);
    execute(
        &state,
        &mut plan,
        Instant::now() + Duration::from_secs(1),
        receiver,
    )
    .await
    .unwrap();
    let rows: HashMap<_, _> = plan
        .result
        .results
        .iter()
        .map(|row| (row.resolved_leaf_node_id.clone().unwrap(), row))
        .collect();
    let slow = rows[&members[0].id.to_string()];
    assert_eq!((slow.state, slow.error), ("unknown", Some("deadline")));
    for member in &members[1..] {
        let row = rows[&member.id.to_string()];
        assert_eq!((row.state, row.error), ("healthy", None));
    }
}

#[tokio::test]
async fn members_beyond_the_concurrency_bound_report_not_started_or_cancelled() {
    let mut members = Vec::new();
    for _ in 0..honk_outbound::urltest::URLTEST_MAX_CONCURRENT {
        members.push(socks_member(true).await);
    }
    members.push(socks_member(false).await);

    let (state, mut plan) = group_plan(&members).await;
    let (_stop, receiver) = watch::channel(false);
    // A paused clock cannot pass the deadline before the runtime idles, after the first wave.
    tokio::time::pause();
    execute(
        &state,
        &mut plan,
        Instant::now() + Duration::from_millis(300),
        receiver,
    )
    .await
    .unwrap();
    tokio::time::resume();
    assert_eq!(plan.result.results.len(), members.len());
    assert!(plan.result.results.iter().all(|row| row.state == "unknown"));
    let width = honk_outbound::urltest::urltest_concurrency(&plan.context.registry);
    let count = |reason: &str| {
        let rows = plan.result.results.iter();
        rows.filter(|row| row.error == Some(reason)).count()
    };
    assert_eq!(
        (count("deadline"), count("not_started")),
        (width, members.len() - width)
    );

    let (state, mut plan) = group_plan(&members).await;
    let (stop, receiver) = watch::channel(false);
    let canceller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(true).unwrap();
        stop
    });
    tokio::time::timeout(
        Duration::from_secs(5),
        execute(
            &state,
            &mut plan,
            Instant::now() + Duration::from_secs(10),
            receiver,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        plan.result
            .results
            .iter()
            .all(|row| row.state == "unknown" && row.error == Some("cancelled"))
    );
    canceller.await.unwrap();
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn raw_batch_crossing_network_at_dial_gate_is_neutral_and_releases_targets() {
    use honk_outbound::util::ProtectPolicy;
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "native_api::probes::tests::scheduling::raw_batch_crossing_network_at_dial_gate_is_neutral_and_releases_targets",
    ) {
        return;
    }
    let hosts = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(hosts.path(), "batch.example 127.0.0.1\n").unwrap();
    let mut config = Config::default();
    config.dns.hosts = vec![hosts.path().to_string_lossy().into_owned()];
    config.global.max_concurrent_dials = 1;
    let mut peers = Vec::new();
    for _ in 0..2 {
        let old = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        old.set_nonblocking(true).unwrap();
        let port = old.local_addr().unwrap().port();
        let new = tokio::net::TcpListener::bind(("127.0.0.2", port))
            .await
            .unwrap();
        config
            .nodes
            .push(Node::from_share_link(&format!("socks5://batch.example:{port}")).unwrap());
        peers.push((old, new));
    }
    let ids: Vec<_> = config.nodes.iter().map(|n| n.id).collect();
    let input = request(
        json!({"type":"nodes", "node_ids":ids}),
        "tcp_connect",
        json!(["tcp"]),
        "ipv4",
    );
    let state = state(config).await;
    let service = &state.observation.probes;
    service.gate.lock().state = WorkerState::Running;
    let (mut jobs, _commands) = service.receiver.lock().take().unwrap();
    let (_stop, cancel) = watch::channel(false);
    let registry = state.published.load().runtime_registry.clone();
    for key in ["before", "after"] {
        let accepted = body(
            create(&state, http_request(&input, key), &RequestId(key.into()))
                .await
                .unwrap(),
        )
        .await;
        let job = jobs.try_recv().unwrap();
        let mut run = std::pin::pin!(service.run_job(&state, job, cancel.clone()));
        if key == "before" {
            // The in-memory hosts alias resolves synchronously. The first
            // suspension is the sole dial permit, after batch preparation.
            let permit = registry.acquire_dial_permit().await;
            assert!(futures::poll!(&mut run).is_pending());
            assert_eq!(service.targets.lock().len(), ids.len());
            ProtectPolicy::set_engine_resolver(Some(Arc::new(|host| {
                assert_eq!(host, "batch.example");
                Ok(vec![[127, 0, 0, 2].into()])
            })));
            drop(permit);
        }
        run.await.unwrap();
        let result = terminal(&state, accepted["operation_id"].as_str().unwrap()).await;
        assert_eq!(result["status"], "succeeded", "{result}");
        assert!(service.targets.lock().is_empty());
        for (i, (old, new)) in peers.iter().enumerate() {
            let row = &result["result"]["results"][i];
            assert_eq!(
                old.accept().expect_err("stale address dialed").kind(),
                std::io::ErrorKind::WouldBlock
            );
            let fresh = key == "after";
            assert_eq!(row["health_updated"], fresh);
            assert_eq!(
                state.alive_set.health_observations(ids[i]).len(),
                usize::from(fresh)
            );
            if fresh {
                assert_eq!(row["state"], "healthy", "{row}");
                tokio::time::timeout(Duration::from_secs(1), new.accept())
                    .await
                    .unwrap()
                    .unwrap();
            } else {
                assert_eq!(row["error"], "local_refusal", "{row}");
                assert_eq!(row["state"], "unknown");
            }
        }
    }
    service.gate.lock().state = WorkerState::Stopped;
}

#[tokio::test]
async fn batch_claims_each_node_replays_and_releases_after_completion() {
    let mut listeners = Vec::new();
    let mut config = Config::default();
    for _ in 0..3 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        config.nodes.push(node(listener.local_addr().unwrap()));
        listeners.push(listener);
    }
    let ids: Vec<_> = config.nodes.iter().rev().map(|n| n.id).collect();
    let state = state(config).await;
    let service = &state.observation.probes;
    let (stop, receiver) = watch::channel(false);
    let worker = service.start(Arc::clone(&state), receiver);
    let submit = async |target: Value, key: &str| {
        let input = request(target, "tcp_connect", json!(["tcp"]), "ipv4");
        create(&state, http_request(&input, key), &RequestId(key.into())).await
    };
    let target = json!({"type":"nodes","node_ids":ids[..2]});
    let current = state.published.load();
    // Hold the real generation dial gate so overlapping jobs cannot race completion.
    let mut permits = Vec::new();
    for _ in 0..current.runtime_registry.dial_limit() {
        permits.push(current.runtime_registry.acquire_dial_permit().await);
    }
    let first = body(submit(target.clone(), "batch").await.unwrap()).await;
    let replay = body(submit(target.clone(), "batch").await.unwrap()).await;
    assert_eq!(first["operation_id"], replay["operation_id"]);
    for (key, other) in [
        ("single", json!({"type":"node","node_id":ids[0]})),
        (
            "overlap",
            json!({"type":"nodes","node_ids":[ids[2],ids[1]]}),
        ),
    ] {
        assert_eq!(
            submit(other, key).await.unwrap_err().status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    let single = body(
        submit(json!({"type":"node","node_id":ids[2]}), "disjoint")
            .await
            .unwrap(),
    )
    .await;
    drop(permits);
    let op = terminal(&state, first["operation_id"].as_str().unwrap()).await;
    assert_eq!(op["result"]["target"], target);
    let rows = op["result"]["results"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (row, id) in rows.iter().zip(&ids) {
        assert_eq!(row["member_id"], id.to_string());
        assert_eq!(row["resolved_leaf_node_id"], row["member_id"]);
        assert_eq!(row["state"], "healthy");
        assert_eq!(row["health_updated"], true);
        assert_eq!(state.alive_set.health_observations(*id).len(), 1);
    }
    terminal(&state, single["operation_id"].as_str().unwrap()).await;
    assert!(service.targets.lock().is_empty());
    stop.send(true).unwrap();
    worker.await.unwrap();
}

#[tokio::test]
async fn batch_attempts_are_bounded_by_both_manual_width_and_generation_dials() {
    for (limit, want) in [(64, 32), (3, 3)] {
        let mut config = Config::default();
        config.global.max_concurrent_dials = limit;
        config.global.tcp_check_url = vec!["http://127.0.0.1:80/".into()];
        let mut listeners = Vec::new();
        for _ in 0..=want {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            config.nodes.push(node(listener.local_addr().unwrap()));
            listeners.push(listener);
        }
        let ids: Vec<_> = config.nodes.iter().map(|n| n.id).collect();
        let state = state(config).await;
        let input = request(
            json!({"type":"nodes","node_ids":ids}),
            "http",
            json!(["tcp"]),
            "ipv4",
        );
        let plan = capture(&state, serde_json::from_value(input).unwrap())
            .await
            .unwrap();
        assert_eq!(plan.context.spec.attempt_timeout, Duration::from_secs(5));
        let mut plan = prepare(plan).await.unwrap();
        let (stop, receiver) = watch::channel(false);
        let started = async {
            let mut held = Vec::new();
            for listener in &listeners[..want] {
                let (mut stream, _) = listener.accept().await.unwrap();
                // A SOCKS greeting proves the dial permit has already served its purpose.
                assert_eq!(stream.read_u8().await.unwrap(), 5);
                held.push(stream);
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(70), listeners[want].accept())
                    .await
                    .is_err()
            );
            stop.send_replace(true);
            held
        };
        let (result, held) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                execute(&state, &mut plan, Instant::now() + DEADLINE, receiver),
                started
            )
        })
        .await
        .unwrap();
        result.unwrap();
        assert_eq!(held.len(), want);
        assert!(
            plan.result
                .results
                .iter()
                .all(|r| r.error == Some("cancelled") && !r.health_updated)
        );
    }
}

#[tokio::test]
async fn attempt_timeout_is_per_member_and_covers_http_and_both_dns_exchanges() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
    let mut config = Config::default();
    config.global.max_concurrent_dials = 1;
    config.global.udp_check_dns = Some(vec![address.to_string()]);
    config.global.tcp_check_url = vec![format!("http://{address}/check")];
    let state = state(config).await;
    let service = &state.observation.probes;
    let (stop, receiver) = watch::channel(false);
    let worker = service.start(Arc::clone(&state), receiver);
    for (kind, transport) in [("http", json!(["tcp"])), ("dns", json!(["tcp", "udp"]))] {
        let mut input = request(
            json!({"type":"nodes","node_ids":[honk_config::config::DIRECT_NODE_ID]}),
            kind,
            transport,
            "ipv4",
        );
        input["attempt_timeout_ms"] = json!(500);
        let start = Instant::now();
        let accepted = body(
            create(&state, http_request(&input, kind), &RequestId(kind.into()))
                .await
                .unwrap(),
        )
        .await;
        let operation = terminal(&state, accepted["operation_id"].as_str().unwrap()).await;
        let rows = operation["result"]["results"].as_array().unwrap();
        let n = if kind == "dns" { 2 } else { 1 };
        assert_eq!(rows.len(), n);
        assert!(start.elapsed() >= Duration::from_millis(450 * n as u64));
        assert!(
            rows.iter()
                .all(|row| row["error"] == "deadline" && row["health_updated"] == false),
            "{operation}"
        );
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        if kind == "dns" {
            assert!(bytes.len() > 2);
            let mut query = [0u8; 512];
            assert!(udp.try_recv(&mut query).unwrap() > 0);
        } else {
            assert!(bytes.starts_with(b"HEAD /check "));
        }
        assert!(service.targets.lock().is_empty());
    }
    service.pause().await.unwrap();
    stop.send(true).unwrap();
    worker.await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn raw_attempt_timeout_bounds_an_unanswered_loopback_connect() {
    // Fill our own Linux loopback listener's single accept slot, without
    // depending on an unroutable address or external firewall behavior.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(0).unwrap();
    let addr = listener.local_addr().unwrap();
    let _held = tokio::net::TcpStream::connect(addr).await.unwrap();
    let first = node(addr);
    let good = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = node(good.local_addr().unwrap());
    let mut input = request(
        json!({"type":"nodes","node_ids":[first.id,second.id]}),
        "tcp_connect",
        json!(["tcp"]),
        "ipv4",
    );
    input["attempt_timeout_ms"] = json!(500);
    let mut config = Config::default();
    config.global.max_concurrent_dials = 1;
    config.nodes.extend([first, second]);
    let state = state(config).await;
    let plan = capture(&state, serde_json::from_value(input).unwrap())
        .await
        .unwrap();
    let mut plan = prepare(plan).await.unwrap();
    let (_stop, receiver) = watch::channel(false);
    let start = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(2),
        execute(&state, &mut plan, start + DEADLINE, receiver),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(start.elapsed() >= Duration::from_millis(450));
    assert_eq!(plan.result.results[0].error, Some("deadline"));
    assert_eq!(plan.result.results[1].state, "healthy");
}

#[tokio::test]
async fn only_a_refused_socket_is_a_refused_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    // Bound but not listening: it refuses, and no other test can take the port.
    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = closed.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let target = "192.0.2.1:80".parse().unwrap();
        crate::test_support::routed_udp::front(socket, target, true).await;
    });
    for (server, method, reason) in [
        (port, "tcp_connect", "connection_refused"),
        (port, "http", "connection_refused"),
        (proxy, "http", "probe_failed"),
    ] {
        let mut config = Config::default();
        config.global.tcp_check_url = vec!["http://192.0.2.1/check".into()];
        let leaf = node(server);
        let id = leaf.id;
        config.nodes.push(leaf);
        let state = state(config).await;
        let input = request(
            json!({"type":"node","node_id":id}),
            method,
            json!(["tcp"]),
            "ipv4",
        );
        let plan = capture(&state, serde_json::from_value(input).unwrap())
            .await
            .unwrap();
        let mut plan = prepare(plan).await.unwrap();
        let (_stop, receiver) = watch::channel(false);
        execute(&state, &mut plan, Instant::now() + DEADLINE, receiver)
            .await
            .unwrap();
        assert_eq!(plan.result.results[0].error, Some(reason), "{method}");
    }
    peer.await.unwrap();
}

#[tokio::test]
async fn batch_probe_job_timeout_scales_by_waves_within_bounds() {
    assert_eq!(
        job_timeout(0, Duration::from_secs(5)),
        Duration::from_secs(30)
    );
    assert_eq!(
        job_timeout(1, Duration::from_secs(5)),
        Duration::from_secs(30)
    );
    assert_eq!(
        job_timeout(64, Duration::from_secs(5)),
        Duration::from_secs(30)
    );
    assert_eq!(
        job_timeout(192, Duration::from_secs(5)),
        Duration::from_secs(30)
    );
    assert_eq!(
        job_timeout(256, Duration::from_secs(5)),
        Duration::from_secs(40)
    );
    assert_eq!(
        job_timeout(256, Duration::from_secs(15)),
        Duration::from_secs(90)
    );
    let state = state(Config::default()).await;
    assert_eq!(
        state.observation.probes.capability()["limits"]["job_timeout_ms"],
        90_000
    );
}
