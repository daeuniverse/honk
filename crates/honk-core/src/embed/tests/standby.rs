use super::*;
use std::net::SocketAddr;
use tokio::net::TcpListener;

fn seed(dir: &Path, node: SocketAddr, feed: SocketAddr) -> EmbedOptions {
    let opts = options(dir);
    std::fs::write(&opts.initial_config, format!("global {{\n nfqueue_enable: false\n data_dir: '{}'\n dial_mode: ip\n check_interval: 1s\n tcp_check_url: 'http://{node}/'\n udp_check_dns: '127.0.0.1:53'\n bootstrap_resolver: '{node}'\n preconnect_node_count: 1\n udp_warm_node_count: 0\n}}\nnode {{ front: 'socks5://{node}' }}\ngroup {{ pick {{\n filter: name('front')\n policy: select\n}} }}\nsubscription {{\n first: {{\n url: 'http://{feed}/first'\n download_detour: direct\n interval: 1s\n }}\n second: {{\n url: 'http://{feed}/second'\n download_detour: routing\n interval: 1s\n }}\n}}\nexperimental {{ native_api {{ record_memory: false }} }}\nrouting {{ fallback: direct }}\n", dir.display())).unwrap();
    opts
}

async fn silent(node: &TcpListener, feed: &TcpListener) {
    let turns = crate::test_support::AUTONOMOUS_TURNS.load(Ordering::Relaxed);
    tokio::select! {
        ready = node.accept() => panic!("autonomous probe or warmer connected in Standby: {ready:?}"),
        ready = feed.accept() => panic!("autonomous subscription connected in Standby: {ready:?}"),
        _ = tokio::time::sleep(Duration::from_secs(11)) => {},
    }
    assert_eq!(
        crate::test_support::AUTONOMOUS_TURNS.load(Ordering::Relaxed),
        turns,
        "autonomous maintenance ran without a tunnel"
    );
}

async fn change_policy(router: &Router) {
    let before = ok(router, Method::GET, "/api/v1/config", None).await;
    let source = &before["sources"][0];
    let text = source["content"].as_str().unwrap().replace(
        "fallback: direct",
        "dip(192.0.2.77) -> block\n fallback: direct",
    );
    let path = format!("/api/v1/config/sources/{}", source["id"].as_str().unwrap());
    let (status, op) = send(
        router,
        Method::PUT,
        &path,
        Some(json!({"content":text})),
        source["content_sha256"].as_str(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{op}");
    terminal(router, op).await;
}

async fn explicit_management(router: &Router, node: &TcpListener, feed: &TcpListener) {
    let nodes = ok(router, Method::GET, "/api/v1/nodes", None).await;
    let id = &nodes["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "front")
        .unwrap()["id"];
    let op = ok(router, Method::POST, "/api/v1/probes", Some(json!({"target":{"type":"node","node_id":id},"kind":"tcp_connect","transport":["tcp"],"ip_version":"ipv4","warmth":"cold"}))).await;
    let (mut peer, _) = node.accept().await.unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    let result = terminal(router, op).await;
    assert_eq!(
        result["result"]["results"][0]["state"], "healthy",
        "{result}"
    );
    let providers = ok(router, Method::GET, "/api/v1/providers", None).await;
    let id = providers["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "first")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let op = ok(
        router,
        Method::POST,
        &format!("/api/v1/providers/{id}/refresh"),
        None,
    )
    .await;
    let (mut client, _) = feed.accept().await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(client.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"GET /first "));
    let body = "socks5://127.0.0.1:30811#explicit";
    client
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    drop(client);
    assert_eq!(terminal(router, op).await["result"]["node_count"], 1);
}

#[tokio::test]
async fn bare_startup_identifies_the_excess_domain_rule() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::standby::bare_startup_identifies_the_excess_domain_rule",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let opts = options(dir.path());
    let text = format!(
        "global {{ data_dir: '{}' }}\n{}",
        dir.path().display(),
        crate::routing::tests::domain_rules(4097)
    );
    std::fs::write(&opts.initial_config, text).unwrap();
    let Err(EmbedStartError::ConfigInvalid { diagnostics, .. }) = EmbeddedEngine::open(opts).await
    else {
        panic!("4097 domain predicates must fail at startup")
    };
    assert!(
        diagnostics
            .iter()
            .any(|d| d.message.contains("4096") && d.line == Some(4099)),
        "{diagnostics:?}"
    );
}

#[tokio::test]
async fn illegal_tun_setting_is_rejected_before_standby_publication() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::standby::illegal_tun_setting_is_rejected_before_standby_publication",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
    let router = engine.api_router();
    let before = ok(&router, Method::GET, "/api/v1/config", None).await;
    let runtime = ok(&router, Method::GET, "/api/v1/runtime", None).await;
    assert_eq!(runtime["lifecycle"]["state"], "standby");
    let generation = runtime["generation"]["active_id"].as_str().unwrap();
    let head = before["x-honk"]["store"]["revision"].as_i64().unwrap();
    let source = &before["sources"][0];
    let hash = source["content_sha256"].as_str().unwrap();
    let content = source["content"]
        .as_str()
        .unwrap()
        .replace("nfqueue_enable: false", "nfqueue_enable: true");
    let (status, body) = send(
        &router,
        Method::PUT,
        &format!("/api/v1/config/sources/{}", source["id"].as_str().unwrap()),
        Some(json!({"content":content})),
        Some(hash),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"]["code"], "unsupported_value");
    assert!(
        body["error"]["details"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["code"] == "unsupported-embedded-tun-setting")
    );
    let after = ok(&router, Method::GET, "/api/v1/config", None).await;
    let runtime = ok(&router, Method::GET, "/api/v1/runtime", None).await;
    assert_eq!(after["sources"][0]["content_sha256"], hash);
    assert_eq!(after["x-honk"]["store"]["revision"], head);
    assert_eq!(runtime["generation"]["active_id"], generation);
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn standby_survives_edits_and_two_capture_epochs_without_autonomous_connections() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        concat!(
            module_path!(),
            "::standby_survives_edits_and_two_capture_epochs_without_autonomous_connections"
        )
        .split_once("::")
        .unwrap()
        .1,
    ) {
        return;
    }
    let node = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let feed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbeddedEngine::open(seed(
        dir.path(),
        node.local_addr().unwrap(),
        feed.local_addr().unwrap(),
    ))
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(65), async {
        let router = engine.api_router();
        silent(&node, &feed).await;
        change_policy(&router).await;
        engine
            .network_changed(vec!["127.0.0.1:53".parse().unwrap()])
            .await
            .unwrap();
        silent(&node, &feed).await;
        let op = ok(&router, Method::POST, &format!("{REVS}/1/activate"), None).await;
        terminal(&router, op).await;
        for _ in 0..2 {
            let (cfg, peer) = pair(Protect::new());
            engine.start_tunnel(cfg).await.unwrap();
            let (warm, fetch) = tokio::join!(node.accept(), feed.accept());
            let (_warm, _fetch) = (warm.unwrap(), fetch.unwrap());
            engine.stop_tunnel().await.unwrap();
            drop(peer);
            for listener in [&node, &feed] {
                while let Ok(Ok(_)) =
                    tokio::time::timeout(Duration::from_millis(20), listener.accept()).await
                {
                }
            }
            silent(&node, &feed).await;
        }
        explicit_management(&router, &node, &feed).await;
        engine.sample_traffic_now().await.unwrap();
        engine.sample_traffic_now().await.unwrap();
        let mem = ok(&router, Method::GET, "/api/v1/runtime/memory", None).await;
        assert!(
            mem["process"]["rss_bytes"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
        );
        let (status, body) = send(
            &router,
            Method::GET,
            "/api/v1/runtime/memory/history",
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body.to_string().contains("capability_not_supported"));
    })
    .await
    .expect("management or reversible shutdown stalled");
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn watch_retains_fatal_epoch_until_stop_or_shutdown() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::standby::watch_retains_fatal_epoch_until_stop_or_shutdown",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
    let mut events = engine.subscribe_tunnel_state();
    use futures::{FutureExt, StreamExt};
    let response = engine
        .api_router()
        .oneshot(
            HttpRequest::get("/api/v1/logs?target=honk_core::embed::tunnel")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut logs = response.into_body().into_data_stream();
    assert!(
        std::str::from_utf8(&logs.next().await.unwrap().unwrap())
            .unwrap()
            .starts_with("event: stream.ready")
    );
    macro_rules! assert_epoch_log {
        ($phase:literal, $reason:expr) => {{
            let frame = tokio::time::timeout(Duration::from_secs(2), logs.next()).await.unwrap().unwrap().unwrap();
            let payload = std::str::from_utf8(&frame).unwrap().lines().find_map(|l| l.strip_prefix("data: ")).unwrap();
            let row: Value = serde_json::from_str(payload).unwrap();
            assert!(payload.len() < 512);
            assert_eq!(row["message"], "Embedded tunnel state changed");
            assert_eq!(row["fields"], json!({"phase":$phase, "reason":$reason}));
        }};
    }
    assert_eq!(*events.borrow_and_update(), TunnelState::Idle);
    let (cfg, _peer) = pair(Protect::new());
    engine.start_tunnel(cfg).await.unwrap();
    assert_eq!(
        *events.borrow_and_update(),
        TunnelState::Running { epoch: 1 }
    );
    engine.stop_tunnel().await.unwrap();
    events.changed().await.unwrap();
    assert_eq!(*events.borrow_and_update(), TunnelState::Idle);
    assert_epoch_log!("started", "activated");
    assert_epoch_log!("stopped", "requested");
    assert!(logs.next().now_or_never().is_none());
    for (epoch, expected, errno) in [
        (2, TunnelExitCode::Eof, None),
        (3, TunnelExitCode::ReadError, None),
        (4, TunnelExitCode::WorkerPanic, None),
        (5, TunnelExitCode::ReadError, Some(libc::EINVAL)),
        (6, TunnelExitCode::WriteError, Some(libc::EPIPE)),
    ] {
        let (mut cfg, mut peer) = pair(Protect::new());
        if epoch == 5 {
            // A listening socket is pollable, but read(2) cannot consume an accept.
            let path = dir.path().join("listener");
            cfg.tun_fd = std::os::unix::net::UnixListener::bind(&path)
                .unwrap()
                .into();
            peer = UnixStream::connect(path).unwrap();
        }
        if epoch == 4 {
            engine
                .inner
                .tunnel
                .panic_worker
                .store(true, Ordering::Relaxed);
        }
        engine.start_tunnel(cfg).await.unwrap();
        match epoch {
            2 => drop(peer),
            3 => peer.write_all(&[0; 2000]).unwrap(),
            6 => {
                // Keep the input half open while forcing EPIPE on the RST reply.
                peer.shutdown(std::net::Shutdown::Read).unwrap();
                tcp::segment(
                    &mut peer,
                    "192.0.2.1:80".parse().unwrap(),
                    1,
                    1,
                    honk_netstack::wire::tcp::ACK,
                    &[],
                );
            }
            _ => {}
        }
        let failed = tokio::time::timeout(
            Duration::from_secs(3),
            events.wait_for(|s| matches!(s, TunnelState::Failed {epoch: n, ..} if *n == epoch)),
        )
        .await
        .expect("fatal capture exit was not published")
        .unwrap()
        .clone();
        assert_eq!(engine.subscribe_tunnel_state().borrow().clone(), failed);
        let TunnelState::Failed {
            reason,
            code,
            os_errno,
            ..
        } = failed
        else {
            unreachable!()
        };
        assert_eq!((code, os_errno), (expected, errno));
        assert_eq!(
            reason,
            if epoch == 4 {
                "tunnel worker panicked"
            } else {
                "tunnel I/O failed"
            }
        );
        let error = engine.stop_tunnel().await.unwrap_err();
        if epoch == 4 {
            // Unwinding the pump also abandons its scope: this is a cleanup failure.
            assert!(!error.is::<WorkerExited>(), "{error:#}");
            assert!(
                error.to_string().contains("abandoned its scope"),
                "{error:#}"
            );
        } else {
            assert!(error.downcast_ref::<WorkerExited>().is_some(), "{error:#}");
        }
        assert_eq!(*events.borrow_and_update(), TunnelState::Idle);
        assert_eq!(engine.state().await, "standby");
        assert_epoch_log!("started", "activated");
        assert_epoch_log!(
            "failed",
            match expected {
                TunnelExitCode::Eof => "eof",
                TunnelExitCode::ReadError => "read_error",
                TunnelExitCode::WriteError => "write_error",
                TunnelExitCode::WorkerPanic => "worker_panic",
                TunnelExitCode::WorkerError => "worker_error",
                TunnelExitCode::EndpointClosed => "endpoint_closed",
                TunnelExitCode::OwnerDropped => "owner_dropped",
            }
        );
        assert!(logs.next().now_or_never().is_none());
    }
    let (cfg, _peer) = pair(Protect::new());
    engine.start_tunnel(cfg).await.unwrap();
    assert_eq!(
        *events.borrow_and_update(),
        TunnelState::Running { epoch: 7 }
    );
    assert_epoch_log!("started", "activated");
    engine.shutdown().await.unwrap();
    events.changed().await.unwrap();
    assert_eq!(*events.borrow(), TunnelState::Idle);
}

#[test]
fn recovery_validates_without_inventing_a_live_diff() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::standby::recovery_validates_without_inventing_a_live_diff",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let opts = options(dir.path());
    let document = format!(
        "{}\nglobal {{ log_file: '/private-sentinel' }}\n",
        std::fs::read_to_string(&opts.initial_config).unwrap()
    );
    let rt = reopen_with_corrupt_head(dir.path(), || {});
    rt.handle().block_on(async {
        assert_eq!(rt.engine().state().await, "recovery");
        assert_eq!(rt.engine().tcp_admission().await,None);
        let r = rt.engine().api_router();
        for (method, path) in [
            (Method::POST, crate::native_api::exit_ip::PATH),
            (Method::GET, "/api"),
            (Method::GET, "/api/v1/capabilities"),
        ] {
            let (status, body) = send(&r, method, path, None, None).await;
            assert!(!status.is_success());
            assert!(!body.to_string().contains("exit_ip"));
        }
        let result = ok(
            &r,
            Method::POST,
            "/api/v1/config/validate",
            Some(json!({"mode":"full","include_diff":true,"sources":[{"content":document}]})),
        )
        .await;
        assert_eq!(result["valid"], true, "{result}");
        assert_eq!(result.get("diff"), Some(&Value::Null));
        assert_eq!(result["generation_id"], Value::Null);
        let report = &result["x-honk"]["compatibility"];
        assert!(
            report["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["setting"] == "global.log_file"
                    && i["effect"] == "skipped"
                    && i["source_id"] == "source-1")
        );
        assert!(!report.to_string().contains("private-sentinel"));
        let orphan = |content| json!({"mode":"full","include_diff":true,"sources":[{"id":"main","content":document},{"id":"unused","path":"orphan.dae","content":content}]});
        for (content, valid) in [("global { mptcp: true }",true), ("global {",false)] {
            let response = ok(&r,Method::POST,"/api/v1/config/validate",Some(orphan(content))).await;
            assert_eq!(response["valid"],valid,"{response}");
            assert_eq!(response.get("diff"),Some(&Value::Null));
            assert_eq!(response.get("generation_id"),Some(&Value::Null));
            if valid {
                let items = response["x-honk"]["compatibility"]["items"].as_array().unwrap();
                assert!(items.iter().all(|i|i["source_id"]=="main"));
            } else {
                assert!(response.get("x-honk").is_none());
                assert!(response["diagnostics"].as_array().unwrap().iter().any(|d| d["level"]=="error" && d["source_id"]=="unused"));
            }
        }
        for (mode, content, valid) in [
            ("syntax", document.as_str(), true),
            ("full", "global { nfqueue_enable: true }", false),
        ] {
            let result = ok(
                &r,
                Method::POST,
                "/api/v1/config/validate",
                Some(json!({"mode":mode,"sources":[{"content":content}]})),
            )
            .await;
            assert_eq!(result["valid"], valid, "{result}");
            assert!(result.get("x-honk").is_none());
            if !valid {
                assert!(
                    result["diagnostics"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|d| d["code"] == "unsupported-embedded-tun-setting")
                );
            }
        }
    });
    rt.shutdown().unwrap();
}

#[tokio::test]
async fn embedded_network_changed_resets_score_v2_backoff_and_standby_start_clears_dead_nodes() {
    use honk_outbound::{
        alive::{HealthSignal, IpVersion, ProbeDomain},
        group::{ScoreOutcome, ScoreSelectionContext, ScoreTarget, SelectionNetwork},
    };
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::standby::embedded_network_changed_resets_score_v2_backoff_and_standby_start_clears_dead_nodes",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let opts = options(dir.path());
    std::fs::write(
        &opts.initial_config,
        format!(
            "global {{\n nfqueue_enable: false\n data_dir: '{}'\n dial_mode: ip\n check_interval: 300s\n tcp_check_url: 'http://127.0.0.1:1/'\n udp_check_dns: '127.0.0.1:53'\n preconnect_node_count: 0\n udp_warm_node_count: 0\n}}\nnode {{\n front: 'socks5://127.0.0.1:1'\n back: 'socks5://127.0.0.1:2'\n}}\ngroup {{ pick {{\n filter: name('front', 'back')\n policy: score\n}} }}\nrouting {{ fallback: direct }}\n",
            dir.path().display()
        ),
    )
    .unwrap();
    let engine = EmbeddedEngine::open(opts).await.unwrap();
    let (groups, alive, node_id, back_id) = {
        let life = engine.inner.life.lock().await;
        let Mode::Live(live) = &life.mode else {
            panic!("expected Live mode");
        };
        let snap = live.state.published.load();
        let id_of = |name| {
            snap.config
                .nodes
                .iter()
                .find(|n| n.name == name)
                .unwrap()
                .id
        };
        (
            snap.group_manager.clone(),
            live.state.alive_set.clone(),
            id_of("front"),
            id_of("back"),
        )
    };

    // Part A: Trip Score v2 circuit breaker on `front` and hold an in-flight flow on `back`,
    // then verify EmbeddedEngine::network_changed fences the stale flow and resets backoff.
    let ctx = ScoreSelectionContext {
        target: Some(ScoreTarget::domain("target.test", 443)),
        target_family: Some(IpVersion::V4),
        ..ScoreSelectionContext::aggregate(SelectionNetwork::Tcp, ProbeDomain::Tcp, IpVersion::V4)
    };
    let _ = groups.relay_plan("pick", &ctx);
    for _ in 0..3 {
        let now = std::time::Instant::now();
        groups
            .score_route_for_group("pick", node_id, ctx.clone())
            .unwrap()
            .admit(now)
            .unwrap()
            .finish(ScoreOutcome::NodeFailure, false, false, now);
    }
    let fail_streak = |id| {
        groups
            .score_runtime_telemetry("pick", std::time::Instant::now())
            .member(id)
            .1
            .unwrap()
            .fail_streak
    };
    assert_eq!(fail_streak(node_id), 3);
    // While in 5-minute circuit backoff (before network_changed), direct admission of `front`
    // is refused because no half-open lease is due yet.
    assert!(
        groups
            .score_route_for_group("pick", node_id, ctx.clone())
            .unwrap()
            .admit(std::time::Instant::now())
            .is_err(),
        "tripped Score v2 circuit must hold backoff before network_changed"
    );
    let in_flight_old_network = groups
        .score_route_for_group("pick", back_id, ctx.clone())
        .unwrap()
        .admit(std::time::Instant::now())
        .unwrap();
    engine.network_changed(vec![]).await.unwrap();
    // Stale flow admitted on the old network must NOT poison `back` on the new network.
    in_flight_old_network.finish(
        ScoreOutcome::NodeFailure,
        false,
        false,
        std::time::Instant::now(),
    );
    assert_eq!(
        fail_streak(back_id),
        0,
        "EmbeddedEngine::network_changed must fence stale Score v2 in-flight flows"
    );
    // After network_changed resets circuit backoff (until = now), half-open leases are
    // immediately granted and two confirmed successes close the circuit.
    for _ in 0..2 {
        let now = std::time::Instant::now();
        groups
            .score_route_for_group("pick", node_id, ctx.clone())
            .unwrap()
            .admit(now)
            .unwrap()
            .finish(ScoreOutcome::Success, true, true, now);
    }
    assert_eq!(
        fail_streak(node_id),
        0,
        "EmbeddedEngine::network_changed must reset Score v2 circuit backoff for immediate recovery"
    );

    // Part B: Mark `front` dead while in Standby; Standby -> Running must notify alive_set
    // so a single fresh probe success immediately revives the dead node.
    alive.apply_signal(HealthSignal::ForceDown(
        node_id,
        ProbeDomain::DnsUdp,
        IpVersion::V4,
    ));
    assert!(
        !alive
            .store()
            .is_alive_for(node_id, ProbeDomain::DnsUdp, IpVersion::V4)
    );
    let (cfg, _peer) = pair(Protect::new());
    engine.start_tunnel(cfg).await.unwrap();
    alive.apply_signal(HealthSignal::ProbeSuccess(
        node_id,
        ProbeDomain::DnsUdp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    assert!(
        alive
            .store()
            .is_alive_for(node_id, ProbeDomain::DnsUdp, IpVersion::V4),
        "Standby -> Running must notify alive_set so one fresh probe revives a dead node"
    );
    engine.stop_tunnel().await.unwrap();
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn flush_usage_sqlite_stall_does_not_block_life_callers_and_state_is_lock_free() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::standby::flush_usage_sqlite_stall_does_not_block_life_callers_and_state_is_lock_free",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
    let (cfg, peer) = pair(Protect::new());
    engine.start_tunnel(cfg).await.unwrap();
    assert_eq!(engine.state().await, "running");

    // Seed baseline usage, then drive one real UDP exchange so flush_usage() has pending rows to commit.
    engine.sample_usage_now().await.unwrap();
    let peer = traffic(peer).await;

    // Hold a SQLite write transaction on state/honk.db to genuinely stall flush_usage().
    {
        let db_path = dir.path().join("state/honk.db");
        let locker = rusqlite::Connection::open(&db_path).unwrap();
        locker.execute_batch("BEGIN IMMEDIATE;").unwrap();

        let flush_fut = engine.flush_usage();
        tokio::pin!(flush_fut);
        // Poll flush_usage() for 80ms so the SQLite writer thread is actively blocked on BEGIN IMMEDIATE.
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut flush_fut)
                .await
                .is_err(),
            "flush_usage finished despite SQLite BEGIN IMMEDIATE lock"
        );

        // While flush_usage() is stalled inside SQLite, life-dependent callers must NOT block.
        tokio::time::timeout(Duration::from_secs(2), async {
            assert_eq!(engine.state().await, "running");
            assert!(engine.tcp_admission().await.is_some());
            engine.network_changed(vec![]).await.unwrap();
        })
        .await
        .expect("SQLite stall in flush_usage() blocked life callers");

        // Release SQLite lock and verify the stalled flush completes cleanly.
        locker.execute_batch("COMMIT;").unwrap();
        drop(locker);
        tokio::time::timeout(Duration::from_secs(3), flush_fut)
            .await
            .expect("flush_usage did not finish after releasing SQLite lock")
            .unwrap();
    }

    // Trigger unexpected TUN EOF and verify lock-free state() immediately reports "failed"
    // before stop_tunnel() is called, then returns to "standby" after stop_tunnel().
    let mut events = engine.subscribe_tunnel_state();
    drop(peer);
    tokio::time::timeout(
        Duration::from_secs(3),
        events.wait_for(|s| matches!(s, TunnelState::Failed { .. })),
    )
    .await
    .expect("TUN EOF did not publish Failed state")
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while engine.state().await != "failed" {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("lock-free state() did not transition to failed");
    assert!(engine.stop_tunnel().await.is_err());
    assert_eq!(engine.state().await, "standby");
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn supervisor_panic_withdraws_socket_protection_before_failed_state() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::standby::supervisor_panic_withdraws_socket_protection_before_failed_state",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
    let protector = Protect::new();
    let (cfg, peer) = pair(protector.clone());
    engine.start_tunnel(cfg).await.unwrap();
    assert_eq!(engine.state().await, "running");
    let (_, active) = honk_outbound::util::open_outbound_socket(
        None,
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        None,
    )
    .await
    .unwrap();
    assert!(active.uses_protector());
    let calls_before = protector.ids.lock().len();

    crate::control::packet_endpoint::PANIC_SUPERVISOR_TEARDOWN.store(true, Ordering::Release);
    drop(peer);
    tokio::time::timeout(Duration::from_secs(3), async {
        while engine.state().await != "failed" {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("lock-free state() did not transition to failed");
    assert!(
        !crate::control::packet_endpoint::PANIC_SUPERVISOR_TEARDOWN.load(Ordering::Acquire),
        "injected supervisor teardown panic was not triggered"
    );
    let (_, after_panic) = honk_outbound::util::open_outbound_socket(
        None,
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        None,
    )
    .await
    .unwrap();
    assert!(
        !after_panic.uses_protector(),
        "socket protection remained active after state() reported failed on supervisor panic"
    );
    assert_eq!(protector.ids.lock().len(), calls_before);
    assert!(engine.stop_tunnel().await.is_err());
    assert_eq!(engine.state().await, "failed");
    assert!(engine.shutdown().await.is_err());
}
