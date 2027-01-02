use super::*;
use honk_config::group::GroupPolicy;
use honk_outbound::alive::HealthSignal::ForceDown;
use honk_outbound::group::{ScoreOutcome, ScoreSelectionContext, ScoreTarget, SelectionNetwork};

async fn get_json(app: &TestApp, path: &str) -> serde_json::Value {
    let response = http_client().get(app.url(path)).send().await.unwrap();
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

fn context(network: SelectionNetwork) -> ScoreSelectionContext {
    ScoreSelectionContext::aggregate(
        network,
        match network {
            SelectionNetwork::Tcp => ProbeDomain::Tcp,
            SelectionNetwork::Udp => ProbeDomain::DataUdp,
        },
        IpVersion::V4,
    )
}

#[tokio::test]
async fn score_stats_count_only_committed_switches_and_distinguish_ineligible_incumbents() {
    let nodes = [make_node("private-a"), make_node("private-b")];
    let app = spawn_app_with_config(
        Config {
            nodes: nodes.to_vec(),
            groups: vec![
                Group {
                    name: "auto".into(),
                    policy: GroupPolicy::Score,
                    nodes: nodes.iter().map(|node| node.id).collect(),
                    ..Default::default()
                },
                Group {
                    name: "empty".into(),
                    policy: GroupPolicy::Score,
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        "",
        "",
    )
    .await;
    let manager = app.state.published.load().group_manager.clone();
    let initial = get_json(&app, "/stats").await;
    let groups = initial["score"]["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0]["name"], "auto");
    assert_eq!(groups[1]["name"], "empty");
    for group in groups {
        for network in ["tcp", "udp"] {
            assert_eq!(group[network]["ordinarySwitch"], 0);
        }
    }

    for (network, label) in [
        (SelectionNetwork::Tcp, "tcp"),
        (SelectionNetwork::Udp, "udp"),
    ] {
        let context = ScoreSelectionContext {
            target: Some(ScoreTarget::domain("private-switch.example", 6543)),
            target_family: Some(IpVersion::V4),
            ..context(network)
        };
        let first = manager.selection_plan_for_target("auto", &context);
        let incumbent = first.entries[0].node.id;
        let first_stats = get_json(&app, "/stats").await;
        assert_eq!(
            first_stats["score"]["groups"][0][label]["ordinarySwitch"],
            0
        );
        let stay = manager.selection_plan_for_target("auto", &context);
        assert_eq!(stay.entries[0].node.id, incumbent);
        let before = get_json(&app, "/stats").await;
        let before_counts = &before["score"]["groups"][0][label];
        assert_eq!(before_counts["ordinarySwitch"], 0);
        assert_eq!(before_counts["incumbentIneligible"], 0);

        for _ in 0..3 {
            manager
                .score_route_for_node(incumbent, context.clone())
                .unwrap()
                .admit(std::time::Instant::now())
                .unwrap()
                .finish(
                    ScoreOutcome::Timeout,
                    false,
                    false,
                    std::time::Instant::now(),
                );
        }
        let switched = manager.selection_plan_for_target("auto", &context);
        let challenger = nodes.iter().find(|node| node.id != incumbent).unwrap();
        assert_eq!(switched.entries[0].node.id, challenger.id);
        let after = get_json(&app, "/stats").await;
        let after_counts = &after["score"]["groups"][0][label];
        assert_eq!(after_counts["ordinarySwitch"], 1);
        assert_eq!(after_counts["incumbentIneligible"], 1);
        assert_eq!(after_counts["freshFailureBypass"], 0);
        for reason in [
            "coldExplore",
            "periodicExplore",
            "reliabilityWinner",
            "performanceWinner",
            "incumbentHeld",
            "insufficientEvidenceHeld",
            "freshFailureBypass",
        ] {
            assert_eq!(
                after_counts[reason], before_counts[reason],
                "{label}: {reason}"
            );
        }
        for path in ["/proxies", "/proxies/auto", "/stats"] {
            get_json(&app, path).await;
        }
        assert_eq!(get_json(&app, "/stats").await["score"], after["score"]);
    }

    let final_stats = get_json(&app, "/stats").await;
    for network in ["tcp", "udp"] {
        assert_eq!(
            final_stats["score"]["groups"][0][network]["ordinarySwitch"],
            1
        );
        assert_eq!(
            final_stats["score"]["groups"][1][network]["ordinarySwitch"],
            0
        );
    }
    let encoded = final_stats["score"].to_string();
    assert!(!encoded.contains("private-switch.example"));
    assert!(!encoded.contains("6543"));
    for node in &nodes {
        assert!(!encoded.contains(&node.name));
        assert!(!encoded.contains(&node.id.to_string()));
    }
}

#[tokio::test]
async fn score_verification_is_private_readonly_and_uses_canonical_candidates() {
    let (a, b, dead, unchosen) = (
        make_node("private-a"),
        make_node("private-b"),
        make_node("private-dead"),
        make_node("private-unchosen"),
    );
    let nodes = vec![a.clone(), b.clone(), dead.clone(), unchosen.clone()];
    let app = spawn_app_with_config(
        Config {
            nodes: nodes.clone(),
            groups: vec![
                Group {
                    name: "auto".into(),
                    policy: GroupPolicy::Score,
                    nodes: vec![a.id, a.id, dead.id],
                    groups: vec!["selected".into(), "alias".into()],
                    ..Default::default()
                },
                Group {
                    name: "selected".into(),
                    policy: GroupPolicy::Selector,
                    nodes: vec![b.id, unchosen.id],
                    ..Default::default()
                },
                Group {
                    name: "alias".into(),
                    policy: GroupPolicy::Selector,
                    nodes: vec![b.id],
                    ..Default::default()
                },
                Group {
                    name: "empty".into(),
                    policy: GroupPolicy::Score,
                    final_outbound: Some(unchosen.name.clone()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        "",
        "",
    )
    .await;
    for domain in [ProbeDomain::Tcp, ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        app.state
            .alive_set
            .apply_signal(ForceDown(dead.id, domain, IpVersion::V4));
    }
    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        app.state
            .alive_set
            .apply_signal(ForceDown(b.id, domain, IpVersion::V4));
    }
    let manager = app.state.published.load().group_manager.clone();
    let private_context = ScoreSelectionContext {
        target: Some(ScoreTarget::domain("private-target.example", 6543)),
        target_family: Some(IpVersion::V6),
        ..context(SelectionNetwork::Tcp)
    };
    drop(
        manager
            .score_route_for_node(a.id, private_context)
            .unwrap()
            .admit(std::time::Instant::now())
            .unwrap(),
    );
    let before = get_json(&app, "/stats").await;
    for path in ["/proxies", "/proxies/auto"] {
        let body = get_json(&app, path).await;
        let proxy = if path == "/proxies" {
            &body["proxies"]["auto"]
        } else {
            &body
        };
        let verification = &proxy["scoreVerification"];
        assert_eq!(proxy["type"], "url_test");
        assert_eq!(verification["objective"], "responseQualityWithAvailability");
        assert_eq!(verification["scope"], "aggregate");
        for (network, candidates) in [("tcp", 2), ("udp", 1)] {
            let summary = &verification[network];
            assert_eq!(summary["state"], "provisional");
            assert_eq!(summary["challengers"], serde_json::json!([]));
            assert_eq!(summary["coverage"]["candidates"], candidates);
            assert_eq!(summary["coverage"]["pending"], 0);
            assert_eq!(summary["question"], "none");
            assert_eq!(summary["nextAction"], "none");
            assert_eq!(summary["network"], network);
            assert_eq!(summary["targetSpecific"], false);
            assert!(summary["targetFamily"].is_null());
        }
        let encoded = verification.to_string();
        assert!(!encoded.contains("private-target.example"));
        assert!(!encoded.contains("6543"));
        for node in &nodes {
            assert!(!encoded.contains(&node.id.to_string()));
        }
        assert!(!encoded.contains(&dead.name));
        assert!(!encoded.contains(&unchosen.name));
        assert_eq!(verification["tcp"]["selected"], proxy["now"]);
        if path == "/proxies" {
            assert!(
                body["proxies"]["selected"]
                    .get("scoreVerification")
                    .is_none()
            );
            let empty = &body["proxies"]["empty"];
            assert_eq!(empty["now"], unchosen.name);
            for network in ["tcp", "udp"] {
                let summary = &empty["scoreVerification"][network];
                assert_eq!(summary["state"], "provisional");
                assert_eq!(summary["challengers"], serde_json::json!([]));
                assert_eq!(summary["nextAction"], "none");
                assert_eq!(
                    summary["coverage"],
                    serde_json::json!({
                        "scope": "all", "candidates": 0, "evaluated": 0, "unevaluated": 0,
                        "pending": 0,
                    })
                );
            }
        }
    }
    let after = get_json(&app, "/stats").await;
    assert_eq!(before["score"], after["score"]);

    let ctx = context(SelectionNetwork::Tcp);
    let at = Instant::now();
    for (id, at) in [(a.id, at - Duration::from_secs(1)), (b.id, at)].repeat(3) {
        let route = manager.score_route_for_group("auto", id, ctx.clone());
        let flow = route.unwrap().admit(at).unwrap();
        flow.finish(ScoreOutcome::NodeFailure, false, false, at);
    }
    let before = get_json(&app, "/stats").await;
    let proxy = &get_json(&app, "/proxies").await["proxies"]["auto"];
    let tcp = &proxy["scoreVerification"]["tcp"];
    assert_eq!(tcp.get("selected"), Some(&serde_json::Value::Null));
    assert_eq!(tcp["nextAction"], "backoff");
    assert_eq!(tcp["question"], "recovery");
    assert_eq!(tcp["waitReason"], "backoff");
    assert_eq!(tcp["coverage"]["candidates"], 2);
    assert_eq!(proxy["now"], a.name);
    assert_eq!(get_json(&app, "/stats").await["score"], before["score"]);
}
