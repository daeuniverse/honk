use super::*;
use crate::alive::HealthSignal::ForceDown;
#[test]
fn recovery_keeps_nested_selector_permissions_health_and_attribution() {
    use honk_config::group::{Group, GroupPolicy};
    use honk_config::node::Node;
    let nodes = ["a", "b", "outside"].map(|name| Node {
        id: Uuid::new_v4(),
        name: name.into(),
        ..Default::default()
    });
    let score = Group {
        name: "score".into(),
        policy: GroupPolicy::Score,
        nodes: vec![nodes[0].id, nodes[0].id, nodes[1].id],
        final_outbound: Some("direct".into()),
        ..Default::default()
    };
    let outer = Group {
        name: "outer".into(),
        policy: GroupPolicy::Selector,
        nodes: vec![nodes[2].id],
        groups: vec!["score".into()],
        default: Some("score".into()),
        ..Default::default()
    };
    let alive = Arc::new(crate::alive::AliveDialerSet::new());
    let manager = GroupManager::with_alive_set(&[outer, score], &nodes, Some(Arc::clone(&alive)));
    let context =
        ScoreSelectionContext::aggregate(SelectionNetwork::Tcp, ProbeDomain::Tcp, IpVersion::V4);
    let primary = manager.selection_plan_for_target("outer", &context);
    let failed_node = primary.entries[0].node.id;
    let final_owners = &primary.entries[0].final_owners;
    let business = primary.entries[0]
        .feedback
        .as_ref()
        .unwrap()
        .admit(Instant::now())
        .unwrap();
    let original = business.origin();
    let recovery = manager.score_retry_plan_for_target(
        "outer",
        &context,
        failed_node,
        final_owners,
        &original,
    );
    assert_eq!(recovery.entries.len(), 1);
    assert_ne!(recovery.entries[0].node.id, failed_node);
    assert_eq!(
        recovery.entries[0].selection_chain,
        ["outer", "score", recovery.entries[0].node.name.as_str()]
    );
    let feedback = recovery.entries[0].feedback.as_ref().unwrap();
    assert_eq!(feedback.attributions().len(), 1);
    assert_eq!(feedback.attributions().next().unwrap().group, "score");
    alive.apply_signal(ForceDown(
        recovery.entries[0].node.id,
        ProbeDomain::Tcp,
        IpVersion::V4,
    ));
    assert!(
        manager
            .score_retry_plan_for_target("outer", &context, failed_node, final_owners, &original)
            .entries
            .is_empty()
    );
    manager
        .set_selector_choice("outer", "outside", crate::group::SelectorNetworks::Both)
        .unwrap();
    assert!(
        manager
            .score_retry_plan_for_target("outer", &context, failed_node, final_owners, &original)
            .entries
            .is_empty()
    );
}

#[test]
fn score_replacement_uses_the_current_nested_selector_permission_and_revision() {
    use crate::group::{SelectorNetworks, Target};

    let nodes = [node("a"), node("b"), node("exit")];
    let score = group("score", &nodes[..2]);
    let outer = Group {
        exit: Some("exit".into()),
        default: Some("score".into()),
        ..selector_with_children("outer", &nodes[2..], &["score"])
    };
    let alive = Arc::new(crate::alive::AliveDialerSet::new());
    let manager = Arc::new(GroupManager::with_alive_set(
        &[outer, score],
        &nodes,
        Some(alive),
    ));
    manager.publish_route_health();
    let context = context("retry.example", IpVersion::V4);
    let (primary, original_revision) = manager.dial_plan_for_target("outer", &context, None);
    let first = &primary.entries[0];
    let business = first
        .feedback
        .as_ref()
        .unwrap()
        .admit(Instant::now())
        .unwrap();
    let original = business.origin();
    let retry = || {
        manager.score_retry_dial_plan(
            "outer",
            &context,
            first.node.id,
            &first.final_owners,
            &original,
        )
    };

    manager
        .set_selector_choice("outer", "exit", SelectorNetworks::Tcp)
        .unwrap();
    assert!(retry().0.entries.is_empty());
    manager
        .set_selector_choice("outer", "score", SelectorNetworks::Tcp)
        .unwrap();
    let (plan, revision) = retry();
    let family = plan.health_family;
    let replacement = plan.entries.into_iter().next().unwrap();
    assert_ne!(replacement.node.id, first.node.id);
    let target = manager.own_target(Target {
        node: replacement.node,
        route: replacement.route,
    });
    assert_eq!(
        target.route().unwrap().hops(),
        [replacement.node.id, nodes[2].id]
    );
    let refusal = crate::proxy::test_prefix_refusal(1);
    assert!(!manager.report_route_failure(
        "outer",
        &target,
        family,
        original_revision.admit(),
        refusal.as_ref(),
    ));
    assert!(manager.report_route_failure(
        "outer",
        &target,
        family,
        revision.admit(),
        refusal.as_ref(),
    ));
}

#[test]
fn recovery_does_not_open_node_final_with_duplicate_display_name() {
    let mut nodes = [node("outside"), node("ordinary")];
    for node in &mut nodes {
        node.name = "shared".into();
    }
    let mut score = group("score", &nodes[1..]);
    score.final_outbound = Some("shared".into());
    let manager = GroupManager::new(&[score], &nodes);
    let context = context("duplicate-final.example", IpVersion::V4);
    let primary = manager.selection_plan_for_target("score", &context);
    assert_eq!(primary.entries[0].node.id, nodes[1].id);
    let business = primary.entries[0]
        .feedback
        .as_ref()
        .unwrap()
        .admit(Instant::now())
        .unwrap();

    let recovery = manager.score_retry_plan_for_target(
        "score",
        &context,
        primary.entries[0].node.id,
        &primary.entries[0].final_owners,
        &business.origin(),
    );
    assert!(
        recovery.entries.is_empty(),
        "the same display name cannot authorize the outside node's unused final edge"
    );
}

#[test]
fn recovery_does_not_turn_ordinary_child_into_final_after_parent_url_failure() {
    let nodes = [node("a"), node("b")];
    let mut child = group("child", &nodes);
    child.policy = GroupPolicy::Fallback;
    let mut parent = group_with_children("parent", &[], &["child"]);
    let url = "https://parent-check.example/health";
    parent.check_url = Some(url.into());
    parent.final_outbound = Some("child".into());
    let alive = Arc::new(crate::alive::AliveDialerSet::new());
    alive.sync_group_check_urls(&[("parent".into(), url.into())]);
    let manager = GroupManager::with_alive_set(&[parent, child], &nodes, Some(Arc::clone(&alive)));
    let context = context("parent-final.example", IpVersion::V4);
    let primary = manager.selection_plan_for_target("parent", &context);
    assert_eq!(primary.entries[0].node.id, nodes[0].id);
    let business = primary.entries[0]
        .feedback
        .as_ref()
        .unwrap()
        .admit(Instant::now())
        .unwrap();

    for _ in 0..3 {
        alive.record_url_probe_failure("child", url);
    }
    assert!(
        alive
            .store()
            .is_alive_for(nodes[1].id, ProbeDomain::Tcp, IpVersion::V4)
    );
    let recovery = manager.score_retry_plan_for_target(
        "parent",
        &context,
        primary.entries[0].node.id,
        &primary.entries[0].final_owners,
        &business.origin(),
    );
    assert!(
        recovery.entries.is_empty(),
        "ordinary child membership cannot authorize its URL-filter-bypassing final edge"
    );
}

#[test]
fn selector_applies_only_its_selected_score_child() {
    let nodes = [node("a"), node("b")];
    let gm = GroupManager::new(
        &[
            group("left", &nodes[..1]),
            group("right", &nodes[1..]),
            selector_with_children("parent", &[], &["left", "right"]),
        ],
        &nodes,
    );
    let visits = |g| {
        gm.score_verification_counters(g, SelectionNetwork::Tcp)
            .provisional_selections
    };
    for (chosen, other, id) in [
        ("right", "left", nodes[1].id),
        ("left", "right", nodes[0].id),
    ] {
        gm.set_selector_choice("parent", chosen, crate::group::SelectorNetworks::Both)
            .unwrap();
        let before = (visits(chosen), visits(other));
        let ctx = context("site", IpVersion::V4);
        let plan = gm.selection_plan_for_target("parent", &ctx);
        assert_eq!(plan.entries[0].node.id, id);
        assert_eq!((visits(chosen), visits(other)), (before.0 + 1, before.1));
    }
}

fn trip(gm: &GroupManager, group: &str, id: Uuid, ctx: &ScoreSelectionContext, at: Instant) {
    for _ in 0..3 {
        gm.score_route_for_group(group, id, ctx.clone())
            .unwrap()
            .admit(at)
            .unwrap()
            .finish(ScoreOutcome::NodeFailure, false, false, at);
    }
}

#[test]
fn all_tripped_tcp_ranks_and_admits_without_recovery_or_duplicate_metrics() {
    let nodes = [node("a"), node("b"), node("c"), node("d"), node("dead")];
    let alive = Arc::new(crate::alive::AliveDialerSet::new());
    let gm = GroupManager::with_alive_set(&[group("g", &nodes)], &nodes, Some(alive.clone()));
    let ctx = context("example", IpVersion::V4);
    let now = Instant::now();
    alive.apply_signal(ForceDown(nodes[4].id, ProbeDomain::Tcp, IpVersion::V4));
    gm.selection_plan_for_target("g", &ctx);
    for (i, n) in nodes[..4].iter().enumerate() {
        let age = [310, 1, 2, 2][i];
        trip(&gm, "g", n.id, &ctx, now - Duration::from_secs(age));
    }
    gm.score_route_for_group("g", nodes[0].id, ctx.clone())
        .unwrap()
        .admit(now)
        .unwrap()
        .finish(ScoreOutcome::NodeFailure, false, false, now);
    let shard = gm.shard("g", ctx.network).unwrap();
    let first = nodes[2].id.min(nodes[3].id);
    let second = nodes[2].id.max(nodes[3].id);
    let admit = |plan: ScoreSelectionPlan<'_>, id| {
        let [entry] = plan.entries.as_slice() else {
            panic!("expected one TCP leaf")
        };
        assert_eq!(entry.node.id, id);
        entry.feedback.as_ref().unwrap().admit(now).unwrap()
    };
    let pick = |id| admit(gm.selection_plan_for_target("g", &ctx), id);
    pick(first).finish(ScoreOutcome::Success, true, true, now);
    let (counts, coverage, budgets, backoff) = {
        let s = shard.lock();
        (
            s.counts,
            s.coverage,
            s.recovery_starts,
            s.recovery_order(first),
        )
    };
    let starts = gm.score_state().root_business_starts();
    let (selected, v) = gm.score_verification_for_network("g", ctx.network).unwrap();
    assert_eq!(selected, None);
    assert_eq!(v.next_action, ScoreValidationAction::Backoff);
    assert_eq!(v.question, ScoreEvidenceQuestion::Recovery);
    assert_eq!((v.candidate_count, v.evaluated_count), (4, 4));

    let flow = pick(first);
    let origin = flow.origin();
    flow.finish(ScoreOutcome::NodeFailure, false, false, now);
    let rotated = gm.peek_selection("g", ctx.network).unwrap();
    assert_eq!(rotated.leaf.unwrap().id, second);
    let (retry, _) = gm.score_retry_dial_plan("g", &ctx, first, &[], &origin);
    admit(retry, second).finish(ScoreOutcome::Success, true, true, now);
    assert_eq!(gm.score_state().root_business_starts() - starts, 1);
    let s = shard.lock();
    assert_eq!(s.recovery_order(first), backoff);
    assert_eq!(s.recovery_order(second), backoff);
    assert_eq!(s.recovery_starts, budgets);
    assert_eq!(
        s.coverage.provisional_selections,
        coverage.provisional_selections + 2
    );
    // The explicit retry accounts its three remaining eligible leaves separately.
    assert_eq!(
        s.counts.fail_streak_excluded - counts.fail_streak_excluded,
        4 + 3
    );
    assert_eq!(s.counts.dead_filtered - counts.dead_filtered, 2);
    drop(s);

    pick(second).finish(ScoreOutcome::Success, true, true, now);
    assert_eq!(shard.lock().recovery_order(second), (0, None));
    assert_eq!(shard.lock().winner, Some(second));
    let healthy = pick(second);
    let retry = gm.score_retry_plan_for_target("g", &ctx, second, &[], &healthy.origin());
    assert!(retry.entries.is_empty());
}

#[test]
fn tripped_parent_reuses_each_load_balance_pick_and_its_trace_once() {
    use crate::group::observation::GroupTrace;
    let nodes = [node("a"), node("b")];
    let child = Group {
        policy: GroupPolicy::LoadBalance,
        ..group("rr", &nodes)
    };
    let parent = group_with_children("g", &[], &["rr"]);
    let gm = GroupManager::new(&[child, parent], &nodes);
    let ctx = context("nested", IpVersion::V4);
    let now = Instant::now();
    for n in &nodes {
        trip(&gm, "g", n.id, &ctx, now);
    }
    for expected in &nodes {
        let mut trace = GroupTrace::default();
        let (_, rows) = gm.selection_candidates_for_target(
            &gm.groups["g"].group,
            &ctx,
            (&mut Vec::new(), Some(&mut trace)),
            0,
            SelectionEffects::Apply,
            Default::default(),
        );
        assert_eq!(rows[0].node.id, expected.id);
        assert_eq!(
            trace
                .captured
                .decisions
                .iter()
                .map(|d| d.group_name.as_str())
                .collect::<Vec<_>>(),
            ["g", "rr"]
        );
        assert!(!trace.captured.truncated);
        let rr = &trace.captured.decisions[1];
        assert_eq!(
            rr.candidates
                .iter()
                .find(|c| c.facts.selected)
                .unwrap()
                .facts
                .leaf_node_id,
            Some(expected.id)
        );
    }
}

#[test]
fn fallback_respects_final_pin_health_family_and_udp() {
    let nodes = [
        node("a"),
        node("b"),
        Node::from_share_link("socks5://127.0.0.1:3001#last").unwrap(),
    ];
    let now = Instant::now();
    for (final_name, v4_healthy, family, name) in [
        (Some("direct"), false, IpVersion::V6, "direct"),
        (None, true, IpVersion::V4, "b"),
        (Some("last"), false, IpVersion::V4, "last"),
        (None, false, IpVersion::V6, "a"),
    ] {
        let group = Group {
            final_outbound: final_name.map(str::to_owned),
            ..group("g", &nodes[..2])
        };
        let alive = Arc::new(crate::alive::AliveDialerSet::new());
        let gm = GroupManager::with_alive_set(&[group], &nodes, Some(alive.clone()));
        let ctx = ScoreSelectionContext {
            health_family: IpVersion::V6,
            ..context("v6", IpVersion::V6)
        };
        for n in &nodes[1..] {
            alive.apply_signal(ForceDown(n.id, ProbeDomain::Tcp, IpVersion::V6));
        }
        trip(&gm, "g", nodes[0].id, &ctx, now);
        if !v4_healthy {
            trip(&gm, "g", nodes[1].id, &ctx, now);
        }
        let (plan, _) = gm.dial_plan_for_target("g", &ctx, None);
        assert_eq!(
            (plan.health_family, plan.entries[0].node.name.as_str()),
            (family, name)
        );
        plan.entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .admit(now)
            .unwrap();
        if final_name.is_none() {
            gm.publish_override(
                "g",
                &crate::group::SelectorMember::Node(nodes[1].id),
                crate::group::SelectorNetworks::Tcp,
            )
            .unwrap()
            .run_callbacks();
            assert!(gm.selection_plan_for_target("g", &ctx).entries.is_empty());
        }
    }
    let alive = Arc::new(crate::alive::AliveDialerSet::new());
    let gm = GroupManager::with_alive_set(&[group("g", &nodes[..1])], &nodes, Some(alive.clone()));
    let ctx = context("sole", IpVersion::V4);
    let udp = ScoreSelectionContext::aggregate(
        SelectionNetwork::Udp,
        ProbeDomain::DataUdp,
        IpVersion::V4,
    );
    trip(&gm, "g", nodes[0].id, &ctx, now);
    trip(&gm, "g", nodes[0].id, &udp, now);
    alive.apply_signal(ForceDown(nodes[0].id, ProbeDomain::Tcp, IpVersion::V4));
    let plan = gm.selection_plan_for_target("g", &ctx);
    assert_eq!(plan.entries[0].node.id, nodes[0].id);
    let origin = plan.entries[0]
        .feedback
        .as_ref()
        .unwrap()
        .admit(now)
        .unwrap()
        .origin();
    assert!(origin.rebind(udp.clone()).unwrap().admit(now).is_err());
    assert!(gm.selection_plan_for_target("g", &udp).entries.is_empty());
}

#[test]
fn nested_score_defers_membership_and_does_not_lend_fallback_to_a_healthy_child() {
    let nodes = [node("a"), node("b")];
    let gm = GroupManager::new(
        &[
            group_with_children("root", &nodes[1..], &["child"]),
            group("child", &nodes[..1]),
        ],
        &nodes,
    );
    let ctx = context("nested", IpVersion::V4);
    let now = Instant::now();
    gm.selection_plan_for_target("root", &ctx);
    trip(&gm, "root", nodes[0].id, &ctx, now - Duration::from_secs(1));
    trip(&gm, "root", nodes[1].id, &ctx, now);
    let parent = gm.shard("root", ctx.network).unwrap();
    let epoch = parent.lock().epoch;
    let plan = gm.selection_plan_for_target("root", &ctx);
    let held = plan.entries[0]
        .feedback
        .as_ref()
        .unwrap()
        .admit(now)
        .unwrap()
        .origin();
    let sibling = gm.selection_plan_for_target("root", &ctx).entries.remove(0);
    sibling.feedback.unwrap().admit(now).unwrap();
    trip(&gm, "child", nodes[0].id, &ctx, now);
    assert!(held.rebind(ctx.clone()).unwrap().admit(now).is_err());
    let plan = gm.selection_plan_for_target("root", &ctx);
    assert_eq!(plan.entries[0].node.id, nodes[0].id);
    plan.entries[0]
        .feedback
        .as_ref()
        .unwrap()
        .admit(now)
        .unwrap();
    let p = parent.lock();
    assert_eq!(p.epoch, epoch);
    assert!(p.contains(nodes[0].id));
}

#[test]
fn fallback_restores_trace_budget_before_replaying_children() {
    use crate::group::{GroupMember, observation::GroupTrace};
    let nodes = [node("a"), node("b")];
    let gm = GroupManager::new(
        &[
            group_with_children("root", &[], &["child"]),
            group("child", &nodes),
        ],
        &nodes,
    );
    let ctx = context("trace", IpVersion::V4);
    let root = &gm.groups["root"].group;
    for n in &nodes {
        trip(&gm, "child", n.id, &ctx, Instant::now());
    }
    let mut trace = GroupTrace::default();
    GroupTrace::decision(
        Some(&mut trace),
        root,
        IpVersion::V4,
        SelectionEffects::Peek,
        |t| {
            let t = t.unwrap();
            for _ in 0..253 {
                t.member(
                    GroupMember::Node(&nodes[0]),
                    Some(&nodes[0]),
                    Some(true),
                    "earlier",
                );
            }
        },
    );
    let (_, rows) = gm.selection_candidates_for_target(
        root,
        &ctx,
        (&mut Vec::new(), Some(&mut trace)),
        0,
        SelectionEffects::Apply,
        Default::default(),
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(
        trace
            .captured
            .decisions
            .iter()
            .map(|d| d.candidates.len())
            .collect::<Vec<_>>(),
        [253, 1, 2]
    );
    assert!(!trace.captured.truncated);
}

#[test]
fn rejected_subgroups_do_not_fund_replay_when_a_healthy_sibling_wins() {
    use super::super::selection::{ScoreSelectionRules, TcpFallbackMode};
    if crate::bootstrap::run_global_test_in_child(
        "group::score::tests::selection::rejected_subgroups_do_not_fund_replay_when_a_healthy_sibling_wins",
    ) {
        return;
    }
    let nodes = [node("a"), node("b"), node("healthy")];
    let url = "http://127.0.0.1/custom";
    let mut groups: Vec<_> = (0..8)
        .map(|i| Group {
            policy: GroupPolicy::LoadBalance,
            ..group(&format!("lb-{i}"), &nodes[..2])
        })
        .collect();
    let children: Vec<_> = groups.iter().map(|g| g.name.clone()).collect();
    groups.push(Group {
        check_url: Some(url.into()),
        groups: children.clone(),
        ..group("root", &nodes[2..])
    });
    let alive = Arc::new(crate::alive::AliveDialerSet::new());
    let gm = GroupManager::with_alive_set(&groups, &nodes, Some(alive.clone()));
    alive.sync_group_check_urls(&[("root".into(), url.into())]);
    for child in &children {
        for _ in 0..3 {
            alive.record_url_probe_failure(child, url);
        }
    }
    let ctx = context("mixed", IpVersion::V4);
    let select = |tcp_fallback| {
        let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
        let (_, rows) = gm.selection_candidates_for_target(
            &gm.groups["root"].group,
            &ctx,
            (&mut Vec::new(), None),
            0,
            SelectionEffects::Apply,
            ScoreSelectionRules {
                tcp_fallback,
                ..Default::default()
            },
        );
        let d = region.change();
        assert_eq!(rows[0].node.id, nodes[2].id);
        (d.allocations, d.reallocations, d.bytes_allocated)
    };
    select(TcpFallbackMode::Standard);
    assert_eq!(
        select(TcpFallbackMode::Standard),
        select(TcpFallbackMode::NoFallback)
    );
    for child in children {
        assert_eq!(
            gm.lb_counters[&child][SelectionNetwork::Tcp.slot()].load(Ordering::Relaxed),
            3
        );
    }
}
