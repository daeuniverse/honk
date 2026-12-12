use super::*;
use crate::alive::HealthSignal::ForceDown;
#[test]
fn nested_score_groups_keep_the_target_and_complete_attribution_path() {
    let nodes = [node("a"), node("b")];
    let child = group("child", &nodes);
    let mut parent = group("parent", &[]);
    parent.groups.push("child".into());
    let manager = super::super::super::GroupManager::new(&[child, parent], &nodes);
    let context = context("example.com", IpVersion::V6);

    let plan = manager.selection_plan_for_target("parent", &context);
    assert_eq!(plan.entries.len(), 1);
    assert_eq!(plan.entries[0].selection_chain, ["parent", "child", "a"]);
    let feedback = plan.entries[0].feedback.as_ref().unwrap();
    assert_eq!(
        feedback
            .attributions()
            .map(|attribution| attribution.group.as_str())
            .collect::<Vec<_>>(),
        ["parent", "child"]
    );
    let f = feedback.admit(Instant::now()).unwrap();
    f.replied(Instant::now());
    f.finish(ScoreOutcome::Success, true, true, Instant::now());
    for group in ["parent", "child"] {
        assert_eq!(
            manager
                .score_budget_counters(group, SelectionNetwork::Tcp)
                .business_starts,
            1
        );
    }
    assert_eq!(manager.score_state().root_business_starts(), 1);
}

#[test]
fn speculative_settlement_requires_closed_published_nested_members() {
    let nodes = [node("leaf")];
    let child = group("child", &nodes);
    let mut parent = group("parent", &[]);
    parent.groups.push("child".into());
    let manager = GroupManager::new(&[child, parent], &nodes);
    let ctx = context("resolver.example", IpVersion::V4);
    let route = |speculative| {
        manager
            .dial_plan_with_routes("parent", &ctx, None, false, speculative)
            .0
            .entries
            .remove(0)
            .feedback
            .unwrap()
    };
    let now = Instant::now();
    assert!(
        route(true).speculate(now).is_err(),
        "preview installed or authorized a temporary pool"
    );
    drop(route(false));
    let receipt = || route(true).speculate(now);
    drop(receipt().unwrap());
    assert_eq!(manager.score_state().root_business_starts(), 0);
    assert!(
        receipt()
            .unwrap()
            .settle(ScoreOutcome::Success, Some(now), Some(now), Some(now), now)
    );
    assert_eq!(manager.score_state().root_business_starts(), 1);
    let stale = receipt().unwrap();
    assert!(
        receipt()
            .unwrap()
            .settle(ScoreOutcome::NodeFailure, None, None, None, now)
    );
    let shard = manager.shard("child", SelectionNetwork::Tcp).unwrap();
    assert_eq!(shard.lock().members[&nodes[0].id].failures, 1);
    assert_eq!(manager.score_state().root_business_starts(), 1);
    let selected = route(true);
    for _ in 0..2 {
        assert!(selected.speculate(now).unwrap().settle(
            ScoreOutcome::NodeFailure,
            None,
            None,
            None,
            now
        ));
    }
    let recovery_due = now + Duration::from_secs(301);
    assert!(shard.lock().members[&nodes[0].id].due(recovery_due));
    assert!(
        selected.speculate(recovery_due).is_err(),
        "non-closed child received speculative admission"
    );
    assert!(
        shard.lock().members[&nodes[0].id].due(recovery_due),
        "speculation consumed the recovery lease"
    );
    shard
        .lock()
        .members
        .get_mut(&nodes[0].id)
        .unwrap()
        .incarnation += 1;
    assert!(!stale.settle(ScoreOutcome::NodeFailure, None, None, None, now));
    assert_eq!(shard.lock().members[&nodes[0].id].failures, 3);
}

#[test]
fn score_route_for_node_merges_nested_score_memberships_once() {
    let leaf = node("leaf");
    let other = node("other");
    let child = group("child", std::slice::from_ref(&leaf));
    let mut bridge = group("bridge", std::slice::from_ref(&leaf));
    bridge.policy = GroupPolicy::Selector;
    let mut parent = group("parent", std::slice::from_ref(&leaf));
    parent.groups = vec!["child".into(), "bridge".into()];
    let manager = super::super::super::GroupManager::new(
        &[
            child,
            bridge,
            parent,
            group("unrelated", std::slice::from_ref(&other)),
        ],
        &[leaf.clone(), other],
    );

    let feedback = manager
        .score_route_for_node(
            leaf.id,
            ScoreSelectionContext::aggregate(
                SelectionNetwork::Tcp,
                ProbeDomain::Tcp,
                IpVersion::V4,
            ),
        )
        .expect("nested Honk memberships must produce feedback");
    let mut groups = feedback
        .attributions()
        .map(|attribution| attribution.group.as_str())
        .collect::<Vec<_>>();
    groups.sort_unstable();
    assert_eq!(groups, ["child", "parent"]);
}

#[test]
fn nested_final_feedback_reaches_score_ancestors_and_probe_membership() {
    let nodes = [node("dead"), node("backup"), node("outside")];
    let mut child = group("child", &nodes[..1]);
    child.final_outbound = Some("terminal".into());
    let terminal = group("terminal", &nodes[1..2]);
    let bridge = selector_with_children("bridge", &[], &["child"]);
    let outer = group_with_children("outer", &[], &["bridge"]);
    let alive = Arc::new(super::super::super::AliveDialerSet::new());
    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        alive.apply_signal(ForceDown(nodes[0].id, domain, IpVersion::V4));
    }
    let manager = super::super::super::GroupManager::with_alive_set(
        &[
            outer,
            bridge,
            child,
            terminal,
            group("unrelated", &nodes[2..]),
        ],
        &nodes,
        Some(alive),
    );
    let target = ScoreSelectionContext {
        network: SelectionNetwork::Udp,
        probe_domain: ProbeDomain::DataUdp,
        ..context("nested-final.example", IpVersion::V4)
    };
    let plan = manager.selection_plan_for_target("outer", &target);
    assert_eq!(plan.entries[0].node.id, nodes[1].id);
    assert_eq!(
        plan.entries[0].selection_chain,
        ["outer", "bridge", "child", "terminal", "backup"]
    );
    let flow = plan.entries[0]
        .feedback
        .as_ref()
        .unwrap()
        .admit(Instant::now())
        .unwrap();
    flow.replied(Instant::now());
    flow.finish(ScoreOutcome::Success, true, true, Instant::now());
    for name in ["outer", "child", "terminal"] {
        assert_eq!(
            manager
                .score_budget_counters(name, SelectionNetwork::Udp)
                .business_starts,
            1
        );
    }
    assert_eq!(
        manager
            .score_budget_counters("unrelated", SelectionNetwork::Udp)
            .business_starts,
        0
    );
    let feedback = manager.score_route_for_node(nodes[1].id, target).unwrap();
    let mut groups: Vec<_> = feedback
        .attributions()
        .map(|entry| entry.group.as_str())
        .collect();
    groups.sort_unstable();
    assert_eq!(groups, ["child", "outer", "terminal"]);
}
#[test]
fn nested_score_last_resort_keeps_child_attribution() {
    let leaf = node("leaf");
    let alive = Arc::new(super::super::super::AliveDialerSet::new());
    alive.apply_signal(ForceDown(leaf.id, ProbeDomain::Tcp, IpVersion::V4));
    let child = group("child", std::slice::from_ref(&leaf));
    let mut parent = group("parent", &[]);
    parent.groups.push(child.name.clone());
    let manager = super::super::super::GroupManager::with_alive_set(
        &[child, parent],
        std::slice::from_ref(&leaf),
        Some(alive),
    );
    let plan =
        manager.selection_plan_for_target("parent", &context("last-resort.example", IpVersion::V4));
    assert_eq!(plan.entries.len(), 1);
    assert_eq!(
        plan.entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .attributions()
            .map(|attribution| attribution.group.as_str())
            .collect::<Vec<_>>(),
        ["parent", "child"]
    );
}

#[test]
fn deep_score_last_resort_keeps_every_attribution() {
    let leaf = node("leaf");
    let alive = Arc::new(super::super::super::AliveDialerSet::new());
    alive.apply_signal(ForceDown(leaf.id, ProbeDomain::Tcp, IpVersion::V4));
    let child = group("child", std::slice::from_ref(&leaf));
    let mut middle = group("middle", &[]);
    middle.groups.push(child.name.clone());
    let mut outer = group("outer", &[]);
    outer.groups.push(middle.name.clone());
    let manager = super::super::super::GroupManager::with_alive_set(
        &[child, middle, outer],
        std::slice::from_ref(&leaf),
        Some(alive),
    );

    let plan = manager.selection_plan_for_target("outer", &context("deep.example", IpVersion::V4));
    assert_eq!(
        plan.entries[0].selection_chain,
        ["outer", "middle", "child", "leaf"]
    );
    assert_eq!(
        plan.entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .attributions()
            .map(|attribution| attribution.group.as_str())
            .collect::<Vec<_>>(),
        ["outer", "middle", "child"]
    );
}

#[test]
fn selector_tcp_last_resort_keeps_the_chosen_member_chain() {
    let leaf = node("leaf");
    let alive = Arc::new(super::super::super::AliveDialerSet::new());
    alive.apply_signal(ForceDown(leaf.id, ProbeDomain::Tcp, IpVersion::V4));
    let child = group("child", std::slice::from_ref(&leaf));
    let mut parent = selector_with_children("parent", std::slice::from_ref(&leaf), &["child"]);
    parent.default = Some("child".into());
    let manager = super::super::super::GroupManager::with_alive_set(
        &[child, parent],
        std::slice::from_ref(&leaf),
        Some(alive),
    );
    let plan =
        manager.selection_plan_for_target("parent", &context("last-resort.example", IpVersion::V4));
    assert_eq!(plan.entries[0].selection_chain, ["parent", "child", "leaf"]);
    assert_eq!(
        plan.entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .attributions()
            .map(|attribution| attribution.group.as_str())
            .collect::<Vec<_>>(),
        ["child"],
    );
}

#[test]
fn duplicate_direct_leaf_stays_direct_on_last_resort() {
    let leaf = node("leaf");
    let alive = Arc::new(super::super::super::AliveDialerSet::new());
    alive.apply_signal(ForceDown(leaf.id, ProbeDomain::Tcp, IpVersion::V4));
    let child = group("child", std::slice::from_ref(&leaf));
    let mut parent = group("parent", std::slice::from_ref(&leaf));
    parent.groups.push(child.name.clone());
    let manager = super::super::super::GroupManager::with_alive_set(
        &[child, parent],
        std::slice::from_ref(&leaf),
        Some(alive),
    );

    let plan =
        manager.selection_plan_for_target("parent", &context("last-resort.example", IpVersion::V4));
    assert_eq!(plan.entries[0].selection_chain, ["parent", "leaf"]);
    assert_eq!(
        plan.entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .attributions()
            .map(|attribution| attribution.group.as_str())
            .collect::<Vec<_>>(),
        ["parent"]
    );
}

#[test]
fn compact_outcome_finds_nested_io_errors() {
    let error = anyhow::Error::new(io::Error::new(io::ErrorKind::TimedOut, "secret target"))
        .context("outer context");
    assert_eq!(ScoreOutcome::from_error(&error), ScoreOutcome::Timeout);
    let rejection =
        anyhow::Error::new(crate::proxy::PacketRejection::Policy).context("outer context");
    assert_eq!(ScoreOutcome::from_error(&rejection), ScoreOutcome::Rejected);
    let io_rejection = anyhow::Error::new(std::io::Error::from(
        crate::proxy::PacketRejection::InvalidSize,
    ))
    .context("outer context");
    assert_eq!(
        ScoreOutcome::from_error(&io_rejection),
        ScoreOutcome::Rejected
    );
}

#[test]
fn urltest_retry_plan_keeps_the_group_in_the_selection_chain() {
    let nodes = [node("a"), node("b")];
    let mut auto = group("auto", &nodes);
    auto.policy = honk_config::group::GroupPolicy::URLTest;
    let manager = super::super::super::GroupManager::new(std::slice::from_ref(&auto), &nodes);

    let context = context("retry.example", IpVersion::V4);
    let ordinary = manager.selection_plan_for_target("auto", &context);
    let retry = manager.urltest_retry_dial_plan("auto", &context, None).0;

    assert_eq!(ordinary.entries[0].selection_chain[0], "auto");
    for entry in &retry.entries {
        assert_eq!(
            entry.selection_chain[0], "auto",
            "the retry plan promises the same chain as an ordinary plan"
        );
    }
}

#[test]
fn affinity_projected_child_rejects_speculation_even_for_a_committed_leaf() {
    use crate::alive::{AliveDialerSet, HealthSignal::ForceDown};
    use crate::group::{
        SelectionNetwork::{Tcp, Udp},
        SelectorMember, SelectorNetworks,
    };
    let nodes = [node("a"), node("b"), node("c")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[
            group_with_children("parent", &[], &["child"]),
            group("child", &nodes),
        ],
        &nodes,
        Some(alive.clone()),
    );
    let ctx = ScoreSelectionContext::aggregate(Udp, ProbeDomain::DataUdp, IpVersion::V4);
    let route = |spec| {
        m.dial_plan_with_routes("parent", &ctx, None, false, spec)
            .0
            .entries[0]
            .feedback
            .clone()
            .unwrap()
    };
    let now = Instant::now();
    m.selection_plan_for_target("parent", &context("web", IpVersion::V4));
    assert!(route(true).speculate(now).is_err());
    for name in ["parent", "child"] {
        assert!(m.shard(name, Udp).unwrap().lock().hot.is_empty());
    }
    route(false).admit(now).unwrap();
    assert!(route(true).speculate(now).is_ok());
    for d in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        alive.apply_signal(ForceDown(nodes[2].id, d, IpVersion::V4));
    }
    let snapshot = || {
        ["parent", "child"].map(|name| {
            let s = m.shard(name, Udp).unwrap().lock();
            (s.epoch, s.winner, s.coverage, s.counts, s.starts)
        })
    };
    let before = snapshot();
    assert!(route(true).speculate(now).is_err());
    assert_eq!(snapshot(), before);
    m.publish_override(
        "child",
        &SelectorMember::Node(nodes[1].id),
        SelectorNetworks::Tcp,
    )
    .unwrap()
    .run_callbacks();
    let plan = m.dial_plan_with_routes("parent", &ctx, None, false, true).0;
    assert_eq!(plan.entries[0].node.id, nodes[1].id);
    assert_eq!(snapshot(), before);
    route(false).admit(now).unwrap();
    assert_eq!(
        m.shard("child", Udp).unwrap().lock().winner,
        Some(nodes[1].id)
    );
    assert_eq!(
        m.shard("parent", Tcp).unwrap().lock().winner,
        Some(nodes[0].id)
    );
}

#[test]
fn temporary_child_choice_requires_the_original_parent_slot() {
    let nodes = [node("a"), node("b")];
    let [a, b] = nodes.each_ref().map(|n| n.id);
    let groups = [
        group_with_children("parent", &[], &["child"]),
        group("child", &nodes),
    ];
    let manager = GroupManager::new(&groups, &nodes);
    let ctx = context("avoid.example", IpVersion::V4);
    let select = || manager.selection_plan_for_target("parent", &ctx);
    assert_eq!(select().entries[0].node.id, a);
    let parent = manager.shard("parent", ctx.network).unwrap();
    let epoch = parent.lock().epoch;
    let now = Instant::now();
    for _ in 0..2 {
        manager
            .score_route_for_group("child", a, ctx.clone())
            .unwrap()
            .admit(now)
            .unwrap()
            .finish(ScoreOutcome::TargetFailure, true, false, now);
    }
    let pick = || {
        let entry = select().entries.pop().unwrap();
        assert_eq!(entry.selection_chain, ["parent", "child", "b"]);
        let route = entry.feedback.unwrap();
        assert_eq!(
            route
                .attributions()
                .map(|a| (a.group.as_str(), a.node_id))
                .collect::<Vec<_>>(),
            [("parent", b), ("child", b)]
        );
        route
    };
    let held = pick();
    let admitted = pick().admit(now).unwrap();
    admitted.replied(now);
    let rebound = admitted.origin().rebind(ctx.clone()).unwrap();
    admitted.finish(ScoreOutcome::Success, true, true, now);
    let before = parent.lock().coverage;
    assert!(pick().speculate(now).is_err());
    {
        let mut s = parent.lock();
        assert_eq!(s.coverage.usable_selections, before.usable_selections + 1);
        assert_eq!((s.hot.len(), s.epoch, s.winner), (1, epoch, Some(a)));
        assert!(s.contains(a) && !s.contains(b));
        // Revoke just the parent anchor. The child and both circuits remain available.
        s.install(Vec::new(), None, now);
    }
    assert!(
        held.admit(now).is_err(),
        "withdrawn anchor admitted the temporary leaf"
    );
    assert!(rebound.admit(now).is_err());
    assert_eq!(pick().admit(now).unwrap().origin().attributions().len(), 2);
}

#[test]
fn temporary_child_choice_rechecks_both_circuits_and_parent_avoidance() {
    let nodes = [node("a"), node("b")];
    let [a, b] = nodes.each_ref().map(|n| n.id);
    for (blocked, outcome) in [
        (a, ScoreOutcome::NodeFailure),
        (b, ScoreOutcome::NodeFailure),
        (b, ScoreOutcome::TargetFailure),
    ] {
        let manager = GroupManager::new(
            &[group_with_children("p", &[], &["c"]), group("c", &nodes)],
            &nodes,
        );
        let ctx = context("avoid.example", IpVersion::V4);
        let now = Instant::now();
        let pick = || manager.selection_plan_for_target("p", &ctx);
        assert_eq!(pick().entries[0].node.id, a);
        for _ in 0..2 {
            manager
                .score_route_for_group("c", a, ctx.clone())
                .unwrap()
                .admit(now)
                .unwrap()
                .finish(ScoreOutcome::TargetFailure, true, false, now);
        }
        let held = pick().entries.pop().unwrap().feedback.unwrap();
        for _ in 0..3 {
            manager
                .score_route_for_group("p", blocked, ctx.clone())
                .unwrap()
                .admit(now)
                .unwrap()
                .finish(outcome, true, false, now);
        }
        assert!(held.admit(now + Duration::from_secs(301)).is_err());
        assert!(pick().entries.is_empty());
        assert_eq!(
            manager
                .shard("p", ctx.network)
                .unwrap()
                .lock()
                .recovery_starts,
            0
        );
    }
}
