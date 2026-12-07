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
