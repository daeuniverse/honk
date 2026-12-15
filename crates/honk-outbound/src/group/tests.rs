use super::*;
use crate::alive::HealthSignal::{
    ForceDown, ProbeFailure, ProbeSuccess, TrafficFailure, TrafficSuccess,
};

mod exit;

mod observation;
mod selector_networks;
mod udp_selection;

#[test]
fn diagnostic_peek_does_not_rotate_or_guess_nested_automatic_groups() {
    let nodes = [make_node(nid("a"), "a"), make_node(nid("b"), "b")];
    let groups = [
        make_group(
            "rr",
            GroupPolicy::LoadBalance,
            nodes.iter().map(|n| n.id).collect(),
        ),
        make_group(
            "cold",
            GroupPolicy::URLTest,
            nodes.iter().map(|n| n.id).collect(),
        ),
        make_subgroup("parent", GroupPolicy::Selector, &["rr"]),
        make_subgroup("nested", GroupPolicy::Selector, &["cold"]),
    ];
    let m = GroupManager::new(&groups, &nodes);
    let untouched = GroupManager::new(&groups, &nodes);
    for name in ["rr", "cold", "parent", "nested"] {
        assert!(m.peek_tcp_target(name, IpVersion::V4).is_none());
    }
    assert_eq!(
        m.select_node("rr").unwrap().id,
        untouched.select_node("rr").unwrap().id
    );
    assert!(
        m.get_urltest_selection_for_network("cold", SelectionNetwork::Tcp)
            .is_none()
    );
}

#[test]
fn direct_selector_plan_fast_path_preserves_choice_default_and_health() {
    let a = make_node(nid("plan-a"), "plan-a");
    let b = make_node(nid("plan-b"), "plan-b");
    let mut group = make_group("plan-selector", GroupPolicy::Selector, vec![a.id, b.id]);
    group.default = Some(b.name.clone());
    let alive = Arc::new(AliveDialerSet::new());
    let manager = GroupManager::with_alive_set(&[group], &[a, b], Some(Arc::clone(&alive)));

    assert_eq!(
        manager
            .selection_plan_for_domain("plan-selector", ProbeDomain::Tcp, IpVersion::V4)
            .nodes[0]
            .name,
        "plan-b"
    );
    manager
        .set_selector_choice(
            "plan-selector",
            "plan-a",
            crate::group::SelectorNetworks::Both,
        )
        .unwrap();
    assert_eq!(
        manager
            .selection_plan_for_domain("plan-selector", ProbeDomain::Tcp, IpVersion::V4)
            .nodes[0]
            .name,
        "plan-a"
    );
    alive.apply_signal(ForceDown(nid("plan-a"), ProbeDomain::Tcp, IpVersion::V4));
    assert!(
        manager
            .selection_plan_for_domain("plan-selector", ProbeDomain::Tcp, IpVersion::V4)
            .nodes
            .is_empty()
    );
}

#[test]
fn dead_single_leaf_remains_a_tcp_last_resort_only() {
    let node = make_node(nid("last-resort"), "last-resort");
    let single = make_group("single", GroupPolicy::Selector, vec![node.id]);
    let child = make_group("child", GroupPolicy::Selector, vec![node.id]);
    let parent = make_subgroup("parent", GroupPolicy::Selector, &["child"]);
    let alive = Arc::new(AliveDialerSet::new());
    alive.apply_signal(ForceDown(node.id, ProbeDomain::Tcp, IpVersion::V4));
    let manager = GroupManager::with_alive_set(
        &[single.clone(), child.clone(), parent.clone()],
        std::slice::from_ref(&node),
        Some(Arc::clone(&alive)),
    );

    for group in ["single", "parent"] {
        assert_eq!(
            manager
                .selection_plan_for_domain(group, ProbeDomain::Tcp, IpVersion::V4)
                .nodes
                .first()
                .map(|node| node.name.as_str()),
            Some("last-resort")
        );
        assert_eq!(
            manager
                .select_node_for_domain(group, ProbeDomain::Tcp, IpVersion::V4)
                .map(|node| node.name.as_str()),
            Some("last-resort")
        );
    }

    for domain in [ProbeDomain::DnsUdp, ProbeDomain::DataUdp] {
        alive.apply_signal(ForceDown(node.id, domain, IpVersion::V4));
    }
    assert!(
        manager
            .selection_plan_for_domain("single", ProbeDomain::DataUdp, IpVersion::V4)
            .nodes
            .is_empty()
    );

    let mut with_final = single;
    with_final.final_outbound = Some("block".into());
    let manager =
        GroupManager::with_alive_set(&[with_final], std::slice::from_ref(&node), Some(alive));
    assert_eq!(
        manager
            .selection_plan_for_domain("single", ProbeDomain::Tcp, IpVersion::V4)
            .nodes
            .iter()
            .map(|node| node.id)
            .collect::<Vec<_>>(),
        [honk_config::config::BLOCK_NODE_ID],
    );
}

#[test]
fn selector_tcp_last_resort_cannot_escape_an_empty_selected_subgroup() {
    let leaf = make_node(nid("leaf"), "leaf");
    let empty = make_group("empty", GroupPolicy::Selector, vec![]);
    let mut child = make_subgroup("child", GroupPolicy::Selector, &["empty"]);
    child.nodes.push(leaf.id);
    child.default = Some("empty".into());
    let parent = make_subgroup("parent", GroupPolicy::Selector, &["child"]);
    let automatic = make_subgroup("automatic", GroupPolicy::URLTest, &["parent"]);
    let alive = Arc::new(AliveDialerSet::new());
    alive.apply_signal(ForceDown(leaf.id, ProbeDomain::Tcp, IpVersion::V4));
    let manager = GroupManager::with_alive_set(
        &[empty, child, parent, automatic],
        std::slice::from_ref(&leaf),
        Some(alive),
    );
    let context =
        ScoreSelectionContext::aggregate(SelectionNetwork::Tcp, ProbeDomain::Tcp, IpVersion::V4);
    for name in ["child", "parent", "automatic"] {
        assert!(manager.select_node(name).is_none(), "{name}");
        assert!(
            manager
                .selection_plan_for_domain(name, ProbeDomain::Tcp, IpVersion::V4)
                .nodes
                .is_empty(),
            "{name}"
        );
        assert!(
            manager
                .selection_plan_for_target(name, &context)
                .entries
                .is_empty(),
            "{name}"
        );
    }
    manager
        .set_selector_choice("child", "leaf", crate::group::SelectorNetworks::Both)
        .unwrap();
    for name in ["child", "parent", "automatic"] {
        assert_eq!(
            manager.select_node(name).map(|node| node.id),
            Some(leaf.id),
            "{name}"
        );
        assert_eq!(
            manager
                .selection_plan_for_target(name, &context)
                .entries
                .iter()
                .map(|entry| entry.node.id)
                .collect::<Vec<_>>(),
            [leaf.id],
            "{name}"
        );
    }
}

fn nid(name: &str) -> uuid::Uuid {
    uuid::Uuid::new_v5(&honk_config::node::NODE_ID_NAMESPACE, name.as_bytes())
}

fn make_node(id: uuid::Uuid, name: &str) -> Node {
    Node {
        id,
        name: name.into(),
        ..Default::default()
    }
}

fn make_group(name: &str, policy: GroupPolicy, ids: Vec<uuid::Uuid>) -> Group {
    Group {
        name: name.into(),
        policy,
        nodes: ids,
        tolerance: 50,
        ..Default::default()
    }
}

fn make_subgroup(name: &str, policy: GroupPolicy, sub_tags: &[&str]) -> Group {
    let mut g = make_group(name, policy, vec![]);
    g.groups = sub_tags.iter().map(|s| s.to_string()).collect();
    g
}

#[test]
fn test_selector_default_first_member() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let m = GroupManager::new(
        &[make_group("g", GroupPolicy::Selector, vec![n1, n2])],
        &nodes,
    );
    // Without alive_set, all nodes are considered alive.
    let selected = m.select_node("g").unwrap();
    assert_eq!(selected.id, n1);
}

#[test]
fn test_selector_with_default_name() {
    let (n1, n2) = (nid("alpha"), nid("beta"));
    let nodes = vec![make_node(n1, "alpha"), make_node(n2, "beta")];
    let mut group = make_group("g", GroupPolicy::Selector, vec![n1, n2]);
    group.default = Some("beta".into());
    let m = GroupManager::new(&[group], &nodes);
    let selected = m.select_node("g").unwrap();
    assert_eq!(selected.name, "beta");
}

#[test]
fn test_selector_runtime_choice_overrides_default() {
    let (n1, n2, n3) = (nid("a"), nid("b"), nid("c"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b"), make_node(n3, "c")];
    let mut group = make_group("g", GroupPolicy::Selector, vec![n1, n2, n3]);
    group.default = Some("b".into());
    let m = GroupManager::new(&[group], &nodes);
    m.set_selector_choice("g", "c", crate::group::SelectorNetworks::Both)
        .unwrap();
    let selected = m.select_node("g").unwrap();
    assert_eq!(selected.name, "c");
}

#[test]
fn selector_choice_filtered_by_health_refuses_without_rewriting_choice() {
    let (a, b) = (nid("sel-a"), nid("sel-b"));
    let nodes = vec![make_node(a, "sel-a"), make_node(b, "sel-b")];
    let mut group = make_group("g", GroupPolicy::Selector, vec![a, b]);
    group.default = Some("sel-b".into());
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(&[group], &nodes, Some(alive.clone()));
    m.set_selector_choice("g", "sel-a", crate::group::SelectorNetworks::Both)
        .unwrap();
    alive.apply_signal(ForceDown(a, ProbeDomain::Tcp, IpVersion::V4));

    assert!(
        m.select_node_for_domain("g", ProbeDomain::Tcp, IpVersion::V4)
            .is_none()
    );
    assert_eq!(
        m.get_selector_choice("g", SelectionNetwork::Tcp).as_deref(),
        Some("sel-a"),
        "the stored choice is preserved so recovery restores it"
    );

    alive.apply_signal(TrafficSuccess(a, ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(m.select_node("g").map(|node| node.id), Some(a));
}

#[test]
fn selector_default_filtered_by_health_refuses() {
    let (a, b) = (nid("def-a"), nid("def-b"));
    let nodes = vec![make_node(a, "def-a"), make_node(b, "def-b")];
    let mut group = make_group("gd", GroupPolicy::Selector, vec![a, b]);
    group.default = Some("def-a".into());
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(&[group], &nodes, Some(alive.clone()));
    alive.apply_signal(ForceDown(a, ProbeDomain::Tcp, IpVersion::V4));

    assert!(
        m.select_node_for_domain("gd", ProbeDomain::Tcp, IpVersion::V4)
            .is_none()
    );
}

#[test]
fn selector_warm_node_keeps_dead_nested_choice_and_cold_fallback() {
    let (a, b) = (nid("warm-a"), nid("warm-b"));
    let nodes = vec![make_node(a, "warm-a"), make_node(b, "warm-b")];
    let mut child = make_group("warm-child", GroupPolicy::Selector, vec![a, b]);
    child.default = Some("warm-b".into());
    let parent = make_subgroup("warm-parent", GroupPolicy::Selector, &["warm-child"]);
    let cold = make_group("warm-cold", GroupPolicy::URLTest, vec![a, b]);
    let cold_parent = make_subgroup("warm-cold-parent", GroupPolicy::Selector, &["warm-cold"]);
    let alive = Arc::new(AliveDialerSet::new());
    let manager = GroupManager::with_alive_set(
        &[child, parent, cold, cold_parent],
        &nodes,
        Some(alive.clone()),
    );

    assert_eq!(
        manager
            .selector_warm_node("warm-parent", SelectionNetwork::Tcp)
            .map(|node| node.id),
        Some(b),
        "nested selector defaults resolve within their own membership"
    );
    manager
        .set_selector_choice("warm-child", "warm-a", crate::group::SelectorNetworks::Both)
        .unwrap();
    alive.apply_signal(ForceDown(a, ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(
        manager
            .selector_warm_node("warm-parent", SelectionNetwork::Tcp)
            .map(|node| node.id),
        Some(a),
        "warm ownership retains the configured leaf despite failed health"
    );
    assert_eq!(
        manager
            .selector_warm_node("warm-cold-parent", SelectionNetwork::Tcp)
            .map(|node| node.id),
        Some(b),
        "a cold nested policy falls back to its next production leaf"
    );
}

#[test]
fn selector_warm_node_keeps_duplicate_name_member_identity() {
    let left = make_node(nid("warm-left"), "shared");
    let right = make_node(nid("warm-right"), "shared");
    let left_group = make_group("warm-left-group", GroupPolicy::Selector, vec![left.id]);
    let right_group = make_group("warm-right-group", GroupPolicy::Selector, vec![right.id]);
    let mut left_parent = make_subgroup(
        "warm-left-parent",
        GroupPolicy::Selector,
        &["warm-left-group"],
    );
    left_parent.default = Some("warm-left-group".into());
    let mut right_parent = make_subgroup(
        "warm-right-parent",
        GroupPolicy::Selector,
        &["warm-right-group"],
    );
    right_parent.default = Some("warm-right-group".into());
    let manager = GroupManager::new(
        &[left_group, right_group, left_parent, right_parent],
        &[left.clone(), right.clone()],
    );

    assert_eq!(
        manager
            .selector_warm_node("warm-left-parent", SelectionNetwork::Tcp)
            .map(|node| node.id),
        Some(left.id)
    );
    assert_eq!(
        manager
            .selector_warm_node("warm-right-parent", SelectionNetwork::Tcp)
            .map(|node| node.id),
        Some(right.id)
    );
}

#[test]
fn test_not_found() {
    let n = make_node(nid("x"), "x");
    let m = GroupManager::new(&[make_group("g", GroupPolicy::Selector, vec![n.id])], &[n]);
    assert!(m.select_node("nope").is_none());
    assert!(m.get_group_policy("nope").is_none());
}

#[test]
fn automatic_incumbent_survives_front_insertion_and_equal_failures() {
    let [a, b] = [nid("new"), nid("incumbent")];
    let nodes = [make_node(a, "new"), make_node(b, "incumbent")];
    let alive = Arc::new(AliveDialerSet::new());
    let build = |ids: Vec<_>| {
        GroupManager::with_alive_set(
            &[
                make_group("url", GroupPolicy::URLTest, ids.clone()),
                make_group("fb", GroupPolicy::Fallback, ids),
            ],
            &nodes,
            Some(alive.clone()),
        )
    };
    let old = build(vec![b]);
    for group in ["url", "fb"] {
        assert_eq!(old.select_node(group).unwrap().id, b);
    }
    // Reusing a display tag for a different node must not transfer its seat.
    let other = make_node(nid("replacement"), "incumbent");
    let replacement = GroupManager::new(
        &[
            make_group("url", GroupPolicy::URLTest, vec![other.id]),
            make_group("fb", GroupPolicy::Fallback, vec![other.id]),
        ],
        &[other],
    );
    replacement.migrate_selector_choices_from(&old);
    assert_eq!(replacement.get_urltest_selection("url"), None);
    assert_eq!(replacement.get_fallback_selection("fb"), None);
    let manager = build(vec![a, b]);
    manager.migrate_selector_choices_from(&old);
    let (domain, family) = (ProbeDomain::Tcp, IpVersion::V4);
    let pick = |group| manager.select_node(group).unwrap().id;
    let check = || {
        let cold = manager.peek_selection_plan_for_domain("url", domain, family);
        assert_eq!(cold.mode, SelectionPlanMode::ColdUrlTest);
        assert_eq!(cold.nodes.iter().map(|n| n.id).collect::<Vec<_>>(), [b, a]);
        assert_eq!(pick("url"), b);
        assert_eq!(pick("fb"), b);
    };
    check();
    for id in [a, b] {
        alive.apply_signal(ProbeFailure(id, domain, family));
        alive.record_dial_failure(id, domain, family);
        alive.record_dial_failure(id, domain, family);
        assert!(alive.is_failure_demoted(id, domain, family));
    }
    check();
    for _ in 0..2 {
        alive.apply_signal(ProbeSuccess(a, domain, family, Duration::from_millis(12)));
    }
    alive.apply_signal(ForceDown(b, domain, family));
    assert_eq!(pick("url"), a);
    assert_eq!(pick("fb"), a);
}

#[test]
fn urltest_incumbent_holds_equal_strikes_but_not_a_strictly_better_tier() {
    let [a, b] = [nid("a"), nid("b")];
    let nodes = [make_node(a, "a"), make_node(b, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![a, b])],
        &nodes,
        Some(alive.clone()),
    );
    let (domain, family) = (ProbeDomain::Tcp, IpVersion::V4);
    let pick = || m.select_node("g").unwrap().id;
    let probe =
        |id, ms| alive.apply_signal(ProbeSuccess(id, domain, family, Duration::from_millis(ms)));
    probe(b, 30);
    assert_eq!(pick(), b);
    probe(a, 30);
    for id in [a, b] {
        alive.record_dial_failure(id, domain, family);
        alive.record_dial_failure(id, domain, family);
    }
    assert_eq!(pick(), b);
    probe(a, 200);
    probe(a, 200);
    assert_eq!(pick(), a, "healthy beats a faster demoted incumbent");
    probe(b, 20);
    probe(b, 20);
    assert_eq!(pick(), b, "measured gain exceeds tolerance");
}

#[test]
fn test_urltest_selection() {
    let n = nid("a");
    let nodes = vec![make_node(n, "a")];
    let m = GroupManager::new(&[make_group("g", GroupPolicy::URLTest, vec![n])], &nodes);
    let selected = m.select_node("g").unwrap();
    assert_eq!(selected.id, n);
    assert_eq!(m.get_urltest_selection("g"), Some("a".into()));
}

#[test]
fn test_node_names_in_group() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let m = GroupManager::new(
        &[make_group("g", GroupPolicy::Selector, vec![n1, n2])],
        &nodes,
    );
    let names = m.node_names_in_group("g");
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"a".to_string()));
    assert!(names.contains(&"b".to_string()));
}

#[test]
fn test_persist_callback_on_selector_change() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let m = GroupManager::new(
        &[make_group("g", GroupPolicy::Selector, vec![n1, n2])],
        &nodes,
    );
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    m.set_persist_callback(Some(Arc::new(move |g, network, member| {
        calls2
            .lock()
            .unwrap()
            .push((g.to_string(), network, member.clone()));
    })));

    m.set_selector_choice("g", "a", crate::group::SelectorNetworks::Both)
        .unwrap();
    m.set_selector_choice("g", "a", crate::group::SelectorNetworks::Both)
        .unwrap(); // unchanged → no extra call
    m.set_selector_choice("g", "b", crate::group::SelectorNetworks::Both)
        .unwrap();
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &[
            (
                "g".to_string(),
                SelectionNetwork::Tcp,
                SelectorMember::Node(n1)
            ),
            (
                "g".to_string(),
                SelectionNetwork::Udp,
                SelectorMember::Node(n1)
            ),
            (
                "g".to_string(),
                SelectionNetwork::Tcp,
                SelectorMember::Node(n2)
            ),
            (
                "g".to_string(),
                SelectionNetwork::Udp,
                SelectorMember::Node(n2)
            )
        ]
    );

    // Removing the callback stops persistence.
    m.set_persist_callback(None);
    m.set_selector_choice("g", "a", crate::group::SelectorNetworks::Both)
        .unwrap();
    assert_eq!(calls.lock().unwrap().len(), 4);
}

#[test]
fn selector_change_callback_fires_only_for_effective_choice_changes() {
    let node = make_node(nid("warm-callback"), "warm-callback");
    let manager = GroupManager::new(
        &[make_group(
            "warm-callback-group",
            GroupPolicy::Selector,
            vec![node.id],
        )],
        &[node],
    );
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let callback_calls = Arc::clone(&calls);
    manager.set_selector_change_callback(Some(Arc::new(move || {
        callback_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    })));

    manager
        .set_selector_choice(
            "warm-callback-group",
            "warm-callback",
            crate::group::SelectorNetworks::Both,
        )
        .unwrap();
    manager
        .set_selector_choice(
            "warm-callback-group",
            "warm-callback",
            crate::group::SelectorNetworks::Both,
        )
        .unwrap();
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[test]
fn test_interrupt_callback_selector() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let mut g_on = make_group("on", GroupPolicy::Selector, vec![n1, n2]);
    g_on.interrupt_connections = true;
    let g_off = make_group("off", GroupPolicy::Selector, vec![n1, n2]);
    let m = GroupManager::new(&[g_on, g_off], &nodes);

    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    m.set_interrupt_callback(Some(Arc::new(move |g, _network| {
        calls2.lock().unwrap().push(g.to_string());
    })));

    // interrupt_connections = false → never fires.
    m.set_selector_choice("off", "b", crate::group::SelectorNetworks::Both)
        .unwrap();
    assert!(calls.lock().unwrap().is_empty());

    // interrupt_connections = true → fires on actual changes only.
    m.set_selector_choice("on", "a", crate::group::SelectorNetworks::Both)
        .unwrap();
    m.set_selector_choice("on", "a", crate::group::SelectorNetworks::Both)
        .unwrap(); // unchanged → no interrupt
    m.set_selector_choice("on", "b", crate::group::SelectorNetworks::Both)
        .unwrap();
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &["on".to_string(), "on".to_string()]
    );
}

#[test]
fn test_interrupt_callback_urltest_switch() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let mut group = make_group("g", GroupPolicy::URLTest, vec![n1, n2]);
    group.interrupt_connections = true;
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(&[group], &nodes, Some(alive.clone()));

    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    m.set_interrupt_callback(Some(Arc::new(move |g, _network| {
        calls2.lock().unwrap().push(g.to_string());
    })));

    // 'a' has the lower latency → selected first. First selection is
    // not a change, so no interrupt fires.
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    let sel = m.select_node("g").unwrap();
    assert_eq!(sel.name, "a");
    assert!(calls.lock().unwrap().is_empty());

    // Kill 'a' → next selection switches to 'b' → interrupt fires once.
    alive.apply_signal(ForceDown(nid("a"), ProbeDomain::Tcp, IpVersion::V4));
    let sel = m.select_node("g").unwrap();
    assert_eq!(sel.name, "b");
    assert_eq!(calls.lock().unwrap().as_slice(), &["g".to_string()]);

    m.select_node("g");
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn test_select_marks_group_active() {
    let n = nid("a");
    let nodes = vec![make_node(n, "a")];
    let alive = Arc::new(AliveDialerSet::new());
    alive.register_idle_group("g", &[nid("a")], Some(Duration::from_secs(3600)));
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![n])],
        &nodes,
        Some(alive.clone()),
    );

    // Lazy start: idle before first use, active after selection.
    assert!(alive.is_group_idle("g"));
    m.select_node("g");
    assert!(!alive.is_group_idle("g"));

    // The parallel-dial path also counts as activity.
    alive.register_idle_group("g2", &[nid("a")], Some(Duration::from_millis(50)));
    let m2 = GroupManager::with_alive_set(
        &[make_group("g2", GroupPolicy::URLTest, vec![n])],
        &nodes,
        Some(alive.clone()),
    );
    assert!(alive.is_group_idle("g2"));
    m2.select_nodes_in_order_for_domain("g2", ProbeDomain::Tcp, IpVersion::V4);
    assert!(!alive.is_group_idle("g2"));
}

#[test]
fn idle_selector_suspends_all_but_selected_member() {
    let (a, b) = (nid("a"), nid("b"));
    let nodes = vec![make_node(a, "a"), make_node(b, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    alive.register_idle_group("sel", &[a, b], None);
    let m = GroupManager::with_alive_set(
        &[make_group("sel", GroupPolicy::Selector, vec![a, b])],
        &nodes,
        Some(alive.clone()),
    );
    m.publish_selected_probe_nodes();
    assert!(alive.is_group_idle("sel"));
    assert!(!alive.is_probe_suspended(a));
    assert!(alive.is_probe_suspended(b));

    m.set_selector_choice("sel", "b", crate::group::SelectorNetworks::Both)
        .unwrap();
    assert!(alive.is_probe_suspended(a));
    assert!(!alive.is_probe_suspended(b));
}

/// Authoritative selection (sing-box semantics): the dial path returns
/// exactly the policy pick, not a latency-sorted race list.
#[test]
fn test_selector_dial_list_is_the_chosen_node_only() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::Selector, vec![n1, n2])],
        &nodes,
        Some(alive.clone()),
    );
    // "a" has the better latency, but the manual choice "b" must win.
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(50),
    ));
    m.set_selector_choice("g", "b", crate::group::SelectorNetworks::Both)
        .unwrap();

    let picked = m.select_nodes_in_order_for_domain("g", ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(picked.len(), 1);
    assert_eq!(picked[0].name, "b");
}

/// URLTest: with measurement data the dial list is the single selected
/// node; without any data (cold start) all alive candidates race.
#[test]
fn test_urltest_dial_list_single_when_data_exists_race_when_cold() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![n1, n2])],
        &nodes,
        Some(alive.clone()),
    );

    // Cold start: no latency data — all candidates race.
    let cold = m.select_nodes_in_order_for_domain("g", ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(cold.len(), 2);

    // With measurements, only the best node is dialed.
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(50),
    ));
    let warm = m.select_nodes_in_order_for_domain("g", ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(warm.len(), 1);
    assert_eq!(warm[0].name, "a");
}

#[test]
fn urltest_retry_plan_deduplicates_shared_nested_leaves_before_cap() {
    let (a, b) = (nid("retry-a"), nid("retry-b"));
    let nodes = vec![make_node(a, "retry-a"), make_node(b, "retry-b")];
    let groups = vec![
        make_group("a-1", GroupPolicy::Selector, vec![a]),
        make_group("a-2", GroupPolicy::Selector, vec![a]),
        make_group("a-3", GroupPolicy::Selector, vec![a]),
        make_group("b-1", GroupPolicy::Selector, vec![b]),
        make_subgroup("retry", GroupPolicy::URLTest, &["a-1", "a-2", "a-3", "b-1"]),
    ];
    let alive = Arc::new(AliveDialerSet::new());
    alive.apply_signal(ProbeSuccess(
        a,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        b,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(20),
    ));
    let manager = GroupManager::with_alive_set(&groups, &nodes, Some(alive));
    let context =
        ScoreSelectionContext::aggregate(SelectionNetwork::Tcp, ProbeDomain::Tcp, IpVersion::V4);

    let retry_ids: Vec<_> = manager
        .urltest_retry_dial_plan("retry", &context, None)
        .0
        .entries
        .into_iter()
        .map(|entry| entry.node.id)
        .collect();
    assert_eq!(retry_ids, vec![a, b]);
}

#[test]
fn selection_plan_preserves_authoritative_and_cold_urltest_provenance() {
    let (a, b) = (nid("a"), nid("b"));
    let nodes = vec![make_node(a, "a"), make_node(b, "b")];
    let groups = vec![
        make_group("selector", GroupPolicy::Selector, vec![a, b]),
        make_group("load-balance", GroupPolicy::LoadBalance, vec![a, b]),
        make_group("fallback", GroupPolicy::Fallback, vec![a, b]),
    ];
    let manager = GroupManager::new(&groups, &nodes);
    for group_name in ["selector", "load-balance", "fallback"] {
        let plan =
            manager.selection_plan_for_domain(group_name, ProbeDomain::DataUdp, IpVersion::V4);
        assert_eq!(plan.mode, SelectionPlanMode::Authoritative, "{group_name}");
        assert_eq!(plan.nodes.len(), 1, "{group_name}");
    }

    let alive = Arc::new(AliveDialerSet::new());
    let warm = GroupManager::with_alive_set(
        &[make_group("warm", GroupPolicy::URLTest, vec![a, b])],
        &nodes,
        Some(alive.clone()),
    );
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::DataUdp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    let plan = warm.selection_plan_for_domain("warm", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(plan.mode, SelectionPlanMode::Authoritative);
    assert_eq!(plan.nodes[0].name, "a");

    // A selected cold child contributes its one current leaf. Its cold state
    // must never turn an authoritative parent into a transport race.
    let child = make_group("child", GroupPolicy::URLTest, vec![a, b]);
    let parent = make_subgroup("parent", GroupPolicy::Selector, &["child"]);
    let nested = GroupManager::new(&[child, parent], &nodes);
    let plan = nested.selection_plan_for_domain("parent", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(plan.mode, SelectionPlanMode::Authoritative);
    assert_eq!(
        plan.nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["a"]
    );
}

#[test]
fn selection_plan_cold_urltest_keeps_mode_with_one_udp_eligible_leaf() {
    let (a, b) = (nid("udp-dead"), nid("udp-live"));
    let nodes = vec![make_node(a, "udp-dead"), make_node(b, "udp-live")];
    let alive = Arc::new(AliveDialerSet::new());
    let manager = GroupManager::with_alive_set(
        &[make_group("cold", GroupPolicy::URLTest, vec![a, b])],
        &nodes,
        Some(alive.clone()),
    );
    alive.apply_signal(ForceDown(
        nid("udp-dead"),
        ProbeDomain::DataUdp,
        IpVersion::V4,
    ));
    alive.apply_signal(ForceDown(
        nid("udp-dead"),
        ProbeDomain::DnsUdp,
        IpVersion::V4,
    ));

    let plan = manager.selection_plan_for_domain("cold", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(plan.mode, SelectionPlanMode::ColdUrlTest);
    assert_eq!(
        plan.nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["udp-live"]
    );
}

#[test]
fn selection_plan_ignores_udp_measurement_from_dead_candidate() {
    let (a, b, c) = (
        nid("measured-dead"),
        nid("unmeasured-live-b"),
        nid("unmeasured-live-c"),
    );
    let nodes = vec![
        make_node(a, "measured-dead"),
        make_node(b, "unmeasured-live-b"),
        make_node(c, "unmeasured-live-c"),
    ];
    let alive = Arc::new(AliveDialerSet::new());
    let manager = GroupManager::with_alive_set(
        &[make_group(
            "cold-after-filter",
            GroupPolicy::URLTest,
            vec![a, b, c],
        )],
        &nodes,
        Some(alive.clone()),
    );
    alive.apply_signal(ProbeSuccess(
        nid("measured-dead"),
        ProbeDomain::DataUdp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        alive.apply_signal(ForceDown(nid("measured-dead"), domain, IpVersion::V4));
    }

    let plan =
        manager.selection_plan_for_domain("cold-after-filter", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(plan.mode, SelectionPlanMode::ColdUrlTest);
    assert_eq!(
        plan.nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["unmeasured-live-b", "unmeasured-live-c"]
    );
    assert_eq!(
        manager
            .select_nodes_in_order_for_domain(
                "cold-after-filter",
                ProbeDomain::DataUdp,
                IpVersion::V4,
            )
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["unmeasured-live-b", "unmeasured-live-c"]
    );
}

#[test]
fn test_migrate_selector_choices_from() {
    let (n1, n2, n3) = (nid("a"), nid("b"), nid("c"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b"), make_node(n3, "c")];

    // Old manager: three selector groups with runtime choices.
    let old = GroupManager::new(
        &[
            make_group("keep", GroupPolicy::Selector, vec![n1, n2]),
            make_group("shrunk", GroupPolicy::Selector, vec![n1, n2]),
            make_group("gone", GroupPolicy::Selector, vec![n1, n3]),
        ],
        &nodes,
    );
    old.set_selector_choice("keep", "b", crate::group::SelectorNetworks::Both)
        .unwrap();
    old.set_selector_choice("shrunk", "b", crate::group::SelectorNetworks::Both)
        .unwrap();
    old.set_selector_choice("gone", "a", crate::group::SelectorNetworks::Both)
        .unwrap();

    // New config: "keep" unchanged, "shrunk" lost node "b", "gone" removed.
    let new = GroupManager::new(
        &[
            make_group("keep", GroupPolicy::Selector, vec![n1, n2]),
            make_group("shrunk", GroupPolicy::Selector, vec![n1]),
        ],
        &nodes,
    );
    new.migrate_selector_choices_from(&old);

    // Surviving choice migrated and drives selection.
    assert_eq!(
        new.get_selector_choice("keep", SelectionNetwork::Tcp),
        Some("b".into())
    );
    assert_eq!(new.select_node("keep").unwrap().name, "b");
    // Choice whose node left the group is dropped.
    assert_eq!(
        new.get_selector_choice("shrunk", SelectionNetwork::Tcp),
        None
    );
    // Choice for a removed group is dropped.
    assert_eq!(new.get_selector_choice("gone", SelectionNetwork::Tcp), None);
}

#[test]
fn test_loadbalance_round_robin_independent_per_group() {
    let (n1, n2, n3) = (nid("a"), nid("b"), nid("c"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b"), make_node(n3, "c")];
    let m = GroupManager::new(
        &[
            make_group("g1", GroupPolicy::LoadBalance, vec![n1, n2, n3]),
            make_group("g2", GroupPolicy::LoadBalance, vec![n1, n2, n3]),
        ],
        &nodes,
    );
    // g1 rotates through the members in declaration order.
    let seq: Vec<String> = (0..4)
        .map(|_| m.select_node("g1").unwrap().name.clone())
        .collect();
    assert_eq!(seq, vec!["a", "b", "c", "a"]);
    // g2's counter is independent — it starts from "a" even though g1
    // already rotated (regression: a shared cross-group counter made
    // g1's rotation skew g2's picks).
    let seq2: Vec<String> = (0..3)
        .map(|_| m.select_node("g2").unwrap().name.clone())
        .collect();
    assert_eq!(seq2, vec!["a", "b", "c"]);
}

#[test]
fn loadbalance_tcp_and_udp_cursors_are_independent() {
    let (a, b) = (nid("a"), nid("b"));
    let nodes = vec![make_node(a, "a"), make_node(b, "b")];
    let manager = GroupManager::new(
        &[make_group("lb", GroupPolicy::LoadBalance, vec![a, b])],
        &nodes,
    );

    assert_eq!(
        manager
            .select_node_for_domain("lb", ProbeDomain::Tcp, IpVersion::V4)
            .unwrap()
            .name,
        "a"
    );
    assert_eq!(
        manager
            .select_node_for_domain("lb", ProbeDomain::DataUdp, IpVersion::V4)
            .unwrap()
            .name,
        "a"
    );
    assert_eq!(
        manager
            .select_node_for_domain("lb", ProbeDomain::Tcp, IpVersion::V4)
            .unwrap()
            .name,
        "b"
    );
    assert_eq!(
        manager
            .select_node_for_domain("lb", ProbeDomain::DataUdp, IpVersion::V4)
            .unwrap()
            .name,
        "b"
    );
}

#[test]
fn test_loadbalance_skips_dead_nodes() {
    let (n1, n2, n3) = (nid("a"), nid("b"), nid("c"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b"), make_node(n3, "c")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("lb", GroupPolicy::LoadBalance, vec![n1, n2, n3])],
        &nodes,
        Some(alive.clone()),
    );
    alive.apply_signal(ForceDown(nid("b"), ProbeDomain::Tcp, IpVersion::V4));
    let seq: Vec<String> = (0..4)
        .map(|_| m.select_node("lb").unwrap().name.clone())
        .collect();
    // "b" is dead → rotation runs over [a, c] only.
    assert_eq!(seq, vec!["a", "c", "a", "c"]);
}

#[test]
fn test_loadbalance_order_for_parallel_dial() {
    let (n1, n2, n3) = (nid("a"), nid("b"), nid("c"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b"), make_node(n3, "c")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("lb", GroupPolicy::LoadBalance, vec![n1, n2, n3])],
        &nodes,
        Some(alive.clone()),
    );
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("c"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(50),
    ));

    let names = |v: Vec<&Node>| v.iter().map(|n| n.name.clone()).collect::<Vec<_>>();
    // Authoritative selection: only the rotated pick is returned —
    // racing the tail would defeat round-robin balancing.
    let first = names(m.select_nodes_in_order_for_domain("lb", ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(first, vec!["a"]);
    let second = names(m.select_nodes_in_order_for_domain("lb", ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(second, vec!["b"]);
    let third = names(m.select_nodes_in_order_for_domain("lb", ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(third, vec!["c"]);
}

#[test]
fn test_loadbalance_no_interrupt_on_rotation() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let mut group = make_group("lb", GroupPolicy::LoadBalance, vec![n1, n2]);
    group.interrupt_connections = true;
    let m = GroupManager::new(&[group], &nodes);

    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    m.set_interrupt_callback(Some(Arc::new(move |g, _network| {
        calls2.lock().unwrap().push(g.to_string());
    })));

    // The pick changes on every rotation, but per-connection rotation
    // is the point of load balancing — it must never interrupt.
    for _ in 0..4 {
        m.select_node("lb");
    }
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn test_fallback_first_alive_switch_and_no_flap_back() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("fb", GroupPolicy::Fallback, vec![n1, n2])],
        &nodes,
        Some(alive.clone()),
    );
    // "b" is faster, but Fallback follows declaration order.
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    assert_eq!(m.select_node("fb").unwrap().name, "a");
    assert_eq!(m.get_fallback_selection("fb"), Some("a".into()));

    alive.apply_signal(ForceDown(nid("a"), ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(m.select_node("fb").unwrap().name, "b");
    assert_eq!(m.get_fallback_selection("fb"), Some("b".into()));

    // Preferred node recovers → NO immediate failback (hysteresis).
    alive.apply_signal(TrafficSuccess(nid("a"), ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(m.select_node("fb").unwrap().name, "b");

    // Current pin dies again → re-evaluate declaration order → "a".
    alive.apply_signal(ForceDown(nid("b"), ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(m.select_node("fb").unwrap().name, "a");
}

#[test]
fn fallback_tcp_and_udp_pins_are_independent() {
    let (a, b) = (nid("a"), nid("b"));
    let nodes = vec![make_node(a, "a"), make_node(b, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let manager = GroupManager::with_alive_set(
        &[make_group("fb", GroupPolicy::Fallback, vec![a, b])],
        &nodes,
        Some(alive.clone()),
    );

    assert_eq!(manager.select_node("fb").unwrap().name, "a");
    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        alive.apply_signal(ForceDown(nid("a"), domain, IpVersion::V4));
    }
    assert_eq!(
        manager
            .select_node_for_domain("fb", ProbeDomain::DataUdp, IpVersion::V4)
            .unwrap()
            .name,
        "b"
    );
    assert_eq!(manager.select_node("fb").unwrap().name, "a");
    assert_eq!(manager.get_fallback_selection("fb"), Some("a".into()));
}

#[test]
fn test_fallback_interrupt_on_switch() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let mut group = make_group("fb", GroupPolicy::Fallback, vec![n1, n2]);
    group.interrupt_connections = true;
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(&[group], &nodes, Some(alive.clone()));

    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    m.set_interrupt_callback(Some(Arc::new(move |g, _network| {
        calls2.lock().unwrap().push(g.to_string());
    })));

    // First-ever pin is not a change → no interrupt.
    assert_eq!(m.select_node("fb").unwrap().name, "a");
    assert!(calls.lock().unwrap().is_empty());

    alive.apply_signal(ForceDown(nid("a"), ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(m.select_node("fb").unwrap().name, "b");
    assert_eq!(calls.lock().unwrap().as_slice(), &["fb".to_string()]);

    m.select_node("fb");
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn test_urltest_tcp_udp_separate_selections() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[Group {
            tcp_udp_affinity: false,
            ..make_group("g", GroupPolicy::URLTest, vec![n1, n2])
        }],
        &nodes,
        Some(alive.clone()),
    );
    // "a" wins on TCP, "b" wins on UDP (DataUdp).
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::DataUdp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::DataUdp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));

    let tcp = m.select_node_for_domain("g", ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(tcp.unwrap().name, "a");
    let udp = m.select_node_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(udp.unwrap().name, "b");

    // The two selections are tracked independently.
    assert_eq!(m.get_urltest_selection("g"), Some("a".into())); // TCP view
    assert_eq!(
        m.get_urltest_selection_for_network("g", SelectionNetwork::Tcp),
        Some("a".into())
    );
    assert_eq!(
        m.get_urltest_selection_for_network("g", SelectionNetwork::Udp),
        Some("b".into())
    );
    assert_eq!(
        m.selection_chain_for_network("g", SelectionNetwork::Tcp),
        vec!["g", "a"]
    );
    assert_eq!(
        m.selection_chain_for_network("g", SelectionNetwork::Udp),
        vec!["g", "b"]
    );
}

#[test]
fn test_urltest_udp_falls_back_to_tcp_selection() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![n1, n2])],
        &nodes,
        Some(alive.clone()),
    );
    // Only TCP measurements exist.
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));

    assert_eq!(m.select_node("g").unwrap().name, "a"); // establishes TCP selection
    // No UDP data → UDP selection mirrors the TCP one (sing-box Now()).
    let udp = m.select_node_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(udp.unwrap().name, "a");
    assert_eq!(
        m.get_urltest_selection_for_network("g", SelectionNetwork::Udp),
        Some("a".into())
    );
}

#[test]
fn test_urltest_udp_uses_dns_udp_latency_when_no_data_udp() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[Group {
            tcp_udp_affinity: false,
            ..make_group("g", GroupPolicy::URLTest, vec![n1, n2])
        }],
        &nodes,
        Some(alive.clone()),
    );
    // TCP says "a"; only DNS-UDP measurements exist and they say "b".
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::DnsUdp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::DnsUdp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));

    assert_eq!(m.select_node("g").unwrap().name, "a");
    // DnsUdp latency counts as UDP-specific data → no TCP mirroring.
    let udp = m.select_node_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(udp.unwrap().name, "b");
}

/// A node whose DataUDP AND DnsUDP domains are both explicitly dead is
/// excluded from UDP selection even though its TCP is alive (the
/// AnyTLS-without-UoT scenario). TCP selection is unaffected.
#[test]
fn test_udp_both_dead_excluded_despite_tcp_alive() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::Selector, vec![n1, n2])],
        &nodes,
        Some(alive.clone()),
    );

    // The implicit first member stays pinned even while UDP-dead.
    alive.apply_signal(ForceDown(nid("a"), ProbeDomain::DataUdp, IpVersion::V4));
    alive.apply_signal(ForceDown(nid("a"), ProbeDomain::DnsUdp, IpVersion::V4));
    let udp = m.select_node_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4);
    assert!(udp.is_none());

    // With "b" UDP-dead too, NOTHING is selectable for UDP — no TCP
    // fallback for explicitly UDP-dead nodes.
    alive.apply_signal(ForceDown(nid("b"), ProbeDomain::DataUdp, IpVersion::V4));
    alive.apply_signal(ForceDown(nid("b"), ProbeDomain::DnsUdp, IpVersion::V4));
    assert!(
        m.select_node_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4)
            .is_none()
    );
    assert!(
        m.select_nodes_in_order_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4)
            .is_empty()
    );

    // TCP selection is unaffected by the UDP deaths.
    assert_eq!(m.select_node("g").unwrap().name, "a");
}

/// Either UDP domain alive is enough: DataUDP-dead but DnsUDP-alive
/// stays selectable for UDP.
#[test]
fn test_udp_single_domain_alive_selectable() {
    let n1 = nid("a");
    let nodes = vec![make_node(n1, "a")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::Selector, vec![n1])],
        &nodes,
        Some(alive.clone()),
    );

    alive.apply_signal(ForceDown(nid("a"), ProbeDomain::DataUdp, IpVersion::V4));
    assert!(alive.store().has_udp_state(nid("a")));
    let udp = m.select_node_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(udp.unwrap().name, "a");
}

/// Nodes never probed for UDP inherit TCP liveness (the legacy
/// fallback): alive TCP → selectable; dead TCP → not.
#[test]
fn test_udp_unprobed_node_inherits_tcp_liveness() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::Selector, vec![n1, n2])],
        &nodes,
        Some(alive.clone()),
    );

    // No UDP state anywhere: both nodes selectable for UDP.
    assert!(!alive.store().has_udp_state(nid("a")));
    assert_eq!(
        m.select_node_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4)
            .unwrap()
            .name,
        "a"
    );

    // A TCP-dead unprobed node is excluded: its UDP health is unknown
    // and there is no healthy TCP to inherit.
    alive.apply_signal(ForceDown(nid("a"), ProbeDomain::Tcp, IpVersion::V4));
    assert!(!alive.store().has_udp_state(nid("a")));
    assert!(
        m.select_node_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4)
            .is_none()
    );

    // With every unprobed node TCP-dead, UDP selection is empty.
    alive.apply_signal(ForceDown(nid("b"), ProbeDomain::Tcp, IpVersion::V4));
    assert!(
        m.select_node_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4)
            .is_none()
    );
}

/// The original bug: a URLTest group picked the TCP-fastest node for
/// UDP even when its UDP path was dead. Explicit UDP deaths must make
/// the UDP selection skip it (TCP selection still honours latency).
#[test]
fn test_urltest_udp_selection_skips_udp_dead_node() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![n1, n2])],
        &nodes,
        Some(alive.clone()),
    );
    // "a" is TCP-fastest but its UDP path is dead; "b" is slower but
    // fully healthy.
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    alive.apply_signal(ForceDown(nid("a"), ProbeDomain::DataUdp, IpVersion::V4));
    alive.apply_signal(ForceDown(nid("a"), ProbeDomain::DnsUdp, IpVersion::V4));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::DataUdp,
        IpVersion::V4,
        Duration::from_millis(50),
    ));

    assert_eq!(m.select_node("g").unwrap().name, "a"); // TCP still picks "a"
    let udp = m.select_node_for_domain("g", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(udp.unwrap().name, "b"); // UDP skips UDP-dead "a"
}

/// A → B → A cycle must not panic or hang: construction cuts the
/// cycle-closing edge (with a warning) and both groups stay usable.
#[test]
fn test_cycle_detection_breaks_cycle_edge() {
    let n = nid("a");
    let nodes = vec![make_node(n, "a")];
    let mut ga = make_group("A", GroupPolicy::Selector, vec![n]);
    ga.groups = vec!["B".into()];
    let mut gb = make_group("B", GroupPolicy::Selector, vec![n]);
    gb.groups = vec!["A".into()];
    let m = GroupManager::new(&[ga, gb], &nodes);

    // Deterministic DFS (sorted start at "A"): A → B unvisited → B's
    // edge back to A is the back edge and gets cut.
    assert_eq!(m.node_names_in_group("A"), vec!["a", "B"]);
    assert_eq!(m.node_names_in_group("B"), vec!["a"]);

    // Both groups still resolve to the leaf without hanging.
    assert_eq!(m.select_node("A").unwrap().name, "a");
    assert_eq!(m.select_node("B").unwrap().name, "a");
    assert_eq!(m.leaf_node_names_in_group("A"), vec!["a"]);
    assert_eq!(m.selection_chain("A"), vec!["A", "a"]);

    // A self-loop is a cycle too.
    let mut gs = make_group("S", GroupPolicy::Selector, vec![n]);
    gs.groups = vec!["S".into()];
    let m2 = GroupManager::new(&[gs], &nodes);
    assert_eq!(m2.node_names_in_group("S"), vec!["a"]);
    assert_eq!(m2.select_node("S").unwrap().name, "a");
}

/// Three-level nesting: top → mid (sub-group) → leaf-g (sub-group) →
/// leaf. Each Selector choice names a member tag; the dial path
/// resolves the chain to the single leaf. Choices survive a manager
/// rebuild via `migrate_selector_choices_from` (the reload path).
#[test]
fn test_nested_selector_three_levels() {
    let (l1, l2, l3) = (nid("l1"), nid("l2"), nid("l3"));
    let nodes = vec![
        make_node(l1, "l1"),
        make_node(l2, "l2"),
        make_node(l3, "l3"),
    ];
    let leaf_g = make_group("leaf-g", GroupPolicy::Selector, vec![l1, l2]);
    let mut mid = make_subgroup("mid", GroupPolicy::Selector, &["leaf-g"]);
    mid.nodes = vec![l3];
    let mut top = make_subgroup("top", GroupPolicy::Selector, &["mid"]);
    top.nodes = vec![l1];
    let groups = vec![leaf_g, mid, top];

    let m = GroupManager::new(&groups, &nodes);
    // Member tags mix node names and sub-group tags.
    assert_eq!(m.node_names_in_group("top"), vec!["l1", "mid"]);
    assert_eq!(m.node_names_in_group("mid"), vec!["l3", "leaf-g"]);
    assert_eq!(m.leaf_node_names_in_group("top"), vec!["l1", "l3", "l2"]);

    m.set_selector_choice("leaf-g", "l2", crate::group::SelectorNetworks::Both)
        .unwrap();
    m.set_selector_choice("mid", "leaf-g", crate::group::SelectorNetworks::Both)
        .unwrap();
    m.set_selector_choice("top", "mid", crate::group::SelectorNetworks::Both)
        .unwrap();

    // The authoritative pick is the chain's leaf.
    let picked = m.select_nodes_in_order_for_domain("top", ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(picked.len(), 1);
    assert_eq!(picked[0].name, "l2");
    assert_eq!(m.select_node("top").unwrap().name, "l2");
    assert_eq!(m.selection_chain("top"), vec!["top", "mid", "leaf-g", "l2"]);

    // An invalid write cannot disturb the current member.
    assert_eq!(
        m.set_selector_choice("mid", "nope", SelectorNetworks::Both),
        Err(SelectorError::NotMember)
    );
    assert_eq!(m.select_node("mid").unwrap().name, "l2");

    // Rebuild (config reload): every choice — node-targeted and
    // sub-group-targeted alike — migrates while the members exist.
    let m2 = GroupManager::new(&groups, &nodes);
    m2.migrate_selector_choices_from(&m);
    assert_eq!(
        m2.get_selector_choice("top", SelectionNetwork::Tcp),
        Some("mid".into())
    );
    assert_eq!(
        m2.get_selector_choice("mid", SelectionNetwork::Tcp),
        Some("leaf-g".into())
    );
    assert_eq!(m2.select_node("top").unwrap().name, "l2");

    // A rebuilt manager without the sub-group drops the stale choice.
    let mut top_only = make_subgroup("top", GroupPolicy::Selector, &["mid"]);
    top_only.nodes = vec![l1];
    let m3 = GroupManager::new(&[top_only], &nodes);
    m3.migrate_selector_choices_from(&m);
    assert_eq!(m3.get_selector_choice("top", SelectionNetwork::Tcp), None);
}

/// URLTest parent over a URLTest sub-group: the sub-group contributes
/// its own selected leaf, ranks by that leaf's latency, and the
/// parent's `now`/chain report the sub-group's tag.
#[test]
fn test_urltest_parent_with_urltest_subgroup() {
    let (l1, l2, d) = (nid("l1"), nid("l2"), nid("d"));
    let nodes = vec![make_node(l1, "l1"), make_node(l2, "l2"), make_node(d, "d")];
    let sub = make_group("sub", GroupPolicy::URLTest, vec![l1, l2]);
    let mut parent = make_subgroup("parent", GroupPolicy::URLTest, &["sub"]);
    parent.nodes = vec![d];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(&[sub, parent], &nodes, Some(alive.clone()));

    alive.apply_signal(ProbeSuccess(
        nid("l1"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("l2"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(20),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("d"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(5),
    ));

    // The direct member is fastest → picked under its own node name.
    assert_eq!(m.select_node("parent").unwrap().name, "d");
    assert_eq!(m.get_urltest_selection("parent"), Some("d".into()));
    // Flattening formed the sub-group's own selection as a side effect.
    assert_eq!(m.get_urltest_selection("sub"), Some("l1".into()));
    assert_eq!(m.selection_chain("parent"), vec!["parent", "d"]);

    // Kill the direct member → the sub-group's representative leaf wins.
    alive.apply_signal(ForceDown(nid("d"), ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(m.select_node("parent").unwrap().name, "l1");
    // `now` displays the sub-group tag, the chain resolves to the leaf.
    assert_eq!(m.get_urltest_selection("parent"), Some("sub".into()));
    assert_eq!(m.selection_chain("parent"), vec!["parent", "sub", "l1"]);

    // Cold start with no data anywhere: every flattened leaf races.
    let m_cold = GroupManager::with_alive_set(
        &[
            make_group("sub", GroupPolicy::URLTest, vec![l1, l2]),
            make_subgroup("parent", GroupPolicy::URLTest, &["sub"]),
        ],
        &nodes,
        None,
    );
    let race = m_cold.select_nodes_in_order_for_domain("parent", ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(race.len(), 1, "sub-group contributes exactly its own pick");
    assert_eq!(race[0].name, "l1");
}

/// The user's sing-box-style layout: selector/urltest groups with
/// emoji tags nesting country urltest groups. Verifies candidate
/// flattening, direct-node reachability through a nested selector, and
/// selection chains through two levels of sub-groups.
#[test]
fn test_user_style_nested_layout() {
    // Leaf nodes (direct-out uses the HTTP protocol convention for the
    // direct handler; the rest stand in for subscription nodes).
    let node_names = [
        "direct-out",
        "singal-1",
        "singal-2",
        "tw-1",
        "tw-2",
        "hk-1",
        "hk-2",
        "jp-1",
        "sg-1",
        "us-1",
        "misc-1",
    ];
    let nodes: Vec<Node> = node_names
        .iter()
        .map(|n| make_node(uuid::Uuid::new_v4(), n))
        .collect();
    let id = |name: &str| nodes.iter().find(|n| n.name == name).unwrap().id;
    let ids = |names: &[&str]| names.iter().map(|n| id(n)).collect::<Vec<_>>();

    let groups = vec![
        make_group("🇨🇳 taiwan", GroupPolicy::URLTest, ids(&["tw-1", "tw-2"])),
        make_group("🇭🇰 hongkong", GroupPolicy::URLTest, ids(&["hk-1", "hk-2"])),
        make_group("🇯🇵 japan", GroupPolicy::URLTest, ids(&["jp-1"])),
        make_group("🇸🇬 sgp", GroupPolicy::URLTest, ids(&["sg-1"])),
        make_group("🇺🇸 america", GroupPolicy::URLTest, ids(&["us-1"])),
        make_group("🍡 other_contry", GroupPolicy::URLTest, ids(&["misc-1"])),
        make_group(
            "🥤 singal",
            GroupPolicy::Selector,
            ids(&["singal-1", "singal-2"]),
        ),
        make_subgroup(
            "🍃 wind",
            GroupPolicy::URLTest,
            &["🇭🇰 hongkong", "🇨🇳 taiwan", "🇯🇵 japan"],
        ),
        make_subgroup(
            "🍪 country",
            GroupPolicy::Selector,
            &[
                "🇨🇳 taiwan",
                "🇭🇰 hongkong",
                "🇯🇵 japan",
                "🇸🇬 sgp",
                "🇺🇸 america",
                "🍡 other_contry",
            ],
        ),
        {
            let mut g = make_subgroup(
                "🥗 proxy",
                GroupPolicy::Selector,
                &["🍃 wind", "🍪 country", "🥤 singal"],
            );
            g.nodes = ids(&["direct-out"]);
            g
        },
        {
            let mut g = make_subgroup("🍥 final", GroupPolicy::Selector, &["🥗 proxy"]);
            g.nodes = ids(&["direct-out"]);
            g
        },
        {
            let mut g = make_subgroup(
                "👾 game",
                GroupPolicy::Selector,
                &["🥗 proxy", "🍪 country", "🥤 singal"],
            );
            g.nodes = ids(&["direct-out"]);
            g
        },
    ];
    let m = GroupManager::new(&groups, &nodes);

    // 🥗 proxy flattens to exactly one candidate per member:
    // [direct-out, 🍃 wind's leaf, 🍪 country's leaf, 🥤 singal's leaf].
    let members = m.delay_test_members("🥗 proxy");
    let tags: Vec<&str> = members.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(
        tags,
        vec!["direct-out", "🍃 wind", "🍪 country", "🥤 singal"]
    );
    // Each member resolves to a concrete leaf node.
    assert!(
        members
            .iter()
            .all(|(_, leaf)| node_names.contains(&leaf.name.as_str()))
    );

    // 🍥 final selecting direct-out dials the direct node itself.
    m.set_selector_choice(
        "🍥 final",
        "direct-out",
        crate::group::SelectorNetworks::Both,
    )
    .unwrap();
    let picked = m.select_nodes_in_order_for_domain("🍥 final", ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(picked.len(), 1);
    assert_eq!(picked[0].name, "direct-out");
    assert_eq!(
        m.selection_chain("🍥 final"),
        vec!["🍥 final", "direct-out"]
    );

    // 👾 game → 🍪 country → first country sub-group → its first leaf.
    m.set_selector_choice(
        "👾 game",
        "🍪 country",
        crate::group::SelectorNetworks::Both,
    )
    .unwrap();
    let picked = m.select_nodes_in_order_for_domain("👾 game", ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(picked.len(), 1);
    assert_eq!(picked[0].name, "tw-1");
    assert_eq!(
        m.selection_chain("👾 game"),
        vec!["👾 game", "🍪 country", "🇨🇳 taiwan", "tw-1"]
    );

    // 🍃 wind (urltest over three country groups) flattens to each
    // country's representative leaf; cold start (no latency data)
    // races all of them in member order.
    let picked = m.select_nodes_in_order_for_domain("🍃 wind", ProbeDomain::Tcp, IpVersion::V4);
    let names: Vec<&str> = picked.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, vec!["hk-1", "tw-1", "jp-1"]);
    // `now` caches the member (sub-group) tag once wind is reached as a
    // Selector's chosen sub-group with applied effects.
    m.set_selector_choice("🥗 proxy", "🍃 wind", crate::group::SelectorNetworks::Both)
        .unwrap();
    let _ = m.select_nodes_in_order_for_domain("🥗 proxy", ProbeDomain::Tcp, IpVersion::V4);
    let wind_now = m.get_urltest_selection("🍃 wind").unwrap();
    assert!(["🇭🇰 hongkong", "🇨🇳 taiwan", "🇯🇵 japan"].contains(&wind_now.as_str()));

    // LoadBalance and Fallback flatten the same way.
    let lb = make_subgroup("lb", GroupPolicy::LoadBalance, &["🥤 singal", "🇯🇵 japan"]);
    let fb = make_subgroup("fb", GroupPolicy::Fallback, &["🥤 singal"]);
    let m2 = GroupManager::new(
        &[
            make_group(
                "🥤 singal",
                GroupPolicy::Selector,
                ids(&["singal-1", "singal-2"]),
            ),
            make_group("🇯🇵 japan", GroupPolicy::URLTest, ids(&["jp-1"])),
            lb,
            fb,
        ],
        &nodes,
    );
    // Round-robin rotates over the flattened sub-group picks.
    let seq: Vec<String> = (0..3)
        .map(|_| m2.select_node("lb").unwrap().name.clone())
        .collect();
    assert_eq!(seq, vec!["singal-1", "jp-1", "singal-1"]);
    // Fallback pins the sub-group's leaf and reports the tag.
    assert_eq!(m2.select_node("fb").unwrap().name, "singal-1");
    assert_eq!(m2.get_fallback_selection("fb"), Some("🥤 singal".into()));
    assert_eq!(
        m2.selection_chain("fb"),
        vec!["fb", "🥤 singal", "singal-1"]
    );
}

/// URLTest hysteresis baseline is the incumbent's *current* measured
/// latency (sing-box `Select()` parity), not the latency recorded when it
/// was selected: a degraded incumbent must be displaced once a challenger
/// beats its current latency by ≥ tolerance.
#[test]
fn test_urltest_switches_when_incumbent_degrades() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![n1, n2])],
        &nodes,
        Some(alive.clone()),
    );
    // 'a' wins the first selection at 10ms (moving average starts at 10).
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    assert_eq!(m.select_node("g").unwrap().name, "a");

    // 'a' degrades: a 400ms sample moves its average to (10+400)/2 = 205ms.
    // 'b' (100ms) now beats a's *current* latency by > tolerance (50ms) and
    // must take over — the stale 10ms baseline would have kept 'a' forever.
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(400),
    ));
    assert_eq!(m.select_node("g").unwrap().name, "b");
}

/// Within tolerance of the incumbent's current latency, the selection is
/// stable (no flapping).
#[test]
fn test_urltest_keeps_incumbent_within_tolerance_of_current_latency() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![n1, n2])],
        &nodes,
        Some(alive.clone()),
    );
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(80),
    ));
    assert_eq!(m.select_node("g").unwrap().name, "a");

    // 'a' drifts to (10+190)/2 = 100ms; 'b' at 80ms is faster but within
    // the 50ms tolerance of a's current latency → keep 'a'.
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(190),
    ));
    assert_eq!(m.select_node("g").unwrap().name, "a");
}

/// Lab scenario S3: a flaky node (fast when it works, but failing real dials)
/// must not be re-adopted while the incumbent is healthy. Probe failures own
/// liveness without creating ranking strikes; a dial failure demotes the node
/// while retaining its real moving average, and tolerance then guards the
/// incumbent against the flaky node's lower average.
#[test]
fn urltest_flaky_node_stays_demoted_after_dial_failure() {
    let (na, nb, nc) = (nid("a"), nid("b"), nid("c"));
    let nodes = vec![make_node(na, "a"), make_node(nb, "b"), make_node(nc, "c")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![na, nb, nc])],
        &nodes,
        Some(alive.clone()),
    );
    let probe_ok = |n: uuid::Uuid, ms: u64| {
        alive.apply_signal(ProbeSuccess(
            n,
            ProbeDomain::Tcp,
            IpVersion::V4,
            Duration::from_millis(ms),
        ));
    };
    probe_ok(nid("a"), 7);
    probe_ok(nid("b"), 21);
    probe_ok(nid("c"), 42);
    assert_eq!(m.select_node("g").unwrap().name, "a");

    // One probe failure keeps 'a' alive and does not bypass tolerance.
    for ipver in [IpVersion::V4, IpVersion::V6] {
        alive.apply_signal(ProbeFailure(nid("a"), ProbeDomain::Tcp, ipver));
    }
    assert!(
        alive
            .store()
            .is_alive_for(nid("a"), ProbeDomain::Tcp, IpVersion::V4)
    );
    assert_eq!(m.select_node("g").unwrap().name, "a");

    // One transient dial failure leaves no strike — 'a' keeps the seat.
    alive.record_dial_failure(nid("a"), ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(m.select_node("g").unwrap().name, "a");
    // The second consecutive failure supplies the ranking strike and moves
    // to 'b'.
    alive.record_dial_failure(nid("a"), ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(m.select_node("g").unwrap().name, "b");

    // 'a' recovers after two good probes; 7ms beats b's 21ms but stays
    // within the 50ms tolerance → hysteresis keeps 'b'.
    probe_ok(nid("a"), 7);
    probe_ok(nid("a"), 7);
    assert_eq!(m.select_node("g").unwrap().name, "b");

    // Now the flaky loop: a user dial through 'a' fails → strike, an
    // emergency re-probe succeeds (the node works 60% of the time).
    for round in 0..6 {
        alive.apply_signal(TrafficFailure(nid("a"), ProbeDomain::Tcp, IpVersion::V4));
        alive.record_dial_failure(nid("a"), ProbeDomain::Tcp, IpVersion::V4);
        probe_ok(nid("a"), 7);
        assert_eq!(
            m.select_node("g").unwrap().name,
            "b",
            "round {round}: flaky node 'a' must not displace the incumbent"
        );
    }

    // When the incumbent itself fails dials, the strike (second consecutive
    // failure) skips hysteresis and the group moves; one lucky re-probe
    // does not let it reclaim the rank against the new incumbent.
    let alive2 = Arc::new(AliveDialerSet::new());
    let m2 = GroupManager::with_alive_set(
        &[make_group("g2", GroupPolicy::URLTest, vec![na, nb])],
        &nodes,
        Some(alive2.clone()),
    );
    probe_ok2(&alive2, nid("a"), 7);
    probe_ok2(&alive2, nid("b"), 21);
    assert_eq!(m2.select_node("g2").unwrap().name, "a");
    alive2.record_dial_failure(nid("a"), ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(
        m2.select_node("g2").unwrap().name,
        "a",
        "one transient failure keeps the incumbent"
    );
    alive2.record_dial_failure(nid("a"), ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(m2.select_node("g2").unwrap().name, "b");
    probe_ok2(&alive2, nid("a"), 7);
    assert_eq!(m2.select_node("g2").unwrap().name, "b");
}

fn probe_ok2(alive: &AliveDialerSet, n: uuid::Uuid, ms: u64) {
    alive.apply_signal(ProbeSuccess(
        n,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(ms),
    ));
}

/// Strike stickiness at ranking level: one lucky probe success after a dial
/// failure does NOT clear the demotion — even when the challenger's latency
/// would win by far. Two consecutive successes clear it, and then the
/// challenger wins only because the gap exceeds tolerance.
#[test]
fn urltest_strike_demotion_needs_two_consecutive_successes() {
    let (na, nb) = (nid("a"), nid("b"));
    let nodes = vec![make_node(na, "a"), make_node(nb, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![na, nb])],
        &nodes,
        Some(alive.clone()),
    );
    probe_ok2(&alive, nid("a"), 7);
    probe_ok2(&alive, nid("b"), 21);
    assert_eq!(m.select_node("g").unwrap().name, "a");

    // Two consecutive dial failures strike the incumbent; a lone one does
    // not.
    alive.record_dial_failure(nid("a"), ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(m.select_node("g").unwrap().name, "a");
    alive.record_dial_failure(nid("a"), ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(m.select_node("g").unwrap().name, "b");

    // One lucky success: the strike is still pending — 'a' stays demoted
    // even though 7ms vs 200ms is far beyond tolerance.
    probe_ok2(&alive, nid("a"), 7);
    probe_ok2(&alive, nid("b"), 200);
    assert_eq!(m.select_node("g").unwrap().name, "b");

    // The second consecutive success clears the strike; with the gap beyond
    // tolerance 'a' wins immediately.
    probe_ok2(&alive, nid("a"), 7);
    assert_eq!(m.select_node("g").unwrap().name, "a");
}

/// A URLTest group with a custom check_url ranks and filters by the
/// per-(node, url) probe state, not the global one (sing-box urltest
/// `url` option): a node globally healthy but dead for the group's URL
/// is excluded; ranking uses per-URL latency.
#[test]
fn test_urltest_group_custom_check_url_selection() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let url = "http://chatgpt.example/trace";
    let mut group = make_group("g", GroupPolicy::URLTest, vec![n1, n2]);
    group.check_url = Some(url.to_string());
    let alive = Arc::new(AliveDialerSet::new());
    alive.sync_group_check_urls(&[("g".into(), url.into())]);
    let m = GroupManager::with_alive_set(&[group], &nodes, Some(alive.clone()));

    // Global: a is faster. Per-URL: b is faster → b wins.
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(500),
    ));
    alive.record_url_probe_success("a", url, Duration::from_millis(200));
    alive.record_url_probe_success("b", url, Duration::from_millis(100));
    assert_eq!(m.select_node("g").unwrap().name, "b");

    // b dies for the group's URL (but stays globally alive) → a wins.
    for _ in 0..3 {
        alive.record_url_probe_failure("b", url);
    }
    assert!(
        alive
            .store()
            .is_alive_for(nid("b"), ProbeDomain::Tcp, IpVersion::V4)
    );
    assert_eq!(m.select_node("g").unwrap().name, "a");
}

/// Groups without check_url keep the global behaviour (regression).
#[test]
fn test_urltest_group_without_check_url_uses_global_state() {
    let (n1, n2) = (nid("a"), nid("b"));
    let nodes = vec![make_node(n1, "a"), make_node(n2, "b")];
    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![n1, n2])],
        &nodes,
        Some(alive.clone()),
    );
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    assert_eq!(m.select_node("g").unwrap().name, "a");
    // Stray per-URL failures for 'a' must not leak into this group.
    for _ in 0..3 {
        alive.record_url_probe_failure("a", "http://unrelated.example");
    }
    assert_eq!(m.select_node("g").unwrap().name, "a");
}

/// Nested group with a custom check_url: the parent's per-URL state is
/// keyed by the SUB-GROUP TAG (sing-box RealTag semantics) — the parent
/// ranks sub-groups as units, independent of which leaf each sub-group
/// currently picks.
#[test]
fn test_nested_group_check_url_ranks_subgroups_by_tag() {
    let (n1, n2) = (nid("hk-1"), nid("us-1"));
    let nodes = vec![make_node(n1, "hk-1"), make_node(n2, "us-1")];
    let url = "http://chatgpt.example/trace";
    let hk = make_subgroup("hk", GroupPolicy::URLTest, &[]);
    let us = make_subgroup("us", GroupPolicy::URLTest, &[]);
    let mut hk = hk;
    hk.nodes = vec![n1];
    let mut us = us;
    us.nodes = vec![n2];
    let mut parent = make_group("ai", GroupPolicy::URLTest, vec![]);
    parent.groups = vec!["hk".into(), "us".into()];
    parent.check_url = Some(url.to_string());

    let alive = Arc::new(AliveDialerSet::new());
    let m = GroupManager::with_alive_set(&[parent, hk, us], &nodes, Some(alive.clone()));

    // Per-URL probe results recorded under the sub-group tags: hk faster.
    alive.record_url_probe_success("hk", url, Duration::from_millis(120));
    alive.record_url_probe_success("us", url, Duration::from_millis(300));
    let sel = m.select_node("ai").unwrap();
    assert_eq!(sel.name, "hk-1");
    assert_eq!(m.selection_chain("ai"), vec!["ai", "hk", "hk-1"]);

    // hk dies FOR THE PARENT'S URL (its own/global state untouched) →
    // the parent switches to us even though hk-1 is globally healthy.
    for _ in 0..3 {
        alive.record_url_probe_failure("hk", url);
    }
    assert!(
        alive
            .store()
            .is_alive_for(nid("hk-1"), ProbeDomain::Tcp, IpVersion::V4)
    );
    let sel = m.select_node("ai").unwrap();
    assert_eq!(sel.name, "us-1");
}

#[test]
fn peek_selection_plan_keeps_cold_urltest_idle_and_cache_empty() {
    let node_id = nid("cold");
    let nodes = vec![make_node(node_id, "cold")];
    let group = make_group("cold", GroupPolicy::URLTest, vec![node_id]);
    let alive = Arc::new(AliveDialerSet::new());
    alive.register_idle_group("cold", &[nid("cold")], Some(Duration::from_secs(60)));
    let manager = GroupManager::with_alive_set(&[group], &nodes, Some(Arc::clone(&alive)));

    assert!(alive.is_group_idle("cold"));
    let plan = manager.peek_selection_plan_for_domain("cold", ProbeDomain::DataUdp, IpVersion::V4);

    assert_eq!(plan.mode, SelectionPlanMode::ColdUrlTest);
    assert_eq!(plan.nodes[0].name, "cold");
    assert!(alive.is_group_idle("cold"));
    assert_eq!(manager.get_urltest_selection("cold"), None);
}

#[test]
fn peek_selection_plan_load_balance_does_not_advance_cursor() {
    let (a, b) = (nid("a"), nid("b"));
    let nodes = vec![make_node(a, "a"), make_node(b, "b")];
    let manager = GroupManager::new(
        &[make_group("lb", GroupPolicy::LoadBalance, vec![a, b])],
        &nodes,
    );

    for _ in 0..2 {
        let plan =
            manager.peek_selection_plan_for_domain("lb", ProbeDomain::DataUdp, IpVersion::V4);
        assert_eq!(plan.nodes[0].name, "a");
    }
    assert_eq!(
        manager
            .selection_plan_for_domain("lb", ProbeDomain::DataUdp, IpVersion::V4)
            .nodes[0]
            .name,
        "a"
    );
    assert_eq!(
        manager
            .selection_plan_for_domain("lb", ProbeDomain::DataUdp, IpVersion::V4)
            .nodes[0]
            .name,
        "b"
    );
}

#[test]
fn peek_selection_plan_does_not_update_urltest_or_fallback_after_death() {
    let (a, b) = (nid("a"), nid("b"));
    let nodes = vec![make_node(a, "a"), make_node(b, "b")];
    let mut urltest = make_group("url", GroupPolicy::URLTest, vec![a, b]);
    let mut fallback = make_group("fallback", GroupPolicy::Fallback, vec![a, b]);
    urltest.interrupt_connections = true;
    fallback.interrupt_connections = true;
    let alive = Arc::new(AliveDialerSet::new());
    let manager =
        GroupManager::with_alive_set(&[urltest, fallback], &nodes, Some(Arc::clone(&alive)));
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::DataUdp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::DataUdp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));
    assert_eq!(
        manager
            .selection_plan_for_domain("url", ProbeDomain::DataUdp, IpVersion::V4)
            .nodes[0]
            .name,
        "a"
    );
    assert_eq!(
        manager
            .selection_plan_for_domain("fallback", ProbeDomain::DataUdp, IpVersion::V4)
            .nodes[0]
            .name,
        "a"
    );
    let interrupts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let callback_interrupts = Arc::clone(&interrupts);
    manager.set_interrupt_callback(Some(Arc::new(move |_, _| {
        callback_interrupts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    })));
    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        alive.apply_signal(ForceDown(nid("a"), domain, IpVersion::V4));
    }

    for group in ["url", "fallback"] {
        let plan =
            manager.peek_selection_plan_for_domain(group, ProbeDomain::DataUdp, IpVersion::V4);
        assert_eq!(
            plan.nodes[0].name, "b",
            "{group} must observe the live leaf"
        );
    }
    assert_eq!(
        manager.get_urltest_selection_for_network("url", SelectionNetwork::Udp),
        Some("a".into())
    );
    assert_eq!(
        manager.get_fallback_selection_for_network("fallback", SelectionNetwork::Udp),
        Some("a".into())
    );
    assert_eq!(interrupts.load(std::sync::atomic::Ordering::SeqCst), 0);

    for group in ["url", "fallback"] {
        assert_eq!(
            manager
                .selection_plan_for_domain(group, ProbeDomain::DataUdp, IpVersion::V4)
                .nodes[0]
                .name,
            "b"
        );
    }
    assert_eq!(
        manager.get_urltest_selection_for_network("url", SelectionNetwork::Udp),
        Some("b".into())
    );
    assert_eq!(
        manager.get_fallback_selection_for_network("fallback", SelectionNetwork::Udp),
        Some("b".into())
    );
    assert_eq!(interrupts.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[test]
fn peek_selection_plan_keeps_nested_child_idle_and_only_reads_tcp_mirror() {
    let (a, b) = (nid("a"), nid("b"));
    let nodes = vec![make_node(a, "a"), make_node(b, "b")];
    let child = make_group("child", GroupPolicy::URLTest, vec![a, b]);
    let parent = make_subgroup("parent", GroupPolicy::Selector, &["child"]);
    let alive = Arc::new(AliveDialerSet::new());
    for group in ["child", "parent"] {
        alive.register_idle_group(group, &[nid("a"), nid("b")], Some(Duration::from_secs(60)));
    }
    let manager = GroupManager::with_alive_set(&[child, parent], &nodes, Some(Arc::clone(&alive)));
    alive.apply_signal(ProbeSuccess(
        nid("a"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    ));
    alive.apply_signal(ProbeSuccess(
        nid("b"),
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(100),
    ));

    // A nested cold pick observes both groups but activates neither one.
    let plan =
        manager.peek_selection_plan_for_domain("parent", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(plan.nodes[0].name, "a");
    assert!(alive.is_group_idle("parent"));
    assert!(alive.is_group_idle("child"));
    assert_eq!(
        manager.get_urltest_selection_for_network("child", SelectionNetwork::Udp),
        None
    );

    // Once TCP selected the child for real, a UDP peek may read that mirror
    // but cannot create the independent UDP cache entry.
    assert_eq!(manager.select_node("child").unwrap().name, "a");
    let plan =
        manager.peek_selection_plan_for_domain("parent", ProbeDomain::DataUdp, IpVersion::V4);
    assert_eq!(plan.nodes[0].name, "a");
    assert!(alive.is_group_idle("parent"));
    assert_eq!(
        manager.get_urltest_selection_for_network("child", SelectionNetwork::Udp),
        None
    );
}

/// The warm coordinator's per-group top-N source: latency-ordered, alive
/// filtered, capped, and never mutating selection state.
#[test]
fn ranked_udp_leaves_orders_caps_and_filters() {
    let (na, nb, nc) = (nid("a"), nid("b"), nid("c"));
    let nodes = vec![make_node(na, "a"), make_node(nb, "b"), make_node(nc, "c")];
    let alive = Arc::new(AliveDialerSet::new());
    let manager = GroupManager::with_alive_set(
        &[make_group("g", GroupPolicy::URLTest, vec![na, nb, nc])],
        &nodes,
        Some(alive.clone()),
    );
    for (node, ms) in [(nb, 10u64), (na, 30), (nc, 20)] {
        alive.apply_signal(ProbeSuccess(
            node,
            ProbeDomain::DataUdp,
            IpVersion::V4,
            Duration::from_millis(ms),
        ));
    }
    let names = |limit| {
        manager
            .ranked_udp_leaves("g", IpVersion::V4, limit)
            .iter()
            .map(|n| n.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(3), vec!["b", "c", "a"]);
    assert_eq!(names(2), vec!["b", "c"]);
    assert_eq!(names(1), vec!["b"]);
    assert!(names(0).is_empty());

    // Both UDP domains dead on the leader -> it drops out of the ranking.
    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        alive.apply_signal(ForceDown(nid("b"), domain, IpVersion::V4));
    }
    assert_eq!(names(2), vec!["c", "a"]);

    // Peek semantics: no urltest cache write, no cursor advance.
    assert!(
        manager
            .get_urltest_selection_for_network("g", SelectionNetwork::Udp)
            .is_none()
    );
}

fn idle_reg(
    name: &str,
    members: Vec<uuid::Uuid>,
    idle_timeout: Option<Duration>,
    kind: crate::alive::IdleGroupKind,
) -> crate::alive::IdleGroupRegistration {
    let recovery = if kind == crate::alive::IdleGroupKind::Automatic {
        members.clone()
    } else {
        Vec::new()
    };
    crate::alive::IdleGroupRegistration {
        name: name.to_owned(),
        members,
        idle_timeout,
        kind,
        tcp_recovery_members: recovery.clone(),
        udp_recovery_members: recovery,
    }
}

#[test]
fn automatic_policies_pause_until_selected_and_ignore_peek() {
    use crate::alive::IdleGroupKind;

    for policy in [
        GroupPolicy::URLTest,
        GroupPolicy::Fallback,
        GroupPolicy::LoadBalance,
        GroupPolicy::Score,
    ] {
        let (a, b) = (nid("auto-a"), nid("auto-b"));
        let nodes = vec![make_node(a, "a"), make_node(b, "b")];
        let alive = Arc::new(AliveDialerSet::new());
        alive.sync_idle_groups(&[idle_reg(
            "g",
            vec![a, b],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        )]);
        let mut trigger_rx = alive.take_trigger_rx().expect("trigger receiver");
        let manager = GroupManager::with_alive_set(
            &[make_group("g", policy, vec![a, b])],
            &nodes,
            Some(Arc::clone(&alive)),
        );
        manager.publish_selected_probe_nodes();

        assert!(alive.is_group_idle("g"), "{policy:?} starts idle");
        assert!(alive.is_probe_suspended(a), "{policy:?} suspends a");
        assert!(alive.is_probe_suspended(b), "{policy:?} suspends b");

        let _ = manager.peek_selection_plan_for_domain("g", ProbeDomain::Tcp, IpVersion::V4);
        assert!(alive.is_group_idle("g"), "{policy:?} peek keeps idle");
        assert!(trigger_rx.try_recv().is_err());

        if policy == GroupPolicy::Score {
            let ctx = ScoreSelectionContext::aggregate(
                SelectionNetwork::Tcp,
                ProbeDomain::Tcp,
                IpVersion::V4,
            );
            assert!(
                !manager
                    .selection_plan_for_target("g", &ctx)
                    .entries
                    .is_empty()
            );
        } else {
            assert!(manager.select_node("g").is_some());
        }
        assert!(!alive.is_group_idle("g"), "{policy:?} wakes on selection");
        assert!(!alive.is_probe_suspended(a));
        assert!(!alive.is_probe_suspended(b));
        let mut woken = std::collections::HashSet::new();
        while let Ok(id) = trigger_rx.try_recv() {
            woken.insert(id);
        }
        assert_eq!(woken, std::collections::HashSet::from([a, b]));
    }
}

#[test]
fn active_selector_and_pinned_automatic_groups_isolate_unselected_members() {
    use crate::alive::IdleGroupKind;

    let (a, b, hk1, hk2, jp1, jp2, o1, s1, s2, f1, p1, p2) = (
        nid("a"),
        nid("b"),
        nid("hk1"),
        nid("hk2"),
        nid("jp1"),
        nid("jp2"),
        nid("o1"),
        nid("s1"),
        nid("s2"),
        nid("f1"),
        nid("p1"),
        nid("p2"),
    );
    let nodes = vec![
        make_node(a, "a"),
        make_node(b, "b"),
        make_node(hk1, "hk1"),
        make_node(hk2, "hk2"),
        make_node(jp1, "jp1"),
        make_node(jp2, "jp2"),
        make_node(o1, "o1"),
        make_node(s1, "s1"),
        make_node(s2, "s2"),
        make_node(f1, "f1"),
        make_node(p1, "p1"),
        make_node(p2, "p2"),
    ];
    let mut proxy = make_group("proxy", GroupPolicy::Selector, vec![a, b]);
    proxy.groups = vec!["auto_hk".into(), "auto_jp".into()];
    proxy.default = Some("a".into());
    let auto_hk = make_group("auto_hk", GroupPolicy::Score, vec![hk1, hk2]);
    let auto_jp = make_group("auto_jp", GroupPolicy::Fallback, vec![jp1, jp2]);

    let mut outer_auto = make_group("outer_auto", GroupPolicy::URLTest, vec![o1]);
    outer_auto.groups = vec!["nested_sel".into()];
    outer_auto.final_outbound = Some("final_auto".into());
    let mut nested_sel = make_group("nested_sel", GroupPolicy::Selector, vec![s1, s2]);
    nested_sel.default = Some("s1".into());
    let final_auto = make_group("final_auto", GroupPolicy::Fallback, vec![f1]);
    let pinned_score = make_group("pinned_score", GroupPolicy::Score, vec![p1, p2]);

    let groups = vec![
        proxy,
        auto_hk,
        auto_jp,
        outer_auto,
        nested_sel,
        final_auto,
        pinned_score,
    ];
    let alive = Arc::new(AliveDialerSet::new());
    alive.sync_idle_groups(&[
        idle_reg(
            "proxy",
            vec![a, b],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Selector,
        ),
        idle_reg(
            "auto_hk",
            vec![hk1, hk2],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "auto_jp",
            vec![jp1, jp2],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "outer_auto",
            vec![o1],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "nested_sel",
            vec![s1, s2],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Selector,
        ),
        idle_reg(
            "final_auto",
            vec![f1],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "pinned_score",
            vec![p1, p2],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
    ]);
    let manager = GroupManager::with_alive_set(&groups, &nodes, Some(Arc::clone(&alive)));
    manager.publish_selected_probe_nodes();

    // Selecting through Proxy (pointing to direct node `a`) across every entry point
    // must keep unselected direct node `b` and unselected subgroups suspended.
    assert_eq!(manager.select_node("proxy").map(|n| n.id), Some(a));
    assert_eq!(
        manager
            .selection_plan_for_domain("proxy", ProbeDomain::Tcp, IpVersion::V4)
            .nodes
            .first()
            .map(|n| n.id),
        Some(a)
    );
    let tcp_ctx =
        ScoreSelectionContext::aggregate(SelectionNetwork::Tcp, ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(
        manager
            .selection_plan_for_target("proxy", &tcp_ctx)
            .entries
            .first()
            .map(|e| e.node.id),
        Some(a)
    );
    assert!(!alive.is_probe_suspended(a));
    for suspended in [b, hk1, hk2, jp1, jp2] {
        assert!(alive.is_probe_suspended(suspended));
    }
    assert!(alive.is_group_idle("auto_hk"));
    assert!(alive.is_group_idle("auto_jp"));

    // Switching Proxy to `auto_hk` wakes only `auto_hk` on traffic, not `a`, `b`, or `auto_jp`.
    manager
        .set_selector_choice("proxy", "auto_hk", SelectorNetworks::Both)
        .unwrap();
    assert!(alive.is_group_idle("auto_hk"));
    assert!(manager.select_node("proxy").is_some());
    assert!(!alive.is_group_idle("auto_hk"));
    assert!(!alive.is_probe_suspended(hk1));
    assert!(!alive.is_probe_suspended(hk2));
    for suspended in [a, b, jp1, jp2] {
        assert!(alive.is_probe_suspended(suspended));
    }
    assert!(alive.is_group_idle("auto_jp"));

    // Active automatic group wakes its own members, not nested Selector's unselected
    // member `s2` or untraversed `final_auto`.
    assert!(manager.select_node("outer_auto").is_some());
    assert!(!alive.is_probe_suspended(o1));
    assert!(!alive.is_probe_suspended(s1));
    assert!(alive.is_probe_suspended(s2));
    assert!(alive.is_group_idle("final_auto"));
    assert!(alive.is_probe_suspended(f1));

    // When `outer_auto` falls back to `final_auto`, `final_auto` wakes.
    alive.apply_signal(ForceDown(o1, ProbeDomain::Tcp, IpVersion::V4));
    alive.apply_signal(ForceDown(s1, ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(manager.select_node("outer_auto").map(|n| n.id), Some(f1));
    assert!(!alive.is_group_idle("final_auto"));
    assert!(!alive.is_probe_suspended(f1));

    // Pinned automatic group isolates unpinned siblings on the pinned network,
    // while unpinned UDP traffic still activates the group.
    manager
        .publish_override(
            "pinned_score",
            &SelectorMember::Node(p1),
            SelectorNetworks::Tcp,
        )
        .unwrap()
        .run_callbacks();
    assert_eq!(manager.select_node("pinned_score").map(|n| n.id), Some(p1));
    assert!(alive.is_group_idle("pinned_score"));
    assert!(!alive.is_probe_suspended(p1));
    assert!(alive.is_probe_suspended(p2));

    let udp_ctx = ScoreSelectionContext::aggregate(
        SelectionNetwork::Udp,
        ProbeDomain::DataUdp,
        IpVersion::V4,
    );
    assert!(
        !manager
            .selection_plan_for_target("pinned_score", &udp_ctx)
            .entries
            .is_empty()
    );
    assert!(!alive.is_group_idle("pinned_score"));
    assert!(!alive.is_probe_suspended(p2));
}

#[test]
fn selector_update_defers_probe_wake_and_excludes_builtin_finals() {
    use crate::alive::IdleGroupKind;
    use honk_config::config::{BLOCK_NODE_ID, DIRECT_NODE_ID};

    let (a, b, c, d, e, f, backup) = (
        nid("u-a"),
        nid("u-b"),
        nid("u-c"),
        nid("u-d"),
        nid("u-e"),
        nid("u-f"),
        nid("u-backup"),
    );
    let nodes = vec![
        make_node(a, "a"),
        make_node(b, "b"),
        make_node(c, "c"),
        make_node(d, "d"),
        make_node(e, "e"),
        make_node(f, "f"),
        make_node(backup, "backup"),
        honk_config::Config::builtin_direct_node(),
        honk_config::Config::builtin_block_node(),
    ];
    let mut sel = make_group("sel", GroupPolicy::Selector, vec![a, b, c]);
    sel.final_outbound = Some("block".into());
    let mut auto_g = make_group("auto_g", GroupPolicy::Score, vec![d, e]);
    auto_g.final_outbound = Some("direct".into());
    let mut auto_final = make_group("auto_final", GroupPolicy::Fallback, vec![f]);
    auto_final.final_outbound = Some("backup".into());

    let alive = Arc::new(AliveDialerSet::new());
    alive.sync_idle_groups(&[
        idle_reg(
            "sel",
            vec![a, b, c, BLOCK_NODE_ID],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Selector,
        ),
        idle_reg(
            "auto_g",
            vec![d, e, DIRECT_NODE_ID],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "auto_final",
            vec![f, backup],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
    ]);
    let mut trigger_rx = alive.take_trigger_rx().expect("trigger receiver");
    let manager =
        GroupManager::with_alive_set(&[sel, auto_g, auto_final], &nodes, Some(Arc::clone(&alive)));
    manager.publish_selected_probe_nodes();

    assert!(!alive.is_probe_suspended(a));
    assert!(!alive.is_probe_suspended(backup));
    assert!(alive.is_probe_suspended(DIRECT_NODE_ID));
    assert!(alive.is_probe_suspended(BLOCK_NODE_ID));
    assert!(trigger_rx.try_recv().is_err());

    // Split TCP/UDP Selector choice: swap is immediate, wake is deferred to run_callbacks.
    let update = manager
        .publish_selector_choice("sel", &SelectorMember::Node(b), SelectorNetworks::Udp)
        .unwrap();
    assert!(!alive.is_probe_suspended(a));
    assert!(!alive.is_probe_suspended(b));
    assert!(alive.is_probe_suspended(c));
    assert!(trigger_rx.try_recv().is_err());
    update.run_callbacks();
    assert_eq!(trigger_rx.try_recv(), Ok(b));
    assert!(trigger_rx.try_recv().is_err());

    // Automatic group pin & unpin defer wake until run_callbacks.
    let pin = manager
        .publish_override("auto_g", &SelectorMember::Node(e), SelectorNetworks::Both)
        .unwrap();
    assert!(!alive.is_probe_suspended(e));
    assert!(trigger_rx.try_recv().is_err());
    pin.run_callbacks();
    assert_eq!(trigger_rx.try_recv(), Ok(e));

    let clear = manager
        .clear_override("auto_g", SelectorNetworks::Both)
        .unwrap();
    assert!(alive.is_probe_suspended(e));
    clear.run_callbacks();
    assert!(trigger_rx.try_recv().is_err());

    // Suppressing wake (startup restore path) publishes without queuing trigger_tx.
    let restore = manager
        .publish_selector_choice("sel", &SelectorMember::Node(c), SelectorNetworks::Tcp)
        .unwrap();
    restore
        .without_probe_wake()
        .run_callbacks_without_interrupt();
    assert!(!alive.is_probe_suspended(c));
    assert!(alive.is_probe_suspended(a));
    assert!(trigger_rx.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn pinned_custom_check_url_automatic_group_probes_and_recovers_pin_only() {
    use crate::alive::{
        HttpProbeOutcome, HttpProbeResult, HttpProber, IdleGroupKind, ProbeCancellation,
        UrlProbeMember,
    };
    use parking_lot::Mutex;
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::Pin;

    struct UrlRecorder(Arc<Mutex<Vec<(uuid::Uuid, String)>>>);
    impl HttpProber for UrlRecorder {
        fn probe_http(
            &self,
            node_id: uuid::Uuid,
            _addr: SocketAddr,
            url: &str,
            _timeout: Duration,
            _cancel: ProbeCancellation,
        ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
            self.0.lock().push((node_id, url.to_owned()));
            Box::pin(async { HttpProbeResult::WarmSuccess(Duration::from_millis(5)).into() })
        }
    }

    let (a, b, c, sub_leaf) = (nid("curl-a"), nid("curl-b"), nid("curl-c"), nid("curl-sub"));
    let nodes = vec![
        make_node(a, "a"),
        make_node(b, "b"),
        make_node(c, "c"),
        make_node(sub_leaf, "sub_leaf"),
    ];
    let url = "http://127.0.0.1/custom";
    let url_sub = "http://127.0.0.1/custom-sub";
    let mut group = make_group("custom", GroupPolicy::URLTest, vec![a, b, c]);
    group.check_url = Some(url.into());
    let sub = make_group("sub", GroupPolicy::Fallback, vec![sub_leaf]);
    let mut custom_sub = make_group("custom_sub", GroupPolicy::URLTest, vec![]);
    custom_sub.groups = vec!["sub".into()];
    custom_sub.check_url = Some(url_sub.into());

    let alive = Arc::new(AliveDialerSet::with_probe_concurrency(2));
    let calls = Arc::new(Mutex::new(Vec::new()));
    alive
        .set_http_probe(
            Arc::new(UrlRecorder(Arc::clone(&calls))),
            "http://127.0.0.1/global".into(),
            "HEAD".into(),
        )
        .await;
    for (id, name) in [(a, "a"), (b, "b"), (c, "c"), (sub_leaf, "sub_leaf")] {
        alive.register_node(id, name.into(), Some("127.0.0.1:1".into()));
    }
    alive.sync_idle_groups(&[
        idle_reg(
            "custom",
            vec![a, b, c],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "sub",
            vec![sub_leaf],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "custom_sub",
            Vec::new(),
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
    ]);
    alive.sync_group_check_urls(&[
        ("custom".into(), url.into()),
        ("custom_sub".into(), url_sub.into()),
    ]);

    let manager = Arc::new(GroupManager::with_alive_set(
        &[group, sub, custom_sub],
        &nodes,
        Some(Arc::clone(&alive)),
    ));
    let resolver_gm = Arc::clone(&manager);
    alive.set_url_member_resolver(Some(Arc::new(move |name| {
        resolver_gm
            .delay_test_members(name)
            .into_iter()
            .map(|(tag, leaf)| UrlProbeMember {
                tag,
                leaf: leaf.id,
                native: None,
            })
            .collect()
    })));
    manager.publish_selected_probe_nodes();

    // Unpinned idle groups run zero custom-URL probes.
    alive
        .run_health_check_cycle_concurrent(Duration::from_secs(1), 2)
        .await;
    assert!(calls.lock().is_empty());

    // Start the health loop and advance past initial stagger jitter while unpinned
    // so the next periodic tick is 3600s away (cannot mask immediate pin wakes).
    // The loop schedules its first tick when first polled, so let it run before
    // advancing; otherwise the jittered tick can land inside the waits below.
    let loop_task =
        alive.spawn_health_check_loop(Duration::from_secs(3600), Duration::from_secs(1));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert!(calls.lock().is_empty());

    // Pinning both a direct node and a subgroup wakes their custom-URL probes immediately
    // via SelectedProbeWake -> wake_pinned_url_members, without probing unpinned siblings.
    manager
        .publish_override("custom", &SelectorMember::Node(a), SelectorNetworks::Tcp)
        .unwrap()
        .run_callbacks();
    manager
        .publish_override(
            "custom_sub",
            &SelectorMember::Group("sub".into()),
            SelectorNetworks::Tcp,
        )
        .unwrap()
        .run_callbacks();
    let mut woke = false;
    for _ in 0..20 {
        {
            let recorded = calls.lock();
            if recorded
                .iter()
                .any(|(id, target)| *id == a && target == "http://127.0.0.1/global")
                && recorded
                    .iter()
                    .any(|(id, target)| *id == a && target == url)
                && recorded
                    .iter()
                    .any(|(id, target)| *id == sub_leaf && target == url_sub)
            {
                woke = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        woke,
        "pinning direct and subgroup custom-URL members must trigger immediate probes before periodic tick"
    );
    // Let any in-flight emergency workers settle before asserting exact counts.
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let recorded = calls.lock();
        assert_eq!(
            recorded
                .iter()
                .filter(|(id, target)| *id == a && target == url)
                .count(),
            1,
            "pinning a direct member must probe its custom check_url exactly once"
        );
        assert_eq!(
            recorded
                .iter()
                .filter(|(id, target)| *id == sub_leaf && target == url_sub)
                .count(),
            1,
            "pinning a subgroup member must probe its custom check_url exactly once"
        );
        assert!(
            !recorded.iter().any(|(id, _)| *id == b || *id == c),
            "unpinned siblings must not be probed"
        );
    }

    // While health checks are STILL running: killing both pinned `a` and unpinned `b`
    // (with `c` alive) recovers only the pinned member `a`.
    calls.lock().clear();
    for tag in ["a", "b"] {
        for _ in 0..3 {
            alive.record_url_probe_failure(tag, url);
        }
        alive.reset_url_backoff_for_recovery(tag, url);
    }
    assert!(!alive.is_alive_for_url("a", url));
    assert!(!alive.is_alive_for_url("b", url));
    alive
        .run_recovery_check_cycle_concurrent(Duration::from_secs(1), 2)
        .await;
    assert_eq!(calls.lock().as_slice(), &[(a, url.to_owned())]);
    assert!(alive.is_alive_for_url("a", url));
    assert!(!alive.is_alive_for_url("b", url));

    // Still BEFORE shutdown: after unpinning, a real periodic cycle skips custom-URL probes.
    calls.lock().clear();
    manager
        .clear_override("custom", SelectorNetworks::Tcp)
        .unwrap()
        .run_callbacks();
    manager
        .clear_override("custom_sub", SelectorNetworks::Tcp)
        .unwrap()
        .run_callbacks();
    assert!(alive.acquire_health_probe().is_ok());
    alive
        .run_health_check_cycle_concurrent(Duration::from_secs(1), 2)
        .await;
    assert!(calls.lock().is_empty());

    alive.shutdown_health_checks().await.unwrap();
    loop_task.await.unwrap();
}

#[test]
fn concurrent_publish_selector_choice_and_stage_probe_wake_stay_consistent() {
    use crate::alive::IdleGroupKind;

    let (a, b) = (nid("conc-a"), nid("conc-b"));
    let nodes = vec![make_node(a, "a"), make_node(b, "b")];
    let mut sel = make_group("sel", GroupPolicy::Selector, vec![a, b]);
    sel.default = Some("a".into());
    let alive = Arc::new(AliveDialerSet::new());
    alive.sync_idle_groups(&[idle_reg(
        "sel",
        vec![a, b],
        Some(Duration::from_secs(3600)),
        IdleGroupKind::Selector,
    )]);
    let manager = Arc::new(GroupManager::with_alive_set(
        &[sel],
        &nodes,
        Some(Arc::clone(&alive)),
    ));
    manager.publish_selected_probe_nodes();

    let mut handles = Vec::new();
    for worker in 0..4 {
        let gm = Arc::clone(&manager);
        handles.push(std::thread::spawn(move || {
            for step in 0..100 {
                let target = if (worker + step) % 2 == 0 { a } else { b };
                gm.publish_selector_choice(
                    "sel",
                    &SelectorMember::Node(target),
                    SelectorNetworks::Both,
                )
                .unwrap()
                .run_callbacks();
            }
        }));
    }
    for _ in 0..2 {
        let gm = Arc::clone(&manager);
        let alive = Arc::clone(&alive);
        handles.push(std::thread::spawn(move || {
            for _ in 0..100 {
                gm.stage_selected_probe_wake().wake();
                let _ = alive.is_probe_suspended(a);
                let _ = alive.is_probe_suspended(b);
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let final_choice = manager
        .selector_member_choice("sel", SelectionNetwork::Tcp)
        .expect("selector choice");
    let (selected, other) = if final_choice == SelectorMember::Node(a) {
        (a, b)
    } else {
        (b, a)
    };
    assert!(!alive.is_probe_suspended(selected));
    assert!(alive.is_probe_suspended(other));
}

#[tokio::test]
async fn cached_idle_activity_slot_obeys_sync_idle_groups_generation_changes() {
    use crate::alive::IdleGroupKind;

    let (a, b) = (nid("slot-a"), nid("slot-b"));
    let nodes = vec![make_node(a, "a"), make_node(b, "b")];
    let fb = make_group("fb", GroupPolicy::Fallback, vec![a, b]);
    let alive = Arc::new(AliveDialerSet::new());
    alive.sync_idle_groups(&[idle_reg(
        "fb",
        vec![a, b],
        Some(Duration::from_secs(1800)),
        IdleGroupKind::Automatic,
    )]);
    let mut trigger_rx = alive.take_trigger_rx().expect("trigger receiver");
    let manager = GroupManager::with_alive_set(&[fb], &nodes, Some(Arc::clone(&alive)));

    // First selection populates ManagedGroup.idle_activity and wakes members once.
    assert_eq!(manager.select_node("fb").map(|n| n.id), Some(a));
    assert!(!alive.is_group_idle("fb"));
    assert!(manager.groups["fb"].idle_activity.get().is_some());
    while let Ok(id) = trigger_rx.try_recv() {
        alive.finish_trigger_probe(id);
    }

    // Second selection hits lock-free fast path without queuing another wake.
    assert_eq!(manager.select_node("fb").map(|n| n.id), Some(a));
    assert!(trigger_rx.try_recv().is_err());

    // Re-syncing to idle_timeout=0 invalidates the cached slot; selections keep it idle.
    alive.sync_idle_groups(&[idle_reg(
        "fb",
        vec![a, b],
        Some(Duration::ZERO),
        IdleGroupKind::Automatic,
    )]);
    assert_eq!(manager.select_node("fb").map(|n| n.id), Some(a));
    assert!(alive.is_group_idle("fb"));
    assert!(trigger_rx.try_recv().is_err());

    // Re-syncing to a short 50ms exact-clock timeout wakes on selection and expires cleanly.
    alive.sync_idle_groups(&[idle_reg(
        "fb",
        vec![a, b],
        Some(Duration::from_millis(50)),
        IdleGroupKind::Automatic,
    )]);
    assert!(alive.is_group_idle("fb"));
    assert_eq!(manager.select_node("fb").map(|n| n.id), Some(a));
    assert!(!alive.is_group_idle("fb"));
    let mut woken = std::collections::HashSet::new();
    while let Ok(id) = trigger_rx.try_recv() {
        woken.insert(id);
    }
    assert_eq!(woken, std::collections::HashSet::from([a, b]));
    tokio::time::sleep(Duration::from_millis(65)).await;
    assert!(alive.is_group_idle("fb"));
}
