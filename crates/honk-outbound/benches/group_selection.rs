use honk_outbound::alive::HealthSignal::TrafficSuccess;
use std::hint::black_box;
use std::sync::Arc;

use chrono::Utc;
use criterion::{Criterion, criterion_group, criterion_main};
use honk_config::node::{Group, GroupPolicy, NODE_ID_NAMESPACE, Node};
use honk_outbound::alive::{AliveDialerSet, IpVersion, ProbeDomain};
use honk_outbound::group::{GroupManager, SelectionNetwork};
use uuid::Uuid;
fn node(name: &str) -> Node {
    Node {
        id: Uuid::new_v5(&NODE_ID_NAMESPACE, name.as_bytes()),
        name: name.to_owned(),
        ..Default::default()
    }
}

fn group(name: &str, policy: GroupPolicy, nodes: &[Node]) -> Group {
    Group {
        tcp_udp_affinity: true,
        id: Uuid::new_v5(&NODE_ID_NAMESPACE, name.as_bytes()),
        name: name.to_owned(),
        icon: None,
        policy,
        nodes: nodes.iter().map(|node| node.id).collect(),
        filters: Vec::new(),
        groups: Vec::new(),
        default: None,
        final_outbound: None,
        exit: None,
        check_url: None,
        check_interval: None,
        tolerance: 50,
        idle_timeout: None,
        interrupt_connections: false,
        own: Default::default(),
        created_at: Utc::now(),
    }
}

fn bench_group_selection(c: &mut Criterion) {
    let nodes = vec![node("a"), node("b"), node("c")];
    let groups = vec![
        group("selector", GroupPolicy::Selector, &nodes),
        group("load-balance", GroupPolicy::LoadBalance, &nodes),
        group("fallback", GroupPolicy::Fallback, &nodes),
    ];
    let alive = Arc::new(AliveDialerSet::new());
    let manager = GroupManager::with_alive_set(&groups, &nodes, Some(Arc::clone(&alive)));
    alive.apply_signal(TrafficSuccess(
        nodes[0].id,
        ProbeDomain::DataUdp,
        IpVersion::V4,
    ));

    let score_nodes: Vec<_> = (0..64)
        .map(|index| node(&format!("score-{index}")))
        .collect();
    let score_manager = GroupManager::new(
        &[group("score", GroupPolicy::Score, &score_nodes)],
        &score_nodes,
    );
    let mut group = c.benchmark_group("group_selection");
    group.bench_function("direct_selector_plan", |b| {
        b.iter(|| {
            let plan = manager.selection_plan_for_domain(
                black_box("selector"),
                ProbeDomain::DataUdp,
                IpVersion::V4,
            );
            black_box(plan.nodes[0].id)
        });
    });
    group.bench_function("load_balance_tcp", |b| {
        b.iter(|| {
            black_box(
                manager
                    .select_node_for_domain(
                        black_box("load-balance"),
                        ProbeDomain::Tcp,
                        IpVersion::V4,
                    )
                    .expect("load-balance node")
                    .id,
            )
        });
    });
    group.bench_function("fallback_tcp", |b| {
        b.iter(|| {
            black_box(
                manager
                    .select_node_for_domain(black_box("fallback"), ProbeDomain::Tcp, IpVersion::V4)
                    .expect("fallback node")
                    .id,
            )
        });
    });
    group.bench_function("score_peek_64", |b| {
        b.iter(|| {
            black_box(
                score_manager
                    .get_score_selection_for_network(black_box("score"), SelectionNetwork::Tcp)
                    .expect("score node"),
            )
        });
    });
    let ids: Vec<_> = (1..=100).map(Uuid::from_u128).collect();
    let score = honk_outbound::group::Score::new(SelectionNetwork::Tcp, ids.iter().copied());
    let context = honk_outbound::group::ScoreSelectionContext::aggregate(
        SelectionNetwork::Tcp,
        ProbeDomain::Tcp,
        IpVersion::V4,
    );
    let hot = &ids[..12];
    let now = std::time::Instant::now();
    assert_eq!(score.rank(hot, &context, now), Some(ids[0]));
    group.bench_function("score_v2_rank_100_12", |b| {
        b.iter(|| black_box(score.rank(black_box(hot), black_box(&context), black_box(now))))
    });
    let context = honk_outbound::group::ScoreSelectionContext {
        target_family: Some(IpVersion::V6),
        health_family: IpVersion::V6,
        target: Some(honk_outbound::group::ScoreTarget::domain(
            "cdn.example.org",
            443,
        )),
        ..context
    };
    group.bench_function("score_v2_rank_100_12_v6_targeted", |b| {
        b.iter(|| black_box(score.rank(black_box(hot), black_box(&context), black_box(now))))
    });
    group.bench_function("clean_health_success", |b| {
        b.iter(|| {
            alive.apply_signal(TrafficSuccess(
                black_box(nodes[0].id),
                ProbeDomain::DataUdp,
                IpVersion::V4,
            ));
        });
    });
    group.finish();
}

criterion_group!(benches, bench_group_selection);
criterion_main!(benches);
