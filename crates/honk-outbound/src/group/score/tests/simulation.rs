const SECS: fn(u64) -> Duration = Duration::from_secs;
use super::*;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

struct Sim {
    manager: GroupManager,
    ctx: ScoreSelectionContext,
    nodes: Vec<Node>,
    base: Instant,
    queue: BinaryHeap<Reverse<(Duration, u64, usize)>>,
    events: Vec<Option<Event>>,
    now: Instant,
}
type Event = Box<dyn FnOnce(&mut Sim)>;
impl Sim {
    fn new(n: usize, network: SelectionNetwork) -> Self {
        let nodes: Vec<_> = (0..n).map(|i| node(&i.to_string())).collect();
        let group = group("g", &nodes);
        Self::with_graph(
            nodes,
            &[group],
            network,
            Arc::new(crate::alive::AliveDialerSet::new()),
        )
    }
    fn with_graph(
        nodes: Vec<Node>,
        groups: &[Group],
        network: SelectionNetwork,
        alive: Arc<crate::alive::AliveDialerSet>,
    ) -> Self {
        let manager = GroupManager::with_alive_set(groups, &nodes, Some(alive));
        let ctx = ScoreSelectionContext {
            network,
            probe_domain: if network == SelectionNetwork::Tcp {
                ProbeDomain::Tcp
            } else {
                ProbeDomain::DataUdp
            },
            ..context("target", IpVersion::V4)
        };
        manager.selection_plan_for_target("g", &ctx);
        let base = Instant::now();
        Self {
            manager,
            ctx,
            nodes,
            base,
            queue: Default::default(),
            events: vec![],
            now: base,
        }
    }
    fn at(&mut self, sec: u64, event: impl FnOnce(&mut Sim) + 'static) {
        let index = self.events.len();
        self.events.push(Some(Box::new(event)));
        self.queue.push(Reverse((SECS(sec), index as u64, index)));
    }
    fn run(&mut self) {
        while let Some(Reverse((time, _, i))) = self.queue.pop() {
            self.now = self.base + time;
            let f = self.events[i].take().unwrap();
            f(self);
        }
    }
    fn shard(&self) -> parking_lot::MutexGuard<'_, Score> {
        self.manager.shard("g", self.ctx.network).unwrap().lock()
    }
    fn switch(&self, at: Instant) -> ScoreSwitchReason {
        self.manager
            .score_runtime_telemetry("g", at)
            .last_switch
            .unwrap()
            .reason
    }
    fn selected(&self) -> Uuid {
        self.manager
            .selection_plan_for_target("g", &self.ctx)
            .entries[0]
            .node
            .id
    }
    fn pick(&self) -> Option<Uuid> {
        let s = self.shard();
        let ids: Vec<_> = s.hot.iter().map(|h| h.node).collect();
        s.rank(&ids, &self.ctx, self.now)
    }
    fn flow(&self, id: Uuid) -> ScoreFlow {
        self.manager
            .score_route_for_group("g", id, self.ctx.clone())
            .unwrap()
            .admit(self.now)
            .unwrap()
    }
    fn closed_rate(&self, id: Uuid, dir: usize, rate: u64, at: Instant) {
        let f = self.flow(id);
        f.rate_dir(dir, rate, at);
        f.finish(ScoreOutcome::Success, true, true, at);
    }
    fn fault(&self, id: Uuid) {
        self.flow(id)
            .finish(ScoreOutcome::NodeFailure, false, false, self.now);
    }
    fn trip(&self, id: Uuid) {
        for _ in 0..3 {
            self.fault(id);
        }
    }
    fn sweep(&mut self, regular: bool, inject: impl FnOnce(&Self, &wave::Wave)) {
        let alive = self.manager.alive_set.as_ref().unwrap();
        let wave = alive
            .score_schedule
            .read()
            .open(self.now, regular, |g| alive.is_group_idle(g));
        inject(self, &wave);
        self.now += SECS(1);
        wave.publish("probe.test", self.now);
    }
    fn measured(
        &self,
        w: &wave::Wave,
        id: Uuid,
        domain: ProbeDomain,
        addr: SocketAddr,
        ms: Option<u64>,
    ) {
        assert!(w.wants(id, SelectionNetwork::from_probe_domain(domain)));
        let elapsed = ms.map(Duration::from_millis);
        w.record(
            &self.manager,
            id,
            (domain, addr, "probe.test", "CHECK"),
            self.now,
            self.now + elapsed.unwrap_or(SECS(1)),
            elapsed,
        );
    }
    fn wave(&self, id: Uuid, fast: u64, slow: u64) {
        let mut s = self.shard();
        let samples: Vec<_> = s
            .hot
            .iter()
            .map(|slot| {
                (
                    slot.node,
                    Duration::from_millis(if slot.node == id { fast } else { slow }),
                )
            })
            .collect();
        s.wave(&samples, self.now, self.now, Default::default());
    }
}

#[test]
fn transfer_requires_every_measured_direction_to_be_slow() {
    let low = Some(100 * 1024);
    let high = Some(30 * 1024 * 1024);
    for (rates, switches) in [
        ([low, high], false),
        ([high, low], false),
        ([low, low], true),
        ([None, low], true),
        ([low, None], true),
    ] {
        let s = Sim::new(2, SelectionNetwork::Tcp);
        let incumbent = s.pick().unwrap();
        s.wave(incumbent, 1, 5);
        for _ in 0..2 {
            let f = s.flow(incumbent);
            for (dir, rate) in rates.into_iter().enumerate() {
                if let Some(v) = rate {
                    f.rate_dir(dir, v, s.now);
                }
            }
            f.finish(ScoreOutcome::Success, true, true, s.now);
        }
        assert_eq!(s.pick() != Some(incumbent), switches, "{rates:?}");
    }
}

#[test]
fn half_open_long_lived_tcp_settles_without_a_replacement() {
    for success in [false, true] {
        let mut s = Sim::new(2, SelectionNetwork::Tcp);
        let id = s.pick().unwrap();
        s.trip(id);
        s.now += SECS(300);
        for i in 0..if success { 2 } else { 1 } {
            let flow = s.flow(id);
            s.now += SECS(65);
            flow.finish(
                if success {
                    ScoreOutcome::Success
                } else {
                    ScoreOutcome::NodeFailure
                },
                true,
                true,
                s.now,
            );
            let (failures, until) = s.shard().recovery_order(id);
            if success {
                assert_eq!(failures, if i == 0 { 3 } else { 0 });
            } else {
                assert_eq!((failures, until), (4, Some(s.now + SECS(600))));
            }
        }
    }
}

#[test]
fn half_open_settlement_checks_replacement_fence_and_reset_not_pool_changes() {
    for outcome in [ScoreOutcome::NodeFailure, ScoreOutcome::Success] {
        for state in 0..5 {
            let mut s = Sim::new(2, SelectionNetwork::Tcp);
            let id = s.pick().unwrap();
            s.trip(id);
            s.now += SECS(300);
            let old = s.flow(id);
            if state == 0 {
                let mut shard = s.shard();
                let slots = shard.hot.clone();
                let other = slots.iter().find(|r| r.node != id).unwrap().node;
                shard.install(
                    slots.into_iter().filter(|r| r.node != other).collect(),
                    None,
                    s.now,
                );
                shard.observe_cold(
                    [other].into_iter(),
                    &HashMap::from([(other, Some(Duration::from_millis(2)))]),
                    s.now,
                    None,
                );
                drop(shard);
                s.now += Duration::from_millis(100);
                old.finish(ScoreOutcome::Success, true, true, s.now);
                s.flow(id).finish(ScoreOutcome::Success, true, true, s.now);
                assert_eq!(s.shard().recovery_order(id), (0, None));
                continue;
            }
            s.now += SECS(65);
            if state == 3 {
                s.shard().reset_epoch();
            }
            let next = s.flow(id);
            let held = match state {
                1 => Some(next),
                2 => {
                    next.finish(ScoreOutcome::NodeFailure, true, false, s.now);
                    None
                }
                _ => {
                    if state == 3 {
                        // A reset alone invalidates the lease even with no successor in place.
                        drop(next);
                        old.finish(outcome, true, true, s.now);
                        s.flow(id).finish(ScoreOutcome::Success, true, true, s.now);
                        assert_eq!(s.shard().recovery_order(id).0, 3);
                        continue;
                    }
                    next.finish(ScoreOutcome::Success, true, true, s.now);
                    s.flow(id).finish(ScoreOutcome::Success, true, true, s.now);
                    assert_eq!(s.shard().recovery_order(id), (0, None));
                    s.fault(id);
                    None
                }
            };
            let before = s.shard().recovery_order(id);
            old.finish(outcome, true, true, s.now);
            let observed = s.shard().recovery_order(id);
            assert_eq!(observed, before, "{outcome:?}, state {state}");
            if let Some(held) = held {
                held.finish(ScoreOutcome::Success, true, true, s.now);
                assert_eq!(s.shard().recovery_order(id).0, 3);
            }
        }
    }
}

#[test]
fn reset_or_recovery_keeps_old_leases_out_of_a_closed_circuit() {
    for reset in [true, false] {
        for result in [ScoreOutcome::Success, ScoreOutcome::NodeFailure] {
            let mut s = Sim::new(1, SelectionNetwork::Tcp);
            let id = s.nodes[0].id;
            s.trip(id);
            s.now += SECS(300);
            let old = s.flow(id);
            if reset {
                s.shard().reset_epoch();
            } else {
                s.now += SECS(61);
            }
            for _ in 0..2 {
                s.flow(id).finish(ScoreOutcome::Success, true, true, s.now);
            }
            s.fault(id);
            old.finish(result, true, true, s.now);
            assert_eq!(s.shard().recovery_order(id), (1, None));
        }
    }
}

#[test]
fn score_incumbent_survives_new_hot_peer_negative_cohort_and_tied_breakers() {
    let mut s = Sim::new(1, Tcp);
    let b = s.pick().unwrap();
    let a = Uuid::from_u128(1);
    assert!(a < b);
    s.nodes.insert(
        0,
        Node {
            id: a,
            ..node("new")
        },
    );
    s.manager = GroupManager::with_alive_set_and_score_state(
        &[group("g", &s.nodes)],
        &s.nodes,
        s.manager.alive_set.clone(),
        s.manager.score_state(),
    );
    s.manager.publish_score_membership();
    let plan = |s: &Sim| s.selected();
    assert_eq!(plan(&s), b);
    assert!(s.shard().contains(a));
    s.now = Instant::now();
    assert_eq!(s.shard().rank(&[a, b], &s.ctx, s.now), Some(b));
    s.sweep(true, |s, w| {
        for id in [a, b] {
            s.measured(
                w,
                id,
                ProbeDomain::Tcp,
                "192.0.2.1:443".parse().unwrap(),
                None,
            );
        }
    });
    assert_eq!(plan(&s), b);
    s.trip(a);
    s.trip(b);
    let observed = plan(&s);
    assert_eq!(
        observed, b,
        "no lower-UUID failback on equal circuit evidence"
    );
    assert_eq!(s.shard().winner, Some(b));
    assert_eq!(s.shard().counts.ordinary_switch, 0);
    assert_eq!(s.shard().affinity_winner(s.now), None);
    assert!(!s.shard().pressure(b, Some(s.now), s.now));
    assert_eq!(s.pick(), None, "neither lease is due yet");
    s.now += SECS(300);
    assert_eq!(s.pick(), Some(b));
    s.fault(b);
    assert_eq!(s.pick(), Some(a), "a has fewer failures and is due");
}

#[test]
fn mature_winner_breaks_immediately_and_backoff_caps_at_six_hours() {
    let mut s = Sim::new(4, SelectionNetwork::Tcp);
    let a = s.pick().unwrap();
    s.at(0, move |s| {
        s.trip(a);
        assert_ne!(s.pick(), Some(a));
    });
    let mut elapsed = 0;
    for interval in [300, 600, 1200, 2400, 4800, 9600, 19200, 21600, 21600] {
        s.at(elapsed + interval - 1, move |s| {
            assert_ne!(s.pick(), Some(a));
            assert_eq!(s.shard().recovery_order(a).1, Some(s.now + SECS(1)));
        });
        elapsed += interval;
        s.at(elapsed, move |s| {
            assert_eq!(s.pick(), Some(a));
            s.fault(a);
        });
    }
    s.run();
}
#[test]
fn probes_never_cure_a_business_fault_and_leases_are_owned() {
    let mut s = Sim::new(3, SelectionNetwork::Tcp);
    let a = s.pick().unwrap();
    s.trip(a);
    for t in 1..=100 {
        s.at(t, move |s| {
            s.wave(a, 1, 10);
            assert_eq!(s.shard().members[&a].failures, 3);
        });
    }
    s.at(300, move |s| {
        let old = s.flow(a);
        assert_ne!(s.pick(), Some(a));
        s.now += SECS(60);
        let replacement = s.flow(a);
        drop(old);
        assert_ne!(s.pick(), Some(a));
        drop(replacement);
        s.flow(a).finish(ScoreOutcome::Success, true, false, s.now);
        assert_eq!(s.shard().members[&a].failures, 3);
        s.flow(a).finish(ScoreOutcome::Success, true, true, s.now);
        assert_eq!(s.shard().members[&a].failures, 3);
        s.fault(a);
        assert_eq!(s.shard().recovery_order(a).1, Some(s.now + SECS(600)));
    });
    s.at(960, move |s| {
        for count in [4, 0] {
            s.flow(a).finish(ScoreOutcome::Success, true, true, s.now);
            assert_eq!(s.shard().members[&a].failures, count);
        }
    });
    s.run();
}
#[test]
fn udp_never_uses_live_flows_for_recovery() {
    let mut s = Sim::new(2, SelectionNetwork::Udp);
    let ids = s.nodes.iter().map(|n| n.id).collect::<Vec<_>>();
    for &id in &ids {
        s.trip(id);
    }
    let a = ids[0];
    let addr = "192.0.2.1:53".parse().unwrap();
    for (sec, ok, open) in [
        (299, true, false),
        (300, true, false),
        (301, false, false),
        (302, true, false),
        (900, true, false),
        (901, true, false),
        (902, true, true),
    ] {
        s.at(sec, move |s| {
            assert_eq!(s.pick(), None);
            s.shard()
                .udp_sample(a, ProbeDomain::DnsUdp, addr, "dns", ok, s.now);
            if sec == 301 {
                assert_eq!(s.shard().recovery_order(a), (3, Some(s.now + SECS(600))));
            }
            if sec == 901 {
                s.shard().udp_sample(
                    a,
                    ProbeDomain::DataUdp,
                    addr,
                    "different source",
                    true,
                    s.now,
                );
            }
            assert_eq!(s.pick() == Some(a), open);
        });
    }
    s.run();
}
#[test]
fn mixed_target_ttfb_neither_changes_winner_nor_requests_a_wave() {
    let mut s = Sim::new(4, SelectionNetwork::Tcp);
    let a = s.pick().unwrap();
    for i in 1..100 {
        s.at(i, move |s| {
            let mut ctx = s.ctx.clone();
            let ms = if i % 2 == 0 {
                ctx.target = Some(ScoreTarget::domain("cdn", 443));
                30
            } else {
                ctx.target = Some(ScoreTarget::domain("api", 443));
                1500
            };
            let route = s.manager.score_route_for_group("g", a, ctx).unwrap();
            let f = route.admit(s.now).unwrap();
            let at = s.now + Duration::from_millis(ms);
            f.replied_timed(at, Some(Duration::from_millis(ms)));
            f.finish(ScoreOutcome::Success, true, true, at);
            assert_eq!(s.pick(), Some(a));
            let state = s.shard();
            assert_eq!(state.counts.ordinary_switch, 0);
            assert_eq!(state.counts.carrier_validation, 0);
            assert_eq!(state.canary_id(a, s.now), None);
        });
    }
    s.run();
}
#[test]
fn pressure_retests_without_penalizing_common_wan_latency() {
    let mut s = Sim::new(3, SelectionNetwork::Tcp);
    let a = s.pick().unwrap();
    let b = s.nodes.iter().find(|n| n.id != a).unwrap().id;
    s.at(1, move |s| s.wave(a, 20, 40));
    s.at(2, move |s| {
        assert!(s.shard().pressure(a, None, s.now));
        s.wave(a, 120, 140);
        assert_eq!(s.pick(), Some(a));
    });
    s.at(16, move |s| assert!(!s.shard().pressure(a, None, s.now)));
    s.at(17, move |s| {
        assert!(s.shard().pressure(a, None, s.now));
        s.wave(b, 40, 180);
        assert_eq!(s.pick(), Some(b));
        assert_eq!(s.shard().counts.ordinary_switch, 1);
    });
    s.run();
}
#[test]
fn two_distinct_slow_flows_allow_one_trial_then_cool_a_slow_source() {
    for dir in 0..2 {
        for slow_source in [false, true] {
            let mut s = Sim::new(3, SelectionNetwork::Tcp);
            let a = s.pick().unwrap();
            s.at(1, move |s| s.wave(a, 1, 5));
            s.at(2, move |s| {
                let f = s.flow(a);
                let mut rate = 200 * 1024;
                for _ in 0..3 {
                    f.rate_dir(dir, rate, s.now);
                    assert_eq!(s.pick(), Some(a));
                }
                f.finish(ScoreOutcome::Success, true, true, s.now);
                s.closed_rate(a, dir, rate, s.now);
                let b = s.pick().unwrap();
                assert_ne!(b, a);
                assert_eq!(s.switch(s.now), ScoreSwitchReason::SlowEscape);
                if !slow_source {
                    rate = 30 * 1024 * 1024;
                }
                for i in 0..20 {
                    s.closed_rate(b, dir, rate, s.now + SECS(i));
                    assert_eq!(s.pick(), Some(b));
                }
                assert_eq!(s.shard().counts.ordinary_switch, 1);
            });
            s.run();
        }
    }
}
#[test]
fn shared_proxy_episode_settles_ten_flows_but_dns_close_is_neutral() {
    let mut s = Sim::new(2, SelectionNetwork::Tcp);
    let a = s.pick().unwrap();
    let episode = || crate::FaultOrigin::shared_node_failure().to_score_outcome();
    let [stale, earlier, later] = std::array::from_fn(|_| episode());
    let flows: Vec<_> = (0..10).map(|_| s.flow(a)).collect();
    for flow in flows {
        flow.finish(later, true, false, s.now);
    }
    assert_eq!(s.shard().members[&a].failures, 1);
    s.flow(a)
        .finish(ScoreOutcome::RouteFailure, true, false, s.now);
    assert_eq!(s.shard().members[&a].failures, 1);
    s.flow(a).finish(earlier, true, false, s.now);
    assert_eq!(s.shard().members[&a].failures, 2);
    s.fault(a);
    s.now += SECS(300);
    for failures in [3, 0] {
        s.flow(a).finish(ScoreOutcome::Success, true, true, s.now);
        assert_eq!(s.shard().members[&a].failures, failures);
    }
    assert_eq!(s.shard().budget_counters().recovery_starts, 2);
    s.flow(a).finish(stale, true, false, s.now);
    assert_eq!(s.shard().members[&a].failures, 0);
    let pending = episode();
    s.flow(a).finish(ScoreOutcome::Success, true, true, s.now);
    s.flow(a).finish(pending, true, false, s.now);
    assert_eq!(s.shard().members[&a].failures, 1);
}
#[test]
fn canary_rolls_back_only_hard_faults_and_fences_old_waves() {
    for dead_prev in [false, true] {
        let mut s = Sim::new(3, SelectionNetwork::Tcp);
        let a = s.pick().unwrap();
        let b = s.nodes.iter().find(|n| n.id != a).unwrap().id;
        s.at(1, move |s| s.wave(b, 1, 100));
        s.at(2, move |s| {
            s.wave(b, 1, 100);
            assert_eq!(s.pick(), Some(b));
            assert_eq!(s.switch(s.now), ScoreSwitchReason::WavePromotion);
            s.flow(b)
                .finish(ScoreOutcome::TargetFailure, true, false, s.now);
            assert_eq!(s.pick(), Some(b));
            if dead_prev {
                s.trip(a);
            }
            s.fault(b);
            assert_ne!(s.pick(), Some(b));
            assert_eq!(s.pick() == Some(a), !dead_prev);
            let detail = s.manager.score_runtime_telemetry("g", s.now);
            let observed = detail.last_switch.unwrap().reason;
            assert_eq!(observed, ScoreSwitchReason::CanaryRollback);
            assert_eq!(detail.canary_rollbacks, 1);
        });
        for time in [3, 4, 300] {
            s.at(time, move |s| {
                s.wave(b, 1, 100);
                assert_ne!(s.pick(), Some(b));
            });
        }
        s.run();
    }
    let mut s = Sim::new(2, SelectionNetwork::Tcp);
    let a = s.pick().unwrap();
    let b = s.nodes.iter().find(|n| n.id != a).unwrap().id;
    s.at(1, move |s| s.wave(b, 1, 100));
    s.at(2, move |s| {
        s.wave(b, 1, 100);
        let stale = s.flow(b);
        s.manager
            .publish_override(
                "g",
                &crate::group::SelectorMember::Node(b),
                crate::group::SelectorNetworks::Both,
            )
            .unwrap()
            .run_callbacks();
        assert!(s.shard().canary_id(b, s.now).is_none());
        s.manager.publish_score_membership();
        stale.finish(ScoreOutcome::NodeFailure, true, false, s.now);
        assert_ne!(s.shard().winner, Some(a));
    });
    s.run();
}
#[test]
fn target_avoid_is_per_family_port_and_shard_in_idle_mode() {
    let mut s = Sim::new(3, SelectionNetwork::Tcp);
    let a = s.pick().unwrap();
    let b = s.nodes.iter().find(|n| n.id != a).unwrap().id;
    s.at(1, move |s| {
        s.shard().dial_only = true;
        s.flow(a).fresh_dial(Duration::from_millis(100), s.now);
        s.flow(b).fresh_dial(Duration::from_millis(5), s.now);
        assert_eq!(s.pick(), Some(b));
        s.flow(b)
            .finish(ScoreOutcome::RouteFailure, false, false, s.now);
        assert_eq!(s.shard().members[&b].failures, 0);
        for _ in 0..2 {
            s.flow(b)
                .finish(ScoreOutcome::TargetFailure, true, false, s.now);
        }
        assert_ne!(s.pick(), Some(b));
        s.ctx.target_family = Some(IpVersion::V6);
        assert_eq!(s.pick(), Some(b));
        s.ctx.target_family = Some(IpVersion::V4);
        s.ctx.target = Some(ScoreTarget::domain("target", 80));
        assert_eq!(s.pick(), Some(b));
        s.trip(b);
        assert_ne!(s.pick(), Some(b));
    });
    s.run();
}
#[test]
fn overlapping_groups_bound_physical_probes_and_avoid_storage() {
    let nodes: Vec<_> = (0..100).map(|i| node(&i.to_string())).collect();
    let groups: Vec<_> = (0..10).map(|i| group(&i.to_string(), &nodes)).collect();
    let alive = Arc::new(crate::alive::AliveDialerSet::new());
    let gm = GroupManager::with_alive_set(&groups, &nodes, Some(alive.clone()));
    let mut ctx = context("scan", IpVersion::V4);
    let base = Instant::now();
    for g in &groups {
        gm.selection_plan_for_target(&g.name, &ctx);
        let shard = gm.shard(&g.name, SelectionNetwork::Tcp).unwrap();
        assert_eq!(shard.lock().hot.len(), 11);
    }
    let mut s = Sim::new(1, SelectionNetwork::Tcp);
    s.at(0, move |_| {
        for i in 0..1000 {
            let now = base + Duration::from_millis(i);
            let g = &groups[i as usize % 10];
            let entry = gm.selection_plan_for_target(&g.name, &ctx);
            entry.entries[0]
                .feedback
                .as_ref()
                .unwrap()
                .admit(now)
                .unwrap()
                .finish(ScoreOutcome::Success, true, true, now);
        }
        let wave = alive.open_score_wave(true);
        let physical = nodes
            .iter()
            .filter(|n| wave.wants(n.id, SelectionNetwork::Tcp))
            .count();
        assert!((11..=13).contains(&physical));
        let mut calls = 0usize;
        let mut logical = 0usize;
        for g in &groups {
            let ids: Vec<_> = gm
                .shard(&g.name, SelectionNetwork::Tcp)
                .unwrap()
                .lock()
                .hot
                .iter()
                .map(|s| s.node)
                .collect();
            for id in ids {
                logical += 1;
                let key = wave::HttpKey {
                    node: id,
                    addr: "192.0.2.1:443".parse().unwrap(),
                    url: "https://probe.example/check".into(),
                    method: Arc::from("GET"),
                    registration: 1,
                    timeout: SECS(1),
                };
                let probe = wave.http_probe(key, async {
                    calls += 1;
                    Ok::<_, ()>(
                        crate::alive::HttpProbeResult::WarmSuccess(Duration::from_millis(15))
                            .into(),
                    )
                });
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                let observed = std::pin::pin!(probe).poll(&mut cx);
                assert!(matches!(observed, std::task::Poll::Ready(Ok(_))));
            }
        }
        assert_eq!((logical, calls), (110, 11));
        assert!(logical >= 9 * calls);
        for (i, g) in groups.iter().enumerate() {
            let mut shard = gm.shard(&g.name, SelectionNetwork::Tcp).unwrap().lock();
            let id = shard.hot[0].node;
            for port in 1..=300 {
                ctx.target = Some(ScoreTarget::domain("scan", port));
                shard.target_fault(id, &ctx, base);
            }
            assert_eq!(shard.occupancy(), (256, 44), "{i}");
        }
    });
    s.run();
}

#[test]
fn udp_recovery_uses_one_real_result_per_wave() {
    let dns = "192.0.2.1:53".parse().unwrap();
    let data = "[2001:db8::1]:443".parse().unwrap();
    for replies in [
        [(true, None), (true, None)],
        [(false, Some(true)), (false, Some(true))],
        [(true, Some(true)), (true, Some(true))],
        [(false, Some(true)), (true, Some(true))],
        [(false, Some(true)), (true, Some(false))],
        [(true, None), (true, Some(true))],
    ] {
        let mut s = Sim::new(1, Udp);
        let id = s.nodes[0].id;
        s.trip(id);
        s.now += SECS(300);
        s.sweep(false, |_, _| {});
        for (i, (dns_ok, data_ok)) in replies.into_iter().enumerate() {
            let opened = s.now;
            s.sweep(false, |s, w| {
                assert!(w.recovering(id));
                if let Some(ok) = data_ok {
                    s.measured(w, id, ProbeDomain::DataUdp, data, ok.then_some(5));
                }
                s.measured(w, id, ProbeDomain::DnsUdp, dns, dns_ok.then_some(3));
            });
            if data_ok == Some(false) {
                assert_eq!(s.shard().recovery_order(id), (3, Some(opened + SECS(600))));
            }
            let recovered = i == 1 && data_ok != Some(false) && replies[0].1 == data_ok;
            assert_eq!(s.pick(), recovered.then_some(id));
        }
    }
}

#[test]
fn udp_recovery_rotates_past_missing_samples() {
    let mut s = Sim::new(2, SelectionNetwork::Udp);
    let [a, b] = [s.nodes[0].id, s.nodes[1].id];
    s.trip(a);
    let penalty = s.shard().recovery_order(a);
    s.now += SECS(1);
    s.trip(b);
    s.now += SECS(300);
    for (turn, expected) in [a, b, a, b, a].into_iter().enumerate() {
        s.sweep(false, |s, w| {
            assert_eq!(
                [a, b].map(|id| w.recovering(id)),
                [expected == a, expected == b]
            );
            if expected == b {
                s.measured(
                    w,
                    b,
                    ProbeDomain::DnsUdp,
                    "192.0.2.1:53".parse().unwrap(),
                    Some(2),
                );
            }
        });
        assert_eq!(s.pick(), (turn >= 3).then_some(b));
        assert_eq!(s.shard().recovery_order(a), penalty);
    }
}

#[test]
fn tripped_udp_pool_admits_only_the_explicit_final() {
    let nodes = vec![node("a"), node("b")];
    let mut g = group("g", &nodes);
    g.final_outbound = Some("direct".into());
    let mut s = Sim::with_graph(nodes, &[g], SelectionNetwork::Udp, Arc::default());
    let ids = [s.nodes[0].id, s.nodes[1].id];
    for id in ids {
        s.trip(id);
    }
    s.now += SECS(300);
    assert_eq!(s.pick(), None);
    for id in ids {
        assert!(s.shard().udp_recovery_due(id, s.now));
        assert!(
            s.manager
                .score_route_for_group("g", id, s.ctx.clone())
                .unwrap()
                .admit(s.now)
                .is_err()
        );
    }
    let plan = s.manager.selection_plan_for_target("g", &s.ctx);
    let [entry] = &plan.entries[..] else {
        panic!("expected only the configured final")
    };
    assert_eq!(entry.node.id, honk_config::config::DIRECT_NODE_ID);
    assert_eq!(entry.selection_chain, ["g", "direct"]);
    entry.feedback.as_ref().unwrap().admit(s.now).unwrap();
    assert_eq!(s.shard().budget_counters().recovery_starts, 0);
}

#[test]
fn earlier_broken_peer_must_not_starve_healthy_peer() {
    let nodes = vec![node("a"), node("b")];
    let (a, b) = (nodes[0].id, nodes[1].id);
    let mut g = group("g", &nodes);
    g.idle_timeout = Some(0);
    let mut s = Sim::with_graph(
        nodes,
        &[g],
        SelectionNetwork::Udp,
        Arc::new(crate::alive::AliveDialerSet::new()),
    );
    let addr = "192.0.2.1:53".parse().unwrap();
    s.trip(a);
    s.at(1, move |s| s.trip(b));
    for (time, expected, pick) in [
        (301, a, None),
        (306, b, None),
        (311, b, Some(b)),
        (901, a, Some(b)),
    ] {
        s.at(time, move |s| {
            let before = s.now;
            s.sweep(true, |s, w| {
                let due: Vec<_> = [a, b].into_iter().filter(|&id| w.recovering(id)).collect();
                assert_eq!(due, [expected]);
                for id in due {
                    s.measured(w, id, ProbeDomain::DnsUdp, addr, (id == b).then_some(8));
                }
            });
            assert_eq!(s.pick(), pick);
            assert_eq!(s.shard().members[&a].failures, 3);
            if expected == a {
                assert_eq!(
                    s.shard().recovery_order(a).1,
                    Some(before + SECS(if time == 301 { 600 } else { 1200 }))
                );
            }
        });
    }
    s.run();
}

#[test]
fn slow_winner_returns_only_after_its_cooldown() {
    for dial_only in [false, true] {
        let mut s = Sim::new(2, SelectionNetwork::Tcp);
        let [a, b] = [s.nodes[0].id, s.nodes[1].id];
        s.shard().dial_only = dial_only;
        let observe = move |s: &Sim| {
            if dial_only {
                s.flow(a).fresh_dial(Duration::from_millis(4), s.now);
                s.flow(b).fresh_dial(Duration::from_millis(40), s.now);
            } else {
                s.wave(a, 4, 40)
            }
        };
        s.at(1, move |s| observe(s));
        s.at(2, move |s| {
            for _ in 0..2 {
                s.closed_rate(a, 0, 200 * 1024, s.now);
            }
            assert_eq!(s.pick(), Some(b));
        });
        for time in [3, 4, 600, 601, 602, 603] {
            s.at(time, move |s| {
                observe(s);
                let promoted = time >= if dial_only { 602 } else { 603 };
                assert_eq!(
                    s.pick(),
                    Some(if promoted { a } else { b }),
                    "dial_only={dial_only} t={time}"
                );
            });
        }
        s.run();
    }
}

#[test]
fn sixth_admission_keeps_inflight_canaries_armed() {
    for age in [29, 30] {
        let mut s = Sim::new(2, SelectionNetwork::Tcp);
        let (a, b) = (s.nodes[0].id, s.nodes[1].id);
        s.at(1, move |s| s.wave(b, 1, 20));
        s.at(2, move |s| {
            s.wave(b, 1, 20);
            assert_eq!(s.pick(), Some(b));
            let mut flows: Vec<_> = (0..6).map(|_| s.flow(b)).collect();
            flows
                .pop()
                .unwrap()
                .finish(ScoreOutcome::NodeFailure, false, false, s.now);
            assert_eq!(s.pick(), Some(b), "sixth flow is outside the canary");
            s.at(2 + age, move |s| {
                flows
                    .remove(0)
                    .finish(ScoreOutcome::NodeFailure, false, false, s.now);
                assert_eq!(s.pick(), Some(if age < 30 { a } else { b }));
            });
        });
        s.run();
    }
}

#[test]
fn pre_setup_refusal_rolls_back_the_first_canary() {
    let s = Sim::new(2, SelectionNetwork::Tcp);
    let (a, b) = (s.nodes[0].id, s.nodes[1].id);
    assert!(s.shard().pressure(a, None, s.now));
    s.wave(b, 1, 20);
    assert_eq!(s.pick(), Some(b));
    s.flow(b).finish(
        ScoreOutcome::Io(io::ErrorKind::ConnectionRefused),
        false,
        false,
        s.now,
    );
    assert_eq!(s.pick(), Some(a));
    let observed = s
        .manager
        .score_runtime_telemetry("g", s.now)
        .canary_rollbacks;
    assert_eq!(observed, 1);
}

#[test]
fn nested_rejections_preserve_the_parent_canary() {
    let nodes = vec![node("a"), node("b")];
    let (a, b) = (nodes[0].id, nodes[1].id);
    let groups = [
        group_with_children("g", &nodes[..1], &["child"]),
        group("child", &nodes[1..]),
    ];
    let s = Sim::with_graph(nodes, &groups, SelectionNetwork::Tcp, Arc::default());
    assert!(s.shard().pressure(a, None, s.now));
    s.wave(b, 1, 20);
    let select = || {
        let entry = s
            .manager
            .selection_plan_for_target("g", &s.ctx)
            .entries
            .pop()
            .unwrap();
        assert_eq!(entry.selection_chain, ["g", "child", "b"]);
        entry.feedback.unwrap()
    };
    let preview = s
        .manager
        .dial_plan_with_routes("g", &s.ctx, None, false, true)
        .0
        .entries
        .pop()
        .unwrap();
    assert_eq!(preview.selection_chain, ["g", "child", "b"]);
    assert!(s.shard().canary_id(b, s.now).is_some());
    assert!(preview.feedback.unwrap().speculate(s.now).is_err());
    let routes: [_; 5] = std::array::from_fn(|_| select());
    s.manager
        .shard("child", s.ctx.network)
        .unwrap()
        .lock()
        .install(Vec::new(), None, s.now);
    for route in routes {
        let observed = route.admit(s.now);
        assert!(matches!(
            observed,
            Err(crate::proxy::PacketRejection::Cancelled)
        ));
        assert!(route.origin().is_err());
    }
    assert_eq!(s.manager.score_state().root_business_starts(), 0);
    let route = select();
    let flow = route.admit(s.now).unwrap();
    assert!(route.admit(s.now).is_err());
    flow.finish(ScoreOutcome::NodeFailure, false, false, s.now);
    assert_eq!(s.shard().winner, Some(a));
    let observed = s
        .manager
        .score_runtime_telemetry("g", s.now)
        .canary_rollbacks;
    assert_eq!(observed, 1);
}

#[test]
fn reload_window_settles_only_retained_incarnations() {
    let nodes = [node("kept"), node("changed"), node("removed")];
    let groups = [
        group("g", &nodes),
        group("gone", &nodes),
        group("selector", &nodes),
    ];
    let old = GroupManager::new(&groups, &nodes);
    let now = Instant::now();
    let ctx = context("reload", IpVersion::V4);
    let cases = [("g", 0), ("g", 1), ("g", 2), ("gone", 0), ("selector", 0)];
    let flows = cases.map(|(g, i)| {
        old.score_route_for_group(g, nodes[i].id, ctx.clone())
            .unwrap()
            .admit(now)
            .unwrap()
    });
    let mut next_nodes = nodes[..2].to_vec();
    next_nodes[1].port = 8443;
    let mut selector = groups[2].clone();
    selector.policy = GroupPolicy::Selector;
    let new = GroupManager::with_alive_set_and_score_state(
        &[group("g", &next_nodes), selector],
        &next_nodes,
        None,
        old.score_state(),
    );
    let mut current = old.score_state.current.lock();
    *current = Some(new.stage_score_membership(current.as_ref()));
    for manager in [&old, &new] {
        let route = manager
            .score_route_for_group("g", nodes[0].id, ctx.clone())
            .unwrap();
        assert!(!route.is_current());
        assert!(route.admit(now).is_err());
    }
    for flow in flows {
        flow.finish(ScoreOutcome::NodeFailure, false, false, now);
    }
    let failures = cases.map(|(g, i)| {
        old.shard(g, ctx.network)
            .unwrap()
            .lock()
            .members
            .get(&nodes[i].id)
            .map(|m| m.failures)
    });
    assert_eq!(failures, [Some(1), Some(0), None, Some(0), Some(0)]);
}

#[test]
fn nested_selector_mutates_only_the_serving_score_child() {
    let nodes = [node("a"), node("b")];
    let left = group("left", &nodes[..1]);
    let right = group("right", &nodes[1..]);
    let mut root = selector_with_children("root", &[], &["left", "right"]);
    root.default = Some("right".into());
    let gm = GroupManager::new(&[left, right, root], &nodes);
    let ctx = context("site.example", IpVersion::V4);
    let now = Instant::now();
    let state = |name| {
        let s = gm.shard(name, SelectionNetwork::Tcp).unwrap().lock();
        (s.epoch, s.starts, s.winner, s.coverage, s.counts)
    };
    for (chosen, other, id) in [
        ("right", "left", nodes[1].id),
        ("left", "right", nodes[0].id),
    ] {
        gm.set_selector_choice("root", chosen, crate::group::SelectorNetworks::Both)
            .unwrap();
        let unchanged = state(other);
        let before = state(chosen);
        let plan = gm.selection_plan_for_target("root", &ctx);
        assert_eq!(plan.entries[0].node.id, id);
        plan.entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .admit(now)
            .unwrap()
            .finish(ScoreOutcome::NodeFailure, false, false, now);
        assert_eq!(state(chosen).1, before.1 + 1);
        assert_eq!(state(other), unchanged);
    }
}

#[test]
fn partial_cohorts_and_direct_cold_rotation_preserve_hot_owners() {
    use crate::alive::{
        AliveDialerSet,
        HealthSignal::{ForceDown, ProbeSuccess},
    };
    let ns: Vec<_> = (0..6).map(|i| node(&i.to_string())).collect();
    let [a, b, c, via, quick, nested] = std::array::from_fn(|i| ns[i].id);
    let child = selector_with_children("via", &[ns[3].clone(), ns[5].clone()], &[]);
    let mut g = group_with_children("g", &ns[..3], &["via"]);
    g.nodes.push(quick);
    let alive = Arc::new(AliveDialerSet::new());
    alive.apply_signal(ForceDown(quick, ProbeDomain::Tcp, IpVersion::V4));
    let mut s = Sim::with_graph(ns, &[g, child], SelectionNetwork::Tcp, alive.clone());
    assert_eq!(
        s.shard()
            .hot
            .iter()
            .map(|slot| slot.node)
            .collect::<Vec<_>>(),
        [a, b, c, via]
    );
    for _ in 0..2 {
        alive.apply_signal(ProbeSuccess(
            quick,
            ProbeDomain::Tcp,
            IpVersion::V4,
            Duration::from_millis(6),
        ));
    }
    let v4 = "192.0.2.1:443".parse().unwrap();
    let v6 = "[2001:db8::1]:443".parse().unwrap();
    for t in [1, 3, 5, 297, 299, 301, 303, 305] {
        s.at(t, move |s| {
            s.sweep(true, |s, w| {
                let tell = |id, addr, ms| s.measured(w, id, ProbeDomain::Tcp, addr, Some(ms));
                if t == 1 {
                    tell(a, v6, 1);
                    tell(b, v4, 5);
                    tell(c, v4, 6);
                    return;
                }
                if t == 5 {
                    tell(b, v4, 5);
                    tell(c, v4, 6);
                    return;
                }
                if t <= 299 {
                    tell(a, v4, 1);
                    tell(a, v6, 60);
                    tell(b, v6, 10);
                    tell(c, v6, 90);
                    return;
                }
                if t == 301 {
                    assert!(w.wants(quick, SelectionNetwork::Tcp));
                    tell(a, v6, 800);
                    tell(b, v6, 20);
                    tell(c, v6, 50);
                    tell(via, v6, 900);
                    tell(quick, v6, 5);
                    tell(nested, v6, 1);
                    return;
                }
                tell(quick, v6, 5);
                tell(b, v6, 20);
            });
            if t == 1 {
                assert_eq!(s.shard().members[&b].rtt, None);
            }
            assert_eq!(
                s.pick(),
                Some(if t < 299 {
                    a
                } else if t < 305 {
                    b
                } else {
                    quick
                }),
                "t={t}"
            );
            if t == 301 {
                let shard = s.shard();
                assert_eq!(shard.hot.len(), 4);
                for id in [a, b, via, quick] {
                    assert!(shard.contains(id));
                }
                assert!(!shard.contains(c) && !shard.contains(nested));
                assert_eq!(shard.members[&quick].rtt, Some(Duration::from_millis(5)));
            }
        });
    }
    s.run();
}

use crate::group::{
    SelectionNetwork::{Tcp, Udp},
    SelectorMember, SelectorNetworks,
};

fn pin(m: &GroupManager, id: Uuid) {
    m.publish_override("g", &SelectorMember::Node(id), SelectorNetworks::Tcp)
        .unwrap()
        .run_callbacks();
}

#[test]
fn affinity_cross_pool_preview_and_foreground() {
    let s = Sim::new(14, Udp);
    let p = s.nodes[13].id;
    pin(&s.manager, p);
    let before = s.manager.score_reason_snapshot();
    let old = s.shard().winner;
    let epoch = s.shard().epoch;
    let plan = |packet, speculative| {
        s.manager
            .dial_plan_with_routes("g", &s.ctx, None, packet, speculative)
            .0
    };
    let preview = plan(false, true);
    assert_eq!(preview.entries[0].node.id, p);
    assert!(
        preview.entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .speculate(s.now)
            .is_err()
    );
    assert_eq!(s.shard().winner, old);
    assert_eq!(s.shard().epoch, epoch);
    assert!(!s.shard().contains(p));
    assert_eq!(s.manager.score_reason_snapshot(), before);
    assert_eq!(s.manager.ranked_udp_leaves("g", IpVersion::V4, 1)[0].id, p);
    let apply = plan(false, false);
    assert_eq!(apply.entries[0].node.id, p);
    assert_eq!(s.shard().winner, Some(p));
    assert_eq!(s.shard().hot.len(), 5);
    apply.entries[0]
        .feedback
        .as_ref()
        .unwrap()
        .admit(s.now)
        .unwrap();
    let observed = s.manager.peek_selection("g", Udp).unwrap().leaf.unwrap().id;
    assert_eq!(observed, p);
    let observed = s
        .manager
        .score_verification_for_network("g", Udp)
        .unwrap()
        .0;
    assert_eq!(observed.as_deref(), Some("13"));
    let other = old.unwrap();
    for packet in [true, false] {
        let next = if packet { other } else { p };
        pin(&s.manager, next);
        let previous = s.shard().winner;
        let before = s.manager.score_reason_snapshot();
        let preview = plan(packet, true);
        assert_eq!(preview.entries[0].node.id, next);
        assert_eq!(s.shard().winner, previous);
        assert_eq!(s.manager.score_reason_snapshot(), before);
        let route = plan(packet, false);
        assert_eq!(route.entries[0].node.id, next);
        assert_eq!(s.shard().winner, Some(next));
        route.entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .admit(s.now)
            .unwrap();
    }
    pin(&s.manager, s.nodes[12].id);
    assert_eq!(plan(true, false).entries[0].node.id, s.nodes[12].id);
    assert_eq!(s.shard().winner, Some(s.nodes[12].id));
}

#[test]
fn affinity_cold_install_does_not_mask_tcp_promotion_or_udp_failover() {
    let mut s = Sim::new(3, Tcp);
    let p = s.nodes[1].id;
    for _ in 0..2 {
        s.now += SECS(1);
        s.wave(p, 1, 50);
    }
    assert_eq!(s.shard().winner, Some(p));
    s.ctx.network = Udp;
    s.ctx.probe_domain = ProbeDomain::DataUdp;
    s.shard().members.get_mut(&s.nodes[0].id).unwrap().rtt = Some(Duration::from_millis(2));
    let pick = |s: &Sim| s.selected();
    assert_eq!(pick(&s), p);
    assert_eq!(s.shard().winner, Some(p));
    assert_eq!(s.shard().counts.ordinary_switch, 0);
    assert_eq!(s.switch(s.now), ScoreSwitchReason::WavePromotion);
    s.now += SECS(1);
    s.trip(p);
    assert_ne!(pick(&s), p);
    assert_eq!(s.switch(s.now), ScoreSwitchReason::Failover);
    assert_ne!(s.manager.ranked_udp_leaves("g", IpVersion::V4, 1)[0].id, p);
    s.now += SECS(301);
    for _ in 0..2 {
        s.sweep(false, |s, w| {
            s.measured(
                w,
                p,
                ProbeDomain::DataUdp,
                "192.0.2.1:443".parse().unwrap(),
                Some(5),
            )
        });
    }
    assert_eq!(pick(&s), p);
}

#[test]
fn affinity_avoided_target_cannot_install_or_align() {
    let s = Sim::new(3, Udp);
    let p = s.nodes[1].id;
    for _ in 0..2 {
        s.flow(p)
            .finish(ScoreOutcome::TargetFailure, true, false, s.now);
    }
    pin(&s.manager, p);
    s.shard().members.get_mut(&s.nodes[0].id).unwrap().rtt = Some(Duration::from_millis(2));
    s.shard().install(Vec::new(), None, s.now);
    let plan = s.manager.selection_plan_for_target("g", &s.ctx);
    assert_ne!(plan.entries[0].node.id, p);
    assert_ne!(s.shard().winner, Some(p));
    let mut ctx = s.ctx.clone();
    ctx.target_family = Some(IpVersion::V6);
    let observed = s.manager.selection_plan_for_target("g", &ctx).entries[0]
        .node
        .id;
    assert_eq!(observed, p);
    let original = s
        .manager
        .score_route_for_group("g", p, ctx.clone())
        .unwrap();
    let retry = s
        .manager
        .score_retry_dial_plan("g", &ctx, p, &[], &original)
        .0;
    assert_ne!(retry.entries[0].node.id, p);
    assert_eq!(s.shard().winner, Some(p));
}

#[test]
fn affinity_shared_wave_uses_reloaded_group_flags() {
    let nodes = [node("a"), node("b")];
    let [a, b] = std::array::from_fn(|i| nodes[i].id);
    let mut s = Sim::new(2, Udp);
    let alive = s.manager.alive_set.clone();
    for enabled in [true, false, true] {
        let mut groups = [group("g", &nodes), group("other", &nodes)];
        groups[0].tcp_udp_affinity = enabled;
        groups[1].tcp_udp_affinity = !enabled;
        s.manager = GroupManager::with_alive_set_and_score_state(
            &groups,
            &nodes,
            alive.clone(),
            s.manager.score_state(),
        );
        s.manager.publish_score_membership();
        for g in &groups {
            s.manager.selection_plan_for_target(&g.name, &s.ctx);
            s.manager
                .selection_plan_for_target(&g.name, &context("web", IpVersion::V4));
            s.manager
                .shard(&g.name, Udp)
                .unwrap()
                .lock()
                .align_winner(a, s.now);
        }
        s.now += SECS(1);
        for _ in 0..2 {
            s.sweep(true, |s, w| {
                for (id, ms) in [(a, 90), (b, 5)] {
                    s.measured(
                        w,
                        id,
                        ProbeDomain::DataUdp,
                        "192.0.2.1:443".parse().unwrap(),
                        Some(ms),
                    );
                }
            });
        }
        for g in &groups {
            assert_eq!(
                s.manager.shard(&g.name, Udp).unwrap().lock().winner,
                Some(if g.tcp_udp_affinity { a } else { b }),
                "{} enabled={enabled}",
                g.name
            );
        }
    }
}

#[test]
fn affinity_wave_pin_cohort_and_vacant_failover() {
    let mut s = Sim::new(3, Udp);
    let [a, b, c] = std::array::from_fn(|i| s.nodes[i].id);
    s.manager
        .selection_plan_for_target("g", &context("web", IpVersion::V4));
    pin(&s.manager, b);
    let v4 = "192.0.2.1:443".parse().unwrap();
    let v6 = "[2001:db8::1]:443".parse().unwrap();
    s.sweep(true, |s, w| {
        s.measured(w, a, ProbeDomain::DataUdp, v4, Some(1));
        s.measured(w, c, ProbeDomain::DataUdp, v4, Some(2));
        s.measured(w, b, ProbeDomain::DataUdp, v6, Some(50));
    });
    assert_eq!(s.shard().winner, Some(b));
    assert_eq!(s.shard().members[&b].rtt, Some(Duration::from_millis(50)));
    s.shard().winner = None;
    s.sweep(true, |s, w| {
        s.measured(w, a, ProbeDomain::DataUdp, v4, Some(1));
        s.measured(w, b, ProbeDomain::DataUdp, v4, Some(50));
    });
    assert_eq!(s.shard().winner, Some(b));
    assert_eq!(s.switch(s.now), ScoreSwitchReason::Failover);
}

#[test]
fn affinity_wave_preheat_fences_late_and_comparison_free_samples() {
    for empty in [true, false] {
        let mut s = Sim::new(144, Udp);
        let p = s.nodes[143].id;
        pin(&s.manager, p);
        assert_eq!(s.shard().hot.len(), HOT_MAX);
        if empty {
            for n in &s.nodes[..HOT_MAX] {
                s.trip(n.id);
            }
        }
        let alive = s.manager.alive_set.as_ref().unwrap();
        let open = |s: &Sim, ms| {
            let w = alive.score_schedule.read().open(s.now, true, |_| false);
            let addr = "192.0.2.1:443".parse().unwrap();
            s.measured(&w, p, ProbeDomain::DataUdp, addr, Some(ms));
            if !empty {
                for n in &s.nodes[..HOT_MAX] {
                    s.measured(&w, n.id, ProbeDomain::DataUdp, addr, Some(1));
                }
            }
            w
        };
        let old = open(&s, 900);
        s.now += SECS(1);
        let new = open(&s, 20);
        new.publish("probe.test", s.now + SECS(1));
        let rtt = || s.shard().members[&p].rtt;
        assert_eq!(rtt(), Some(Duration::from_millis(20)));
        old.publish("probe.test", s.now + SECS(2));
        assert_eq!(rtt(), Some(Duration::from_millis(20)));
        assert!(!s.shard().contains(p));
        let observed = s.shard().members[&s.nodes[0].id].rtt;
        assert_eq!(observed, (!empty).then_some(Duration::from_millis(1)));
    }
}

#[test]
fn affinity_slow_escape_blocks_rank_and_wave_but_protects_cold_slot() {
    let mut s = Sim::new(6, Udp);
    let [a, b, p, other, cold] = std::array::from_fn(|i| s.nodes[i].id);
    s.wave(b, 1, 20);
    for _ in 0..2 {
        s.closed_rate(a, 0, 10_000, s.now);
    }
    assert_eq!(s.shard().winner, Some(b));
    s.now += SECS(10);
    s.closed_rate(b, 0, 10_000, s.now);
    pin(&s.manager, p);
    assert_eq!(s.selected(), b);
    s.now += SECS(1);
    s.sweep(true, |s, w| {
        for (id, ms) in [(b, 3), (other, 20), (p, 100), (cold, 1)] {
            s.measured(
                w,
                id,
                ProbeDomain::DataUdp,
                "192.0.2.1:443".parse().unwrap(),
                Some(ms),
            );
        }
    });
    assert_eq!(s.shard().winner, Some(b));
    assert!(s.shard().contains(p));
    assert!(s.shard().contains(cold));
    s.now += SECS(601);
    s.sweep(true, |s, w| {
        s.measured(
            w,
            p,
            ProbeDomain::DataUdp,
            "192.0.2.1:443".parse().unwrap(),
            Some(5),
        )
    });
    assert_eq!(s.shard().winner, Some(p));
}

fn down(alive: &crate::alive::AliveDialerSet, id: Uuid, family: IpVersion) {
    for d in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        alive.apply_signal(crate::alive::HealthSignal::ForceDown(id, d, family));
    }
}

#[test]
fn affinity_defer_needs_a_usable_alternative() {
    for size in [1, 2, 6] {
        let nodes: Vec<_> = (0..size).map(|i| node(&i.to_string())).collect();
        let p = nodes[0].id;
        let alive = Arc::new(crate::alive::AliveDialerSet::new());
        down(&alive, p, IpVersion::V4);
        let mut s = Sim::with_graph(nodes.clone(), &[group("g", &nodes)], Udp, alive.clone());
        pin(&s.manager, p);
        s.ctx.health_family = IpVersion::V6;
        let plan = || s.manager.selection_plan_for_target("g", &s.ctx);
        let epoch = s.shard().epoch;
        if size > 1 {
            assert_ne!(plan().entries[0].node.id, p);
            assert_eq!(s.shard().epoch, epoch);
            assert!(!s.shard().contains(p));
            if size == 6 {
                down(&alive, nodes[1].id, IpVersion::V6);
                assert_ne!(plan().entries[0].node.id, p);
                assert!(s.shard().contains(nodes[5].id));
                assert!(!s.shard().contains(p));
            }
            let ids: Vec<_> = s.shard().hot.iter().map(|slot| slot.node).collect();
            for id in ids {
                s.trip(id);
            }
        }
        let result = plan();
        assert_eq!(result.entries.first().map(|e| e.node.id), Some(p));
        assert!(s.shard().hot.len() <= super::super::model::capacity(size));
        result.entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .admit(s.now)
            .unwrap();
    }
}

#[test]
fn affinity_retains_only_the_current_v4_representative() {
    for nested in [false, true] {
        let nodes = [node("a"), node("p"), node("c")];
        let [a, p, c] = std::array::from_fn(|i| nodes[i].id);
        let alive = Arc::new(crate::alive::AliveDialerSet::new());
        let child = Group {
            tcp_udp_affinity: false,
            ..group("child", &nodes[1..])
        };
        let g = if nested {
            group_with_children("g", &nodes[..1], &["child"])
        } else {
            group("g", &nodes[..2])
        };
        let mut s = Sim::with_graph(nodes.to_vec(), &[g, child], Udp, alive.clone());
        s.manager.shard("g", Tcp).unwrap().lock().winner = Some(p);
        for id in [p, c] {
            down(&alive, id, IpVersion::V6);
            alive.apply_signal(crate::alive::HealthSignal::ForceDown(
                id,
                ProbeDomain::DnsUdp,
                IpVersion::V4,
            ));
            alive.apply_signal(crate::alive::HealthSignal::TrafficSuccess(
                id,
                ProbeDomain::DataUdp,
                IpVersion::V4,
            ));
        }
        let epoch = s.shard().epoch;
        for _ in 0..20 {
            for (d, f, id) in [
                (ProbeDomain::DataUdp, IpVersion::V4, p),
                (ProbeDomain::DataUdp, IpVersion::V6, a),
                (ProbeDomain::DnsUdp, IpVersion::V4, a),
            ] {
                let ctx = ScoreSelectionContext::aggregate(Udp, d, f);
                let result = s.manager.selection_plan_for_target("g", &ctx);
                assert_eq!(result.entries[0].node.id, id);
                result.entries[0]
                    .feedback
                    .as_ref()
                    .unwrap()
                    .admit(s.now)
                    .unwrap();
                assert_eq!(s.shard().epoch, epoch);
                assert!(s.shard().contains(p));
            }
            s.now += SECS(1);
            s.sweep(true, |s, w| {
                s.measured(
                    w,
                    p,
                    ProbeDomain::DataUdp,
                    "192.0.2.1:53".parse().unwrap(),
                    Some(23),
                )
            });
            assert_eq!(s.shard().members[&p].rtt, Some(Duration::from_millis(23)));
        }
        if nested {
            s.manager
                .shard("child", Udp)
                .unwrap()
                .lock()
                .align_winner(c, s.now);
            s.ctx.health_family = IpVersion::V6;
            assert_eq!(s.selected(), a);
            assert!(!s.shard().contains(p));
        }
    }
}

#[test]
fn affinity_subgroup_pin_preserves_alias_and_live_replacement() {
    let nodes = [node("x"), node("y"), node("z"), node("a"), node("b")];
    let a = nodes[3].id;
    let b = nodes[4].id;
    let child = Group {
        tcp_udp_affinity: false,
        ..group("child", &nodes[3..])
    };
    for alias in [false, true] {
        let mut g = group_with_children("g", &nodes[..3], &["child", "child"]);
        if alias {
            g.nodes.push(a);
        }
        let s = Sim::with_graph(nodes.to_vec(), &[g, child.clone()], Udp, Arc::default());
        s.manager
            .publish_override(
                "g",
                &SelectorMember::Group("child".into()),
                SelectorNetworks::Tcp,
            )
            .unwrap()
            .run_callbacks();
        let first = s.manager.selection_plan_for_target("g", &s.ctx);
        assert_eq!(first.entries[0].node.id, a);
        assert_eq!(first.entries[0].selection_chain, ["g", "child", "a"]);
        if !alias {
            for n in &nodes[..3] {
                s.trip(n.id);
            }
            s.manager
                .shard("child", Udp)
                .unwrap()
                .lock()
                .align_winner(b, s.now);
            let plan = s.manager.selection_plan_for_target("g", &s.ctx);
            assert_eq!(plan.entries[0].node.id, b);
            plan.entries[0]
                .feedback
                .as_ref()
                .unwrap()
                .admit(s.now)
                .unwrap();
            assert!(!s.shard().contains(a));
            assert_eq!(s.shard().hot.len(), 4);
        }
    }
}

#[test]
fn affinity_concurrent_pin_projection_and_wave() {
    let s = Sim::new(14, Udp);
    let m = &s.manager;
    let alive = m.alive_set.as_ref().unwrap();
    let p = s.nodes[13].id;
    down(alive, p, IpVersion::V4);
    let ctx = ScoreSelectionContext::aggregate(Udp, ProbeDomain::DataUdp, IpVersion::V6);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            for _ in 0..200 {
                pin(m, p);
                m.clear_override("g", SelectorNetworks::Tcp)
                    .unwrap()
                    .run_callbacks();
            }
        });
        threads.spawn(|| {
            for _ in 0..200 {
                let w = alive
                    .score_schedule
                    .read()
                    .open(Instant::now(), true, |_| false);
                w.publish("probe.test", Instant::now());
            }
        });
        threads.spawn(|| {
            for _ in 0..200 {
                m.score_verification_for_network("g", Udp).unwrap();
                m.peek_selection("g", Udp).unwrap();
            }
        });
        for _ in 0..200 {
            assert!(!m.dial_plan_for_target("g", &ctx, None).0.entries.is_empty());
        }
    });
    pin(m, p);
    let observed = m.dial_plan_for_target("g", &ctx, None).0.entries[0].node.id;
    assert_ne!(observed, p);
}

#[test]
fn affinity_udp_pin_wins_over_tcp_in_plan_warmup_and_verification() {
    let s = Sim::new(3, Udp);
    let [a, b, c] = std::array::from_fn(|i| s.nodes[i].id);
    pin(&s.manager, b);
    s.manager
        .publish_override("g", &SelectorMember::Node(c), SelectorNetworks::Udp)
        .unwrap()
        .run_callbacks();
    assert_eq!(s.selected(), c);
    let observed = s
        .manager
        .score_verification_for_network("g", Udp)
        .unwrap()
        .0;
    assert_eq!(observed.as_deref(), Some("2"));
    assert_eq!(s.manager.ranked_udp_leaves("g", IpVersion::V4, 1)[0].id, c);
    assert_eq!(s.shard().winner, Some(a));
}

#[test]
fn affinity_preserves_routed_child_when_direct_alias_cannot_carry_udp() {
    let nodes = [
        node("safe"),
        Node {
            outbound: honk_config::node::OutboundConfig::Trojan(honk_config::node::TrojanConfig {
                network: Some("tcp".into()),
                ..Default::default()
            }),
            ..node("front")
        },
        Node {
            outbound: honk_config::node::OutboundConfig::Trojan(Default::default()),
            ..node("land")
        },
    ];
    let front = nodes[1].id;
    let child = Group {
        policy: GroupPolicy::Selector,
        exit: Some("land".into()),
        ..group("child", &nodes[1..2])
    };
    for direct in [false, true] {
        let g = group_with_children("g", &nodes[..if direct { 2 } else { 1 }], &["child"]);
        let alive = Arc::new(crate::alive::AliveDialerSet::new());
        let s = Sim::with_graph(nodes.to_vec(), &[g, child.clone()], Udp, alive.clone());
        s.manager.shard("g", Tcp).unwrap().lock().winner = Some(front);
        let entry = &s.manager.selection_plan_for_target("g", &s.ctx).entries[0];
        assert_eq!(entry.node.id, front);
        assert!(entry.route.is_some());
        let epoch = s.shard().epoch;
        down(&alive, front, IpVersion::V6);
        alive.apply_signal(crate::alive::HealthSignal::ForceDown(
            front,
            ProbeDomain::Tcp,
            IpVersion::V6,
        ));
        let v6 = ScoreSelectionContext::aggregate(Udp, ProbeDomain::DataUdp, IpVersion::V6);
        let observed = s.manager.selection_plan_for_target("g", &v6).entries[0]
            .node
            .id;
        assert_eq!(observed, nodes[0].id);
        assert_eq!(s.shard().epoch, epoch);
        assert!(s.shard().contains(front));
    }
}

#[test]
fn affinity_non_direct_extra_gets_probe_rtt_without_cold_admission() {
    let nodes: Vec<_> = (0..5).map(|i| node(&i.to_string())).collect();
    let p = nodes[4].id;
    let g = group_with_children("g", &nodes[..4], &["child"]);
    let mut s = Sim::with_graph(
        nodes.clone(),
        &[g, group("child", &nodes[4..])],
        Udp,
        Arc::default(),
    );
    s.manager.shard("g", Tcp).unwrap().lock().winner = Some(p);
    assert!(!s.shard().contains(p));
    s.sweep(true, |s, w| {
        for (id, ms) in [(nodes[0].id, 50), (p, 8)] {
            s.measured(
                w,
                id,
                ProbeDomain::DataUdp,
                "192.0.2.1:53".parse().unwrap(),
                Some(ms),
            );
        }
    });
    assert_eq!(s.shard().members[&p].rtt, Some(Duration::from_millis(8)));
    assert!(!s.shard().contains(p));
}

#[test]
fn wave_margin_applies_to_repeated_and_pressure_promotions() {
    for (old, new, wins) in [
        (25, 15, false),
        (25, 10, true),
        (175, 150, false),
        (175, 140, true),
        (120, 116, false),
        (180, 40, true),
    ] {
        for pressure in [false, true] {
            let mut s = Sim::new(2, Tcp);
            let [a, b] = [s.nodes[0].id, s.nodes[1].id];
            s.wave(a, 20, 40);
            if pressure {
                assert!(s.shard().pressure(a, None, s.now));
            }
            for wave in 1..=2 {
                s.now += SECS(1);
                s.wave(b, new, old);
                let switched = wins && (pressure || wave == 2);
                assert_eq!(
                    s.shard().winner,
                    Some(if switched { b } else { a }),
                    "{old}->{new}, wave={wave}, pressure={pressure}"
                );
            }
        }
    }
}

#[test]
fn cluster_escape_bounds_slow_failover_and_measured_loss_but_not_dial() {
    let ms = Duration::from_millis;
    for (same, other, cross) in [
        (50, 90, true),
        (50, 91, false),
        (100, 150, true),
        (100, 151, false),
    ] {
        let nodes: Vec<_> = ["Edge.test.", "edge.test", "other.test"]
            .into_iter()
            .enumerate()
            .map(|(i, host)| Node {
                host: host.into(),
                ..node(&i.to_string())
            })
            .collect();
        let [a, b, c] = [nodes[0].id, nodes[1].id, nodes[2].id];
        let expected = if cross { c } else { b };
        let setup = || {
            let s = Sim::with_graph(nodes.clone(), &[group("g", &nodes)], Tcp, Arc::default());
            s.wave(a, same, same);
            s.shard().members.get_mut(&c).unwrap().rtt = Some(ms(other));
            s
        };
        let s = setup();
        for _ in 0..2 {
            s.closed_rate(a, 1, 100 << 10, s.now);
        }
        let observed = s.shard().winner;
        assert_eq!(
            observed,
            Some(expected),
            "SlowEscape must respect cluster bound"
        );
        let s = setup();
        s.trip(a);
        assert_eq!(s.shard().winner, Some(expected), "hard failover");
        let mut s = setup();
        for i in 0..4 {
            s.ctx.target = Some(ScoreTarget::domain(&format!("site{i}"), 443));
            s.flow(a).unanswered(s.now);
        }
        assert_eq!(s.shard().winner, Some(expected), "live displacement");
        let s = setup();
        let now = s.now + SECS(1);
        let mut shard = s.shard();
        assert!(shard.pressure(a, Some(now), now));
        assert!(shard.wave(
            &[(a, ms(same)), (b, ms(same)), (c, ms(other))],
            now,
            now,
            Default::default()
        ));
        assert_eq!(shard.winner, Some(expected), "measured loss escape");
        drop(shard);
        // Only measured alternatives inside the incumbent's bound may escape.
        let s = setup();
        let now = s.now + SECS(1);
        let mut shard = s.shard();
        assert!(shard.pressure(a, Some(now), now));
        let samples = [(a, ms(100)), (b, ms(120)), (c, ms(165))];
        let len = if cross { 2 } else { 3 };
        assert!(shard.wave(&samples[..len], now, now, Default::default()));
        assert_eq!(shard.winner, Some(b));
        drop(shard);
        let s = setup();
        s.shard().dial_only = true;
        s.flow(a).fresh_dial(ms(10), s.now);
        s.flow(b).fresh_dial(ms(same), s.now);
        s.flow(c).fresh_dial(ms(other), s.now);
        s.flow(a).fresh_dial(ms(300), s.now);
        assert_eq!(s.shard().winner, Some(b), "dial must keep the fastest leaf");
    }
}

#[test]
fn cold_margin_protects_epoch_but_not_vacancies() {
    let s = Sim::new(5, Tcp);
    let (victim, cold) = (s.nodes[3].id, s.nodes[4].id);
    let mut shard = s.shard();
    let epoch = shard.epoch;
    let mut compare = |ms| {
        let values =
            [(victim, 25), (cold, ms)].map(|(id, rtt)| (id, Some(Duration::from_millis(rtt))));
        shard.observe_cold([cold].into_iter(), &HashMap::from(values), s.now, None);
        (shard.contains(victim), shard.contains(cold), shard.epoch)
    };
    assert_eq!(compare(15), (true, false, epoch));
    assert_eq!(compare(10), (false, true, epoch + 1));
    shard.hot.pop();
    let readings = HashMap::from([(victim, Some(SECS(1)))]);
    shard.observe_cold([victim].into_iter(), &readings, s.now, None);
    assert!(shard.contains(victim));
}

#[test]
fn dial_margin_holds_measured_incumbent() {
    let s = Sim::new(2, Tcp);
    let [a, b] = [s.nodes[0].id, s.nodes[1].id];
    s.shard().dial_only = true;
    for (id, ms, expected) in [(a, 25, a), (b, 15, a), (b, 10, b)] {
        s.flow(id).fresh_dial(Duration::from_millis(ms), s.now);
        assert_eq!(s.shard().winner, Some(expected));
    }
}

use crate::alive::{AliveDialerSet, IdleGroupKind, IdleGroupRegistration};
use crate::runtime::OutboundRuntimeRegistry;
use crate::transport_quality::{
    PressureReason::{Both, Loss, Rtt},
    TransportQuality,
};

fn carrier_fixture(
    affinity: bool,
) -> (
    GroupManager,
    Arc<AliveDialerSet>,
    Arc<TransportQuality>,
    Uuid,
    Uuid,
) {
    let nodes = [
        Node::from_share_link("trojan://pass@127.0.0.1:2443#a").unwrap(),
        Node::from_share_link("socks5://127.0.0.1:1080#b").unwrap(),
    ];
    let mut g = group_with_children("g", &nodes, &["child"]);
    g.tcp_udp_affinity = affinity;
    let alive = Arc::new(AliveDialerSet::new());
    let groups = [g, selector_with_children("child", &nodes[1..], &[])];
    let gm = GroupManager::with_alive_set(&groups, &nodes, Some(alive.clone()));
    let runtime = OutboundRuntimeRegistry::build(&nodes).unwrap();
    gm.bind_transport_quality(&runtime, None);
    let quality = runtime.get(&nodes[0].id).unwrap().transport_quality();
    for (net, domain) in [(Tcp, ProbeDomain::Tcp), (Udp, ProbeDomain::DataUdp)] {
        let ctx = ScoreSelectionContext::aggregate(net, domain, IpVersion::V4);
        gm.selection_plan_for_target("g", &ctx);
        assert_eq!(gm.shard("g", net).unwrap().lock().winner, Some(nodes[0].id));
    }
    (gm, alive, quality, nodes[0].id, nodes[1].id)
}

fn notified(alive: &AliveDialerSet) -> bool {
    let mut ready = std::pin::pin!(alive.score_wake.notified());
    ready
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        .is_ready()
}

#[test]
fn carrier_idle_and_real_wake_do_not_replay_pressure() {
    let (gm, alive, q, a, _) = carrier_fixture(true);
    let ctx = context("web", IpVersion::V4);
    alive.register_idle_group("g", &[a], Some(Duration::from_millis(2)));
    gm.selection_plan_for_target("g", &ctx);
    let limit = Instant::now() + SECS(2);
    while !alive.is_group_idle("g") {
        assert!(Instant::now() < limit);
        std::thread::yield_now();
    }
    q.report(false, Loss, Instant::now());
    assert!(q.snapshot()[0].is_some());
    gm.observe_transport_quality();
    assert_eq!(gm.score_reason_snapshot()[0].tcp.carrier_pressure, 0);
    assert!(!notified(&alive));
    alive.register_idle_group("g", &[a], None);
    gm.selection_plan_for_target("g", &ctx);
    let since = alive.group_active_since("g").unwrap();
    assert_eq!(align_of::<crate::alive::IdleActivitySlot>(), 64);
    assert!(since > q.snapshot()[0].unwrap().observed_at);
    alive.sync_idle_groups(&[IdleGroupRegistration {
        name: "g".into(),
        members: vec![a],
        idle_timeout: None,
        kind: IdleGroupKind::Automatic,
        tcp_recovery_members: vec![a],
        udp_recovery_members: vec![a],
    }]);
    assert_eq!(alive.group_active_since("g"), Some(since));
    gm.observe_transport_quality();
    assert_eq!(gm.score_reason_snapshot()[0].tcp.carrier_pressure, 0);
    assert!(!notified(&alive));
    q.report(true, Rtt, Instant::now());
    gm.observe_transport_quality();
    assert!(notified(&alive));
    let c = gm.score_reason_snapshot()[0].tcp;
    assert_eq!((c.carrier_loss_pressure, c.carrier_rtt_pressure), (0, 1));
}

#[test]
fn carrier_wake_is_published_before_probe_side_effects() {
    use std::sync::mpsc;
    use tracing_subscriber::prelude::*;

    // Pause the real wake on its existing debug event, after dropping idle_groups.
    struct Pause(mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Pause {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if event.metadata().target().ends_with("alive::urltest") {
                self.0.send(()).unwrap();
                self.1.lock().recv_timeout(SECS(5)).unwrap();
            }
        }
    }
    let (gm, alive, q, a, b) = carrier_fixture(true);
    alive.register_idle_group("g", &[a], None);
    assert!(alive.is_group_idle("g"));
    assert!(
        gm.shard("g", Tcp)
            .unwrap()
            .lock()
            .pressure(a, None, Instant::now())
    );
    q.report(false, Loss, Instant::now());
    let (tx, paused) = mpsc::channel();
    let (resume, rx) = mpsc::channel();
    std::thread::scope(|scope| {
        let pause = tracing_subscriber::registry().with(Pause(tx, Mutex::new(rx)));
        scope.spawn(|| {
            tracing::subscriber::with_default(pause, || {
                gm.selection_plan_for_target("g", &context("web", IpVersion::V4));
            })
        });
        paused.recv_timeout(SECS(5)).unwrap();
        let since = alive.group_active_since("g").unwrap();
        gm.observe_transport_quality();
        assert!(!notified(&alive));
        assert_eq!(gm.shard("g", Tcp).unwrap().lock().pressure_fence, since);
        q.report(true, Rtt, Instant::now());
        gm.observe_transport_quality();
        assert!(notified(&alive));
        resume.send(()).unwrap();
    });
    gm.observe_transport_quality();
    let c = gm.score_reason_snapshot()[0].tcp;
    assert_eq!((c.carrier_loss_pressure, c.carrier_rtt_pressure), (0, 1));
    let mut s = gm.shard("g", Tcp).unwrap().lock();
    let now = Instant::now();
    s.wave(
        &[
            (a, Duration::from_millis(90)),
            (b, Duration::from_millis(5)),
        ],
        now,
        now,
        Default::default(),
    );
    assert_ne!(s.winner, Some(a));
}

#[test]
fn carrier_pin_release_fences_both_the_pin_and_its_udp_follower() {
    for affinity in [true, false] {
        let (gm, alive, q, a, b) = carrier_fixture(affinity);
        gm.shard("g", Tcp)
            .unwrap()
            .lock()
            .align_winner(b, Instant::now());
        let udp = gm.shard("g", Udp).unwrap();
        let epoch = udp.lock().epoch;
        pin(&gm, a);
        q.report(false, Loss, Instant::now());
        gm.clear_override("g", SelectorNetworks::Tcp)
            .unwrap()
            .run_callbacks();
        gm.observe_transport_quality();
        assert_eq!(udp.lock().epoch, epoch);
        assert_eq!(udp.lock().counts.carrier_pressure, u64::from(!affinity));
        assert_eq!(notified(&alive), !affinity);
        q.report(true, Rtt, Instant::now());
        gm.observe_transport_quality();
        assert_eq!(notified(&alive), affinity);
    }
    let (gm, alive, q, a, _) = carrier_fixture(true);
    pin(&gm, a);
    q.report(false, Loss, Instant::now());
    gm.clear_override("g", SelectorNetworks::Tcp)
        .unwrap()
        .run_callbacks();
    gm.observe_transport_quality();
    assert_eq!(gm.score_reason_snapshot()[0].tcp.carrier_pressure, 0);
    assert!(!notified(&alive));
}

#[test]
fn carrier_excludes_leaf_and_opaque_pin_but_not_divergent_udp() {
    for (affinity, opaque, divergent) in [
        (true, false, false),
        (true, true, false),
        (true, false, true),
        (false, false, false),
    ] {
        let (gm, alive, q, a, b) = carrier_fixture(affinity);
        let choice = if opaque {
            SelectorMember::Group("child".into())
        } else {
            SelectorMember::Node(if divergent { b } else { a })
        };
        gm.publish_override("g", &choice, SelectorNetworks::Tcp)
            .unwrap()
            .run_callbacks();
        q.report(false, Both, Instant::now());
        gm.observe_transport_quality();
        let counts = &gm.score_reason_snapshot()[0];
        assert_eq!(counts.tcp.carrier_pressure, 0);
        let expected = divergent || !affinity;
        assert_eq!(
            counts.udp.carrier_pressure,
            u64::from(expected),
            "opaque={opaque}"
        );
        assert_eq!(notified(&alive), expected);
    }
}

#[test]
fn carrier_dial_only_is_independent_of_idle_registration() {
    let nodes = [Node::from_share_link("socks5://127.0.0.1:1080#s").unwrap()];
    let mut g = group("g", &nodes);
    g.idle_timeout = Some(0);
    let gm = GroupManager::new(&[g], &nodes);
    let runtime = OutboundRuntimeRegistry::build(&nodes).unwrap();
    gm.bind_transport_quality(&runtime, None);
    gm.selection_plan_for_target("g", &context("web", IpVersion::V4));
    let id = nodes[0].id;
    assert_eq!(gm.shard("g", Tcp).unwrap().lock().winner, Some(id));
    let q = runtime.get(&id).unwrap().transport_quality();
    q.report(false, Both, Instant::now());
    assert!(q.snapshot()[0].is_some());
    gm.observe_transport_quality();
    assert_eq!(gm.score_reason_snapshot()[0].tcp.carrier_pressure, 0);
}

#[test]
fn carrier_counts_once_per_success_and_coalesces_wakeups() {
    for (v4, v6) in [(Both, Both), (Rtt, Loss)] {
        let (gm, alive, q, _, _) = carrier_fixture(false);
        let mut one = std::pin::pin!(alive.score_wake.notified());
        let mut two = std::pin::pin!(alive.score_wake.notified());
        assert!(!one.as_mut().enable());
        assert!(!two.as_mut().enable());
        let now = Instant::now();
        q.report(false, v4, now);
        q.report(true, v6, now);
        gm.observe_transport_quality();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(one.as_mut().poll(&mut cx).is_ready());
        assert!(two.as_mut().poll(&mut cx).is_pending());
        gm.observe_transport_quality();
        let counts = &gm.score_reason_snapshot()[0];
        for c in [counts.tcp, counts.udp] {
            assert_eq!(
                (
                    c.carrier_pressure,
                    c.carrier_loss_pressure,
                    c.carrier_rtt_pressure
                ),
                (1, 1, 1)
            );
        }
    }
}

#[test]
fn carrier_throttled_sample_advances_its_family_without_credit() {
    let (gm, alive, q, a, _) = carrier_fixture(true);
    q.report(false, Loss, Instant::now());
    gm.observe_transport_quality();
    assert!(notified(&alive));
    let at = Instant::now();
    q.report(true, Rtt, at);
    gm.observe_transport_quality();
    assert!(!notified(&alive));
    let s = gm.shard("g", Tcp).unwrap().lock();
    assert_eq!(s.members[&a].pressure[1], Some(at));
    assert_eq!(s.counts.carrier_pressure, 1);
    assert_eq!(s.counts.carrier_rtt_pressure, 0);
}

#[test]
fn carrier_does_not_consume_non_incumbent_or_pre_tenure_pressure() {
    let (gm, _, q, a, b) = carrier_fixture(true);
    let tcp = gm.shard("g", Tcp).unwrap();
    tcp.lock().align_winner(b, Instant::now());
    q.report(false, Loss, Instant::now());
    gm.observe_transport_quality();
    assert_eq!(tcp.lock().members[&a].pressure, [None; 2]);
    tcp.lock().align_winner(a, Instant::now());
    gm.observe_transport_quality();
    assert_eq!(tcp.lock().counts.carrier_pressure, 0);
}

#[test]
fn carrier_empty_snapshot_does_not_wait_for_the_shard() {
    let (gm, _, q, _, _) = carrier_fixture(true);
    assert!(q.snapshot().iter().all(Option::is_none));
    let (done, progress) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let held = gm.shard("g", Tcp).unwrap().lock();
        scope.spawn(|| {
            gm.observe_transport_quality();
            done.send(()).unwrap();
        });
        let result = progress.recv_timeout(SECS(3));
        drop(held);
        result.expect("empty pressure must not acquire the shard");
    });
}

#[test]
fn carrier_skips_old_authority_and_non_current_samples() {
    let (gm, alive, q, a, _) = carrier_fixture(true);
    let fence = gm.shard("g", Tcp).unwrap().lock().pressure_fence;
    q.report(false, Loss, fence);
    q.report(true, Rtt, Instant::now() + SECS(60));
    gm.observe_transport_quality();
    assert!(!notified(&alive));
    assert_eq!(
        gm.shard("g", Tcp).unwrap().lock().members[&a].pressure,
        [None; 2]
    );
    let (gm, alive, q, _, _) = carrier_fixture(true);
    gm.score_authority.active.store(false, Ordering::Release);
    q.report(false, Both, Instant::now());
    gm.observe_transport_quality();
    assert!(!notified(&alive));
    assert_eq!(gm.score_reason_snapshot()[0].tcp.carrier_pressure, 0);
}

#[test]
fn superseded_half_open_cannot_settle_after_replacement_releases() {
    for next in [ScoreOutcome::Success, ScoreOutcome::Cancelled] {
        for stale in [ScoreOutcome::Success, ScoreOutcome::NodeFailure] {
            let mut s = Sim::new(2, Tcp);
            let id = s.pick().unwrap();
            s.trip(id);
            s.now += SECS(300);
            let old = s.flow(id);
            s.now += SECS(61);
            s.flow(id).finish(next, true, true, s.now);
            let before = s.shard().recovery_order(id);
            old.finish(stale, true, true, s.now);
            let observed = s.shard().recovery_order(id);
            assert_eq!(observed, before, "superseded recovery credit");
            s.flow(id).finish(ScoreOutcome::Success, true, true, s.now);
            let observed = s.shard().members[&id].closed();
            assert_eq!(observed, next == ScoreOutcome::Success);
        }
    }
}

#[test]
fn half_open_inconclusive_exits_throttle_without_business_faults() {
    use ScoreOutcome::*;
    for outcome in [Cancelled, TargetFailure, Success, Rejected, RouteFailure] {
        let mut s = Sim::new(2, Tcp);
        let id = s.pick().unwrap();
        s.trip(id);
        s.now += SECS(300);
        for _ in 0..3 {
            s.flow(id).finish(Shutdown, true, false, s.now);
        }
        s.flow(id).finish(outcome, true, false, s.now);
        drop(s.flow(id));
        assert_eq!(s.pick(), Some(id));
        s.flow(id).finish(outcome, true, false, s.now);
        let observed = s.shard().recovery_order(id);
        assert_eq!(
            observed,
            (3, Some(s.now + SECS(600))),
            "third inconclusive exit"
        );
        assert_ne!(s.pick(), Some(id));
        assert_eq!(s.shard().occupancy(), (0, 0));
    }
    for outcome in [Timeout, Io(io::ErrorKind::ConnectionReset), Other] {
        let mut s = Sim::new(2, Tcp);
        let id = s.pick().unwrap();
        s.trip(id);
        s.now += SECS(300);
        s.flow(id).finish(outcome, true, false, s.now);
        assert_eq!(s.shard().recovery_order(id), (3, Some(s.now + SECS(600))));
        assert_eq!(s.shard().occupancy(), (0, 0));
    }
}

#[test]
fn rejected_child_never_charges_parent_half_open() {
    let nodes = [node("a")];
    let id = nodes[0].id;
    let groups = [
        group_with_children("g", &[], &["child"]),
        group("child", &nodes),
    ];
    let mut s = Sim::with_graph(nodes.to_vec(), &groups, Tcp, Arc::default());
    let routes: [_; 3] = std::array::from_fn(|_| {
        s.manager
            .selection_plan_for_target("g", &s.ctx)
            .entries
            .pop()
            .unwrap()
            .feedback
            .unwrap()
    });
    s.trip(id);
    s.manager
        .shard("child", Tcp)
        .unwrap()
        .lock()
        .install(Vec::new(), None, s.now);
    s.now += SECS(300);
    let before = s.shard().recovery_order(id);
    for route in routes {
        assert!(route.admit(s.now).is_err());
        assert!(s.shard().members[&id].due(s.now));
    }
    assert_eq!(s.shard().recovery_order(id), before);
    assert_eq!(s.shard().recovery_starts, 0);
    s.flow(id).finish(ScoreOutcome::Success, true, true, s.now);
}

#[test]
fn pool_replaces_only_actual_udp_vacancies_with_distinct_candidates() {
    for net in [Tcp, Udp] {
        let s = Sim::new(50, net);
        let hot: Vec<_> = s.shard().hot.iter().map(|h| h.node).collect();
        let k = hot.len();
        for id in &hot {
            s.trip(*id);
        }
        let plan = s.manager.selection_plan_for_target("g", &s.ctx);
        let id = plan.entries[0].node.id;
        assert_eq!(hot.contains(&id), net == Tcp);
        assert_eq!(s.shard().hot.len(), k);
        let observed = s.shard().evictions_since_success;
        assert_eq!(observed, if net == Udp { k } else { 0 });
        if net == Udp {
            for index in k..2 * k {
                s.trip(s.nodes[index].id);
            }
            let _ = s.manager.selection_plan_for_target("g", &s.ctx);
            let shard = s.shard();
            assert_eq!(shard.evictions_since_success, k + 2);
            assert_eq!(
                shard
                    .hot
                    .iter()
                    .filter(|h| shard.members[&h.node].closed())
                    .count(),
                2
            );
        }
    }
}

#[test]
fn one_direct_success_rescues_empty_hot_even_during_blackout() {
    for net in [Tcp, Udp] {
        let mut s = Sim::new(50, net);
        let hot: Vec<_> = s.shard().hot.iter().map(|h| h.node).collect();
        let k = hot.len();
        for id in hot {
            s.trip(id);
        }
        let cold = s.nodes[k].id;
        let dead = s.nodes[k + 1].id;
        let cap = k + 2;
        s.shard().evictions_since_success = cap;
        s.shard().cold_at = Some(s.now);
        s.shard().cold_init_remaining = 0;
        let addr = "192.0.2.1:443".parse().unwrap();
        s.sweep(true, |s, w| {
            s.measured(w, cold, s.ctx.probe_domain, addr, Some(100));
            s.measured(w, dead, s.ctx.probe_domain, addr, None);
        });
        let observed = s.pick();
        assert_eq!(
            observed,
            Some(cold),
            "one usable cold leaf must unlock the pool"
        );
        assert_eq!(s.shard().winner, Some(cold));
        assert_eq!(s.shard().evictions_since_success, 1);
        assert!(!s.shard().contains(dead));
        s.flow(cold)
            .finish(ScoreOutcome::Success, true, true, s.now);
        assert_eq!(s.shard().evictions_since_success, 0);
    }
}

#[test]
fn recovery_and_affinity_are_not_empty_pool_replacements() {
    let mut s = Sim::new(10, Udp);
    let hot: Vec<_> = s.shard().hot.iter().map(|h| h.node).collect();
    for id in &hot {
        s.trip(*id);
    }
    s.now += SECS(301);
    pin(&s.manager, s.nodes[9].id);
    s.shard().evictions_since_success = hot.len() + 2;
    let addr = "192.0.2.1:443".parse().unwrap();
    s.sweep(true, |s, w| {
        let recovering = *hot.iter().find(|&&id| w.recovering(id)).unwrap();
        for id in [recovering, s.nodes[9].id] {
            s.measured(w, id, ProbeDomain::DataUdp, addr, Some(4));
        }
    });
    assert_eq!(s.pick(), None);
    assert_eq!(s.shard().evictions_since_success, hot.len() + 2);
}

#[test]
fn data_cohort_rescues_all_noquic_hot_and_clears_cold_failure() {
    let mut s = Sim::new(6, Udp);
    let incumbent = s.pick().unwrap();
    let cold = s.nodes[4].id;
    pin(&s.manager, incumbent);
    s.shard().members.get_mut(&cold).unwrap().data_udp_failed = true;
    let addr = "192.0.2.1:443".parse().unwrap();
    s.sweep(true, |s, w| {
        for n in &s.nodes[..4] {
            s.measured(w, n.id, ProbeDomain::DnsUdp, addr, Some(1));
            s.measured(w, n.id, ProbeDomain::DataUdp, addr, None);
        }
        s.measured(w, cold, ProbeDomain::DataUdp, addr, Some(90));
    });
    let observed = s.shard().winner;
    assert_eq!(observed, Some(cold), "cold QUIC beats DNS-only incumbent");
    assert!(!s.shard().members[&cold].data_udp_failed);
    assert_eq!(s.selected(), cold);
    let observed = s
        .manager
        .score_verification_for_network("g", Udp)
        .unwrap()
        .0;
    assert_eq!(observed.as_deref(), Some(s.nodes[4].name.as_str()));
}

#[test]
fn data_failure_yields_affinity_but_a_global_outage_does_not() {
    let mut s = Sim::new(2, Udp);
    let [a, b] = [s.nodes[0].id, s.nodes[1].id];
    let addr = "192.0.2.1:443".parse().unwrap();
    pin(&s.manager, a);
    for success in [false, true] {
        s.sweep(true, |s, w| {
            s.measured(w, a, ProbeDomain::DnsUdp, addr, Some(1));
            s.measured(w, a, ProbeDomain::DataUdp, addr, None);
            s.measured(w, b, ProbeDomain::DataUdp, addr, success.then_some(150));
        });
        let expected = if success { b } else { a };
        assert_eq!(s.shard().winner, Some(expected));
        assert_eq!(s.shard().members[&a].data_udp_failed, success);
        assert_eq!(s.shard().members[&a].rtt, None);
        let observed = s.manager.ranked_udp_leaves("g", IpVersion::V4, 1)[0].id;
        assert_eq!(observed, expected);
        assert_eq!(s.selected(), expected);
    }
    assert_eq!(s.switch(s.now), ScoreSwitchReason::Failover);
    for domain in [ProbeDomain::DnsUdp, ProbeDomain::DataUdp] {
        s.ctx.probe_domain = domain;
        s.flow(a).finish(ScoreOutcome::Success, true, true, s.now);
        let observed = s.shard().members[&a].data_udp_failed;
        assert_eq!(observed, domain == ProbeDomain::DnsUdp);
    }
}

#[test]
fn direct_prefix_finishes_once_and_restarts_only_on_membership_change() {
    let nodes: Vec<_> = (0..102).map(|i| node(&i.to_string())).collect();
    let mut root = group_with_children("g", &nodes[..100], &["child"]);
    root.nodes.insert(1, nodes[0].id);
    let mut s = Sim::with_graph(
        nodes.clone(),
        &[root.clone(), group("child", &nodes[100..])],
        Tcp,
        Arc::default(),
    );
    let mut seen = Vec::new();
    for i in 0..45 {
        if i == 20 {
            let before = s.shard().cold_init_remaining;
            s.manager.publish_score_membership();
            assert_eq!(s.shard().cold_init_remaining, before);
        }
        s.sweep(true, |s, w| {
            let batch: Vec<_> = s.nodes[12..100]
                .iter()
                .filter(|n| w.demands_custom("g", n.id))
                .map(|n| n.id)
                .collect();
            assert!(batch.len() <= 2);
            assert!(!w.demands_custom("g", s.nodes[100].id));
            seen.extend(batch);
        });
    }
    assert_eq!(
        seen,
        nodes[12..100].iter().map(|n| n.id).collect::<Vec<_>>()
    );
    assert_eq!(s.shard().cold_init_remaining, 0);
    root.nodes.swap(15, 16);
    let next = GroupManager::with_alive_set_and_score_state(
        &[root, group("child", &nodes[100..])],
        &nodes,
        None,
        s.manager.score_state(),
    );
    next.publish_score_membership();
    assert_eq!(
        next.shard("g", Tcp).unwrap().lock().cold_init_remaining,
        100
    );
}

#[test]
fn slow_dial_only_escapes_to_an_unmeasured_tcp_leaf_only() {
    for net in [Tcp, Udp] {
        let s = Sim::new(2, net);
        let [a, b] = [s.nodes[0].id, s.nodes[1].id];
        s.shard().dial_only = true;
        s.flow(a).fresh_dial(Duration::from_millis(10), s.now);
        for _ in 0..2 {
            s.closed_rate(a, 0, 10_000, s.now);
        }
        assert_eq!(s.pick(), Some(if net == Tcp { b } else { a }));
    }
}

#[test]
fn live_window_escapes_at_eight_distinct_business_results() {
    let s = Sim::new(2, Tcp);
    let [a, b] = [s.nodes[0].id, s.nodes[1].id];
    for batch in 0..2 {
        for _ in 0..3 {
            s.flow(a).finish(ScoreOutcome::Success, true, true, s.now);
        }
        assert_eq!(s.pick(), Some(a));
        let ep = crate::FaultOrigin::shared_node_failure().to_score_outcome();
        for _ in 0..10 {
            s.flow(a).finish(ep, true, false, s.now);
        }
        assert_eq!(s.shard().members[&a].failures, 1);
        assert_eq!(s.pick(), Some(if batch == 0 { a } else { b }));
    }
}

#[test]
fn live_family_avoidance_needs_unanswered_hosts_not_ports_or_refusals() {
    for family in [IpVersion::V6, IpVersion::V4] {
        let mut s = Sim::new(2, Tcp);
        let a = s.nodes[0].id;
        s.ctx.target_family = Some(family);
        for port in 1..=300 {
            s.ctx.target = Some(ScoreTarget::domain("same", port));
            s.flow(a).unanswered(s.now);
        }
        for i in 0..5 {
            s.ctx.target = Some(ScoreTarget::domain(&format!("refusal-{i}"), 443));
            s.flow(a)
                .finish(ScoreOutcome::TargetFailure, true, false, s.now);
            s.flow(a).finish(
                ScoreOutcome::Io(std::io::ErrorKind::BrokenPipe),
                true,
                true,
                s.now,
            );
        }
        s.ctx.target = Some(ScoreTarget::domain("unseen", 443));
        assert_eq!(s.pick(), Some(a));
        s.now += SECS(121);
        s.flow(a).replied(s.now);
        for i in 0..4 {
            s.ctx.target = Some(ScoreTarget::domain(&format!("host-{i}"), 443));
            if i == 3 && family == IpVersion::V6 {
                break;
            }
            s.flow(a).unanswered(s.now);
        }
        assert_eq!(s.shard().winner, Some(a));
        if family == IpVersion::V6 {
            let observed = s.pick();
            assert_ne!(
                observed,
                Some(a),
                "a new v6 host must avoid the broken family"
            );
            s.ctx.target_family = Some(IpVersion::V4);
            assert_eq!(s.pick(), Some(a));
            s.ctx.target_family = Some(family);
            s.flow(a).replied(s.now);
            assert_eq!(s.pick(), Some(a));
        } else {
            s.now += SECS(11);
            for i in 0..4 {
                s.ctx.target = Some(ScoreTarget::domain(&format!("later-{i}"), 443));
                s.flow(a).unanswered(s.now);
            }
            assert_ne!(s.shard().winner, Some(a));
        }
    }
}

#[test]
fn live_gigabit_cap_and_long_lived_peak() {
    for (peak, rate, same_host, escape) in [
        (80, 10, false, false),
        (50, 3, false, true),
        (50, 3, true, false),
    ] {
        let mut s = Sim::new(2, Tcp);
        let a = s.nodes[0].id;
        s.wave(a, 10, 40);
        s.closed_rate(a, 1, peak << 20, s.now);
        s.now += SECS(300);
        for host in ["site", if same_host { "site" } else { "other" }] {
            s.ctx.target = Some(ScoreTarget::domain(host, 443));
            s.closed_rate(a, 1, rate << 19, s.now);
        }
        let observed = s.pick() != Some(a);
        assert_eq!(observed, escape, "peak={peak}, same_host={same_host}");
    }
}

#[test]
fn live_elevated_slow_escape_respects_recent_fast_progress_only_in_its_direction() {
    for (rate, delay, fast_dir, escape) in [
        (512 << 10, 29, 1, false),
        (512 << 10, 30, 1, true),
        (512 << 10, 1, 0, true),
        ((512 << 10) - 1, 1, 1, true),
    ] {
        let mut s = Sim::new(2, Tcp);
        let a = s.nodes[0].id;
        s.wave(a, 10, 40);
        s.closed_rate(a, 1, 32 << 20, s.now);
        s.now += SECS(60);
        s.closed_rate(a, fast_dir, 16 << 20, s.now);
        s.now += SECS(delay);
        for i in 0..2 {
            if rate >= 512 << 10 && i == 1 {
                s.ctx.target = Some(ScoreTarget::domain("other", 443));
            }
            s.closed_rate(a, 1, rate, s.now);
        }
        assert_eq!(
            s.pick() != Some(a),
            escape,
            "recent fast guard: rate={rate}, delay={delay}, dir={fast_dir}"
        );
    }
}

#[test]
fn live_latched_loss_uses_measured_non_incumbent_once() {
    use crate::transport_quality::{CarrierSample, CarrierSampler};
    for (alt, win) in [(130, true), (150, true), (180, false)] {
        let (gm, alive, q, a, b) = carrier_fixture(true);
        let mut sampler = CarrierSampler::new(q.clone(), false);
        let start = Instant::now();
        let mut clock = start;
        // Feed the real sampler on its own monotonic clock; the last sample is delivered below.
        for i in 0..5 {
            clock = start + SECS(i);
            sampler.observe(CarrierSample {
                at: clock,
                rtt: None,
                snd_mss: None,
                advmss: None,
                acknowledged: Some(i * 95),
                transmitted: Some(i * 100),
                lost: Some(i * 5),
                lost_bytes: Some(i * 5000),
                tx_bytes: Some(i * 100000),
                rx_bytes: None,
                tx_datagrams: None,
                rx_datagrams: None,
            });
        }
        let loss = q.snapshot()[0].unwrap();
        assert_eq!(loss.observed_at, start + SECS(3));
        let mut s = gm.shard("g", Tcp).unwrap().lock();
        assert!(s.pressure(a, Some(loss.observed_at), clock));
        let samples = [
            (a, Duration::from_millis(100)),
            (b, Duration::from_millis(alt)),
        ];
        assert!(s.wave(&samples, clock, clock, Default::default()));
        assert_eq!(
            s.winner,
            Some(if win { b } else { a }),
            "latched loss must compare 100 against the other leaf {alt}"
        );
        drop(s);
        assert!(!notified(&alive));
    }
}

fn trial_outcomes(s: &Sim) -> [u64; 3] {
    let b = s.manager.score_runtime_telemetry("g", s.now).budgets[0];
    assert_eq!(b.trial_starts, 0);
    [b.trial_success, b.trial_failure, b.trial_cancelled]
}

fn calibration_flow(s: &Sim) -> ScoreFlow {
    let relay = || {
        s.manager
            .relay_plan("g", &s.ctx)
            .0
            .entries
            .remove(0)
            .feedback
            .unwrap()
            .admit(s.now)
            .unwrap()
    };
    for _ in 0..31 {
        let f = relay();
        assert!(!f.is_calibration());
        f.replied_timed(s.now, Some(Duration::from_millis(300)));
        f.rate_dir(1, 2 << 20, s.now);
        f.finish(ScoreOutcome::Success, true, true, s.now);
    }
    let f = relay();
    assert!(f.is_calibration());
    f
}

fn slow_pair_sim(dir: usize) -> (Sim, Uuid, Uuid) {
    let s = Sim::new(2, Tcp);
    let a = s.pick().unwrap();
    let b = s.nodes.iter().find(|n| n.id != a).unwrap().id;
    s.wave(a, 10, 40);
    s.closed_rate(b, dir, 8 << 20, s.now);
    (s, a, b)
}

#[test]
fn slow_windows_on_either_side_of_last_fast() {
    const LOW: u64 = 100_000;
    const HIGH: u64 = 800_000;
    for delayed in [false, true] {
        for (prior, ms, next, escape) in [
            (None, 1180, LOW, false),
            (None, 1200, LOW, false),
            (None, 1210, LOW, true),
            (Some(LOW), 1220, LOW, true),
            (Some(HIGH), 1220, LOW, true),
            (Some(LOW), 1220, HIGH, false),
        ] {
            let (s, a, b) = slow_pair_sim(1);
            let at = |ms| s.now + Duration::from_millis(ms);
            let [q, x, y] = [(); 3].map(|_| s.flow(a));
            if let Some(first) = prior {
                x.rate_dir(1, first, at(100));
            }
            let fast = || q.rate_dir(1, 8 << 20, at(1200));
            if !delayed {
                fast();
            }
            x.rate_dir(1, next, at(ms));
            if delayed {
                fast();
            }
            y.rate_dir(1, LOW, at(1240));
            for (flow, end) in [(q, 1500), (x, 1510), (y, 1520)] {
                flow.finish(ScoreOutcome::Success, true, true, at(end));
            }
            assert_eq!(
                s.pick(),
                Some(if escape { b } else { a }),
                "{ms} delayed={delayed}"
            );
            if prior.is_some() && escape {
                assert_eq!(s.switch(at(1520)), ScoreSwitchReason::SlowEscape);
            }
        }
    }
}

#[test]
fn consumed_flow_cannot_revote() {
    let mut s = Sim::new(2, Tcp);
    let a = s.pick().unwrap();
    let b = s.nodes.iter().find(|n| n.id != a).unwrap().id;
    let t = s.now;
    let at = |ms| t + Duration::from_millis(ms);
    let [x, y] = [(); 2].map(|_| s.flow(a));
    x.rate_dir(1, 100_000, at(1100));
    y.rate_dir(1, 100_000, at(1120));
    s.shard().settle_expired_canary(at(3200));
    assert_eq!(s.pick(), Some(a));
    s.now = at(3250);
    s.wave(a, 10, 40);
    x.rate_dir(1, 100_000, at(4300));
    y.rate_dir(1, 100_000, at(4320));
    x.finish(ScoreOutcome::Success, true, true, at(4450));
    y.finish(ScoreOutcome::Success, true, true, at(4460));
    s.now = at(4460);
    assert_eq!(s.pick(), Some(a), "consumed pair voted twice");
    // Only the second set of windows is still fresh at this read-only projection.
    let view = s
        .manager
        .score_runtime_telemetry("g", at(4320) + Duration::from_millis(119_999));
    assert_eq!(view.member(a).1.unwrap().sustained_bps[1], Some(800_000));
    s.closed_rate(a, 1, 100_000, at(4500));
    assert_eq!(s.pick(), Some(a));
    s.closed_rate(a, 1, 100_000, at(4520));
    assert_eq!(s.pick(), Some(b));
    assert_eq!(s.switch(at(4520)), ScoreSwitchReason::SlowEscape);
}

#[test]
fn three_window_earliest_surviving_grace() {
    for delayed in [false, true] {
        let (s, a, b) = slow_pair_sim(1);
        let at = |ms| s.now + Duration::from_millis(ms);
        let [q, x, y] = [(); 3].map(|_| s.flow(a));
        x.rate_dir(1, 100_000, at(1100));
        if !delayed {
            q.rate_dir(1, 8 << 20, at(2200));
        }
        x.rate_dir(1, 100_000, at(2220));
        x.rate_dir(1, 100_000, at(3340));
        if delayed {
            q.rate_dir(1, 8 << 20, at(2200));
        }
        q.finish(ScoreOutcome::Success, true, true, at(3390));
        y.rate_dir(1, 100_000, at(3410));
        y.finish(ScoreOutcome::Success, true, true, at(3450));
        s.shard().settle_expired_canary(at(4219));
        assert_eq!(s.pick(), Some(a), "early escape: delayed={delayed}");
        s.shard().settle_expired_canary(at(4220));
        let observed = s.pick();
        assert_eq!(
            observed,
            Some(b),
            "lost earliest survivor: delayed={delayed}"
        );
        assert_eq!(s.switch(at(4220)), ScoreSwitchReason::SlowEscape);
    }
}

#[test]
fn full_open_table_incoming_dup() {
    let (mut s, a, b) = slow_pair_sim(1);
    let [c, f, g, y, z] = ["h1", "h3", "h4", "h2", "h1"].map(|host| {
        s.ctx.target = Some(ScoreTarget::domain(host, 443));
        s.flow(a)
    });
    for flow in [&c, &f, &g, &y, &z] {
        s.now += Duration::from_millis(10);
        flow.rate_dir(1, 800_000, s.now);
    }
    drop((f, g, z));
    c.finish(ScoreOutcome::Success, true, true, s.now);
    assert_eq!(s.pick(), Some(a));
    y.finish(ScoreOutcome::Success, true, true, s.now);
    let observed = s.pick();
    assert_eq!(
        observed,
        Some(b),
        "Y must survive an incoming duplicate of open C"
    );
}

#[test]
fn out_of_order_fast_monotonic() {
    let mut s = Sim::new(2, Tcp);
    let a = s.pick().unwrap();
    s.wave(a, 10, 40);
    for delay in [1000, 0] {
        s.closed_rate(a, 1, 8 << 20, s.now + Duration::from_millis(delay));
    }
    for (host, delay) in [("one", 30_200), ("two", 30_300)] {
        s.ctx.target = Some(ScoreTarget::domain(host, 443));
        s.closed_rate(a, 1, 800_000, s.now + Duration::from_millis(delay));
    }
    assert_eq!(s.pick(), Some(a));
}

#[test]
fn calibration_timing_then_rate_promotes() {
    let s = Sim::new(2, Tcp);
    let a = s.pick().unwrap();
    let f = calibration_flow(&s);
    f.replied_timed(s.now, Some(Duration::from_millis(100)));
    assert_eq!(trial_outcomes(&s), [1, 0, 0]);
    assert_eq!(s.pick(), Some(a));
    f.rate_dir(1, 12 << 20, s.now);
    assert_ne!(s.pick(), Some(a));
    f.finish(ScoreOutcome::Success, true, true, s.now);
    assert_eq!(trial_outcomes(&s), [1, 0, 0]);
}

#[test]
fn calibration_peak_isolation() {
    let s = Sim::new(2, Tcp);
    let a = s.pick().unwrap();
    let candidate = s.nodes.iter().find(|n| n.id != a).unwrap().id;
    let flow = calibration_flow(&s);
    flow.rate_dir(0, 64 << 20, s.now);
    flow.rate_dir(1, 12 << 20, s.now);
    flow.finish(ScoreOutcome::Success, true, true, s.now);
    assert_eq!(trial_outcomes(&s), [1, 0, 0]);
    assert_eq!(s.pick(), Some(candidate));
    s.shard().assert_calibration_rates_untrained(candidate);
}

#[test]
fn node_failure_precedes_slow_close() {
    for delay in [0, 2] {
        let s = Sim::new(2, Tcp);
        let a = s.pick().unwrap();
        s.wave(a, 10, 40);
        s.closed_rate(a, 0, 60_000, s.now);
        s.fault(a);
        s.fault(a);
        let f = s.flow(a);
        f.rate_dir(0, 60_000, s.now);
        let end = s.now + SECS(delay);
        f.finish(ScoreOutcome::NodeFailure, true, false, end);
        let view = s.manager.score_runtime_telemetry("g", end);
        let observed = view.last_switch.unwrap().reason;
        assert_eq!(observed, ScoreSwitchReason::Failover, "delay={delay}");
        assert_eq!(view.member(a).1.unwrap().fail_streak, 3);
        assert_ne!(s.pick(), Some(a));
    }
    // Six successes, the slow success, and one fault fill the eight-settlement floor.
    let s = Sim::new(2, Tcp);
    let a = s.pick().unwrap();
    s.wave(a, 10, 40);
    for _ in 0..6 {
        s.flow(a).finish(ScoreOutcome::Success, true, true, s.now);
    }
    s.closed_rate(a, 0, 60_000, s.now);
    s.fault(a);
    let observed = s.pick();
    assert_ne!(
        observed,
        Some(a),
        "a slow success still counts for reliability"
    );
}

#[test]
fn trial_outcomes_calibration_first_comparison_wins_even_across_close() {
    for (reply, rate, expected) in [
        (true, 1, [1, 0, 0]),
        (false, 1, [0, 1, 0]),
        (false, 12, [1, 0, 0]),
    ] {
        let s = Sim::new(2, Tcp);
        let f = calibration_flow(&s);
        if reply {
            f.replied_timed(s.now, Some(Duration::from_millis(100)));
            assert_eq!(trial_outcomes(&s), expected, "first valid timing pair");
        }
        f.rate_dir(1, rate << 20, s.now);
        assert_eq!(
            trial_outcomes(&s),
            if !reply && rate == 1 {
                [0; 3]
            } else {
                expected
            },
            "one loss waits for its companion"
        );
        f.finish(ScoreOutcome::Cancelled, true, false, s.now);
        assert_eq!(trial_outcomes(&s), expected);
        assert_eq!(s.shard().budget_counters().business_starts, 32);
    }
}

#[test]
fn trial_outcomes_calibration_third_pair_records_its_actual_decision() {
    for (ms, expected) in [(100, [3, 0, 0]), (350, [2, 1, 0])] {
        let mut s = Sim::new(2, Tcp);
        s.now -= SECS(32);
        for _ in 0..3 {
            let f = calibration_flow(&s);
            f.replied_timed(s.now, Some(Duration::from_millis(ms)));
            drop(f);
            s.now += SECS(16);
        }
        assert_eq!(trial_outcomes(&s), expected, "three timings at {ms}ms");
    }
}

#[test]
fn trial_outcomes_unscored_calibration_closes_once_without_inventing_faults() {
    use ScoreOutcome::*;
    for (outcome, failed) in [
        (Some(NodeFailure), true),
        (Some(SharedNodeFailure(42)), true),
        (Some(Timeout), true),
        (Some(Io(io::ErrorKind::BrokenPipe)), true),
        (Some(Other), true),
        (Some(Cancelled), false),
        (Some(Shutdown), false),
        (Some(Success), false),
        (None, false),
    ] {
        let s = Sim::new(2, Tcp);
        let f = calibration_flow(&s);
        if let Some(outcome) = outcome {
            f.finish(outcome, true, true, s.now);
        } else {
            drop(f);
        }
        let observed = trial_outcomes(&s);
        assert_eq!(
            observed,
            [0, u64::from(failed), u64::from(!failed)],
            "{outcome:?}"
        );
        assert_eq!(
            s.shard().members[&s.nodes[1].id].failures,
            u32::from(outcome.is_some_and(ScoreOutcome::is_node_failure))
        );
    }
    let s = Sim::new(2, Tcp);
    calibration_flow(&s).unanswered(s.now);
    assert_eq!(trial_outcomes(&s), [0, 1, 0]);
    for reset in [false, true] {
        let s = Sim::new(2, Tcp);
        let f = calibration_flow(&s);
        if reset {
            s.manager.notify_network_change();
        } else {
            s.shard().reset_epoch();
        }
        f.finish(NodeFailure, true, false, s.now);
        assert_eq!(trial_outcomes(&s), [0, 0, 1]);
    }
}

#[test]
fn trial_outcomes_timing_decision_failure_and_cancellation_are_exclusive() {
    for (exit, expected) in [
        ("win", [1, 0, 0]),
        ("loss", [0, 1, 0]),
        ("expiry", [0, 1, 0]),
        ("fault", [0, 1, 0]),
        ("epoch", [0, 0, 1]),
        ("evicted", [0, 0, 1]),
    ] {
        let mut s = Sim::new(2, Tcp);
        let [a, b] = [s.nodes[0].id, s.nodes[1].id];
        s.wave(a, 30, 90);
        for i in 0..4 {
            s.ctx.target = Some(ScoreTarget::domain(&format!("site{i}"), 443));
            s.flow(a)
                .replied_timed(s.now, Some(Duration::from_millis(700)));
        }
        assert_eq!(s.shard().winner, Some(b));
        assert_eq!(trial_outcomes(&s), [0; 3]);
        match exit {
            "win" | "loss" => {
                let ms = if exit == "win" { 100 } else { 700 };
                for _ in 0..5 {
                    s.flow(b)
                        .replied_timed(s.now, Some(Duration::from_millis(ms)));
                }
            }
            "fault" => s.fault(b),
            "expiry" => s.shard().settle_expired_canary(s.now + SECS(30)),
            "epoch" => s.shard().reset_epoch(),
            _ => {
                let mut shard = s.shard();
                let hot = shard
                    .hot
                    .iter()
                    .filter(|slot| slot.node == a)
                    .cloned()
                    .collect();
                shard.install(hot, None, s.now);
            }
        }
        assert_eq!(trial_outcomes(&s), expected, "timing exit {exit}");
        s.shard().reset_epoch();
        assert_eq!(trial_outcomes(&s), expected, "renew after {exit}");
    }
}

#[test]
fn live_ttfb_trial_holds_udp_and_counts_only_real_rollback() {
    for proven in [false, true] {
        let mut s = Sim::new(2, Tcp);
        let [a, b] = [s.nodes[0].id, s.nodes[1].id];
        s.wave(a, 30, 90);
        for i in 0..4 {
            s.ctx.target = Some(ScoreTarget::domain(&format!("site{i}"), 443));
            s.flow(a)
                .replied_timed(s.now, Some(Duration::from_millis(700)));
        }
        assert_eq!(s.shard().winner, Some(b));
        assert_eq!(s.shard().affinity_winner(s.now), Some(a));
        for i in 0..2 {
            s.now += SECS(1);
            s.wave(a, 10, 90);
            s.ctx.target = Some(ScoreTarget::domain(&format!("site{i}"), 443));
            s.flow(b).replied_timed(
                s.now,
                Some(Duration::from_millis(if proven { 180 } else { 690 })),
            );
        }
        assert_eq!(s.shard().winner, Some(b));
        s.now = s.base + Duration::from_millis(30100);
        let expected = Some(if proven { b } else { a });
        assert_eq!(s.shard().affinity_winner(s.now), expected);
        assert_eq!(s.shard().winner, Some(b));
        drop(s.flow(b));
        assert_eq!(s.shard().winner, expected);
        let report = s.manager.score_runtime_telemetry("g", s.now);
        assert_eq!(report.canary_rollbacks, u64::from(!proven));
    }
}

#[test]
fn live_root_ticket_is_single_use_fenced_and_not_inherited() {
    let s = Sim::new(3, Tcp);
    let a = s.nodes[0].id;
    let relay = || s.manager.relay_plan("g", &s.ctx).0.entries.remove(0);
    for _ in 0..31 {
        let e = relay();
        assert_eq!(e.node.id, a);
        let f = e.feedback.unwrap().admit(s.now).unwrap();
        f.replied_timed(s.now, Some(Duration::from_millis(90)));
        f.finish(ScoreOutcome::Success, true, true, s.now);
    }
    assert_eq!(
        s.manager
            .dial_plan_with_routes("g", &s.ctx, None, false, false)
            .0
            .entries[0]
            .node
            .id,
        a
    );
    assert_eq!(
        s.manager
            .dial_plan_with_routes("g", &s.ctx, None, false, true)
            .0
            .entries[0]
            .node
            .id,
        a
    );
    let mut picked = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..20).map(|_| scope.spawn(relay)).collect();
        threads
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|e| e.node.id != a)
            .collect::<Vec<_>>()
    });
    assert_eq!(picked.len(), 1);
    let route = picked.pop().unwrap().feedback.unwrap();
    assert!(route.speculate(s.now).is_err());
    let flow = route.admit(Instant::now()).unwrap();
    assert!(flow.is_calibration());
    assert!(route.admit(s.now).is_err());
    assert!(
        !route
            .rebind(s.ctx.clone())
            .unwrap()
            .admit(s.now)
            .unwrap()
            .is_calibration()
    );
    assert_eq!(s.shard().winner, Some(a));
}

#[test]
fn live_udp_confirmations_require_data_and_never_cure_a_circuit() {
    let mut s = Sim::new(2, Udp);
    let [a, b] = [s.nodes[0].id, s.nodes[1].id];
    s.ctx.target_family = Some(IpVersion::V6);
    for i in 0..3 {
        s.ctx.target = Some(ScoreTarget::domain(&format!("silent{i}"), 443));
        s.flow(a).unanswered(s.now);
    }
    s.ctx.target = Some(ScoreTarget::domain("unseen", 443));
    assert_eq!(s.pick(), Some(b));
    s.ctx.probe_domain = ProbeDomain::DnsUdp;
    s.flow(a).replied(s.now);
    assert_eq!(s.pick(), Some(b));
    s.ctx.probe_domain = ProbeDomain::DataUdp;
    s.flow(a).replied(s.now);
    assert_eq!(s.pick(), Some(a));
    let stale = s.flow(a);
    s.trip(a);
    stale.replied(s.now + SECS(2));
    assert!(!s.shard().members[&a].closed());
}

#[test]
fn live_stale_lease_cannot_restore_or_promote_before_settlement() {
    let mut s = Sim::new(2, Tcp);
    let [a, b] = [s.nodes[0].id, s.nodes[1].id];
    s.trip(a);
    s.now += SECS(301);
    let stale = s.flow(a);
    s.now += SECS(61);
    for _ in 0..2 {
        s.flow(a).finish(ScoreOutcome::Success, true, true, s.now);
    }
    s.shard().dial_only = true;
    s.flow(b).fresh_dial(Duration::from_millis(200), s.now);
    stale.replied(s.now);
    stale.fresh_dial(Duration::from_millis(1), s.now);
    stale.rate_dir(0, 60 << 20, s.now);
    assert!(!s.shard().members[&a].replied);
    assert_eq!(s.shard().winner, Some(b));
    stale.finish(ScoreOutcome::NodeFailure, true, false, s.now);
    assert_eq!(s.shard().members[&a].failures, 0);
}

#[test]
fn live_selector_path_calibrates_and_recovers_a_slow_peer() {
    for sibling_exit in [false, true] {
        let nodes = vec![node("a"), node("b"), node("front"), node("land")];
        let [a, b] = [nodes[0].id, nodes[1].id];
        let mut root = selector_with_children("root", &[], &["middle"]);
        if sibling_exit {
            root.groups.push("other".into());
        }
        let groups = [
            root,
            selector_with_children("middle", &[], &["g"]),
            group("g", &nodes[..2]),
            Group {
                exit: Some("land".into()),
                ..group("other", &nodes[2..3])
            },
        ];
        let s = Sim::with_graph(nodes, &groups, Tcp, Arc::default());
        s.wave(a, 10, 90);
        // The slow peer's ten-minute cooldown must expire before exploration.
        let past = s.now - SECS(601);
        for _ in 0..2 {
            s.closed_rate(a, 1, 100 << 10, past);
        }
        assert_eq!(s.shard().winner, Some(b));
        let relay = || s.manager.relay_plan("root", &s.ctx).0.entries.remove(0);
        let fast = 8 << 20;
        for _ in 0..31 {
            let e = relay();
            assert_eq!(e.node.id, b);
            let f = e.feedback.unwrap().admit(Instant::now()).unwrap();
            f.replied_timed(s.now, Some(Duration::from_millis(90)));
            f.rate_dir(1, fast, s.now);
        }
        let e = relay();
        assert_eq!(e.node.id, a, "selector path must explore the demoted peer");
        let f = e.feedback.unwrap().admit(Instant::now()).unwrap();
        assert!(f.is_calibration());
        f.replied_timed(s.now, Some(Duration::from_millis(40)));
        let observed = trial_outcomes(&s);
        assert_eq!(observed, [0; 3], "timing cannot cure a slow direction");
        f.rate_dir(1, fast, Instant::now());
        assert_eq!(trial_outcomes(&s), [1, 0, 0]);
        assert_eq!(s.shard().winner, Some(a));
    }
}

#[test]
fn live_selector_path_rejects_pins_automatic_groups_exits_and_url_checks() {
    use GroupPolicy::*;
    for (policy, pin, exit, check) in [
        (Score, true, false, false),
        (Fallback, false, false, false),
        (Fallback, true, false, false),
        (Selector, false, true, false),
        (Selector, false, false, true),
    ] {
        let nodes = [node("a"), node("b"), node("land")];
        let parent = Group {
            policy,
            exit: exit.then(|| "land".into()),
            check_url: check.then(|| "https://probe.test/".into()),
            ..group_with_children("parent", &[], &["child"])
        };
        let m = GroupManager::new(&[parent, group("child", &nodes[..2])], &nodes);
        if pin {
            m.publish_override(
                "parent",
                &SelectorMember::Group("child".into()),
                SelectorNetworks::Tcp,
            )
            .unwrap()
            .run_callbacks();
        }
        let ctx = context("target", IpVersion::V4);
        let pick = |name| m.relay_plan(name, &ctx).0.entries.remove(0);
        for _ in 0..31 {
            let f = pick("child")
                .feedback
                .unwrap()
                .admit(Instant::now())
                .unwrap();
            f.replied_timed(Instant::now(), Some(Duration::from_millis(90)));
        }
        let e = pick("parent");
        assert_eq!(e.node.id, nodes[0].id);
        assert!(
            !e.feedback
                .unwrap()
                .admit(Instant::now())
                .unwrap()
                .is_calibration()
        );
        let observed = pick("child").node.id;
        assert_eq!(observed, nodes[1].id, "child ticket must remain available");
    }
}

fn check_nested_score_url_health(final_outbound: Option<&str>) {
    let nodes = [node("a"), node("b")];
    let [a, b] = [nodes[0].id, nodes[1].id];
    let url = "https://custom.test/health";
    let groups = [
        Group {
            final_outbound: final_outbound.map(str::to_owned),
            ..selector_with_children("root", &[], &["child"])
        },
        Group {
            check_url: Some(url.into()),
            ..group("child", &nodes)
        },
    ];
    let alive = Arc::new(crate::alive::AliveDialerSet::new());
    let m = GroupManager::with_alive_set(&groups, &nodes, Some(alive.clone()));
    let latency = Duration::from_millis(90);
    for n in &nodes {
        alive.record_url_probe_success(&n.name, url, latency);
    }
    alive.apply_signal(crate::alive::HealthSignal::ForceDown(
        b,
        ProbeDomain::Tcp,
        IpVersion::V4,
    ));
    assert!(alive.is_alive_for_url("b", url));
    assert!(!m.is_node_selectable_for_domain(b, ProbeDomain::Tcp, IpVersion::V4));
    let ctx = context("target", IpVersion::V4);
    let relay = |name| {
        let mut plan = m.relay_plan(name, &ctx).0;
        let observed = plan.entries.len();
        assert_eq!(observed, 1, "healthy winner must remain reachable");
        plan.entries.remove(0)
    };
    let ordinary = |name| {
        let e = relay(name);
        assert_eq!(e.node.id, a);
        let f = e.feedback.unwrap().admit(Instant::now()).unwrap();
        assert!(!f.is_calibration());
        f.replied_timed(Instant::now(), Some(latency));
    };
    for _ in 0..32 {
        ordinary("root");
    }
    // Fund the child independently. A nested pick must not even reserve its ticket.
    for _ in 0..31 {
        ordinary("child");
    }
    ordinary("root");
    let e = relay("child");
    assert_eq!(e.node.id, b);
    assert!(
        e.feedback
            .unwrap()
            .admit(Instant::now())
            .unwrap()
            .is_calibration()
    );
}

#[test]
fn nested_score_url_health_preserves_the_winner() {
    check_nested_score_url_health(None);
}

#[test]
fn nested_score_url_health_never_leaks_to_direct() {
    check_nested_score_url_health(Some("direct"));
}

#[test]
fn live_nested_root_never_spends_child_exploration() {
    let nodes = [node("a"), node("b"), node("c")];
    let groups = [
        group_with_children("parent", &nodes[2..], &["child"]),
        group("child", &nodes[..2]),
    ];
    let manager = GroupManager::new(&groups, &nodes);
    let ctx = context("target", IpVersion::V4);
    let pick = |name| manager.relay_plan(name, &ctx).0.entries.remove(0);
    for _ in 0..31 {
        let flow = pick("child")
            .feedback
            .unwrap()
            .admit(Instant::now())
            .unwrap();
        flow.replied_timed(Instant::now(), Some(Duration::from_millis(100)));
    }
    for _ in 0..50 {
        assert_eq!(pick("parent").node.id, nodes[2].id);
    }
    let child = pick("child");
    assert_eq!(child.node.id, nodes[1].id);
    let route = child.feedback.unwrap();
    manager.notify_network_change();
    assert!(route.admit(Instant::now()).is_err());
}

#[test]
fn vmess_udp_pressure_requires_independent_carried_udp() {
    for affinity in [false, true] {
        let nodes=[Node::from_share_link("vmess://YXV0bzowMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAMTI3LjAuMC4xOjk=?packetEncoding=uot-v2#v").unwrap()];
        let mut g = group("g", &nodes);
        g.tcp_udp_affinity = affinity;
        let gm = GroupManager::new(&[g], &nodes);
        let runtime = OutboundRuntimeRegistry::build(&nodes).unwrap();
        gm.bind_transport_quality(&runtime, None);
        for (net, domain) in [(Tcp, ProbeDomain::Tcp), (Udp, ProbeDomain::DataUdp)] {
            gm.selection_plan_for_target(
                "g",
                &ScoreSelectionContext::aggregate(net, domain, IpVersion::V4),
            );
        }
        runtime
            .get(&nodes[0].id)
            .unwrap()
            .transport_quality()
            .report(false, Both, Instant::now());
        gm.observe_transport_quality();
        let observed = gm.score_reason_snapshot()[0].udp.carrier_pressure;
        assert_eq!(observed, u64::from(cfg!(feature = "rprx") && !affinity));
    }
}
