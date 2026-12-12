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
        self.queue
            .push(Reverse((Duration::from_secs(sec), index as u64, index)));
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
        self.now += Duration::from_secs(1);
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
            self.now + elapsed.unwrap_or(Duration::from_secs(1)),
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
            s.flow(incumbent).rate(rates, true, s.now);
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
        s.now += Duration::from_secs(300);
        for i in 0..if success { 2 } else { 1 } {
            let flow = s.flow(id);
            s.now += Duration::from_secs(65);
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
                assert_eq!(
                    (failures, until),
                    (4, Some(s.now + Duration::from_secs(600)))
                );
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
            s.now += Duration::from_secs(300);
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
            s.now += Duration::from_secs(65);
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
            assert_eq!(
                s.shard().recovery_order(id),
                before,
                "{outcome:?}, state {state}"
            );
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
            s.now += Duration::from_secs(300);
            let old = s.flow(id);
            if reset {
                s.shard().reset_epoch();
            } else {
                s.now += Duration::from_secs(61);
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
            assert_eq!(
                s.shard().recovery_order(a).1,
                Some(s.now + Duration::from_secs(1))
            );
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
        s.now += Duration::from_secs(60);
        let replacement = s.flow(a);
        drop(old);
        assert_ne!(s.pick(), Some(a));
        drop(replacement);
        s.flow(a).finish(ScoreOutcome::Success, true, false, s.now);
        assert_eq!(s.shard().members[&a].failures, 3);
        s.flow(a).finish(ScoreOutcome::Success, true, true, s.now);
        assert_eq!(s.shard().members[&a].failures, 3);
        s.fault(a);
        assert_eq!(
            s.shard().recovery_order(a).1,
            Some(s.now + Duration::from_secs(600))
        );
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
                assert_eq!(
                    s.shard().recovery_order(a),
                    (3, Some(s.now + Duration::from_secs(600)))
                );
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
            f.replied(at);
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
        assert!(s.shard().pressure(a, s.now));
        s.wave(a, 120, 140);
        assert_eq!(s.pick(), Some(a));
    });
    s.at(16, move |s| assert!(!s.shard().pressure(a, s.now)));
    s.at(17, move |s| {
        assert!(s.shard().pressure(a, s.now));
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
                let mut rates = [None; 2];
                rates[dir] = Some(200 * 1024);
                for first in [true, false, false] {
                    f.rate(rates, first, s.now);
                    assert_eq!(s.pick(), Some(a));
                }
                s.flow(a).rate(rates, true, s.now);
                let b = s.pick().unwrap();
                assert_ne!(b, a);
                assert_eq!(
                    s.manager
                        .score_runtime_telemetry("g", s.now)
                        .last_switch
                        .unwrap()
                        .reason,
                    ScoreSwitchReason::SlowEscape
                );
                if !slow_source {
                    rates[dir] = Some(30 * 1024 * 1024);
                }
                for i in 0..20 {
                    s.flow(b).rate(rates, true, s.now + Duration::from_secs(i));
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
    s.now += Duration::from_secs(300);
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
            assert_eq!(
                s.manager
                    .score_runtime_telemetry("g", s.now)
                    .last_switch
                    .unwrap()
                    .reason,
                ScoreSwitchReason::WavePromotion
            );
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
            assert_eq!(
                detail.last_switch.unwrap().reason,
                ScoreSwitchReason::CanaryRollback
            );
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
        let flights = wave::Flights::default();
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
                };
                std::pin::pin!(flights.http(Some(&wave), key, async {
                    calls += 1;
                    crate::alive::HttpProbeResult::WarmSuccess(Duration::from_millis(15)).into()
                }))
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_ready()
                .then_some(())
                .expect("immediate synthetic I/O");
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
        vec![(true, false), (true, false)],
        vec![(false, true), (false, true)],
        vec![(true, true), (true, true)],
        vec![(false, true), (true, true)],
        vec![(false, true), (true, false), (true, false)],
    ] {
        let mut s = Sim::new(1, SelectionNetwork::Udp);
        let id = s.nodes[0].id;
        s.trip(id);
        s.at(300, |s| s.sweep(false, |_, _| {})); // Missing data neither extends backoff nor earns a success.
        let end = replies.len();
        for (i, (dns_ok, data_ok)) in replies.into_iter().enumerate() {
            s.at(302 + 2 * i as u64, move |s| {
                assert_eq!(s.pick(), None);
                s.sweep(false, |s, w| {
                    assert!(w.recovering(id));
                    s.measured(w, id, ProbeDomain::DataUdp, data, data_ok.then_some(5));
                    s.measured(w, id, ProbeDomain::DnsUdp, dns, dns_ok.then_some(3));
                });
                assert_eq!(s.pick(), (i + 1 == end).then_some(id));
            });
        }
        s.run();
    }
}

#[test]
fn udp_recovery_rotates_past_missing_samples() {
    let mut s = Sim::new(2, SelectionNetwork::Udp);
    let [a, b] = [s.nodes[0].id, s.nodes[1].id];
    s.trip(a);
    let penalty = s.shard().recovery_order(a);
    s.now += Duration::from_secs(1);
    s.trip(b);
    s.now += Duration::from_secs(300);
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
    s.now += Duration::from_secs(300);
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
                    Some(before + Duration::from_secs(if time == 301 { 600 } else { 1200 }))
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
                s.flow(a).rate([Some(200 * 1024), None], true, s.now);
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
    assert!(s.shard().pressure(a, s.now));
    s.wave(b, 1, 20);
    assert_eq!(s.pick(), Some(b));
    s.flow(b).finish(
        ScoreOutcome::Io(io::ErrorKind::ConnectionRefused),
        false,
        false,
        s.now,
    );
    assert_eq!(s.pick(), Some(a));
    assert_eq!(
        s.manager
            .score_runtime_telemetry("g", s.now)
            .canary_rollbacks,
        1
    );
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
    assert!(s.shard().pressure(a, s.now));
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
    assert!(
        preview.feedback.unwrap().speculate(s.now).is_err(),
        "canary needs foreground admission"
    );
    let routes: [_; 5] = std::array::from_fn(|_| select());
    s.manager
        .shard("child", s.ctx.network)
        .unwrap()
        .lock()
        .install(Vec::new(), None, s.now);
    for route in routes {
        assert!(matches!(
            route.admit(s.now),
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
    assert_eq!(
        s.manager
            .score_runtime_telemetry("g", s.now)
            .canary_rollbacks,
        1
    );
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
                assert_eq!(
                    s.shard().members[&b].rtt,
                    None,
                    "coverage without the incumbent must not win the cohort"
                );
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
    assert_eq!(
        s.manager.peek_selection("g", Udp).unwrap().leaf.unwrap().id,
        p
    );
    assert_eq!(
        s.manager
            .score_verification_for_network("g", Udp)
            .unwrap()
            .0,
        "13"
    );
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
        s.now += Duration::from_secs(1);
        s.wave(p, 1, 50);
    }
    assert_eq!(s.shard().winner, Some(p));
    s.ctx.network = Udp;
    s.ctx.probe_domain = ProbeDomain::DataUdp;
    s.shard().members.get_mut(&s.nodes[0].id).unwrap().rtt = Some(Duration::from_millis(2));
    let pick = |s: &Sim| {
        s.manager.selection_plan_for_target("g", &s.ctx).entries[0]
            .node
            .id
    };
    assert_eq!(pick(&s), p);
    assert_eq!(s.shard().winner, Some(p));
    assert_eq!(s.shard().counts.ordinary_switch, 0);
    assert_eq!(
        s.manager
            .score_runtime_telemetry("g", s.now)
            .last_switch
            .unwrap()
            .reason,
        ScoreSwitchReason::WavePromotion
    );
    s.now += Duration::from_secs(1);
    s.trip(p);
    assert_ne!(pick(&s), p);
    assert_eq!(
        s.manager
            .score_runtime_telemetry("g", s.now)
            .last_switch
            .unwrap()
            .reason,
        ScoreSwitchReason::Failover
    );
    assert_ne!(s.manager.ranked_udp_leaves("g", IpVersion::V4, 1)[0].id, p);
    s.now += Duration::from_secs(301);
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
    assert_eq!(
        s.manager.selection_plan_for_target("g", &ctx).entries[0]
            .node
            .id,
        p
    );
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
        s.now += Duration::from_secs(1);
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
    assert_eq!(
        s.manager
            .score_runtime_telemetry("g", s.now)
            .last_switch
            .unwrap()
            .reason,
        ScoreSwitchReason::Failover
    );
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
        s.now += Duration::from_secs(1);
        let new = open(&s, 20);
        new.publish("probe.test", s.now + Duration::from_secs(1));
        let rtt = || s.shard().members[&p].rtt;
        assert_eq!(rtt(), Some(Duration::from_millis(20)));
        old.publish("probe.test", s.now + Duration::from_secs(2));
        assert_eq!(rtt(), Some(Duration::from_millis(20)));
        assert!(!s.shard().contains(p));
        assert_eq!(
            s.shard().members[&s.nodes[0].id].rtt,
            (!empty).then_some(Duration::from_millis(1))
        );
    }
}

#[test]
fn affinity_slow_escape_blocks_rank_and_wave_but_protects_cold_slot() {
    let mut s = Sim::new(6, Udp);
    let [a, b, p, other, cold] = std::array::from_fn(|i| s.nodes[i].id);
    s.wave(b, 1, 20);
    for _ in 0..2 {
        s.flow(a).rate([Some(10_000); 2], true, s.now);
    }
    assert_eq!(s.shard().winner, Some(b));
    s.now += Duration::from_secs(10);
    s.flow(b).rate([Some(10_000); 2], true, s.now);
    pin(&s.manager, p);
    assert_eq!(
        s.manager.selection_plan_for_target("g", &s.ctx).entries[0]
            .node
            .id,
        b
    );
    s.now += Duration::from_secs(1);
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
    s.now += Duration::from_secs(601);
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
            s.now += Duration::from_secs(1);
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
            assert_eq!(
                s.manager.selection_plan_for_target("g", &s.ctx).entries[0]
                    .node
                    .id,
                a
            );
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
    assert_ne!(
        m.dial_plan_for_target("g", &ctx, None).0.entries[0].node.id,
        p
    );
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
    assert_eq!(
        s.manager.selection_plan_for_target("g", &s.ctx).entries[0]
            .node
            .id,
        c
    );
    assert_eq!(
        s.manager
            .score_verification_for_network("g", Udp)
            .unwrap()
            .0,
        "2"
    );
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
        assert_eq!(
            s.manager.selection_plan_for_target("g", &v6).entries[0]
                .node
                .id,
            nodes[0].id
        );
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
