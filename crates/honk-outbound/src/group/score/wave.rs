use super::model::TcpWaveTarget;
use super::*;
use crate::alive::{AliveDialerSet, HttpProbeOutcome, ProbeCancellation};
use crate::group::ScorePin;

struct Pool {
    group: String,
    url: Option<String>,
    nodes: Vec<Uuid>,
    direct: Arc<HashSet<Uuid>>,
    shards: Shards,
    tcp_udp_affinity: bool,
}
#[derive(Default)]
pub(crate) struct Schedule {
    pools: Vec<Pool>,
    ordinary: HashSet<Uuid>,
    owner: Option<Arc<ScoreAuthority>>,
}
struct Subscriber {
    group: String,
    url: Option<String>,
    shard: Arc<Mutex<Score>>,
    epoch: u64,
    hot: Vec<Uuid>,
    extra: Vec<Uuid>,
    direct: Arc<HashSet<Uuid>>,
    compare: bool,
    tcp_shard: Option<Arc<Mutex<Score>>>,
    affinity_probe: Option<Uuid>,
}
#[derive(Clone, Hash, PartialEq, Eq)]
struct TargetKey {
    domain: ProbeDomain,
    addr: SocketAddr,
    authority: Arc<str>,
    method: Arc<str>,
}
type Cohorts = HashMap<TargetKey, HashMap<Uuid, Option<Duration>>>;

pub(crate) struct Wave {
    owner: Option<Arc<ScoreAuthority>>,
    opened: Instant,
    subscriptions: Vec<Subscriber>,
    ordinary: HashSet<Uuid>,
    all: HashSet<Uuid>,
    demand: [HashSet<Uuid>; 2],
    recovery: HashSet<Uuid>,
    readings: Mutex<Option<Cohorts>>,
    http: crate::alive::ProbeCache<HttpKey, HttpProbeOutcome>,
}
#[derive(Clone, Eq, PartialEq, Hash)]
pub(crate) struct HttpKey {
    pub node: Uuid,
    pub addr: SocketAddr,
    pub url: String,
    pub method: Arc<str>,
    pub registration: usize,
}
pub(crate) type Flights = crate::alive::ProbeFlights<HttpKey, HttpProbeOutcome>;
impl Flights {
    pub(crate) async fn http(
        &self,
        wave: Option<&Wave>,
        key: HttpKey,
        io: impl Future<Output = HttpProbeOutcome>,
    ) -> HttpProbeOutcome {
        self.measure(key, wave.map(|w| &w.http), io).await
    }
}
impl GroupManager {
    pub(in crate::group) fn publish_probe_pools(&self) {
        let Some(alive) = &self.alive_set else { return };
        let mut plan = Schedule {
            owner: Some(self.score_authority.clone()),
            ..Default::default()
        };
        for g in self.groups.values() {
            let name = &g.group.name;
            if let Some(shards) = &g.score {
                let nodes = self
                    .reachable_leaf_nodes_in_group(name)
                    .iter()
                    .map(|n| n.id)
                    .collect();
                plan.pools.push(Pool {
                    group: name.clone(),
                    url: g.group.check_url.clone(),
                    nodes,
                    direct: Arc::new(g.group.nodes.iter().copied().collect()),
                    shards: shards.clone(),
                    tcp_udp_affinity: g.group.tcp_udp_affinity,
                });
            } else {
                plan.ordinary.extend(g.group.nodes.iter().copied());
            }
        }
        *alive.score_schedule.write() = plan;
    }
}
impl Schedule {
    pub(crate) fn open(&self, now: Instant, regular: bool, idle: impl Fn(&str) -> bool) -> Wave {
        let mut w = Wave {
            owner: self.owner.clone(),
            opened: now,
            subscriptions: Vec::new(),
            ordinary: self.ordinary.clone(),
            all: HashSet::new(),
            demand: Default::default(),
            recovery: HashSet::new(),
            readings: Mutex::new(Some(Default::default())),
            http: Default::default(),
        };
        for p in &self.pools {
            let is_idle = idle(&p.group);
            w.all.extend(&p.nodes);
            let mut tcp_target = TcpWaveTarget::None;
            for net in [SelectionNetwork::Tcp, SelectionNetwork::Udp] {
                let index = net.slot();
                let mut s = p.shards[index].lock();
                if self.owner.as_ref().is_none_or(|o| !s.current(o)) {
                    continue;
                }
                if net == SelectionNetwork::Tcp {
                    tcp_target = s.wave_target();
                }
                let compare =
                    regular && !is_idle && !s.dial_only && matches!(s.pin, ScorePin::Unpinned);
                let hot: Vec<_> = if compare && s.hot.is_empty() {
                    p.nodes
                        .iter()
                        .copied()
                        .filter(|id| s.members.get(id).is_some_and(|m| m.failures < 3))
                        .take(super::model::capacity(p.nodes.len()))
                        .collect()
                } else if compare {
                    s.hot
                        .iter()
                        .filter(|h| s.members[&h.node].failures < 3)
                        .map(|h| h.node)
                        .collect()
                } else {
                    Vec::new()
                };
                let mut extra = Vec::new();
                if compare
                    && !p.nodes.is_empty()
                    && s.cold_at.is_none_or(|t| {
                        now.saturating_duration_since(t) >= Duration::from_secs(300)
                    })
                {
                    for _ in 0..p.nodes.len() {
                        let id = p.nodes[s.cold_cursor % p.nodes.len()];
                        s.cold_cursor = (s.cold_cursor + 1) % p.nodes.len();
                        if !hot.contains(&id)
                            && !s.contains(id)
                            && s.members.get(&id).is_some_and(|m| m.failures < 3)
                        {
                            extra.push(id);
                            if extra.len() == 2 {
                                break;
                            }
                        }
                    }
                    s.cold_at = Some(now);
                }
                if net == SelectionNetwork::Udp
                    && let Some(id) = p
                        .nodes
                        .iter()
                        .copied()
                        .filter(|id| s.udp_recovery_due(*id, now))
                        .min_by_key(|id| s.udp_recovery_pick_key(*id))
                {
                    s.members.get_mut(&id).unwrap().recovery_tried_at = Some(now);
                    w.recovery.insert(id);
                    extra.push(id);
                }
                let affinity = net == SelectionNetwork::Udp && p.tcp_udp_affinity;
                // A probe can overlap cold exploration, but never expands the comparison array.
                let affinity_probe = tcp_target.leaf().filter(|id| {
                    affinity
                        && compare
                        && !hot.contains(id)
                        && s.members.get(id).is_some_and(|m| m.promotable(now))
                });
                w.demand[index].extend(hot.iter().chain(&extra).chain(&affinity_probe));
                if !hot.is_empty() || !extra.is_empty() || affinity_probe.is_some() {
                    w.subscriptions.push(Subscriber {
                        group: p.group.clone(),
                        url: p.url.clone(),
                        shard: p.shards[index].clone(),
                        epoch: s.epoch,
                        hot,
                        extra,
                        direct: Arc::clone(&p.direct),
                        compare,
                        tcp_shard: affinity.then(|| p.shards[0].clone()),
                        affinity_probe,
                    });
                }
            }
        }
        w
    }
}
impl Wave {
    pub(crate) fn wants(&self, id: Uuid, net: SelectionNetwork) -> bool {
        !self.all.contains(&id) || self.ordinary.contains(&id) || self.demands(id, net)
    }
    pub(crate) fn custom(&self, group: &str, id: Uuid) -> bool {
        !self.all.contains(&id) || self.ordinary.contains(&id) || self.demands_custom(group, id)
    }

    pub(crate) fn demands(&self, id: Uuid, net: SelectionNetwork) -> bool {
        self.demand[net.slot()].contains(&id)
    }

    pub(crate) fn demands_custom(&self, group: &str, id: Uuid) -> bool {
        self.subscriptions
            .iter()
            .any(|s| s.group == group && (s.hot.contains(&id) || s.extra.contains(&id)))
    }
    pub(crate) fn recovering(&self, id: Uuid) -> bool {
        self.recovery.contains(&id)
    }
    pub(super) fn record(
        &self,
        manager: &GroupManager,
        node: Uuid,
        (domain, addr, authority, method): (ProbeDomain, SocketAddr, &str, &str),
        started: Instant,
        ended: Instant,
        rtt: Option<Duration>,
    ) {
        let owner = &manager.score_authority;
        if started < self.opened
            || ended < started
            || self.owner.as_ref().is_none_or(|o| !Arc::ptr_eq(o, owner))
            || !owner.0.load(Ordering::Acquire)
        {
            return;
        }
        let mut guard = self.readings.lock();
        let Some(readings) = guard.as_mut() else {
            return;
        };
        let key = TargetKey {
            domain,
            addr,
            authority: Arc::from(authority),
            method: Arc::from(method),
        };
        readings.entry(key).or_default().entry(node).or_insert(rtt);
    }
    pub(crate) fn publish(&self, default: &str, now: Instant) {
        let Some(owner) = &self.owner else { return };
        let Some(readings) = self.readings.lock().take() else {
            return;
        };
        let mut readings: Vec<_> = readings.into_iter().collect();
        readings.sort_unstable_by(|(a, _), (b, _)| a.order().cmp(&b.order()));
        for sub in &self.subscriptions {
            let target = sub
                .tcp_shard
                .as_ref()
                .and_then(|tcp| {
                    let t = tcp.lock();
                    t.current(owner).then(|| t.wave_target())
                })
                .unwrap_or_default();
            let mut s = sub.shard.lock();
            if !s.current(owner) || s.epoch != sub.epoch {
                continue;
            }
            let network = s.network;
            let cohorts = || {
                readings.iter().filter(|(key, _)| {
                    SelectionNetwork::from_probe_domain(key.domain) == network
                        && (key.domain != ProbeDomain::Tcp
                            || key.authority.as_ref() == sub.url.as_deref().unwrap_or(default))
                })
            };
            if network == SelectionNetwork::Udp {
                for &id in &sub.extra {
                    if !s.udp_recovery_due(id, self.opened) {
                        continue;
                    }
                    let prior = s.members[&id].udp_source();
                    // One wave is at most one recovery credit, regardless of arrival order or family fanout.
                    let observed = cohorts()
                        .filter_map(|(key, cells)| Some((key, cells.get(&id)?)))
                        .min_by_key(|(key, rtt)| {
                            (
                                rtt.is_none(),
                                prior != Some((key.domain, key.addr, key.authority.as_ref())),
                            )
                        });
                    if let Some((key, rtt)) = observed {
                        s.udp_sample(
                            id,
                            key.domain,
                            key.addr,
                            &key.authority,
                            rtt.is_some(),
                            self.opened,
                        );
                    }
                }
            }
            let compare = sub.compare && !sub.hot.is_empty();
            let preferred = target
                .leaf()
                .filter(|id| sub.hot.contains(id) && s.affinity_ready(*id, now));
            let selected = compare
                .then(|| {
                    cohorts()
                        .filter_map(|(_, cells)| {
                            let covered = |id: Uuid| cells.get(&id).is_some_and(Option::is_some);
                            let count = sub.hot.iter().filter(|&&id| covered(id)).count();
                            (count != 0).then_some((
                                (
                                    preferred.is_some_and(covered),
                                    s.winner.is_some_and(covered),
                                    count,
                                ),
                                cells,
                            ))
                        })
                        .min_by_key(|(coverage, _)| std::cmp::Reverse(*coverage))
                        .map(|(_, cells)| cells)
                })
                .flatten();
            if let Some(id) = sub.affinity_probe
                && s.accepts_wave(self.opened)
                && let Some(rtt) = selected
                    .and_then(|cells| cells.get(&id).copied().flatten())
                    .or_else(|| cohorts().find_map(|(_, cells)| cells.get(&id).copied().flatten()))
                && let Some(m) = s.members.get_mut(&id)
            {
                m.rtt = Some(rtt);
                if !compare {
                    s.last_wave = Some(self.opened);
                }
            }
            if !compare {
                continue;
            }
            let Some(cells) = selected else {
                s.wave(&[], self.opened, now, target);
                continue;
            };
            let mut samples = [(Uuid::nil(), Duration::ZERO); HOT_MAX];
            let mut len = 0;
            for &id in &sub.hot {
                if let Some(&Some(rtt)) = cells.get(&id) {
                    samples[len] = (id, rtt);
                    len += 1;
                }
            }
            if s.wave(&samples[..len], self.opened, now, target) {
                s.observe_cold(
                    sub.extra
                        .iter()
                        .copied()
                        .filter(|id| sub.direct.contains(id)),
                    cells,
                    now,
                    target.leaf(),
                );
            }
        }
    }
}
impl TargetKey {
    fn order(&self) -> (u8, SocketAddr, &str, &str) {
        (self.domain as u8, self.addr, &self.authority, &self.method)
    }
}
impl ProbeCancellation {
    pub fn measured(
        &self,
        manager: &GroupManager,
        node: Uuid,
        target: (ProbeDomain, SocketAddr, &str, &str),
        started: Instant,
        rtt: Option<Duration>,
    ) {
        if let Some(wave) = &self.score_wave {
            wave.record(manager, node, target, started, Instant::now(), rtt);
        }
    }
}
impl AliveDialerSet {
    pub fn wake_score_wave(&self) {
        self.score_wake.notify_one();
    }
    pub(crate) fn open_score_wave(&self, regular: bool) -> Arc<Wave> {
        Arc::new(
            self.score_schedule
                .read()
                .open(Instant::now(), regular, |group| self.is_group_idle(group)),
        )
    }
}

#[cfg(test)]
mod tests;
