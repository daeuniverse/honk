use super::*;

const TRIP: u32 = 3;
const BACKOFF: Duration = Duration::from_secs(300);
const LEASE: Duration = Duration::from_secs(60);
const SLOW_HOLD: Duration = Duration::from_secs(600);
const CANARY: Duration = Duration::from_secs(30);
const PRESSURE_INTERVAL: Duration = Duration::from_secs(15);
const RECENT: Duration = Duration::from_secs(120);
pub(in crate::group) const HOT_MAX: usize = 12;

pub(in crate::group) fn capacity(n: usize) -> usize {
    let floor = n.isqrt();
    n.min((floor + usize::from(floor * floor < n) + 1).clamp(4, HOT_MAX))
}

#[derive(Default)]
pub(in crate::group) struct Member {
    pub(in crate::group) incarnation: u64,
    pub(in crate::group) failures: u32,
    round: u32,
    until: Option<Instant>,
    lease: Option<(u64, Instant)>,
    recovered: u8,
    udp_source: Option<(ProbeDomain, SocketAddr, Arc<str>, Instant)>,
    episode: Option<u64>,
    pub(in crate::group) replied: bool,
    pub(in crate::group) rtt: Option<Duration>,
    dial_rtt: Option<Duration>,
    rates: [Option<(f64, Instant)>; 2],
    slow_flows: u8,
    pub(in crate::group) pressure: [Option<Instant>; 2],
    cooldown: Option<Instant>,
    pub(in crate::group) fence: Option<Instant>,
}

impl Member {
    fn closed(&self) -> bool {
        self.failures < TRIP
    }
    fn due(&self, now: Instant) -> bool {
        self.until.is_some_and(|at| at <= now) && self.lease.is_none_or(|(_, end)| end <= now)
    }
    fn back_off(&mut self, now: Instant) {
        self.recovered = 0;
        self.round = self.round.saturating_add(1);
        self.until = Some(
            now + (BACKOFF * (1 << (self.round - 1).min(7))).min(Duration::from_secs(6 * 3600)),
        );
        self.lease = None;
    }
    pub(super) fn udp_source(&self) -> Option<(ProbeDomain, SocketAddr, &str)> {
        self.udp_source
            .as_ref()
            .map(|(d, a, t, _)| (*d, *a, t.as_ref()))
    }
    fn promotable(&self, now: Instant) -> bool {
        self.closed() && self.slow_flows < 2 && self.cooldown.is_none_or(|end| end <= now)
    }
    fn success(&mut self) {
        if !self.closed() {
            self.recovered += 1;
            if self.recovered < 2 {
                return;
            }
        }
        self.failures = 0;
        self.round = 0;
        self.until = None;
        self.recovered = 0;
    }
    fn failure(&mut self, episode: Option<u64>, now: Instant) -> bool {
        if let Some(id) = episode {
            if self.episode.is_some_and(|seen| seen >= id) {
                return false;
            }
            self.episode = Some(id);
        }
        self.failures = self.failures.saturating_add(1);
        self.replied = false;
        self.fence = Some(now);
        if !self.closed() {
            self.back_off(now);
        }
        true
    }
}

#[derive(Clone)]
pub(in crate::group) struct Slot {
    pub(in crate::group) node: Uuid,
    via: Option<Arc<str>>,
}

#[derive(Clone, Copy)]
struct Canary {
    id: u64,
    previous: Uuid,
    candidate: Uuid,
    opened: Instant,
    flows: u8,
}

/// One group/network decision model. Its owner supplies the clock and the eligible hot slots.
pub struct Score {
    pub(in crate::group) network: SelectionNetwork,
    pub(in crate::group) members: HashMap<Uuid, Member>,
    pub(in crate::group) hot: Vec<Slot>,
    pub(in crate::group) winner: Option<Uuid>,
    pub(in crate::group) epoch: u64,
    pub(in crate::group) owner: Option<Arc<ScoreAuthority>>,
    pub(in crate::group) published: Instant,
    sequence: u64,
    canary: Option<Canary>,
    challenger: Option<Uuid>,
    last_wave: Option<Instant>,
    last_switch: Option<Instant>,
    pressure_at: Option<Instant>,
    slow_trial: Option<Uuid>,
    slow_until: Option<Instant>,
    avoid: LruCache<(Uuid, IpVersion, ScoreTarget), (u8, Instant)>,
    evictions: u64,
    pub(in crate::group) starts: u64,
    pub(in crate::group) retries: u64,
    pub(in crate::group) counts: ScoreReasonCounters,
    pub(in crate::group) coverage: ScoreVerificationCounters,
    pub(in crate::group) dial_only: bool,
    pub(in crate::group) pinned: bool,
    pub(in crate::group) cold_cursor: usize,
    pub(in crate::group) cold_at: Option<Instant>,
}

impl Score {
    pub fn new(network: SelectionNetwork, nodes: impl IntoIterator<Item = Uuid>) -> Self {
        Self {
            network,
            owner: None,
            published: Instant::now(),
            members: nodes
                .into_iter()
                .map(|id| (id, Member::default()))
                .collect(),
            hot: Vec::new(),
            winner: None,
            epoch: 0,
            sequence: 0,
            canary: None,
            challenger: None,
            last_wave: None,
            last_switch: None,
            pressure_at: None,
            slow_trial: None,
            slow_until: None,
            avoid: LruCache::new(NonZeroUsize::new(256).unwrap()),
            evictions: 0,
            starts: 0,
            retries: 0,
            counts: Default::default(),
            coverage: Default::default(),
            dial_only: false,
            pinned: false,
            cold_cursor: 0,
            cold_at: None,
        }
    }

    /// Pure selection; callers have already intersected the pool with route and health permissions.
    pub fn rank(
        &self,
        hot: &[Uuid],
        context: &ScoreSelectionContext,
        now: Instant,
    ) -> Option<Uuid> {
        let mut best = None;
        let mut recovery = None;
        for &id in hot {
            let Some(m) = self.members.get(&id) else {
                continue;
            };
            if !m.closed() {
                if self.network == SelectionNetwork::Tcp && m.due(now) {
                    let order = (m.failures, m.until, id);
                    if recovery.is_none_or(|old| order < old) {
                        recovery = Some(order);
                    }
                }
                continue;
            }
            let avoided = context
                .target_family
                .zip(context.target.as_ref())
                .is_some_and(|(family, target)| self.avoided(id, family, target, now));
            let order = (avoided, Some(id) != self.winner, self.latency(m));
            if best.is_none_or(|(old, _)| order < old) {
                best = Some((order, id));
            }
        }
        recovery
            .map(|(_, _, id)| id)
            .or_else(|| best.map(|(_, id)| id))
    }

    fn latency(&self, m: &Member) -> Duration {
        (if self.dial_only { m.dial_rtt } else { m.rtt }).unwrap_or(Duration::MAX)
    }

    pub(in crate::group) fn contains(&self, id: Uuid) -> bool {
        self.hot.iter().any(|s| s.node == id)
    }

    pub(in crate::group) fn pool<'s>(
        &'s self,
        rows: &[Candidate<'_>],
        withdrawn: &[&str],
        dead: Option<&UniqueCandidateIds>,
    ) -> std::borrow::Cow<'s, [Slot]> {
        let k = capacity(self.members.len());
        let changed = |slot: &Slot| {
            dead.is_some_and(|d| d.contains(slot.node))
                || slot.via.as_deref().is_some_and(|via| {
                    withdrawn.contains(&via)
                        || rows
                            .iter()
                            .any(|r| r.via.is_some_and(|g| g.name == via) && r.node.id != slot.node)
                })
        };
        if !self.hot.iter().any(changed)
            && (self.hot.len() >= k || rows.iter().all(|r| self.contains(r.node.id)))
        {
            return std::borrow::Cow::Borrowed(&self.hot);
        }
        let mut slots: Vec<Slot> = Vec::with_capacity(k);
        for slot in &self.hot {
            let via = slot.via.as_deref();
            let next = via
                .and_then(|v| rows.iter().find(|r| r.via.is_some_and(|g| g.name == v)))
                .map_or(slot.node, |r| r.node.id);
            if !dead.is_some_and(|d| d.contains(next))
                && !via.is_some_and(|v| withdrawn.contains(&v))
                && !slots.iter().any(|s| s.node == next)
            {
                slots.push(Slot {
                    node: next,
                    via: slot.via.clone(),
                });
            }
        }
        for row in rows {
            if slots.len() >= k {
                break;
            }
            if !slots.iter().any(|s| s.node == row.node.id) {
                slots.push(Slot {
                    node: row.node.id,
                    via: row.via.map(|g| Arc::from(g.name.as_str())),
                });
            }
        }
        std::borrow::Cow::Owned(slots)
    }
    pub(in crate::group) fn install(&mut self, hot: Vec<Slot>, now: Instant) {
        self.hot = hot;
        self.epoch += 1;
        self.challenger = None;
        if let Some(c) = self.canary
            && !self.contains(c.candidate)
            && now < c.opened + CANARY
        {
            self.rollback(c, now);
        } else if self.winner.is_none_or(|id| !self.contains(id)) {
            self.escape(now);
        }
    }
    fn next(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }
    pub(in crate::group) fn current(&self, owner: &Arc<ScoreAuthority>) -> bool {
        owner.0.load(Ordering::Acquire)
            && self.owner.as_ref().is_some_and(|o| Arc::ptr_eq(o, owner))
    }
    pub(in crate::group) fn reload(
        &mut self,
        leaves: impl Iterator<Item = (Uuid, bool)>,
        now: Instant,
    ) {
        let mut old = std::mem::take(&mut self.members);
        let mut seq = self.sequence;
        self.members = leaves
            .map(|(id, same)| {
                let m = same.then(|| old.remove(&id)).flatten().unwrap_or_else(|| {
                    seq += 1;
                    Member {
                        incarnation: seq,
                        ..Default::default()
                    }
                });
                (id, m)
            })
            .collect();
        self.sequence = seq;
        self.hot.retain(|s| self.members.contains_key(&s.node));
        self.hot.truncate(capacity(self.members.len()));
        if self.winner.is_some_and(|w| !self.contains(w)) {
            self.winner = None;
        }
        let stale: Vec<_> = self
            .avoid
            .iter()
            .filter(|((id, _, _), _)| old.contains_key(id) || !self.members.contains_key(id))
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale {
            self.avoid.pop(&k);
        }
        self.slow_trial = None;
        self.slow_until = None;
        self.pinned = false;
        self.pressure_at = None;
        self.last_switch = Some(now);
    }
    pub(in crate::group) fn reset_epoch(&mut self) {
        self.epoch += 1;
        self.canary = None;
        self.challenger = None;
        self.last_wave = None;
        for m in self.members.values_mut() {
            m.lease = None;
        }
    }
    pub(in crate::group) fn canary_id(&self, id: Uuid, now: Instant) -> Option<u64> {
        self.canary
            .filter(|c| c.candidate == id && now < c.opened + CANARY && c.flows < 5)
            .map(|c| c.id)
    }
    pub(in crate::group) fn admit(
        &mut self,
        id: Uuid,
        now: Instant,
    ) -> Option<(Option<u64>, Option<u64>)> {
        let m = self.members.get(&id)?;
        let lease = if m.closed() {
            None
        } else if self.network == SelectionNetwork::Tcp && m.due(now) {
            let token = self.next();
            self.members.get_mut(&id)?.lease = Some((token, now + LEASE));
            Some(token)
        } else {
            return None;
        };
        if self.canary.is_some_and(|c| now >= c.opened + CANARY) {
            self.canary = None;
        }
        let canary = self.canary_id(id, now);
        if canary.is_some()
            && let Some(c) = &mut self.canary
        {
            c.flows += 1;
        }
        Some((lease, canary))
    }
    pub(in crate::group) fn release(&mut self, id: Uuid, token: u64) {
        if let Some(m) = self.members.get_mut(&id)
            && m.lease.is_some_and(|(v, _)| v == token)
        {
            m.lease = None;
        }
    }
    fn best_alternative(&self, exclude: Option<Uuid>, now: Instant) -> Option<Uuid> {
        self.hot
            .iter()
            .filter_map(|s| {
                let m = self.members.get(&s.node)?;
                (Some(s.node) != exclude && m.closed() && m.cooldown.is_none_or(|at| at <= now))
                    .then(|| (self.latency(m), s.node))
            })
            .min_by_key(|(latency, _)| *latency)
            .map(|(_, id)| id)
    }
    fn switch(&mut self, to: Option<Uuid>, now: Instant) {
        if self.winner != to {
            self.counts.ordinary_switch += u64::from(self.winner.is_some());
            self.last_switch = Some(now);
            self.winner = to;
        }
        self.challenger = None;
        self.canary = None;
    }
    fn escape(&mut self, now: Instant) {
        let to = self.best_alternative(None, now);
        self.switch(to, now);
    }
    fn promote(&mut self, id: Uuid, now: Instant) {
        let prev = self.winner;
        self.switch(Some(id), now);
        if let Some(previous) = prev {
            self.canary = Some(Canary {
                id: self.next(),
                previous,
                candidate: id,
                opened: now,
                flows: 0,
            });
        }
    }
    fn rollback(&mut self, c: Canary, now: Instant) {
        self.members.get_mut(&c.candidate).unwrap().cooldown = Some(now + BACKOFF);
        let to = if self.contains(c.previous) && self.members[&c.previous].closed() {
            Some(c.previous)
        } else {
            self.best_alternative(Some(c.candidate), now)
        };
        self.switch(to, now);
    }
    pub(in crate::group) fn hard_failure(
        &mut self,
        id: Uuid,
        episode: Option<u64>,
        lease: Option<u64>,
        canary: Option<u64>,
        now: Instant,
    ) {
        let Some(m) = self.members.get_mut(&id) else {
            return;
        };
        if !m.closed()
            && !m
                .lease
                .is_some_and(|(v, end)| Some(v) == lease && now < end)
        {
            return;
        }
        if !m.failure(episode, now) {
            return;
        }
        if let Some(c) = self.canary.filter(|c| {
            Some(c.id) == canary && c.candidate == id && now < c.opened + CANARY && c.flows <= 5
        }) {
            self.rollback(c, now);
        } else if self.winner == Some(id) && !self.members[&id].closed() {
            self.counts.incumbent_ineligible += 1;
            self.escape(now);
        }
    }
    pub(in crate::group) fn reply(&mut self, id: Uuid, at: Instant) {
        if let Some(m) = self.members.get_mut(&id)
            && m.fence.is_none_or(|f| at > f)
        {
            m.replied = true;
        }
    }
    pub(in crate::group) fn success(
        &mut self,
        id: Uuid,
        lease: Option<u64>,
        started: Instant,
        now: Instant,
    ) {
        if let Some(m) = self.members.get_mut(&id)
            && m.fence.is_none_or(|f| started >= f)
            && (m.closed() && lease.is_none()
                || m.lease
                    .is_some_and(|(v, end)| Some(v) == lease && now < end))
        {
            m.success();
        }
    }
    pub(in crate::group) fn udp_recovery_due(&self, id: Uuid, now: Instant) -> bool {
        self.network == SelectionNetwork::Udp && self.members.get(&id).is_some_and(|m| m.due(now))
    }
    pub(in crate::group) fn recovery_order(&self, id: Uuid) -> (u32, Option<Instant>) {
        let m = &self.members[&id];
        (m.failures, m.until)
    }
    pub(in crate::group) fn udp_sample(
        &mut self,
        id: Uuid,
        domain: ProbeDomain,
        addr: SocketAddr,
        authority: &str,
        success: bool,
        started: Instant,
    ) {
        if !self.udp_recovery_due(id, started) {
            return;
        }
        let m = self.members.get_mut(&id).unwrap();
        let same_source = m.udp_source() == Some((domain, addr, authority));
        match &mut m.udp_source {
            Some((.., last)) if started <= *last => return,
            Some((.., last)) if same_source => *last = started,
            source => {
                *source = Some((domain, addr, Arc::from(authority), started));
                m.recovered = 0;
            }
        }
        if success {
            m.success();
        } else {
            m.back_off(started);
        }
    }
    pub(in crate::group) fn target_fault(
        &mut self,
        id: Uuid,
        context: &ScoreSelectionContext,
        now: Instant,
    ) {
        if let Some((family, t)) = context.target_family.zip(context.target.as_ref()) {
            let key = (id, family, t.clone());
            if let Some((count, at)) = self.avoid.get_mut(&key) {
                *count = if now < *at + SLOW_HOLD {
                    count.saturating_add(1)
                } else {
                    1
                };
                *at = now;
            } else if self.avoid.push(key, (1, now)).is_some() {
                self.evictions += 1;
            }
        }
    }
    fn avoided(&self, id: Uuid, family: IpVersion, t: &ScoreTarget, now: Instant) -> bool {
        self.avoid
            .peek(&(id, family, t.clone()))
            .is_some_and(|(n, at)| *n >= 2 && now < *at + SLOW_HOLD)
    }
    pub(in crate::group) fn occupancy(&self) -> (usize, u64) {
        (self.avoid.len(), self.evictions)
    }
    pub(in crate::group) fn pressure(&mut self, id: Uuid, now: Instant) -> bool {
        if self.winner != Some(id)
            || self
                .pressure_at
                .is_some_and(|at| now < at + PRESSURE_INTERVAL)
        {
            return false;
        }
        self.pressure_at = Some(now);
        true
    }
    pub(in crate::group) fn wave(
        &mut self,
        samples: &[(Uuid, Duration)],
        opened: Instant,
        now: Instant,
    ) -> bool {
        if self.dial_only
            || self.last_wave.is_some_and(|at| opened <= at)
            || self.last_switch.is_some_and(|at| opened < at)
        {
            return false;
        }
        self.last_wave = Some(opened);
        for &(id, rtt) in samples {
            if let Some(m) = self.members.get_mut(&id) {
                m.rtt = Some(rtt);
            }
        }
        let best = samples
            .iter()
            .filter(|(id, _)| self.contains(*id) && self.members[id].promotable(now))
            .min_by_key(|(_, rtt)| *rtt)
            .copied();
        let incumbent = self.winner.filter(|id| self.members[id].closed());
        match (incumbent, best) {
            (_, _) if self.slow_until.is_some_and(|end| now < end) => self.challenger = None,
            (None, Some((best, _))) => self.switch(Some(best), now),
            (Some(winner), Some((best, rtt)))
                if samples
                    .iter()
                    .any(|&(id, latency)| id == winner && latency > rtt) =>
            {
                if self.challenger == Some(best)
                    || self
                        .pressure_at
                        .is_some_and(|at| at <= opened && now < at + Duration::from_secs(60))
                {
                    self.promote(best, now);
                } else {
                    self.challenger = Some(best);
                }
            }
            _ => self.challenger = None,
        }
        true
    }

    pub(super) fn observe_cold(
        &mut self,
        cold: impl Iterator<Item = Uuid>,
        readings: &HashMap<Uuid, Option<Duration>>,
        now: Instant,
    ) {
        let protected = self.canary.filter(|c| now < c.opened + CANARY);
        let mut changed = false;
        for id in cold {
            let Some(rtt) = readings.get(&id).copied().flatten() else {
                continue;
            };
            if self.contains(id) {
                continue;
            }
            let Some(m) = self.members.get_mut(&id).filter(|m| m.closed()) else {
                continue;
            };
            m.rtt = Some(rtt);
            if !m.promotable(now) {
                continue;
            }
            let slot = Slot {
                node: id,
                via: None,
            };
            if self.hot.len() < capacity(self.members.len()) {
                self.hot.push(slot);
            } else {
                // Unknown or prior-cohort latency is not evidence that a cold leaf is faster.
                let slowest = self
                    .hot
                    .iter_mut()
                    .filter(|s| {
                        s.via.is_none()
                            && Some(s.node) != self.winner
                            && protected
                                .is_none_or(|c| s.node != c.previous && s.node != c.candidate)
                    })
                    .filter_map(|s| {
                        let latency = readings.get(&s.node).copied().flatten()?;
                        Some((s, latency))
                    })
                    .max_by_key(|(_, latency)| *latency);
                let Some((old, latency)) = slowest else {
                    continue;
                };
                if rtt >= latency {
                    continue;
                }
                *old = slot;
            }
            changed = true;
        }
        if changed {
            self.challenger = None;
            self.epoch += 1;
        }
    }
    pub(in crate::group) fn dial(&mut self, id: Uuid, rtt: Duration, now: Instant) {
        if self.network != SelectionNetwork::Tcp || !self.dial_only {
            return;
        }
        if let Some(m) = self.members.get_mut(&id) {
            m.dial_rtt = Some(rtt);
        }
        if let Some(best) = self.best_alternative(None, now)
            && self.winner != Some(best)
        {
            self.promote(best, now);
        }
    }
    pub(in crate::group) fn transfer(
        &mut self,
        id: Uuid,
        rate: [Option<u64>; 2],
        distinct: bool,
        now: Instant,
    ) {
        let peak = [0, 1].map(|d| {
            self.hot
                .iter()
                .filter_map(|s| self.members[&s.node].rates[d])
                .filter(|(_, at)| now.saturating_duration_since(*at) < RECENT)
                .map(|(v, _)| v)
                .fold(0.0, f64::max)
        });
        let Some(m) = self.members.get_mut(&id) else {
            return;
        };
        let mut slow = false;
        for (i, measured) in rate.into_iter().enumerate() {
            if let Some(v) = measured {
                slow |= v < 512 * 1024 || (v as f64) < 0.4 * peak[i];
                let avg = m.rates[i]
                    .filter(|(_, at)| now.saturating_duration_since(*at) < RECENT)
                    .map_or(v as f64, |(avg, _)| (avg + v as f64) / 2.0);
                m.rates[i] = Some((avg, now));
            }
        }
        if !distinct || self.winner != Some(id) {
            return;
        }
        if !slow {
            m.slow_flows = 0;
            self.slow_trial = None;
            return;
        }
        if self.slow_trial == Some(id) {
            self.slow_trial = None;
            self.slow_until = Some(now + SLOW_HOLD);
            m.slow_flows = 0;
            return;
        }
        m.slow_flows = m.slow_flows.saturating_add(1);
        if m.slow_flows < 2 || self.slow_until.is_some_and(|at| now < at) {
            return;
        }
        let alt = self
            .hot
            .iter()
            .filter_map(|s| {
                let n = &self.members[&s.node];
                let latency = self.latency(n);
                (s.node != id && n.promotable(now) && latency < Duration::MAX)
                    .then_some((latency, s.node))
            })
            .min();
        if let Some((_, alt)) = alt {
            let old = self.members.get_mut(&id).unwrap();
            old.slow_flows = 0;
            old.cooldown = Some(now + SLOW_HOLD);
            self.promote(alt, now);
            self.slow_trial = Some(alt);
        }
    }
}
