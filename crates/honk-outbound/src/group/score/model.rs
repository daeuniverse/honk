use super::*;
use crate::group::{PoolPreferred, ScorePin, ScoreView};
use crate::shared_error::{EpisodeFence, next_episode};

const TRIP: u32 = 3;
const BACKOFF: Duration = Duration::from_secs(300);
const LEASE: Duration = Duration::from_secs(60);
const SLOW_HOLD: Duration = Duration::from_secs(600);
const CANARY: Duration = Duration::from_secs(30);
const PRESSURE_INTERVAL: Duration = Duration::from_secs(15);
const RECENT: Duration = Duration::from_secs(120);
const PROMOTE_MARGIN_FLOOR: Duration = Duration::from_millis(15);
pub(in crate::group) const HOT_MAX: usize = 12;

fn significantly_faster(challenger: Duration, incumbent: Duration) -> bool {
    let margin = (incumbent / 5).max(PROMOTE_MARGIN_FLOOR);
    incumbent
        .checked_sub(challenger)
        .is_some_and(|delta| delta >= margin)
}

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
    pub(super) recovery_tried_at: Option<Instant>,
    lease: Option<(u64, Instant)>,
    recovered: u8,
    udp_source: Option<(ProbeDomain, SocketAddr, Arc<str>, Instant)>,
    episodes: EpisodeFence,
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
    pub(in crate::group) fn closed(&self) -> bool {
        self.failures < TRIP
    }
    pub(in crate::group) fn due(&self, now: Instant) -> bool {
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
    pub(in crate::group) fn promotable(&self, now: Instant) -> bool {
        self.closed() && self.cooldown.is_none_or(|end| end <= now)
    }
    fn success(&mut self) {
        if !self.closed() {
            self.recovered += 1;
            if self.recovered < 2 {
                return;
            }
            self.episodes.fence_recovery(next_episode());
        }
        self.lease = None;
        self.failures = 0;
        self.round = 0;
        self.until = None;
        self.recovery_tried_at = None;
        self.recovered = 0;
    }
    fn failure(&mut self, episode: Option<u64>, now: Instant) -> bool {
        if episode.is_some_and(|id| !self.episodes.accept(id)) {
            return false;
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

#[derive(Clone, Copy, Default)]
pub(super) enum TcpWaveTarget {
    #[default]
    None,
    Leaf(Uuid),
    OpaquePin,
}

impl TcpWaveTarget {
    pub(super) fn leaf(self) -> Option<Uuid> {
        if let Self::Leaf(id) = self {
            Some(id)
        } else {
            None
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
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
    pub(super) lease_epoch: u64,
    pub(in crate::group) owner: Option<Arc<ScoreAuthority>>,
    pub(in crate::group) retired: bool,
    pub(in crate::group) published: Instant,
    sequence: u64,
    canary: Option<Canary>,
    challenger: Option<Uuid>,
    pub(super) last_wave: Option<Instant>,
    last_switch: Option<Instant>,
    last_switch_event: Option<ScoreSwitchEvent>,
    canary_rollbacks: u64,
    pub(super) pressure_fence: Instant,
    pressure_at: Option<Instant>,
    slow_trial: Option<Uuid>,
    slow_until: Option<Instant>,
    avoid: LruCache<(Uuid, IpVersion, ScoreTarget), (u8, Instant)>,
    evictions: u64,
    pub(in crate::group) starts: u64,
    pub(in crate::group) retries: u64,
    pub(in crate::group) recovery_starts: u64,
    pub(in crate::group) counts: ScoreReasonCounters,
    pub(in crate::group) coverage: ScoreVerificationCounters,
    pub(in crate::group) dial_only: bool,
    pub(in crate::group) pin: ScorePin,
    pub(in crate::group) cold_cursor: usize,
    pub(in crate::group) cold_at: Option<Instant>,
}

impl<'r, 'n> ScoreView<'r, 'n> {
    fn representative(self, slot: &Slot) -> Uuid {
        slot.via
            .as_deref()
            .and_then(|v| {
                self.origins
                    .iter()
                    .find(|r| r.via.is_some_and(|g| g.name == v))
            })
            .map_or(slot.node, |r| r.node.id)
    }
    fn removed(self, slot: &Slot) -> bool {
        self.health_filtered
            .is_some_and(|dead| UniqueCandidateIds::contains(dead, slot.node))
            || slot
                .via
                .as_deref()
                .is_some_and(|v| self.withdrawn.contains(&v))
    }
    fn preferred_row(self, id: Uuid) -> Option<&'r Candidate<'n>> {
        self.origins
            .iter()
            .find(|r| r.matches_leaf(id, self.pinned_via))
    }
}

impl Score {
    pub fn new(network: SelectionNetwork, nodes: impl IntoIterator<Item = Uuid>) -> Self {
        let published = Instant::now();
        Self {
            network,
            owner: None,
            retired: false,
            published,
            pressure_fence: published,
            members: nodes
                .into_iter()
                .map(|id| (id, Member::default()))
                .collect(),
            hot: Vec::new(),
            winner: None,
            epoch: 0,
            lease_epoch: 0,
            sequence: 0,
            canary: None,
            challenger: None,
            last_wave: None,
            last_switch: None,
            last_switch_event: None,
            canary_rollbacks: 0,
            pressure_at: None,
            slow_trial: None,
            slow_until: None,
            avoid: LruCache::new(NonZeroUsize::new(256).unwrap()),
            evictions: 0,
            starts: 0,
            retries: 0,
            recovery_starts: 0,
            counts: Default::default(),
            coverage: Default::default(),
            dial_only: false,
            pin: ScorePin::Unpinned,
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

    pub(in crate::group) fn rank_tripped_tcp_fallback(&self, hot: &[Uuid]) -> Option<Uuid> {
        if self.network != SelectionNetwork::Tcp {
            return None;
        }
        hot.iter()
            .filter_map(|&id| {
                let m = self.members.get(&id).filter(|m| !m.closed())?;
                Some((m.failures, m.until, id))
            })
            .min()
            .map(|(_, _, id)| id)
    }

    fn latency(&self, m: &Member) -> Duration {
        (if self.dial_only { m.dial_rtt } else { m.rtt }).unwrap_or(Duration::MAX)
    }

    pub(in crate::group) fn contains(&self, id: Uuid) -> bool {
        self.hot.iter().any(|s| s.node == id)
    }

    pub(in crate::group) fn request_keys(
        slots: &[Slot],
        rows: &[Candidate<'_>],
    ) -> ([Uuid; HOT_MAX], usize) {
        let mut keys = [Uuid::nil(); HOT_MAX];
        let mut len = 0;
        for slot in slots {
            if rows.iter().any(|r| r.node.id == slot.node) {
                keys[len] = slot.node;
                len += 1;
            }
        }
        (keys, len)
    }

    pub(in crate::group) fn affinity_ready(&self, id: Uuid, now: Instant) -> bool {
        self.members.get(&id).is_some_and(|m| m.promotable(now))
            && (self.winner == Some(id)
                || self.slow_until.is_none_or(|end| now >= end)
                || !self
                    .winner
                    .is_some_and(|w| self.members.get(&w).is_some_and(Member::closed)))
    }

    pub(in crate::group) fn eligible_preference(
        &self,
        id: Uuid,
        hot: &[Uuid],
        context: &ScoreSelectionContext,
        now: Instant,
    ) -> bool {
        hot.contains(&id)
            && self.affinity_ready(id, now)
            && !context
                .target_family
                .zip(context.target.as_ref())
                .is_some_and(|(family, target)| self.avoided(id, family, target, now))
    }

    pub(in crate::group) fn rank_with_preferred(
        &self,
        hot: &[Uuid],
        context: &ScoreSelectionContext,
        now: Instant,
        preferred: Option<Uuid>,
    ) -> (Option<Uuid>, bool) {
        if let Some(id) = preferred
            && self.eligible_preference(id, hot, context, now)
        {
            return (Some(id), true);
        }
        (self.rank(hot, context, now), false)
    }

    // Only a missing admission or a threatened slot needs a canonical-family walk.
    pub(in crate::group) fn v4_probe(
        &self,
        view: ScoreView<'_, '_>,
        id: Uuid,
    ) -> Option<Option<Arc<str>>> {
        let slot = self.hot.iter().find(|s| s.node == id);
        let row = view.origins.iter().find(|r| r.node.id == id);
        match slot {
            Some(s) if !view.removed(s) || view.representative(s) != id => None,
            None if row.is_none() => None,
            _ => Some(
                row.and_then(|r| r.via)
                    .map(|g| Arc::from(g.name.as_str()))
                    .or_else(|| slot?.via.clone()),
            ),
        }
    }

    pub(in crate::group) fn pool<'s>(
        &'s self,
        view: ScoreView<'_, '_>,
        pref: PoolPreferred,
        now: Instant,
    ) -> std::borrow::Cow<'s, [Slot]> {
        use std::borrow::Cow;
        let k = capacity(self.members.len());
        let rows = view.origins;
        let (admit, retain, defer) = match pref {
            PoolPreferred::Admit(p) => (Some(p), None, None),
            PoolPreferred::Retain(p) => (Some(p), Some(p), None),
            PoolPreferred::Defer(p) => (None, None, Some(p)),
            PoolPreferred::None => (None, None, None),
        };
        let usable = |slots: &[Slot]| {
            slots.iter().any(|s| {
                Some(s.node) != defer
                    && self.members.get(&s.node).is_some_and(Member::closed)
                    && rows.iter().any(|r| r.node.id == s.node)
            })
        };
        let wanted = |p: Uuid| {
            self.members.get(&p).is_some_and(|m| m.promotable(now))
                && rows.iter().any(|r| r.node.id == p)
        };
        let changed = |s: &Slot| {
            view.representative(s) != s.node || (retain != Some(s.node) && view.removed(s))
        };
        if !self.hot.iter().any(changed)
            && !admit.is_some_and(|p| !self.contains(p) && wanted(p))
            && !defer.is_some_and(|p| !self.contains(p) && !usable(&self.hot) && wanted(p))
            && (self.hot.len() >= k
                || rows
                    .iter()
                    .all(|r| self.contains(r.node.id) || defer == Some(r.node.id)))
        {
            return Cow::Borrowed(&self.hot);
        }
        let mut slots: Vec<Slot> = Vec::with_capacity(k);
        for old in &self.hot {
            let next = Slot {
                node: view.representative(old),
                via: old.via.clone(),
            };
            if ((retain == Some(old.node) && next.node == old.node) || !view.removed(&next))
                && !slots.iter().any(|s| s.node == next.node)
            {
                slots.push(next);
            }
        }
        let insert = |slots: &mut Vec<Slot>, row: &Candidate<'_>| {
            let node = row.node.id;
            let via = row.via.map(|g| g.name.as_str());
            if slots
                .iter()
                .any(|s| s.node == node || via.is_some() && s.via.as_deref() == via)
            {
                return;
            }
            let slot = Slot {
                node,
                via: via.map(Arc::from),
            };
            if slots.len() < k {
                slots.push(slot);
            } else {
                let protected = self.canary.filter(|c| now < c.opened + CANARY);
                if let Some(victim) = slots
                    .iter_mut()
                    .filter(|s| {
                        Some(s.node) != self.winner
                            && protected
                                .is_none_or(|c| s.node != c.previous && s.node != c.candidate)
                    })
                    .max_by_key(|s| {
                        (
                            s.via.is_none(),
                            self.members
                                .get(&s.node)
                                .map_or(Duration::MAX, |m| self.latency(m)),
                        )
                    })
                {
                    *victim = slot;
                }
            }
        };
        if let Some(p) = admit.filter(|&p| wanted(p))
            && let Some(row) = view.preferred_row(p)
        {
            insert(&mut slots, row);
        }
        for row in rows {
            if slots.len() == k {
                break;
            }
            if Some(row.node.id) != defer {
                insert(&mut slots, row);
            }
        }
        // A retained but tripped or request-invisible alternative cannot serve UDP.
        if let Some(p) = defer
            && !usable(&slots)
            && wanted(p)
            && let Some(row) = view.preferred_row(p)
        {
            insert(&mut slots, row);
        }
        if slots == self.hot {
            Cow::Borrowed(&self.hot)
        } else {
            Cow::Owned(slots)
        }
    }
    pub(in crate::group) fn install(
        &mut self,
        hot: Vec<Slot>,
        preferred: Option<Uuid>,
        now: Instant,
    ) {
        self.hot = hot;
        self.epoch += 1;
        self.challenger = None;
        if let Some(c) = self.canary
            && !self.contains(c.candidate)
            && now < c.opened + CANARY
        {
            self.rollback(c, now);
        } else if self.winner.is_none_or(|id| !self.contains(id)) {
            if let Some(p) = preferred
                && self.contains(p)
                && self.members.get(&p).is_some_and(|m| m.promotable(now))
            {
                self.align_winner(p, now);
            } else {
                self.escape(now);
            }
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
                let mut m = same.then(|| old.remove(&id)).flatten().unwrap_or_else(|| {
                    seq += 1;
                    Member {
                        incarnation: seq,
                        ..Default::default()
                    }
                });
                m.slow_flows = 0;
                (id, m)
            })
            .collect();
        self.sequence = seq;
        self.hot.retain(|s| self.members.contains_key(&s.node));
        self.hot.truncate(capacity(self.members.len()));
        if self.winner.is_some_and(|w| !self.contains(w)) {
            self.record_winner(None, ScoreSwitchReason::ReloadEviction, now);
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
        self.pin = ScorePin::Unpinned;
        self.fence_pressure(now);
        self.last_switch = Some(now);
    }
    pub(in crate::group) fn reset_epoch(&mut self) {
        self.epoch += 1;
        self.lease_epoch += 1;
        self.canary = None;
        self.challenger = None;
        self.last_wave = None;
        self.pressure_at = None;
        for m in self.members.values_mut() {
            m.slow_flows = 0;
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
        tripped_fallback: bool,
    ) -> Option<(Option<u64>, Option<u64>)> {
        let m = self.members.get(&id)?;
        let lease = if m.closed() {
            None
        } else if self.network == SelectionNetwork::Tcp && m.due(now) {
            let token = self.next();
            self.members.get_mut(&id)?.lease = Some((token, now + LEASE));
            Some(token)
        } else if self.network == SelectionNetwork::Tcp && tripped_fallback {
            None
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

    pub(in crate::group) fn release_canary(&mut self, canary_id: u64) {
        if let Some(c) = &mut self.canary
            && c.id == canary_id
        {
            c.flows = c.flows.saturating_sub(1);
        }
    }

    pub(in crate::group) fn release(&mut self, id: Uuid, token: u64) {
        if let Some(m) = self.members.get_mut(&id)
            && m.lease.is_some_and(|(v, _)| v == token)
        {
            m.lease = None;
        }
    }
    fn alternatives(
        &self,
        exclude: Option<Uuid>,
        now: Instant,
    ) -> impl Iterator<Item = (Duration, Uuid)> {
        self.hot.iter().filter_map(move |s| {
            let m = self.members.get(&s.node)?;
            (Some(s.node) != exclude && m.promotable(now)).then(|| (self.latency(m), s.node))
        })
    }
    fn best_alternative(&self, exclude: Option<Uuid>, now: Instant) -> Option<Uuid> {
        self.alternatives(exclude, now)
            .min_by_key(|(latency, _)| *latency)
            .map(|(_, id)| id)
    }

    fn record_winner(&mut self, to: Option<Uuid>, reason: ScoreSwitchReason, at: Instant) {
        let reason = if self.last_switch_event.is_none() && self.winner.is_none() && to.is_some() {
            ScoreSwitchReason::Initial
        } else {
            reason
        };
        self.last_switch_event = Some(ScoreSwitchEvent {
            reason,
            at,
            wall: std::time::SystemTime::now(),
        });
        self.winner = to;
    }

    fn switch(&mut self, to: Option<Uuid>, reason: ScoreSwitchReason, now: Instant) {
        self.change_winner(to, Some(reason), now);
    }
    pub(in crate::group) fn align_winner(&mut self, id: Uuid, now: Instant) {
        self.change_winner(Some(id), None, now);
    }
    fn change_winner(&mut self, to: Option<Uuid>, reason: Option<ScoreSwitchReason>, now: Instant) {
        if self.winner != to {
            self.fence_pressure(now);
            if let Some(m) = self.winner.and_then(|id| self.members.get_mut(&id)) {
                m.slow_flows = 0;
            }
            self.counts.ordinary_switch += u64::from(self.winner.is_some());
            self.last_switch = Some(now);
            if let Some(reason) = reason {
                self.record_winner(to, reason, now);
            } else {
                self.winner = to;
            }
        }
        self.challenger = None;
        self.slow_trial = None;
        self.canary = None;
    }
    fn escape(&mut self, now: Instant) {
        let to = self.best_alternative(None, now);
        self.switch(to, ScoreSwitchReason::Failover, now);
    }

    fn promote(&mut self, id: Uuid, reason: ScoreSwitchReason, now: Instant) {
        let prev = self.winner;
        self.switch(Some(id), reason, now);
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
        self.canary_rollbacks = self.canary_rollbacks.saturating_add(1);
        self.members.get_mut(&c.candidate).unwrap().cooldown = Some(now + BACKOFF);
        let to = if self.contains(c.previous) && self.members[&c.previous].closed() {
            Some(c.previous)
        } else {
            self.best_alternative(Some(c.candidate), now)
        };
        self.switch(to, ScoreSwitchReason::CanaryRollback, now);
    }
    pub(in crate::group) fn hard_failure(
        &mut self,
        id: Uuid,
        episode: Option<u64>,
        lease: Option<(u64, u64)>,
        canary: Option<u64>,
        started: Instant,
        now: Instant,
    ) {
        let current_lease_epoch = self.lease_epoch;
        let Some(m) = self.members.get_mut(&id) else {
            return;
        };
        let allowed = match lease {
            None => m.closed(),
            Some((token, epoch)) => {
                !m.closed()
                    && m.fence.is_none_or(|f| started >= f)
                    && owns_half_open(m, current_lease_epoch, token, epoch)
            }
        };
        if !allowed {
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
        lease: Option<(u64, u64)>,
        started: Instant,
    ) {
        let current_lease_epoch = self.lease_epoch;
        if let Some(m) = self.members.get_mut(&id)
            && m.fence.is_none_or(|f| started >= f)
            && match lease {
                None => m.closed(),
                Some((token, epoch)) => {
                    !m.closed() && owns_half_open(m, current_lease_epoch, token, epoch)
                }
            }
        {
            m.success();
        }
    }
    pub(in crate::group) fn udp_recovery_due(&self, id: Uuid, now: Instant) -> bool {
        self.network == SelectionNetwork::Udp && self.members.get(&id).is_some_and(|m| m.due(now))
    }

    pub(super) fn udp_recovery_pick_key(
        &self,
        id: Uuid,
    ) -> (Option<Instant>, u32, Option<Instant>, Uuid) {
        let m = &self.members[&id];
        (m.recovery_tried_at, m.failures, m.until, id)
    }

    #[cfg(test)]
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
            .is_some_and(|sample| active_avoid(sample, now))
    }
    pub(in crate::group) fn occupancy(&self) -> (usize, u64) {
        (self.avoid.len(), self.evictions)
    }
    pub(in crate::group) fn fence_pressure(&mut self, now: Instant) {
        self.pressure_fence = self.pressure_fence.max(now);
        self.pressure_at = None;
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
    pub(super) fn wave_target(&self) -> TcpWaveTarget {
        match self.pin {
            ScorePin::Node(id) => TcpWaveTarget::Leaf(id),
            ScorePin::Subgroup => TcpWaveTarget::OpaquePin,
            ScorePin::Unpinned => self.winner.map_or(TcpWaveTarget::None, TcpWaveTarget::Leaf),
        }
    }

    pub(super) fn accepts_wave(&self, opened: Instant) -> bool {
        !self.dial_only
            && self.last_wave.is_none_or(|at| opened > at)
            && self.last_switch.is_none_or(|at| opened >= at)
    }

    pub(super) fn wave(
        &mut self,
        samples: &[(Uuid, Duration)],
        opened: Instant,
        now: Instant,
        target: TcpWaveTarget,
    ) -> bool {
        if !self.accepts_wave(opened) {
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
        let preferred = target.leaf().filter(|id| {
            self.contains(*id) && self.members.get(id).is_some_and(|m| m.promotable(now))
        });
        if preferred.is_some() || matches!(target, TcpWaveTarget::OpaquePin) {
            self.challenger = None;
            let measured = preferred.filter(|p| samples.iter().any(|(id, _)| id == p));
            if incumbent.is_none() {
                if let Some(id) = measured.or_else(|| best.map(|(id, _)| id)) {
                    self.switch(Some(id), ScoreSwitchReason::Failover, now);
                }
            } else if let Some(p) = measured
                && incumbent != Some(p)
                && self.affinity_ready(p, now)
            {
                self.align_winner(p, now);
            }
            return true;
        }
        match (incumbent, best) {
            (None, Some((best, _))) => self.switch(Some(best), ScoreSwitchReason::Failover, now),
            (_, _) if self.slow_until.is_some_and(|end| now < end) => self.challenger = None,
            (Some(winner), Some((best, rtt)))
                if samples
                    .iter()
                    .any(|&(id, latency)| id == winner && significantly_faster(rtt, latency)) =>
            {
                if self.challenger == Some(best)
                    || self
                        .pressure_at
                        .is_some_and(|at| at <= opened && now < at + Duration::from_secs(60))
                {
                    self.promote(best, ScoreSwitchReason::WavePromotion, now);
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
        preferred: Option<Uuid>,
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
                            && Some(s.node) != preferred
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
                if !significantly_faster(rtt, latency) {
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
        let incumbent = self
            .winner
            .and_then(|w| self.members.get(&w))
            .filter(|m| m.promotable(now))
            .and_then(|m| m.dial_rtt);
        if let Some(best) = self.best_alternative(None, now)
            && self.winner != Some(best)
            && let Some(measured) = self.members[&best].dial_rtt
            && incumbent.is_none_or(|old| significantly_faster(measured, old))
        {
            self.promote(best, ScoreSwitchReason::DialPromotion, now);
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
        let mut fast_any = false;
        for (i, measured) in rate.into_iter().enumerate() {
            if let Some(v) = measured {
                fast_any |= v >= 512 * 1024 && (v as f64) >= 0.4 * peak[i];
                let avg = m.rates[i]
                    .filter(|(_, at)| now.saturating_duration_since(*at) < RECENT)
                    .map_or(v as f64, |(avg, _)| (avg + v as f64) / 2.0);
                m.rates[i] = Some((avg, now));
            }
        }
        if self.winner != Some(id) || rate == [None; 2] {
            return;
        }
        if fast_any {
            m.slow_flows = 0;
            self.slow_trial = None;
            return;
        }
        if !distinct {
            return;
        }
        if self.slow_trial == Some(id) {
            self.slow_trial = None;
            self.slow_until = Some(now + SLOW_HOLD);
            m.slow_flows = 0;
            return;
        }
        if self.slow_until.is_some_and(|at| now < at) {
            m.slow_flows = 0;
            return;
        }
        if m.slow_flows == 0 {
            m.slow_flows = 1;
            return;
        }
        m.slow_flows = 0;
        let alt = self
            .alternatives(Some(id), now)
            .filter(|(latency, _)| *latency < Duration::MAX)
            .min();
        if let Some((_, alt)) = alt {
            self.members.get_mut(&id).unwrap().cooldown = Some(now + SLOW_HOLD);
            self.promote(alt, ScoreSwitchReason::SlowEscape, now);
            self.slow_trial = Some(alt);
        }
    }

    pub(super) fn budget_counters(&self) -> ScoreBudgetCounters {
        ScoreBudgetCounters {
            business_starts: self.starts,
            recovery_starts: self.recovery_starts,
            ..Default::default()
        }
    }

    pub(super) fn project_telemetry(
        &self,
        report: &mut ScoreRuntimeTelemetry,
        report_net: SelectionNetwork,
        now: Instant,
    ) {
        report.canary_rollbacks = report
            .canary_rollbacks
            .saturating_add(self.canary_rollbacks);
        // TCP is visited first; an equal monotonic stamp must keep that entire event.
        if let Some(event) = self.last_switch_event
            && report.last_switch.is_none_or(|old| event.at > old.at)
        {
            report.last_switch = Some(event);
        }
        if self.network != report_net {
            return;
        }
        for (id, &index) in &report.positions {
            report.members[index] = self.members.get(id).map(|m| ScoreMemberTelemetry {
                probe_rtt: m.rtt,
                fail_streak: m.failures,
                sustained_bps: m.rates.map(|rate| {
                    rate.filter(|(_, at)| now.saturating_duration_since(*at) < RECENT)
                        .map(|(bytes, _)| (bytes * 8.0) as u64)
                }),
                avoided_targets: 0,
            });
        }
        for ((id, _, _), sample) in &self.avoid {
            if active_avoid(sample, now)
                && let Some(row) = report
                    .positions
                    .get(id)
                    .and_then(|&i| report.members[i].as_mut())
            {
                row.avoided_targets += 1;
            }
        }
    }
}

fn owns_half_open(m: &Member, current_lease_epoch: u64, token: u64, lease_epoch: u64) -> bool {
    lease_epoch == current_lease_epoch && m.lease.is_none_or(|(v, _)| v == token)
}

fn active_avoid(&(count, at): &(u8, Instant), now: Instant) -> bool {
    count >= 2 && now < at + SLOW_HOLD
}

#[cfg(test)]
mod telemetry_tests {
    use super::*;

    fn report(s: &Score, id: Uuid, now: Instant) -> ScoreRuntimeTelemetry {
        let mut report = ScoreRuntimeTelemetry::default();
        report.positions.insert(id, 0);
        report.members.push(None);
        s.project_telemetry(&mut report, s.network, now);
        report
    }

    const SLOW: [Option<u64>; 2] = [Some(100 * 1024), None];

    fn measured_pair() -> (Score, Uuid, Uuid, Instant) {
        let [a, b] = [1, 2].map(Uuid::from_u128);
        let mut s = Score::new(SelectionNetwork::Tcp, [a, b]);
        let t = Instant::now();
        s.install([a, b].map(|node| Slot { node, via: None }).into(), None, t);
        s.members.get_mut(&b).unwrap().rtt = Some(Duration::from_millis(40));
        assert_eq!(s.winner, Some(a));
        (s, a, b, t)
    }

    #[test]
    fn promotion_margin_never_saturates_into_a_win() {
        assert!(!significantly_faster(Duration::MAX, Duration::MAX));
        assert!(!significantly_faster(Duration::MAX, Duration::ZERO));
        assert!(significantly_faster(Duration::ZERO, Duration::MAX));
        assert!(significantly_faster(
            Duration::from_millis(5),
            Duration::from_millis(20)
        ));
    }

    #[test]
    fn dial_never_promotes_an_unmeasured_alternative() {
        let (mut s, a, b, t) = measured_pair();
        s.dial_only = true;
        s.members.get_mut(&a).unwrap().cooldown = Some(t + SLOW_HOLD);
        assert_eq!(s.best_alternative(None, t), Some(b));
        assert_eq!(s.members[&b].dial_rtt, None);
        s.dial(a, Duration::from_millis(5), t);
        assert_eq!(s.winner, Some(a));
        s.dial(b, Duration::from_millis(50), t);
        assert_eq!(s.winner, Some(b));
    }

    #[test]
    fn slow_hold_consumes_even_a_legacy_partial_count() {
        for legacy in [0, 1] {
            let (mut s, a, b, t) = measured_pair();
            s.slow_until = Some(t + SLOW_HOLD);
            // Old in-hold counters cannot be produced by a new trial.
            s.members.get_mut(&a).unwrap().slow_flows = legacy;
            for _ in 0..2 {
                s.transfer(a, SLOW, true, t);
                assert_eq!(s.members[&a].slow_flows, 0);
                assert_eq!(s.winner, Some(a));
            }
            s.transfer(a, SLOW, true, t + SLOW_HOLD);
            assert_eq!(s.winner, Some(a));
            s.transfer(a, SLOW, true, t + SLOW_HOLD);
            assert_eq!(s.winner, Some(b));
        }
    }

    #[test]
    fn missing_alternative_does_not_bank_a_slow_pair() {
        let (mut s, a, b, t) = measured_pair();
        s.members.get_mut(&b).unwrap().cooldown = Some(t + BACKOFF);
        for _ in 0..2 {
            s.transfer(a, SLOW, true, t);
        }
        assert_eq!(s.winner, Some(a));
        s.transfer(a, SLOW, true, t + BACKOFF);
        assert_eq!(s.winner, Some(a));
        s.transfer(a, SLOW, true, t + BACKOFF);
        assert_eq!(s.slow_trial, Some(b));
    }

    #[test]
    fn reload_and_reset_independently_discard_partial_counts() {
        for reload in [true, false] {
            let (mut s, a, b, t) = measured_pair();
            s.transfer(a, SLOW, true, t);
            assert_eq!(s.members[&a].slow_flows, 1);
            assert!(s.pressure(a, t));
            if reload {
                s.reload([(a, true), (b, true)].into_iter(), t);
            } else {
                s.reset_epoch();
            }
            assert_eq!(s.pressure_at, None);
            s.transfer(a, SLOW, true, t);
            assert_eq!(s.winner, Some(a), "reload={reload}");
            s.transfer(a, SLOW, true, t);
            assert_eq!(s.winner, Some(b));
        }
    }

    #[test]
    fn repeated_fast_window_clears_partial_count_and_trial_but_silence_does_not() {
        let (mut s, a, b, t) = measured_pair();
        let fast = [None, Some(30 * 1024 * 1024)];
        s.transfer(a, SLOW, true, t);
        s.transfer(a, [None, None], true, t);
        assert_eq!(s.members[&a].slow_flows, 1);
        s.transfer(a, fast, false, t);
        assert_eq!(s.members[&a].slow_flows, 0);
        s.transfer(a, SLOW, true, t);
        s.transfer(a, SLOW, true, t);
        assert_eq!(s.slow_trial, Some(b));
        s.transfer(b, [None, None], true, t);
        assert_eq!(s.slow_trial, Some(b));
        s.transfer(b, fast, false, t);
        assert_eq!(s.slow_trial, None);
        assert_eq!(s.slow_until, None);
    }

    #[test]
    fn legacy_slow_pair_cannot_lock_a_cold_challenger() {
        let [a, b, c, d, e] = [1, 2, 3, 4, 5].map(Uuid::from_u128);
        let mut s = Score::new(SelectionNetwork::Tcp, [a, b, c, d, e]);
        let t = Instant::now();
        s.install(
            [a, b, c, d].map(|node| Slot { node, via: None }).into(),
            None,
            t,
        );
        // Seed pre-fix state: new transfers consume the pair even without a backup.
        s.members.get_mut(&e).unwrap().slow_flows = 2;
        let readings = HashMap::from([
            (b, Some(Duration::from_millis(90))),
            (e, Some(Duration::from_millis(20))),
        ]);
        s.observe_cold([e].into_iter(), &readings, t, None);
        assert!(s.contains(e) && !s.contains(b));
    }

    #[test]
    fn legacy_slow_pair_cannot_lock_a_hot_challenger() {
        let (mut s, a, b, t) = measured_pair();
        s.members.get_mut(&b).unwrap().slow_flows = 2;
        let samples = [
            (a, Duration::from_millis(90)),
            (b, Duration::from_millis(20)),
        ];
        for step in 1..=2 {
            let now = t + Duration::from_secs(step);
            assert!(s.wave(&samples, now, now, TcpWaveTarget::None));
        }
        assert_eq!(s.winner, Some(b));
    }

    #[test]
    fn pressure_is_fenced_by_each_winner_transition_and_never_rewinds() {
        for align in [true, false] {
            let (mut s, a, b, t) = measured_pair();
            assert!(s.pressure(a, t));
            let next = t + Duration::from_secs(1);
            if align {
                s.align_winner(b, next);
            } else {
                s.switch(Some(b), ScoreSwitchReason::Failover, next);
            }
            let samples = [
                (a, Duration::from_millis(30)),
                (b, Duration::from_millis(100)),
            ];
            assert!(s.wave(&samples, next, next, TcpWaveTarget::None));
            assert_eq!(s.winner, Some(b));
            assert_eq!(s.pressure_fence, next);
            assert!(s.pressure(b, next));
            s.align_winner(b, next);
            assert_eq!(s.pressure_at, Some(next));
            s.reload([(a, true), (b, true)].into_iter(), t);
            assert_eq!(s.pressure_fence, next);
            assert_eq!(s.pressure_at, None);
        }
    }

    #[test]
    fn avoided_count_uses_live_repeated_faults_without_touching_recency() {
        let id = Uuid::from_u128(1);
        let mut s = Score::new(SelectionNetwork::Tcp, [id]);
        let now = Instant::now();
        for (host, count, at) in [
            ("old", 2, now - SLOW_HOLD),
            ("live", 2, now),
            ("single", 1, now),
        ] {
            let ctx = ScoreSelectionContext {
                target: Some(ScoreTarget::domain(host, 443)),
                target_family: Some(IpVersion::V4),
                ..ScoreSelectionContext::aggregate(
                    SelectionNetwork::Tcp,
                    ProbeDomain::Tcp,
                    IpVersion::V4,
                )
            };
            for _ in 0..count {
                s.target_fault(id, &ctx, at);
            }
        }
        let order = |s: &Score| {
            s.avoid
                .iter()
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>()
        };
        let before = order(&s);
        let avoided = |at| report(&s, id, at).member(id).1.unwrap().avoided_targets;
        assert_eq!(avoided(now), 1);
        assert_eq!(avoided(now + SLOW_HOLD - Duration::from_nanos(1)), 1);
        assert_eq!(avoided(now + SLOW_HOLD), 0);
        assert_eq!(order(&s), before);
    }

    #[test]
    fn directional_bits_expire_independently_and_dial_is_not_a_probe() {
        let id = Uuid::from_u128(1);
        let mut s = Score::new(SelectionNetwork::Tcp, [id]);
        let now = Instant::now();
        s.dial_only = true;
        s.dial(id, Duration::from_millis(2), now);
        s.transfer(id, [Some(3), None], true, now);
        let metrics = |s: &Score, at| report(s, id, at).member(id).1.unwrap();
        assert_eq!(metrics(&s, now).probe_rtt, None);
        assert_eq!(metrics(&s, now).sustained_bps, [Some(24), None]);
        s.transfer(
            id,
            [Some(4), Some(u64::MAX)],
            false,
            now + Duration::from_secs(1),
        );
        assert_eq!(
            metrics(&s, now + Duration::from_secs(1)).sustained_bps,
            [Some(28), Some(u64::MAX)]
        );
        s.transfer(
            id,
            [None, Some(1024)],
            false,
            now + RECENT + Duration::from_secs(2),
        );
        let m = metrics(&s, now + RECENT + Duration::from_secs(2));
        assert_eq!(m.sustained_bps, [None, Some(8192)]);
        assert_eq!(
            metrics(&s, now + RECENT * 2 + Duration::from_secs(2)).sustained_bps,
            [None, None]
        );
        s.dial_only = false;
        s.wave(
            &[(id, Duration::from_millis(17))],
            now,
            now,
            Default::default(),
        );
        assert_eq!(metrics(&s, now).probe_rtt, Some(Duration::from_millis(17)));
    }

    #[test]
    fn slow_cooldown_allows_a_vacant_winner_to_recover() {
        let [a, b] = [1, 2].map(Uuid::from_u128);
        let start = Instant::now();
        for finish_trial in [false, true] {
            let mut s = Score::new(SelectionNetwork::Tcp, [a, b]);
            s.install(
                [a, b].map(|node| Slot { node, via: None }).into(),
                None,
                start,
            );
            s.wave(
                &[(a, Duration::ZERO), (b, Duration::from_millis(2))],
                start,
                start,
                Default::default(),
            );
            let slow = [Some(1024), None];
            for _ in 0..2 {
                s.transfer(a, slow, true, start);
            }
            assert_eq!(s.slow_trial, Some(b));
            if finish_trial {
                s.transfer(b, slow, true, start + Duration::from_secs(10));
                assert_eq!(
                    s.slow_until,
                    Some(start + Duration::from_secs(10) + SLOW_HOLD)
                );
            }
            for _ in 0..TRIP {
                s.hard_failure(b, None, None, None, start, start + CANARY);
            }
            assert_eq!(s.winner, None);
            assert_eq!(s.slow_trial, None);
            let at = start + SLOW_HOLD;
            s.wave(&[(a, Duration::from_millis(4))], at, at, Default::default());
            assert_eq!(s.winner, Some(a));
            let event = s.last_switch_event.unwrap();
            assert_eq!((event.reason, event.at), (ScoreSwitchReason::Failover, at));
        }
    }

    #[test]
    fn only_winner_changes_publish_events_and_tcp_wins_ties() {
        use ScoreSwitchReason::*;
        let [a, b] = [1, 2].map(Uuid::from_u128);
        let now = Instant::now();
        let mut tcp = Score::new(SelectionNetwork::Tcp, [a, b]);
        tcp.install(
            vec![Slot { node: a, via: None }, Slot { node: b, via: None }],
            None,
            now,
        );
        let initial = tcp.last_switch_event.unwrap();
        assert_eq!(initial.reason, Initial);
        let later = now + Duration::from_secs(1);
        tcp.reload([(a, true), (b, true)].into_iter(), later);
        tcp.reset_epoch();
        assert_eq!(tcp.last_switch_event, Some(initial));
        tcp.reload([(b, true)].into_iter(), later);
        let evicted = tcp.last_switch_event.unwrap();
        assert_eq!((evicted.reason, evicted.at), (ReloadEviction, later));
        let mut udp = Score::new(SelectionNetwork::Udp, [a, b]);
        udp.switch(Some(a), Failover, now);
        udp.switch(Some(b), Failover, later);
        tcp.canary_rollbacks = u64::MAX;
        udp.canary_rollbacks = 1;
        let combined = |udp: &Score| {
            let mut view = report(&tcp, b, later);
            udp.project_telemetry(&mut view, SelectionNetwork::Tcp, later);
            (view.last_switch, view.canary_rollbacks)
        };
        assert_eq!(combined(&udp), (Some(evicted), u64::MAX));
        udp.switch(Some(a), Failover, later + Duration::from_nanos(1));
        assert_eq!(combined(&udp).0, udp.last_switch_event);
        assert_eq!(combined(&udp).0.unwrap().reason, Failover);
    }
}
