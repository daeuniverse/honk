mod live;
use super::*;
use crate::group::{PoolPreferred, ScorePin, ScoreView};
use crate::shared_error::{EpisodeFence, next_episode};
pub(super) use live::Calibration;
use live::*;
use std::sync::{OnceLock, Weak, atomic::AtomicU8};

const TRIP: u32 = 3;
const BACKOFF: Duration = Duration::from_secs(300);
const LEASE: Duration = Duration::from_secs(60);
const SLOW_HOLD: Duration = Duration::from_secs(600);
const CANARY: Duration = Duration::from_secs(30);
const PRESSURE_INTERVAL: Duration = Duration::from_secs(15);
const RECENT: Duration = Duration::from_secs(120);
const PROMOTE_MARGIN_FLOOR: Duration = Duration::from_millis(15);
pub(in crate::group) const HOT_MAX: usize = 12;

fn escape_limit(rtt: Duration) -> Duration {
    rtt.saturating_add((rtt / 2).max(Duration::from_millis(40)))
}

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

const SLOW_GRACE: Duration = Duration::from_secs(2);

type SlowVotes = [[Option<SlowVote>; 4]; 2];

struct SlowVote {
    flow: u64,
    host: Option<u64>,
    // A late cut can expose any one of the producer's last eight windows.
    windows: [Option<(Instant, bool)>; 8],
    consumed: Weak<AtomicU8>,
    closed: bool,
}

impl SlowVote {
    fn new(flow: u64, host: Option<u64>, at: Instant, elevated: bool) -> Self {
        let mut windows = [None; 8];
        windows[0] = Some((at, elevated));
        Self {
            flow,
            host,
            windows,
            consumed: Weak::new(),
            closed: false,
        }
    }

    fn at(&self) -> Instant {
        self.windows[0].unwrap().0
    }

    fn is_elevated(&self) -> bool {
        self.windows.iter().flatten().all(|&(_, elevated)| elevated)
    }

    fn same_elevated_host(&self, other: &Self) -> bool {
        self.host.is_some() && self.host == other.host && self.is_elevated() && other.is_elevated()
    }

    fn record(
        votes: &mut [Option<Self>; 4],
        flow: u64,
        host: Option<u64>,
        now: Instant,
        elevated: bool,
        consumed: &OnceLock<Arc<AtomicU8>>,
    ) {
        if let Some(existing) = votes.iter_mut().flatten().find(|v| v.flow == flow) {
            existing.merge(now, elevated);
            return;
        }
        let mut vote = Self::new(flow, host, now, elevated);
        let peers = || votes.iter().flatten();
        let has_elevated_peer =
            |v: &Self| peers().any(|p| p.flow != v.flow && v.same_elevated_host(p));
        if votes.iter().all(Option::is_some) && has_elevated_peer(&vote) {
            return;
        }
        let priority = |v: &Self| (!has_elevated_peer(v), v.closed, std::cmp::Reverse(v.at()));
        let slot = (0..votes.len())
            .min_by_key(|&i| votes[i].as_ref().map(priority))
            .unwrap();
        vote.consumed = Arc::downgrade(consumed.get_or_init(Arc::default));
        votes[slot] = Some(vote);
    }

    fn merge(&mut self, at: Instant, elevated: bool) {
        let mut end = self.windows.partition_point(Option::is_some);
        if end == self.windows.len() {
            if at < self.at() {
                return;
            }
            self.windows.rotate_left(1);
            end -= 1;
        }
        let i = self.windows[..end].partition_point(|w| w.unwrap().0 <= at);
        self.windows.copy_within(i..end, i + 1);
        self.windows[i] = Some((at, elevated));
    }

    fn retain(slot: &mut Option<Self>, keep: impl Fn(Instant, bool) -> bool) {
        let Some(v) = slot else { return };
        let mut kept = 0;
        for i in 0..v.windows.len() {
            let Some((at, elevated)) = v.windows[i].take() else {
                break;
            };
            if keep(at, elevated) {
                v.windows[kept] = Some((at, elevated));
                kept += 1;
            }
        }
        if kept == 0 {
            *slot = None;
        }
    }

    fn consume(&self, dir: usize) {
        if let Some(mask) = self.consumed.upgrade() {
            mask.fetch_or(1 << dir, Ordering::Relaxed);
        }
    }
}

fn survives_fast(now: Instant, elevated: bool, at: Instant) -> bool {
    now > at && (!elevated || now >= at + CANARY)
}

#[derive(Default)]
pub(in crate::group) struct Member {
    cluster: Option<u64>,
    pub(in crate::group) incarnation: u64,
    pub(in crate::group) failures: u32,
    round: u32,
    until: Option<Instant>,
    pub(super) recovery_tried_at: Option<Instant>,
    lease: Option<(u64, Instant)>,
    recovered: u8,
    inconclusive_probes: u32,
    pub(in crate::group) data_udp_failed: bool,
    udp_source: Option<(ProbeDomain, SocketAddr, Arc<str>, Instant)>,
    episodes: EpisodeFence,
    pub(in crate::group) replied: bool,
    pub(in crate::group) rtt: Option<Duration>,
    dial_rtt: Option<Duration>,
    rates: [Option<(f64, Instant)>; 2],
    slow_votes: Option<Box<SlowVotes>>,
    last_fast: [Option<Instant>; 2],
    rel: ReliabilityWindow,
    v6_until: Option<Instant>,
    v4_last_ok: Option<Instant>,
    v6_round: u8,
    demoted: Option<LiveDemotionReason>,
    round_live: u8,
    recovery_ok: u8,
    retry_after: Option<Instant>,
    retry_round: u8,
    probe_base: Option<f32>,
    pub(in crate::group) pressure: [Option<Instant>; 2],
    cooldown: Option<Instant>,
    pub(in crate::group) fence: Option<Instant>,
}

impl Member {
    fn prune_votes(&mut self, prune: impl Fn(usize, &mut Option<SlowVote>)) {
        let Some(votes) = self.slow_votes.as_deref_mut() else {
            return;
        };
        let mut any = false;
        for (dir, row) in votes.iter_mut().enumerate() {
            for slot in row {
                prune(dir, slot);
                any |= slot.is_some();
            }
        }
        if !any {
            self.slow_votes = None;
        }
    }
    pub(super) fn remove_vote(&mut self, flow: u64) {
        self.prune_votes(|_, slot| {
            slot.take_if(|v| v.flow == flow);
        });
    }
    fn reset_slow_evidence(&mut self) {
        self.slow_votes = None;
        self.last_fast = [None; 2];
    }
    pub(in crate::group) fn closed(&self) -> bool {
        self.failures < TRIP
    }
    pub(in crate::group) fn due(&self, now: Instant) -> bool {
        self.until.is_some_and(|at| at <= now) && self.lease.is_none_or(|(_, end)| end <= now)
    }
    fn mark_fallback(&mut self, now: Instant) -> (Option<Instant>, Instant) {
        let at = self.recovery_tried_at.map_or(now, |prev| prev.max(now));
        (self.recovery_tried_at.replace(at), at)
    }
    fn failed_fallback(&mut self, now: Instant) {
        // A last-resort attempt is not a half-open probe. Keep its original deadline.
        self.recovered = 0;
        self.mark_fallback(now);
    }
    fn back_off(&mut self, now: Instant) {
        self.recovered = 0;
        self.inconclusive_probes = 0;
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
        self.healthy() && self.cooldown.is_none_or(|end| end <= now)
    }
    pub(in crate::group) fn healthy(&self) -> bool {
        self.closed() && !self.data_udp_failed
    }
    fn success(&mut self) {
        self.inconclusive_probes = 0;
        if !self.closed() {
            self.recovered += 1;
            if self.recovered < 2 {
                return;
            }
            // A partial fallback win does not own the concurrent half-open lease.
            self.lease = None;
            self.episodes.fence_recovery(next_episode());
        }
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
        self.inconclusive_probes = 0;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::group) struct Slot {
    pub(in crate::group) node: Uuid,
    via: Option<Arc<str>>,
}

impl Slot {
    pub(in crate::group) fn aliases(&self, r: &Candidate<'_>) -> bool {
        r.ephemeral_pick && self.node != r.node.id && self.covers(r)
    }
    fn covers(&self, r: &Candidate<'_>) -> bool {
        self.node == r.node.id || r.via.is_some_and(|g| self.via.as_deref() == Some(&g.name))
    }
}

pub(super) enum TrialOutcome {
    Success,
    Failure,
    Cancelled,
}

struct Canary {
    kind: CanaryKind,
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
    pub(super) evictions_since_success: usize,
    sequence: u64,
    canary: Option<Box<Canary>>,
    pub(super) tenure: u64,
    live: Live,
    faults: LruCache<(Uuid, IpVersion), Vec<(u64, Instant)>>,
    challenger: Option<Uuid>,
    pub(super) last_wave: Option<Instant>,
    last_switch: Option<Instant>,
    last_switch_event: Option<ScoreSwitchEvent>,
    canary_rollbacks: u64,
    trial_success: u64,
    trial_failure: u64,
    trial_cancelled: u64,
    pub(super) pressure_fence: Instant,
    pressure_at: Option<Instant>,
    slow_trial: Option<Uuid>,
    origin_hold_until: Option<Instant>,
    avoid: LruCache<(Uuid, IpVersion, ScoreTarget), (u8, Instant)>,
    evictions: u64,
    pub(in crate::group) starts: u64,
    pub(in crate::group) retries: u64,
    pub(in crate::group) recovery_starts: u64,
    pub(in crate::group) counts: ScoreReasonCounters,
    pub(in crate::group) coverage: ScoreVerificationCounters,
    pub(in crate::group) dial_only: bool,
    pub(in crate::group) pin: ScorePin,
    pub(super) direct: Arc<[Uuid]>,
    pub(super) cold_init_remaining: usize,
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
            .filter(|r| !r.ephemeral_pick)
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
            evictions_since_success: 0,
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
            tenure: 0,
            live: Live::default(),
            faults: LruCache::new(NonZeroUsize::new(2 * HOT_MAX).unwrap()),
            challenger: None,
            last_wave: None,
            last_switch: None,
            last_switch_event: None,
            canary_rollbacks: 0,
            trial_success: 0,
            trial_failure: 0,
            trial_cancelled: 0,
            pressure_at: None,
            slow_trial: None,
            origin_hold_until: None,
            avoid: LruCache::new(NonZeroUsize::new(256).unwrap()),
            evictions: 0,
            starts: 0,
            retries: 0,
            recovery_starts: 0,
            counts: Default::default(),
            coverage: Default::default(),
            dial_only: false,
            pin: ScorePin::Unpinned,
            direct: Default::default(),
            cold_init_remaining: 0,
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
                    let order = (m.failures, m.until, Some(id) != self.winner, id);
                    if recovery.is_none_or(|old| order < old) {
                        recovery = Some(order);
                    }
                }
                continue;
            }
            let order = (
                m.data_udp_failed,
                self.avoids(id, context, now),
                Some(id) != self.winner,
                self.latency(m),
            );
            if best.is_none_or(|(old, _)| order < old) {
                best = Some((order, id));
            }
        }
        recovery
            .map(|(_, _, _, id)| id)
            .or_else(|| best.map(|(_, id)| id))
    }

    pub(in crate::group) fn rank_tripped_tcp_fallback(
        &self,
        hot: &[Uuid],
        context: &ScoreSelectionContext,
        now: Instant,
    ) -> Option<Uuid> {
        if self.network != SelectionNetwork::Tcp {
            return None;
        }
        hot.iter()
            .filter_map(|&id| {
                let m = self.members.get(&id).filter(|m| !m.closed())?;
                Some((
                    self.avoids(id, context, now),
                    m.recovered == 0,
                    m.recovery_tried_at,
                    m.failures,
                    m.until,
                    Some(id) != self.winner,
                    id,
                ))
            })
            .min()
            .map(|(.., id)| id)
    }

    fn latency(&self, m: &Member) -> Duration {
        (if self.dial_only { m.dial_rtt } else { m.rtt }).unwrap_or(Duration::MAX)
    }

    pub(in crate::group) fn contains(&self, id: Uuid) -> bool {
        self.hot.iter().any(|s| s.node == id)
    }

    pub(in crate::group) fn permits_alias(
        &self,
        anchor: &Slot,
        id: Uuid,
        ctx: &ScoreSelectionContext,
        now: Instant,
    ) -> bool {
        self.members.get(&anchor.node).is_some_and(Member::healthy)
            && self.members.get(&id).is_some_and(Member::healthy)
            && !self.avoids(id, ctx, now)
    }
    pub(in crate::group) fn request_keys(
        &self,
        slots: &[Slot],
        rows: &[Candidate<'_>],
        ctx: &ScoreSelectionContext,
        now: Instant,
    ) -> ([Uuid; HOT_MAX], usize) {
        let mut keys = [Uuid::nil(); HOT_MAX];
        let mut len = 0;
        for slot in slots {
            let Some(row) = rows.iter().find(|r| {
                r.node.id == slot.node
                    || slot.aliases(r) && self.permits_alias(slot, r.node.id, ctx, now)
            }) else {
                continue;
            };
            if !keys[..len].contains(&row.node.id) {
                keys[len] = row.node.id;
                len += 1;
            }
        }
        (keys, len)
    }

    pub(in crate::group) fn affinity_ready(&self, id: Uuid, now: Instant) -> bool {
        self.members.get(&id).is_some_and(|m| m.promotable(now))
            && (self.winner == Some(id)
                || self.origin_hold_until.is_none_or(|end| now >= end)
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
        hot.contains(&id) && self.affinity_ready(id, now) && !self.avoids(id, context, now)
    }
    pub(in crate::group) fn avoids(
        &self,
        id: Uuid,
        ctx: &ScoreSelectionContext,
        now: Instant,
    ) -> bool {
        let Some((f, t)) = ctx.target_family.zip(ctx.target.as_ref()) else {
            return false;
        };
        self.members[&id].family_avoided(f, now)
            || self
                .avoid
                .peek(&(id, f, t.clone()))
                .is_some_and(|s| active_avoid(s, now))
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
        let healthy = |id: Uuid| self.members.get(&id).is_some_and(Member::healthy);
        let usable = |slots: &[Slot]| {
            slots.iter().any(|s| {
                Some(s.node) != defer && healthy(s.node) && rows.iter().any(|r| r.node.id == s.node)
            })
        };
        let wanted = |p| {
            view.preferred_row(p)
                .filter(|_| self.members.get(&p).is_some_and(|m| m.promotable(now)))
        };
        let preferred = admit.and_then(wanted);
        // Defer is not an exclusion when the only reachable leaf has a soft UDP penalty.
        let fallback = defer
            .filter(|id| self.members.get(id).is_some_and(Member::closed))
            .and_then(|p| view.preferred_row(p));
        let tripped = |s: &Slot| s.via.is_none() && !self.members[&s.node].closed();
        let mut budget = if self.network == SelectionNetwork::Udp {
            (k + 2).saturating_sub(self.evictions_since_success)
        } else {
            0
        };
        let replace = budget > 0 && self.hot.iter().any(tripped);
        if !self.hot.iter().any(|s| {
            view.representative(s) != s.node || (retain != Some(s.node) && view.removed(s))
        }) && preferred.is_none_or(|p| self.hot.iter().any(|s| s.covers(p)))
            && !fallback.is_some_and(|p| !self.contains(p.node.id) && !usable(&self.hot))
            && (self.hot.len() >= k && !replace
                || rows.iter().all(|r| {
                    defer == Some(r.node.id)
                        || self.hot.iter().any(|s| s.covers(r))
                        || self.hot.len() == k && !healthy(r.node.id)
                }))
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
        let mut insert = |slots: &mut Vec<Slot>, row: &Candidate<'_>, force: bool| {
            if slots.iter().any(|s| s.covers(row)) {
                return;
            }
            let node = row.node.id;
            let slot = || Slot {
                node,
                via: row.via.map(|g| Arc::from(g.name.as_str())),
            };
            if slots.len() < k {
                slots.push(slot());
            } else if budget > 0
                && healthy(node)
                && let Some(victim) = slots.iter_mut().find(|s| tripped(s))
            {
                *victim = slot();
                budget -= 1;
            } else if force
                && let Some(victim) = slots
                    .iter_mut()
                    .filter(|s| {
                        Some(s.node) != self.winner && !self.protected(s.node, now) && !tripped(s)
                    })
                    .max_by_key(|s| (s.via.is_none(), self.latency(&self.members[&s.node])))
            {
                *victim = slot();
            }
        };
        if let Some(r) = preferred {
            insert(&mut slots, r, true);
        }
        for good in [true, false] {
            for row in rows {
                if slots.len() == k && !(good && replace) {
                    break;
                }
                if Some(row.node.id) != defer && healthy(row.node.id) == good {
                    insert(&mut slots, row, false);
                }
            }
        }
        if let Some(r) = fallback
            && !usable(&slots)
        {
            insert(&mut slots, r, true);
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
        self.settle_expired_canary(now);
        let removed = self
            .hot
            .iter()
            .filter(|s| {
                s.via.is_none()
                    && !self.members[&s.node].closed()
                    && !hot.iter().any(|h| h.node == s.node)
            })
            .count();
        self.evictions_since_success =
            (self.evictions_since_success + removed).min(capacity(self.members.len()) + 2);
        self.hot = hot;
        self.epoch += 1;
        self.challenger = None;
        if self.winner.is_some_and(|id| !self.contains(id)) && self.canary.is_some() {
            let c = self.take_canary(TrialOutcome::Cancelled).unwrap();
            self.rollback(*c, now, true);
        } else if self.winner.is_none_or(|id| {
            !self.contains(id)
                || !self.members[&id].closed()
                    && self
                        .hot
                        .iter()
                        .any(|s| self.members[&s.node].promotable(now))
        }) {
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
        owner.active.load(Ordering::Acquire)
            && self.owner.as_ref().is_some_and(|o| Arc::ptr_eq(o, owner))
    }
    pub(in crate::group) fn reload(
        &mut self,
        leaves: impl Iterator<Item = (Uuid, bool, Option<u64>)>,
        now: Instant,
    ) {
        let mut old = std::mem::take(&mut self.members);
        let mut seq = self.sequence;
        self.members = leaves
            .map(|(id, same, cluster)| {
                let mut m = same.then(|| old.remove(&id)).flatten().unwrap_or_else(|| {
                    seq += 1;
                    Member {
                        incarnation: seq,
                        ..Default::default()
                    }
                });
                m.cluster = cluster;
                m.reset_slow_evidence();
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
        self.pin = ScorePin::Unpinned;
        self.clear_trials(now);
    }
    pub(super) fn restart_cold(&mut self) {
        self.cold_at = None;
        self.cold_cursor = 0;
        self.cold_init_remaining = self.direct.len();
    }
    pub(super) fn network_changed(&mut self, now: Instant) {
        self.reset_epoch();
        self.clear_trials(now);
        self.restart_cold();
        for m in self.members.values_mut() {
            self.sequence += 1;
            *m = Member {
                incarnation: self.sequence,
                cluster: m.cluster,
                failures: m.failures,
                round: m.round,
                episodes: m.episodes,
                fence: m.fence,
                pressure: m.pressure,
                replied: m.replied,
                ..Default::default()
            };
            if !m.closed() {
                m.until = Some(now);
                m.round = m.round.min(1);
            }
        }
    }
    fn clear_trials(&mut self, now: Instant) {
        self.evictions_since_success = 0;
        self.live = Live::default();
        self.faults.clear();
        self.origin_hold_until = None;
        self.fence_pressure(now);
        self.last_switch = Some(self.last_switch.map_or(now, |at| at.max(now)));
    }
    pub(super) fn record_trial(&mut self, outcome: TrialOutcome) {
        let counter = match outcome {
            TrialOutcome::Success => &mut self.trial_success,
            TrialOutcome::Failure => &mut self.trial_failure,
            TrialOutcome::Cancelled => &mut self.trial_cancelled,
        };
        *counter = counter.saturating_add(1);
    }

    fn take_canary(&mut self, outcome: TrialOutcome) -> Option<Box<Canary>> {
        let c = self.canary.take()?;
        if matches!(c.kind, CanaryKind::Ttfb { .. }) {
            self.record_trial(outcome);
        }
        Some(c)
    }

    fn renew(&mut self) {
        if let Some(m) = self.winner.and_then(|id| self.members.get_mut(&id)) {
            m.slow_votes = None;
        }
        self.tenure = self.next();
        self.faults.clear();
        self.live.live_verified_winner = None;
        self.live.tcp = None;
        self.live.loss = None;
        self.slow_trial = None;
        self.challenger = None;
        self.take_canary(TrialOutcome::Cancelled);
    }
    pub(in crate::group) fn reset_epoch(&mut self) {
        self.epoch += 1;
        self.lease_epoch += 1;
        self.renew();
        self.last_wave = None;
        self.pressure_at = None;
        for m in self.members.values_mut() {
            m.reset_slow_evidence();
            m.recovery_ok = 0;
            m.rel = Default::default();
            m.lease = None;
        }
    }
    pub(in crate::group) fn canary_id(&self, id: Uuid, now: Instant) -> Option<u64> {
        self.canary
            .as_ref()
            .filter(|c| c.candidate == id && now < c.opened + CANARY && c.flows < 5)
            .map(|c| c.id)
    }
    pub(super) fn admit(
        &mut self,
        id: Uuid,
        now: Instant,
        tripped_fallback: bool,
    ) -> Option<flow::Reservation> {
        let m = self.members.get_mut(&id)?;
        let mut fallback = None;
        let lease = if m.closed() {
            None
        } else if self.network == SelectionNetwork::Tcp && m.due(now) {
            let token = self.next();
            self.members.get_mut(&id)?.lease = Some((token, now + LEASE));
            Some((token, self.lease_epoch))
        } else if self.network == SelectionNetwork::Tcp && tripped_fallback {
            fallback = Some(m.mark_fallback(now));
            None
        } else {
            return None;
        };
        let canary = self.canary_id(id, now);
        if canary.is_some()
            && let Some(c) = &mut self.canary
        {
            c.flows += 1;
        }
        Some(flow::Reservation {
            lease,
            canary,
            fallback,
        })
    }

    pub(in crate::group) fn release_canary(&mut self, canary_id: u64) {
        if let Some(c) = &mut self.canary
            && c.id == canary_id
        {
            c.flows = c.flows.saturating_sub(1);
        }
    }

    // Expiry permits a successor, but does not invalidate an unreplaced long flow.
    pub(super) fn release(&mut self, id: Uuid, (token, epoch): (u64, u64)) -> bool {
        if epoch == self.lease_epoch
            && let Some(m) = self.members.get_mut(&id)
            && m.lease.is_some_and(|(v, _)| v == token)
        {
            m.lease = None;
            return true;
        }
        false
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
    fn cluster(&self, id: Uuid) -> Option<u64> {
        self.members.get(&id)?.cluster
    }

    fn pick_alternative(
        &self,
        candidates: impl Iterator<Item = (Duration, Uuid)>,
        avoid_cluster: Option<u64>,
    ) -> Option<Uuid> {
        let mut same = None;
        let mut other = None;
        for (rtt, id) in candidates {
            let best = if avoid_cluster.is_some() && self.cluster(id) != avoid_cluster {
                &mut other
            } else {
                &mut same
            };
            if best.is_none_or(|(old, _)| rtt < old) {
                *best = Some((rtt, id));
            }
        }
        match (same, other) {
            (Some((old, _)), Some((rtt, id))) if rtt <= escape_limit(old) => Some(id),
            (Some((_, id)), _) | (None, Some((_, id))) => Some(id),
            (None, None) => None,
        }
    }

    fn best_alternative(&self, exclude: Option<Uuid>, now: Instant) -> Option<Uuid> {
        self.pick_alternative(
            self.alternatives(exclude, now),
            exclude.and_then(|id| self.cluster(id)),
        )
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
            self.renew();
            self.fence_pressure(now);
            if let Some(m) = self.winner.and_then(|id| self.members.get_mut(&id)) {
                m.reset_slow_evidence();
                m.rel = Default::default();
                m.recovery_ok = 0;
            }
            if let Some(m) = to.and_then(|id| self.members.get_mut(&id)) {
                m.reset_slow_evidence();
            }
            self.counts.ordinary_switch += u64::from(self.winner.is_some());
            self.last_switch = Some(now);
            if let Some(reason) = reason {
                self.record_winner(to, reason, now);
            } else {
                self.winner = to;
            }
        }
    }
    fn escape(&mut self, now: Instant) {
        let avoid = self.winner.and_then(|id| self.cluster(id));
        let to = self.pick_alternative(self.alternatives(None, now), avoid);
        self.switch(to, ScoreSwitchReason::Failover, now);
    }

    fn promote(&mut self, id: Uuid, reason: ScoreSwitchReason, now: Instant) {
        let prev = self.winner;
        self.switch(Some(id), reason, now);
        if let Some(previous) = prev {
            self.canary = Some(Box::new(Canary {
                kind: CanaryKind::Probe,
                id: self.next(),
                previous,
                candidate: id,
                opened: now,
                flows: 0,
            }));
        }
    }
    fn rollback(&mut self, c: Canary, now: Instant, fault: bool) {
        self.canary_rollbacks = self.canary_rollbacks.saturating_add(1);
        if fault {
            self.members.get_mut(&c.candidate).unwrap().cooldown = Some(now + BACKOFF);
        }
        let to = if self.contains(c.previous) && self.members[&c.previous].healthy() {
            Some(c.previous)
        } else {
            self.best_alternative(Some(c.candidate), now)
        };
        self.switch(to, ScoreSwitchReason::CanaryRollback, now);
    }
    pub(super) fn settle(
        &mut self,
        scope: &flow::Admitted,
        ctx: &ScoreSelectionContext,
        (outcome, unanswered): (ScoreOutcome, bool),
        started: Instant,
        now: Instant,
    ) {
        use ScoreOutcome::*;
        let id = scope.node;
        let half_open = scope.lease.is_some();
        let fallback = scope.tripped_fallback && !half_open;
        if scope.lease.is_some_and(|lease| !self.release(id, lease)) || outcome == Shutdown {
            return;
        }
        // Grace expiry, like explicit vote confirmation, follows business settlement.
        self.expire_canary(now);
        let current = scope.tenure == self.tenure;
        if scope.calibration.is_some() {
            let failed = current
                && (unanswered
                    || outcome.is_node_failure()
                    || matches!(outcome, Timeout | Io(_) | Other));
            scope.settle_trial(
                self,
                if failed {
                    TrialOutcome::Failure
                } else {
                    TrialOutcome::Cancelled
                },
            );
        }
        let m = self.members.get_mut(&id).unwrap();
        let fresh = m.fence.is_none_or(|f| started >= f);
        if (half_open || fallback) && (m.closed() || !fresh) {
            return;
        }
        if fallback && unanswered {
            m.failed_fallback(now);
            return self.target_fault(id, ctx, now);
        }
        if !half_open && unanswered && current && fresh && m.closed() {
            m.recovery_ok = 0;
            self.exit_fault(id, ctx, now);
            return self.target_fault(id, ctx, now);
        }
        let episode = match outcome {
            Success => {
                if fresh && (half_open || fallback || m.closed()) {
                    let was_open = !m.closed();
                    m.success();
                    let closed_now = was_open && m.closed();
                    if current {
                        m.rel.push(false);
                    }
                    if ctx.probe_domain == ProbeDomain::DataUdp {
                        m.data_udp_failed = false;
                    }
                    self.evictions_since_success = 0;
                    if closed_now
                        && self.contains(id)
                        && self
                            .winner
                            .is_none_or(|w| !self.contains(w) || !self.members[&w].healthy())
                    {
                        self.switch(Some(id), ScoreSwitchReason::Failover, now);
                    }
                }
                return;
            }
            NodeFailure => None,
            SharedNodeFailure(ep) => Some(ep),
            Timeout | Io(_) | Other if half_open => return m.back_off(now),
            _ if half_open => {
                m.inconclusive_probes += 1;
                if m.inconclusive_probes >= TRIP {
                    m.back_off(now);
                }
                return;
            }
            TargetFailure | Timeout | Io(_) | Other => {
                if fallback {
                    m.failed_fallback(now);
                }
                return self.target_fault(id, ctx, now);
            }
            _ => return,
        };
        if (half_open || m.closed()) && m.failure(episode, now) {
            let soft = current && m.rel.push(true) && m.closed() && self.winner == Some(id);
            m.recovery_ok = 0;
            if soft {
                m.rel = Default::default();
            }
            let reason = m.demoted;
            self.after_failure(id, scope.canary, now);
            if scope.tenure == self.tenure {
                if scope.calibration.is_some()
                    && let Some(reason) = reason
                {
                    self.demote(id, reason, now);
                } else if soft {
                    self.displace(id, LiveDemotionReason::Reliability, now);
                }
            }
        } else if fallback && episode.is_none_or(|ep| m.episodes.accept(ep)) {
            m.failed_fallback(now);
            m.replied = false;
        }
    }
    fn after_failure(&mut self, id: Uuid, canary: Option<u64>, now: Instant) {
        if self
            .canary
            .as_ref()
            .is_some_and(|c| Some(c.id) == canary && now < c.opened + CANARY)
        {
            let c = self.take_canary(TrialOutcome::Failure).unwrap();
            self.rollback(*c, now, true);
        } else if self.winner == Some(id) && !self.members[&id].closed() {
            self.counts.incumbent_ineligible += 1;
            // A tied last-resort TCP choice is not a healthy incumbent. Fence
            // the old tenure without publishing a switch to nobody.
            let incumbent = self.recovery_order(id);
            if self.network == SelectionNetwork::Tcp
                && self.hot.len() > 1
                && self
                    .hot
                    .iter()
                    .all(|slot| self.recovery_order(slot.node) >= incumbent)
            {
                self.renew();
                self.fence_pressure(now);
            } else {
                self.escape(now);
            }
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
            if domain == ProbeDomain::DataUdp {
                m.data_udp_failed = false;
            }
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
    pub(in crate::group) fn occupancy(&self) -> (usize, u64) {
        (self.avoid.len(), self.evictions)
    }
    pub(in crate::group) fn fence_pressure(&mut self, now: Instant) {
        self.pressure_fence = self.pressure_fence.max(now);
        self.pressure_at = None;
        self.live.loss = None;
    }
    pub(in crate::group) fn pressure(
        &mut self,
        id: Uuid,
        loss: Option<Instant>,
        now: Instant,
    ) -> bool {
        if self.winner != Some(id) || !self.members[&id].closed() {
            return false;
        }
        self.live.loss = self.live.loss.max(loss);
        if self
            .pressure_at
            .is_some_and(|at| now < at + PRESSURE_INTERVAL)
        {
            return false;
        }
        self.pressure_at = Some(now);
        true
    }
    pub(super) fn wave_target(&self, now: Instant) -> TcpWaveTarget {
        match self.pin {
            ScorePin::Node(id) => TcpWaveTarget::Leaf(id),
            ScorePin::Subgroup => TcpWaveTarget::OpaquePin,
            ScorePin::Unpinned => self
                .affinity_winner(now)
                .map_or(TcpWaveTarget::None, TcpWaveTarget::Leaf),
        }
    }

    pub(super) fn accepts_wave(&self, opened: Instant) -> bool {
        !self.dial_only
            && self.last_wave.is_none_or(|at| opened > at)
            && self.last_switch.is_none_or(|at| opened >= at)
    }

    fn measured_alternatives<'a>(
        &'a self,
        samples: &'a [(Uuid, Duration)],
        incumbent: Option<Uuid>,
        now: Instant,
    ) -> impl Iterator<Item = (Duration, Uuid)> + 'a {
        samples.iter().filter_map(move |&(id, rtt)| {
            (Some(id) != incumbent
                && self.contains(id)
                && (incumbent.is_none() && self.members[&id].promotable(now)
                    || self.permitted(id, now)))
            .then_some((rtt, id))
        })
    }

    pub(super) fn wave(
        &mut self,
        samples: &[(Uuid, Duration)],
        opened: Instant,
        now: Instant,
        target: TcpWaveTarget,
    ) -> bool {
        self.settle_expired_canary(now);
        if !self.accepts_wave(opened) {
            return false;
        }
        self.last_wave = Some(opened);
        if samples.len() >= 2 {
            self.evictions_since_success = 0;
        }
        for &(id, rtt) in samples {
            if let Some(m) = self.members.get_mut(&id) {
                m.rtt = Some(rtt);
            }
        }
        let incumbent = self.winner.filter(|id| self.members[id].healthy());
        let best_other = self
            .measured_alternatives(samples, incumbent, now)
            .min_by_key(|(rtt, _)| *rtt);
        let preferred = target.leaf().filter(|id| {
            self.contains(*id) && self.members.get(id).is_some_and(|m| m.promotable(now))
        });
        if preferred.is_some() || matches!(target, TcpWaveTarget::OpaquePin) {
            self.challenger = None;
            let measured = preferred.filter(|p| samples.iter().any(|(id, _)| id == p));
            if incumbent.is_none() {
                if let Some(id) = measured.or_else(|| best_other.map(|(_, id)| id)) {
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
        let previous = self.challenger.take();
        if let Some((rtt, best)) = best_other {
            let Some(w) = incumbent else {
                self.switch(Some(best), ScoreSwitchReason::Failover, now);
                return true;
            };
            if !self.trial_active()
                && self.origin_hold_until.is_none_or(|t| now >= t)
                && let Some(&(_, old)) = samples.iter().find(|v| v.0 == w)
            {
                let fresh = |at: Instant| at <= opened && now < at + CANARY * 2;
                if significantly_faster(rtt, old) {
                    if previous == Some(best) || self.pressure_at.is_some_and(fresh) {
                        self.promote(best, ScoreSwitchReason::WavePromotion, now);
                    } else {
                        self.challenger = Some(best);
                    }
                } else if self.quiet(now)
                    && self.live.loss.take_if(|a| fresh(*a)).is_some()
                    && let Some(best) = self.pick_alternative(
                        self.measured_alternatives(samples, incumbent, now)
                            .filter(|(rtt, _)| *rtt <= escape_limit(old)),
                        self.cluster(w),
                    )
                {
                    self.demote(w, LiveDemotionReason::Pressure, now);
                    self.promote(best, ScoreSwitchReason::SlowEscape, now);
                }
            }
        }
        true
    }

    fn protected(&self, id: Uuid, now: Instant) -> bool {
        self.canary
            .as_ref()
            .is_some_and(|c| now < c.opened + CANARY && (id == c.previous || id == c.candidate))
    }
    pub(super) fn observe_cold(
        &mut self,
        cold: impl Iterator<Item = Uuid>,
        readings: &HashMap<Uuid, Option<Duration>>,
        now: Instant,
        preferred: Option<Uuid>,
    ) {
        let k = capacity(self.members.len());
        let rescue = self.network == SelectionNetwork::Udp
            || self.hot.iter().all(|s| !self.members[&s.node].closed());
        let mut changed = false;
        for id in cold {
            let Some(&Some(rtt)) = readings.get(&id) else {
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
            if self.hot.len() < k {
                self.hot.push(slot);
            } else {
                #[derive(PartialEq, Eq, PartialOrd, Ord)]
                enum Priority {
                    Ordinary,
                    Redundant,
                    Demoted,
                    Failed,
                }
                let undemoted = m.demoted.is_none();
                let cluster = m.cluster;
                // Recount the bounded pool after each admission in this wave.
                let count = |c| {
                    self.hot
                        .iter()
                        .filter(|s| self.cluster(s.node) == Some(c))
                        .count()
                };
                let new_cluster = cluster.filter(|&c| undemoted && count(c) == 0);
                let victim =
                    self.hot
                        .iter()
                        .enumerate()
                        .filter_map(|(i, s)| {
                            let node = s.node;
                            if s.via.is_some() || self.protected(node, now) {
                                return None;
                            }
                            let m = &self.members[&node];
                            if !m.closed() {
                                return (rescue && self.evictions_since_success < k + 2)
                                    .then_some((Priority::Failed, Duration::MAX, i));
                            }
                            if m.data_udp_failed {
                                return Some((Priority::Failed, Duration::MAX, i));
                            }
                            if Some(node) == self.winner || Some(node) == preferred {
                                return None;
                            }
                            let old = readings.get(&node).copied().flatten()?;
                            let priority = if undemoted && rtt <= old && m.demoted.is_some() {
                                Priority::Demoted
                            } else if rtt <= old
                                && let (Some(cc), Some(vc)) = (new_cluster, m.cluster)
                                && cc != vc
                                && count(vc) >= 3
                            {
                                Priority::Redundant
                            } else if significantly_faster(rtt, old) {
                                Priority::Ordinary
                            } else {
                                return None;
                            };
                            Some((priority, old, i))
                        })
                        .max();
                let Some((_, _, i)) = victim else { continue };
                self.evictions_since_success +=
                    usize::from(!self.members[&self.hot[i].node].closed());
                self.hot[i] = slot;
            }
            changed = true;
        }
        if changed {
            self.challenger = None;
            self.epoch += 1;
            if self
                .winner
                .is_none_or(|w| !self.contains(w) || !self.members[&w].healthy())
            {
                self.escape(now);
            }
        }
    }
    pub(in crate::group) fn dial(&mut self, id: Uuid, rtt: Duration, now: Instant) {
        self.settle_expired_canary(now);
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
        if !self.trial_active()
            && let Some(best) = self.best_alternative(None, now)
            && self.winner != Some(best)
            && self.permitted(best, now)
            && let Some(measured) = self.members[&best].dial_rtt
            && incumbent.is_none_or(|old| significantly_faster(measured, old))
        {
            self.promote(best, ScoreSwitchReason::DialPromotion, now);
        }
    }
    #[cfg(test)]
    pub(super) fn assert_calibration_rates_untrained(&self, id: Uuid) {
        assert_eq!(
            self.live.peak.map(|v| v.map(|(rate, _)| rate)),
            [None, Some(2. * 1024. * 1024.)]
        );
        assert_eq!(self.members[&id].rates, [None; 2]);
        assert_eq!(self.members[&id].last_fast, [None; 2]);
    }

    #[cfg(test)]
    fn closed_rate(&mut self, id: Uuid, dir: usize, rate: u64, at: Instant) {
        let flow = self.next();
        self.transfer_flow(
            id,
            dir,
            rate,
            (flow, Some(7), at),
            &AtomicBool::new(false),
            &OnceLock::new(),
        );
        self.close_votes(id, flow, at);
    }

    pub(super) fn transfer_flow(
        &mut self,
        id: Uuid,
        dir: usize,
        rate: u64,
        (flow, host, now): (u64, Option<u64>, Instant),
        fast_seen: &AtomicBool,
        consumed: &OnceLock<Arc<AtomicU8>>,
    ) {
        let peak = self.peak(dir, now);
        let v = rate as f64;
        let Some(m) = self.members.get_mut(&id) else {
            return;
        };
        // Compare both peaks at the later observation, even for delayed replay.
        let at = self.live.peak[dir].map_or(now, |(_, t)| t.max(now));
        self.live.peak[dir] = Some((peak.max(decay(v, now, at)), at));
        m.rates[dir] = match m.rates[dir] {
            Some((_, t)) if t.saturating_duration_since(now) >= RECENT => m.rates[dir],
            Some((avg, t)) if now.saturating_duration_since(t) < RECENT => {
                Some((avg.midpoint(v), t.max(now)))
            }
            _ => Some((v, now)),
        };
        if fast(v, peak) {
            fast_seen.store(true, Ordering::Relaxed);
            m.last_fast[dir] = Some(m.last_fast[dir].map_or(now, |t| t.max(now)));
            m.prune_votes(|i, slot| {
                slot.take_if(|v| v.flow == flow);
                if i == dir {
                    SlowVote::retain(slot, |t, elevated| survives_fast(t, elevated, now));
                }
            });
            if self.winner == Some(id) && self.slow_trial.take().is_some() {
                self.live.live_verified_winner = Some(id);
            }
        } else if self.winner == Some(id) && !fast_seen.load(Ordering::Relaxed) {
            let elevated = rate >= 512 * 1024;
            if let Some(hold) = self.origin_hold_until.filter(|&t| now < t) {
                m.prune_votes(|_, slot| SlowVote::retain(slot, |t, _| t >= hold));
            } else if m.last_fast[dir].is_none_or(|at| survives_fast(now, elevated, at))
                && consumed
                    .get()
                    .is_none_or(|mask| mask.load(Ordering::Relaxed) & (1 << dir) == 0)
            {
                let votes = &mut m.slow_votes.get_or_insert_default()[dir];
                SlowVote::record(votes, flow, host, now, elevated, consumed);
            }
        }
        // Refutation must precede expiry at the same decision point.
        self.settle_expired_canary(now);
    }

    pub(super) fn close_votes(&mut self, id: Uuid, flow: u64, mut now: Instant) {
        let m = self.members.get_mut(&id).unwrap();
        if let Some(votes) = m.slow_votes.as_deref_mut() {
            for v in votes
                .iter_mut()
                .flatten()
                .flatten()
                .filter(|v| v.flow == flow)
            {
                v.closed = true;
                now = now.max(v.at());
            }
        }
        self.try_slow_escape(now);
    }

    pub(super) fn try_slow_escape(&mut self, now: Instant) {
        let Some(id) = self.winner else { return };
        let Some(m) = self.members.get_mut(&id).filter(|m| m.closed()) else {
            return;
        };
        let Some(table) = m.slow_votes.as_deref() else {
            return;
        };
        let mut dirs = 0;
        for (i, votes) in table.iter().enumerate() {
            let mut confirmed = votes
                .iter()
                .flatten()
                .filter(|v| v.closed || now.saturating_duration_since(v.at()) >= SLOW_GRACE);
            let Some(first) = confirmed.next() else {
                continue;
            };
            if self.slow_trial == Some(id) {
                first.consume(i);
                m.slow_votes = None;
                self.slow_trial = None;
                self.hold(now);
                return;
            }
            if let Some(partner) = confirmed.find(|v| !first.same_elevated_host(v)) {
                if self.origin_hold_until.is_some_and(|t| now < t) {
                    m.slow_votes = None;
                    return;
                }
                // Clearing the table spends only the pair, even without an alternative.
                first.consume(i);
                partner.consume(i);
                dirs |= 1 << i;
            }
        }
        if dirs == 0 {
            return;
        }
        m.slow_votes = None;
        if let Some(c) = &self.canary {
            if matches!(c.kind, CanaryKind::Probe) && m.demoted.is_some() {
                let c = self.canary.take().unwrap();
                self.rollback(*c, now, true);
            }
        } else if self.quiet(now)
            && let Some(alt) = self.escape_alt(id, now)
        {
            self.demote(id, LiveDemotionReason::Slow { dirs }, now);
            self.promote(alt, ScoreSwitchReason::SlowEscape, now);
            self.slow_trial = Some(alt);
        }
    }

    pub(super) fn budget_counters(&self) -> ScoreBudgetCounters {
        ScoreBudgetCounters {
            business_starts: self.starts,
            recovery_starts: self.recovery_starts,
            trial_success: self.trial_success,
            trial_failure: self.trial_failure,
            trial_cancelled: self.trial_cancelled,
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

    const SLOW: u64 = 100 * 1024;

    fn upload_votes(s: &Score, id: Uuid) -> usize {
        s.members[&id].slow_votes.as_ref().unwrap()[0]
            .iter()
            .flatten()
            .count()
    }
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
    fn cluster_identity_uses_normalized_first_hop_across_network_and_reload() {
        use honk_config::node::{Node, OutboundConfig};
        let nodes = honk_config::Config {
            nodes: vec![
                Node::from_share_link("socks5://[2001:db8::1]:1080#front").unwrap(),
                Node::from_share_link("socks5://[2001:db8::2]:1080#land").unwrap(),
                Node::chain("route", vec!["front".into(), "land".into()]),
            ],
            ..Default::default()
        }
        .assemble(|_, _, _| {})
        .unwrap()
        .nodes;
        let gm = GroupManager::new(&[], &nodes);
        let cluster = |address: &str| {
            gm.score_cluster(&Node {
                address: address.into(),
                ..Default::default()
            })
        };
        let front = cluster("[2001:db8::1]:443").unwrap();
        let land = cluster("[2001:db8::2]:443").unwrap();
        assert_ne!(front, land);
        assert_eq!(cluster("2001:0DB8::1"), Some(front));
        assert_eq!(gm.score_cluster(&nodes[2]), Some(front));
        assert_eq!(cluster("Proxy.Example.:443"), cluster("proxy.example:8443"));
        assert!(cluster("proxy.example:8443").is_some());
        assert_eq!(cluster(""), None);
        for outbound in [OutboundConfig::Direct, OutboundConfig::Block] {
            assert_eq!(
                gm.score_cluster(&Node {
                    outbound,
                    ..nodes[0].clone()
                }),
                None
            );
        }
        let id = nodes[2].id;
        let now = Instant::now();
        let mut s = Score::new(SelectionNetwork::Tcp, [id]);
        s.reload([(id, false, Some(front))].into_iter(), now);
        s.network_changed(now);
        assert_eq!(s.cluster(id), Some(front));
        let incarnation = s.members[&id].incarnation;
        s.reload([(id, true, Some(land))].into_iter(), now);
        assert_eq!(s.members[&id].incarnation, incarnation);
        assert_eq!(s.cluster(id), Some(land));
    }

    #[test]
    fn cluster_cold_replacement_recounts_and_rejects_demoted_challengers() {
        let ids = [1, 2, 3, 4, 5, 6].map(Uuid::from_u128);
        let [a, b, c, d, e, f] = ids;
        let now = Instant::now();
        let ms = Duration::from_millis;
        let pool = |clusters: [u64; 6]| {
            let mut s = Score::new(SelectionNetwork::Tcp, ids);
            s.reload(
                ids.into_iter()
                    .zip(clusters)
                    .map(|(id, k)| (id, true, Some(k))),
                now,
            );
            s.install(
                [a, b, c, d].map(|node| Slot { node, via: None }).into(),
                None,
                now,
            );
            s
        };
        let readings = HashMap::from(ids.map(|id| (id, Some(ms(80)))));
        for clusters in [[1, 1, 1, 1, 2, 2], [1, 1, 1, 3, 2, 4]] {
            let mut s = pool(clusters);
            let epoch = s.epoch;
            s.observe_cold([e, f].into_iter(), &readings, now, None);
            assert!(s.contains(e), "equal RTT should diversify the hot pool");
            assert!(!s.contains(f));
            assert!(s.contains(a));
            assert_eq!(s.epoch, epoch + 1);
        }
        for demoted in [false, true] {
            let mut s = pool([1, 1, 3, 3, 2, 2]);
            s.demote(b, LiveDemotionReason::Pressure, now);
            if demoted {
                s.demote(e, LiveDemotionReason::Pressure, now);
            }
            let later = now + SLOW_HOLD;
            assert!(s.members[&e].promotable(later));
            s.observe_cold([e].into_iter(), &readings, later, None);
            assert_eq!(s.contains(b), demoted);
            assert_eq!(s.contains(e), !demoted);
        }
        let mut s = pool([1, 1, 1, 3, 2, 2]);
        s.demote(e, LiveDemotionReason::Pressure, now);
        s.observe_cold([e].into_iter(), &readings, now + SLOW_HOLD, None);
        assert!(!s.contains(e));
    }

    #[test]
    fn cluster_cold_victims_follow_health_before_diversity_and_rtt() {
        let ids = [1, 2, 3, 4, 5].map(Uuid::from_u128);
        let [a, b, c, d, e] = ids;
        let now = Instant::now();
        let readings = HashMap::from(ids.map(|id| {
            (
                id,
                Some(Duration::from_millis(if id == d { 150 } else { 80 })),
            )
        }));
        for (failed, demoted, victim) in [(true, true, d), (false, true, b), (false, false, c)] {
            let mut s = Score::new(SelectionNetwork::Udp, ids);
            s.reload(
                ids.into_iter()
                    .zip([1, 1, 1, 2, 3])
                    .map(|(id, k)| (id, true, Some(k))),
                now,
            );
            s.install(
                [a, b, c, d].map(|node| Slot { node, via: None }).into(),
                None,
                now,
            );
            if demoted {
                s.demote(b, LiveDemotionReason::Pressure, now);
            }
            s.members.get_mut(&d).unwrap().data_udp_failed = failed;
            s.observe_cold([e].into_iter(), &readings, now, None);
            assert!(
                s.contains(e) && !s.contains(victim),
                "wrong victim for failed={failed} demoted={demoted}"
            );
        }
    }

    #[test]
    fn cluster_cold_protects_winner_and_preferred_only_until_failure() {
        let ids = [1, 2, 3, 4, 5].map(Uuid::from_u128);
        let [winner, preferred, c, d, cold] = ids;
        let now = Instant::now();
        let ms = Duration::from_millis;
        for victim in [winner, preferred] {
            for tripped in [false, true] {
                let mut s = Score::new(SelectionNetwork::Udp, ids);
                s.install(
                    [winner, preferred, c, d]
                        .map(|node| Slot { node, via: None })
                        .into(),
                    None,
                    now,
                );
                assert_eq!(s.winner, Some(winner));
                let epoch = s.epoch;
                // Only the protected slots have comparable hot readings.
                let mut readings = HashMap::from([
                    (winner, Some(ms(80))),
                    (preferred, Some(ms(80))),
                    (cold, Some(ms(20))),
                ]);
                let observe = |s: &mut Score, readings: &HashMap<_, _>| {
                    s.observe_cold([cold].into_iter(), readings, now, Some(preferred));
                };
                observe(&mut s, &readings);
                assert_eq!(s.epoch, epoch, "ordinary speed advantage");
                readings.insert(cold, Some(ms(80)));
                s.members.get_mut(&victim).unwrap().demoted = Some(LiveDemotionReason::Pressure);
                observe(&mut s, &readings);
                assert_eq!(s.epoch, epoch, "live demotion alone");
                s.members.get_mut(&victim).unwrap().demoted = None;
                for id in ids {
                    s.members.get_mut(&id).unwrap().cluster = Some(u64::from(id == cold));
                }
                observe(&mut s, &readings);
                assert_eq!(s.epoch, epoch, "redundant cluster");

                let m = s.members.get_mut(&victim).unwrap();
                if tripped {
                    m.failures = TRIP;
                } else {
                    m.data_udp_failed = true;
                }
                readings.insert(victim, None);
                observe(&mut s, &readings);
                assert!(
                    !s.contains(victim) && s.contains(cold),
                    "failed slot retained: victim={victim}, tripped={tripped}"
                );
                assert_eq!(s.evictions_since_success, usize::from(tripped));
                assert_eq!(s.epoch, epoch + 1);
                if victim == winner {
                    assert_eq!(s.winner, Some(cold));
                    assert_eq!(
                        s.last_switch_event.unwrap().reason,
                        ScoreSwitchReason::Failover
                    );
                } else {
                    assert_eq!(s.winner, Some(winner));
                }
            }
        }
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
    fn elevated_host_exclusion_needs_two_elevated_votes() {
        for rates in [[524_287, 524_288], [524_288, 524_287], [524_288, 524_288]] {
            let (mut s, a, b, t) = measured_pair();
            s.closed_rate(b, 0, 8 << 20, t);
            for rate in rates {
                s.closed_rate(a, 0, rate, t);
            }
            assert_eq!(s.winner, Some(if rates == [524_288; 2] { a } else { b }));
        }
    }

    #[test]
    fn slow_windows_keep_the_newest_eight_in_time_order() {
        let t = Instant::now();
        let at = |sec| t + Duration::from_secs(sec);
        let mut vote = SlowVote::new(1, None, at(1), true);
        for sec in [5, 3, 7, 2, 6, 4, 9, 8, 0] {
            vote.merge(at(sec), sec != 4);
        }
        assert_eq!(
            vote.windows.map(|w| w.unwrap().0),
            [2, 3, 4, 5, 6, 7, 8, 9].map(at)
        );
        assert!(at(9).duration_since(vote.at()) >= SLOW_GRACE);
        assert!(!vote.is_elevated());
        let mut slot = Some(vote);
        SlowVote::retain(&mut slot, |t, _| t >= at(5));
        let vote = slot.unwrap();
        assert_eq!(vote.at(), at(5));
        assert!(vote.is_elevated());
    }

    #[test]
    fn churn_keeps_confirmed_votes_and_oldest_open_candidates() {
        let (mut s, a, _, t) = measured_pair();
        for flow in 1..=5 {
            let at = t + Duration::from_millis(flow);
            s.transfer_flow(
                a,
                0,
                SLOW,
                (flow, None, at),
                &AtomicBool::new(false),
                &OnceLock::new(),
            );
            if flow == 4 {
                s.close_votes(a, flow, at);
            }
        }
        let mut kept = s.members[&a].slow_votes.as_ref().unwrap()[0]
            .each_ref()
            .map(|v| v.as_ref().unwrap().flow);
        kept.sort_unstable();
        assert_eq!(kept, [1, 2, 4, 5]);
    }

    #[test]
    fn slow_hold_consumes_even_a_legacy_partial_count() {
        for legacy in [0, 1] {
            let (mut s, a, b, t) = measured_pair();
            s.origin_hold_until = Some(t + SLOW_HOLD);
            // Old in-hold counters cannot be produced by a new trial.
            if legacy != 0 {
                let votes = s
                    .members
                    .get_mut(&a)
                    .unwrap()
                    .slow_votes
                    .get_or_insert_default();
                votes[0][0] = Some(SlowVote {
                    closed: true,
                    ..SlowVote::new(0, None, t, false)
                });
            }
            for _ in 0..2 {
                s.closed_rate(a, 0, SLOW, t);
                assert!(s.members[&a].slow_votes.is_none());
                assert_eq!(s.winner, Some(a));
            }
            s.closed_rate(a, 0, SLOW, t + SLOW_HOLD);
            assert_eq!(s.winner, Some(a));
            s.closed_rate(a, 0, SLOW, t + SLOW_HOLD);
            assert_eq!(s.winner, Some(b));
        }
    }

    #[test]
    fn missing_alternative_does_not_bank_a_slow_pair() {
        let (mut s, a, b, t) = measured_pair();
        s.members.get_mut(&b).unwrap().cooldown = Some(t + BACKOFF);
        for _ in 0..2 {
            s.closed_rate(a, 0, SLOW, t);
        }
        assert_eq!(s.winner, Some(a));
        s.closed_rate(a, 0, SLOW, t + BACKOFF);
        assert_eq!(s.winner, Some(a));
        s.closed_rate(a, 0, SLOW, t + BACKOFF);
        assert_eq!(s.slow_trial, Some(b));
    }

    #[test]
    fn elevated_slow_evidence_never_crosses_tenures_or_resets() {
        for change in 0..4 {
            let (mut s, a, b, t) = measured_pair();
            for id in [a, b] {
                s.closed_rate(id, 1, 30 << 20, t);
            }
            s.closed_rate(a, 0, SLOW, t);
            assert_eq!(
                s.members[&a].slow_votes.as_ref().unwrap()[0][0]
                    .as_ref()
                    .unwrap()
                    .host,
                Some(7)
            );
            assert_eq!(s.members[&a].last_fast, [None, Some(t)]);
            match change {
                0 => s.align_winner(b, t),
                1 => s.reset_epoch(),
                2 => s.reload([(a, true, None), (b, true, None)].into_iter(), t),
                _ => s.network_changed(t),
            }
            for id in [a, b] {
                assert!(s.members[&id].slow_votes.is_none());
                assert_eq!(s.members[&id].last_fast, [None; 2]);
            }
        }
    }

    #[test]
    fn repeated_fast_window_clears_partial_count_and_trial_but_silence_does_not() {
        let (mut s, a, b, t) = measured_pair();
        let fast = 30 * 1024 * 1024;
        s.closed_rate(a, 0, SLOW, t);
        s.settle_expired_canary(t);
        assert_eq!(upload_votes(&s, a), 1);
        s.closed_rate(a, 0, fast, t);
        assert!(s.members[&a].slow_votes.is_none());
        s.closed_rate(a, 0, SLOW, t);
        assert!(s.members[&a].slow_votes.is_none());
        let t = t + Duration::from_millis(1);
        s.closed_rate(a, 0, SLOW, t);
        s.closed_rate(a, 0, SLOW, t);
        assert_eq!(s.slow_trial, Some(b));
        s.settle_expired_canary(t);
        assert_eq!(s.slow_trial, Some(b));
        s.closed_rate(b, 0, fast, t);
        assert_eq!(s.slow_trial, None);
        assert_eq!(s.origin_hold_until, None);
    }

    #[test]
    fn pressure_is_fenced_by_each_winner_transition_and_never_rewinds() {
        for align in [true, false] {
            let (mut s, a, b, t) = measured_pair();
            assert!(s.pressure(a, None, t));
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
            assert!(s.pressure(b, None, next));
            s.align_winner(b, next);
            assert_eq!(s.pressure_at, Some(next));
            s.reload([(a, true, None), (b, true, None)].into_iter(), t);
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
        s.closed_rate(id, 0, 3, now);
        let metrics = |s: &Score, at| report(s, id, at).member(id).1.unwrap();
        assert_eq!(metrics(&s, now).probe_rtt, None);
        assert_eq!(metrics(&s, now).sustained_bps, [Some(24), None]);
        s.closed_rate(id, 0, 4, now + Duration::from_secs(1));
        s.closed_rate(id, 1, u64::MAX, now + Duration::from_secs(1));
        assert_eq!(
            metrics(&s, now + Duration::from_secs(1)).sustained_bps,
            [Some(28), Some(u64::MAX)]
        );
        s.closed_rate(id, 1, 1024, now + RECENT + Duration::from_secs(2));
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
    fn network_change_fences_partial_recovery_without_switching() {
        let (mut s, a, b, t) = measured_pair();
        s.direct = Arc::from([a, b]);
        s.pin = ScorePin::Node(a);
        s.pressure(a, None, t);
        s.origin_hold_until = Some(t + SLOW_HOLD);
        s.evictions_since_success = 5;
        let m = s.members.get_mut(&b).unwrap();
        for _ in 0..TRIP {
            assert!(m.failure(None, t));
        }
        m.success();
        m.cooldown = Some(t + BACKOFF);
        m.inconclusive_probes = 2;
        m.lease = Some((123, t + LEASE));
        m.data_udp_failed = true;
        let (epoch, lease_epoch, winner, stamp) = (
            s.epoch,
            s.lease_epoch,
            s.winner,
            s.last_switch_event.unwrap().at,
        );
        let now = t + Duration::from_secs(1);
        s.network_changed(now);
        assert_eq!(
            (s.epoch, s.lease_epoch, s.winner),
            (epoch + 1, lease_epoch + 1, winner)
        );
        assert_eq!(s.last_switch_event.unwrap().at, stamp);
        assert!(matches!(s.pin,ScorePin::Node(p) if p==a));
        assert_eq!(
            (s.pressure_fence, s.pressure_at, s.origin_hold_until),
            (now, None, None)
        );
        assert_eq!((s.evictions_since_success, s.cold_init_remaining), (0, 2));
        let m = &s.members[&b];
        assert_eq!(
            (m.recovered, m.inconclusive_probes, m.cooldown),
            (0, 0, None)
        );
        assert!(!m.data_udp_failed && m.lease.is_none() && m.due(now) && !m.closed());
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
            let slow = 1024;
            for _ in 0..2 {
                s.closed_rate(a, 0, slow, start);
            }
            assert_eq!(s.slow_trial, Some(b));
            if finish_trial {
                s.closed_rate(b, 0, slow, start + Duration::from_secs(10));
                assert_eq!(
                    s.origin_hold_until,
                    Some(start + Duration::from_secs(10) + SLOW_HOLD)
                );
            }
            for _ in 0..TRIP {
                assert!(s.members.get_mut(&b).unwrap().failure(None, start + CANARY));
                s.after_failure(b, None, start + CANARY);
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
        tcp.reload([(a, true, None), (b, true, None)].into_iter(), later);
        tcp.reset_epoch();
        assert_eq!(tcp.last_switch_event, Some(initial));
        tcp.reload([(b, true, None)].into_iter(), later);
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
