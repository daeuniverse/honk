use super::*;
use LiveDemotionReason::*;

const MIB: f64 = 1048576.0;
const FRESH: Duration = Duration::from_secs(900);

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum LiveDemotionReason {
    Slow { dirs: u8 },
    Ttfb,
    Reliability,
    ExitFault,
    Pressure,
}
#[derive(Default)]
pub(super) struct ReliabilityWindow {
    bits: u32,
    len: u8,
}
impl ReliabilityWindow {
    pub(super) fn push(&mut self, failed: bool) -> bool {
        self.bits = (self.bits << 1) | u32::from(failed);
        self.len = (self.len + 1).min(32);
        self.len >= 8 && self.bits.count_ones() * 8 >= self.len.into()
    }
}

#[derive(Default)]
pub(super) struct Live {
    pub(super) peak: [Option<(f64, Instant)>; 2],
    pub(super) live_verified_winner: Option<Uuid>,
    pub(super) loss: Option<Instant>,
    last_cal: Option<Instant>,
    origin_round: u8,
    origin_at: Option<Instant>,
    wan: Option<Instant>,
    cohort: Option<u64>,
    pub(super) tcp: Option<Box<Tcp>>,
}
#[derive(Default)]
pub(super) struct Tcp {
    // Most recently observed endpoints first. Ownership is the enclosing winner tenure.
    baseline: Vec<Baseline>,
    degraded: Vec<(u64, Instant)>,
    slots: Vec<Pairing>,
    preview: Option<(u64, Instant)>,
    counter: u8,
    rr: u8,
}
struct Baseline {
    key: u64,
    mean: f64,
    count: u8,
    last: u32,
    at: Instant,
}
struct Pairing {
    id: Uuid,
    family: usize,
    at: Instant,
    pairs: Vec<(u32, u32)>,
}

pub(super) enum CanaryKind {
    Probe,
    Ttfb {
        previous: Vec<(u64, u32)>,
        current: Vec<(u64, u32)>,
    },
}
fn quantile<const N: usize>(values: impl Iterator<Item = u32>, divisor: usize) -> u32 {
    let mut sorted = [0; N];
    let mut n = 0;
    for v in values {
        sorted[n] = v;
        n += 1;
    }
    sorted[..n].sort_unstable();
    if divisor == 2 {
        sorted[(n - 1) / 2].midpoint(sorted[n / 2])
    } else {
        sorted[n / divisor]
    }
}
fn better(old: u32, new: u32, percent: u32, margin: u32) -> bool {
    new * 100 <= old * percent && old >= new + margin
}
impl CanaryKind {
    pub(super) fn wins(&self) -> bool {
        let Self::Ttfb { previous, current } = self else {
            return false;
        };
        let paired = || {
            current
                .iter()
                .filter_map(|(key, new)| Some((previous.iter().find(|v| v.0 == *key)?.1, *new)))
        };
        paired().count() >= 2
            && better(
                quantile::<5>(paired().map(|v| v.0), 2),
                quantile::<5>(paired().map(|v| v.1), 2),
                75,
                80,
            )
            || current.len() >= 3
                && better(
                    quantile::<16>(previous.iter().map(|v| v.1), 4),
                    quantile::<5>(current.iter().map(|v| v.1), 4),
                    55,
                    150,
                )
    }
}
impl Tcp {
    fn record(&mut self, key: u64, ms: u32, now: Instant) {
        let old = self
            .baseline
            .iter()
            .position(|b| b.key == key)
            .map(|i| self.baseline.remove(i))
            .filter(|b| now.saturating_duration_since(b.at) < FRESH * 2);
        let mut b = old.unwrap_or(Baseline {
            key,
            mean: ms.into(),
            count: 0,
            at: now,
            last: ms,
        });
        self.degraded.retain(|&(k, t)| k != key && now < t + RECENT);
        if b.count >= 3 && f64::from(ms) >= (b.mean * 2.5).max(b.mean + 300.) {
            self.degraded.truncate(3);
            self.degraded.insert(0, (key, now));
        } else {
            b.mean += 0.2 * (f64::from(ms) - b.mean);
            b.count = (b.count + 1).min(20);
        }
        b.last = ms;
        b.at = now;
        self.baseline.truncate(63);
        self.baseline.insert(0, b);
    }
    fn trial(&self, rtt: Option<Duration>, now: Instant) -> Option<CanaryKind> {
        let recent = || {
            self.baseline
                .iter()
                .take(16)
                .filter(|b| now < b.at + BACKOFF)
        };
        let n = recent().count();
        if n == 0
            || self.degraded.len() < 2
                && !(n >= 4
                    && rtt.is_some_and(|r| {
                        u128::from(quantile::<16>(recent().map(|b| b.last), 4))
                            > 600.max(r.as_millis() * 8)
                    }))
        {
            return None;
        }
        Some(CanaryKind::Ttfb {
            previous: recent().map(|b| (b.key, b.last)).collect(),
            current: Vec::with_capacity(5),
        })
    }
}
fn backoff(round: &mut u8, base: Duration, max: u32) -> Duration {
    let duration = base * (1u32 << (*round).min(4)).min(max);
    *round = round.saturating_add(1);
    duration
}
pub(super) fn decay(value: f64, from: Instant, to: Instant) -> f64 {
    value * (-to.saturating_duration_since(from).as_secs_f64() / 1800.).exp2()
}
pub(super) fn fast(v: f64, pk: f64) -> bool {
    v >= if pk < 4. * MIB {
        MIB / 2.
    } else {
        (pk * 0.25).min(4. * MIB)
    }
}
fn outclasses(a: f64, b: f64) -> bool {
    a >= 2.5 * b && a - b >= 4. * MIB
}

impl Member {
    fn recent(&self, d: usize, now: Instant) -> Option<f64> {
        self.rates[d].filter(|&(_, t)| now < t + FRESH).map(|r| r.0)
    }
    pub(super) fn family_avoided(&self, f: IpVersion, now: Instant) -> bool {
        f == IpVersion::V6 && self.v6_until.is_some_and(|t| now < t)
    }
}
impl Score {
    pub(super) fn demote(&mut self, id: Uuid, reason: LiveDemotionReason, now: Instant) {
        let m = self.members.get_mut(&id).unwrap();
        m.retry_after = None;
        m.demoted = Some(reason);
        m.recovery_ok = 0;
        m.cooldown = Some(now + backoff(&mut m.round_live, SLOW_HOLD, 12));
        if let Some(t) = &mut self.live.tcp {
            t.slots.retain(|p| p.id != id);
        }
    }
    pub(super) fn trial_active(&self) -> bool {
        self.canary
            .as_ref()
            .is_some_and(|c| c.flows > 0 || matches!(c.kind, CanaryKind::Ttfb { .. }))
    }
    pub(super) fn quiet(&self, now: Instant) -> bool {
        matches!(self.pin, ScorePin::Unpinned) && self.live.wan.is_none_or(|at| now >= at + RECENT)
    }
    pub(super) fn permitted(&self, id: Uuid, now: Instant) -> bool {
        let m = &self.members[&id];
        m.promotable(now)
            && !(m.demoted.is_some()
                && self.winner.is_some()
                && self.live.live_verified_winner == self.winner)
    }
    pub(super) fn displace(&mut self, id: Uuid, reason: LiveDemotionReason, now: Instant) {
        if self.winner == Some(id)
            && self.canary.is_none()
            && self.quiet(now)
            && let Some(alt) = self.best_alternative(Some(id), now)
        {
            self.demote(id, reason, now);
            self.switch(Some(alt), ScoreSwitchReason::Failover, now);
        }
    }
    pub(super) fn exit_fault(&mut self, id: Uuid, ctx: &ScoreSelectionContext, now: Instant) {
        let Some((family, target)) = ctx.target_family.zip(ctx.target.as_ref()) else {
            return;
        };
        let v6 = family == IpVersion::V6;
        let i = usize::from(v6);
        let m = self.members.get_mut(&id).unwrap();
        if m.family_avoided(family, now) {
            return;
        }
        let key = target.host_key();
        let ring = self.faults.get_or_insert_mut((id, family), Vec::new);
        ring.retain(|&(k, t)| k != key && now < t + RECENT);
        ring.push((key, now));
        if ring.len() < 4 - i {
            return;
        }
        ring.clear();
        if v6 {
            m.v6_until = Some(now + backoff(&mut m.v6_round, SLOW_HOLD, 12));
        } else if m
            .v4_last_ok
            .is_none_or(|at| now >= at + Duration::from_secs(10))
        {
            self.displace(id, ExitFault, now);
        }
    }
    pub(in crate::group::score) fn observe_wan(
        &mut self,
        key: u64,
        samples: &[(Uuid, Duration)],
        now: Instant,
    ) {
        if samples.len() < 2 {
            return;
        }
        let changed = self.live.cohort.replace(key) != Some(key)
            || self.live.wan.is_some_and(|at| now >= at + RECENT);
        if changed {
            self.live.wan = None;
            for m in self.members.values_mut() {
                m.probe_base = None;
            }
        }
        let mut diff = [0i64; HOT_MAX];
        let mut n = 0;
        for &(id, rtt) in samples {
            if let Some(base) = self.members[&id].probe_base {
                diff[n] = rtt.as_millis() as i64 - base as i64;
                n += 1;
            }
        }
        if n >= 2 {
            diff[..n].sort_unstable();
            let median = diff[(n - 1) / 2].midpoint(diff[n / 2]);
            if median >= 40 {
                self.live.wan.get_or_insert(now);
            }
            if median >= 25 {
                return;
            }
            self.live.wan = None;
        }
        for &(id, rtt) in samples {
            let v = rtt.as_millis() as f32;
            let m = self.members.get_mut(&id).unwrap();
            let base = m.probe_base.get_or_insert(v);
            *base += 0.05 * (v - *base);
        }
    }
    pub(super) fn hold(&mut self, now: Instant) {
        let last = self.live.origin_at.replace(now);
        if last.is_none_or(|at| now >= at + SLOW_HOLD * 4) {
            self.live.origin_round = 0;
        }
        self.origin_hold_until = Some(now + backoff(&mut self.live.origin_round, SLOW_HOLD, 4));
    }
    pub(in crate::group) fn affinity_winner(&self, now: Instant) -> Option<Uuid> {
        if let Some(c) = &self.canary
            && matches!(c.kind, CanaryKind::Ttfb { .. })
            && self.contains(c.previous)
            && self.members[&c.previous].closed()
            && (now < c.opened + CANARY || !c.kind.wins())
        {
            Some(c.previous)
        } else {
            self.winner.filter(|id| self.members[id].closed())
        }
    }
    pub(in crate::group) fn settle_expired_canary(&mut self, now: Instant) {
        self.expire_canary(now);
        self.try_slow_escape(now);
    }
    pub(super) fn expire_canary(&mut self, now: Instant) {
        let expired = |c: &Canary| now >= c.opened + CANARY;
        if self.canary.as_deref().is_some_and(expired) {
            self.decide(now);
        }
    }
    fn decide(&mut self, now: Instant) {
        let Some(mut c) = self.canary.take() else {
            return;
        };
        if matches!(c.kind, CanaryKind::Probe) {
            return;
        }
        if c.kind.wins() && self.members[&c.candidate].closed() {
            self.record_trial(TrialOutcome::Success);
            self.demote(c.previous, Ttfb, now);
            self.live.live_verified_winner = Some(c.candidate);
            if now < c.opened + CANARY {
                c.kind = CanaryKind::Probe;
                self.canary = Some(c);
            }
        } else {
            self.record_trial(TrialOutcome::Failure);
            self.hold(now);
            if self.contains(c.previous) && self.members[&c.previous].closed() {
                self.rollback(*c, now, false);
            }
        }
    }
    pub(in crate::group::score) fn evidence(
        &mut self,
        scope: &flow::Admitted,
        ctx: &ScoreSelectionContext,
        ttfb: Option<Duration>,
        now: Instant,
    ) {
        self.settle_expired_canary(now);
        let id = scope.node;
        let m = self.members.get_mut(&id).unwrap();
        if m.fence.is_some_and(|t| t >= now) {
            return;
        }
        m.replied = true;
        if scope.tenure != self.tenure || ctx.probe_domain == ProbeDomain::DnsUdp {
            return;
        }
        let Some((f, target)) = ctx.target_family.zip(ctx.target.as_ref()) else {
            return;
        };
        let i = f as usize;
        self.faults.pop(&(id, f));
        if i == 1 {
            m.v6_until = None;
            m.v6_round = 0;
        } else {
            m.v4_last_ok = Some(now);
        }
        if self.network == SelectionNetwork::Udp {
            if ctx.probe_domain == ProbeDomain::DataUdp && self.winner == Some(id) {
                self.recover_reply(id, i, now);
            }
            return;
        }
        let Some(ttfb) = ttfb.filter(|v| v.as_secs_f64() <= 30.) else {
            return;
        };
        if !self.quiet(now) || self.origin_hold_until.is_some_and(|end| now < end) {
            return;
        }
        let key = target.endpoint_key(f);
        let ms = ttfb.as_millis() as u32;
        if let Some(c) = scope.calibration {
            if let Some(result) = self.compare_reply(id, c, i, ms, now) {
                scope.settle_trial(self, result);
            }
            return;
        }
        if self.winner != Some(id) {
            return;
        }
        if let Some(c) = &mut self.canary {
            if let CanaryKind::Ttfb { current, .. } = &mut c.kind {
                self.live.tcp.get_or_insert_default().record(key, ms, now);
                current.push((key, ms));
                if current.len() == 5 {
                    self.decide(now);
                }
            }
            return;
        }
        let tcp = self.live.tcp.get_or_insert_default();
        tcp.record(key, ms, now);
        if let Some(kind) = tcp.trial(self.members[&id].rtt, now)
            && let Some(alt) = self.escape_alt(id, now)
        {
            self.promote(alt, ScoreSwitchReason::SlowEscape, now);
            self.canary.as_mut().unwrap().kind = kind;
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::group::score) struct Calibration {
    baseline: Option<u32>,
    reason: Option<LiveDemotionReason>,
    round: u8,
}
impl Score {
    fn eligible(&self, id: Uuid, ctx: &ScoreSelectionContext, now: Instant) -> bool {
        self.hot.iter().any(|s| s.node == id && s.via.is_none())
            && self.members[&id].promotable(now)
            && !self.avoids(id, ctx, now)
    }
    fn calibration_base(
        &self,
        ctx: &ScoreSelectionContext,
        now: Instant,
    ) -> Option<(Uuid, Option<u32>)> {
        let w = self.winner?;
        let t = self.live.tcp.as_ref()?;
        if t.counter < 31
            || self.canary.is_some()
            || !self.quiet(now)
            || !self.eligible(w, ctx, now)
            || self.origin_hold_until.is_some_and(|a| now < a)
            || self
                .live
                .last_cal
                .is_some_and(|a| now < a + PRESSURE_INTERVAL)
        {
            return None;
        }
        let key = ctx.target.as_ref()?.endpoint_key(ctx.target_family?);
        let base = t
            .baseline
            .iter()
            .find(|b| b.key == key && now < b.at + FRESH)
            .map(|b| b.mean as u32);
        (base.is_some()
            || t.counter >= 63 && (0..2).any(|d| self.members[&w].recent(d, now).is_some()))
        .then_some((w, base))
    }
    pub(in crate::group) fn preview_calibration(
        &mut self,
        ids: impl Iterator<Item = Uuid>,
        ctx: &ScoreSelectionContext,
        now: Instant,
    ) -> Option<(Uuid, u64)> {
        let (w, _) = self.calibration_base(ctx, now)?;
        let t = self.live.tcp.as_ref()?;
        if t.preview.is_some_and(|(_, end)| now < end) {
            return None;
        }
        let mut candidates = [Uuid::nil(); HOT_MAX];
        let mut n = 0;
        for id in ids.filter(|&id| id != w && self.eligible(id, ctx, now)) {
            candidates[n] = id;
            n += 1;
        }
        let pool = &mut candidates[..n];
        pool.sort_unstable_by_key(|id| (self.latency(&self.members[id]), *id));
        let mut left = [2, 1];
        let members = &self.members;
        let mut choices = pool.iter().copied().filter(move |id| {
            let m = &members[id];
            let count = &mut left[usize::from(m.demoted.is_some())];
            if *count == 0 {
                return false;
            }
            *count -= 1;
            m.retry_after.is_none_or(|at| now >= at)
        });
        let count = choices.clone().count();
        let id = choices.nth((t.rr as usize).checked_rem(count)?)?;
        let token = self.next();
        self.live.tcp.as_mut()?.preview = Some((token, now + Duration::from_secs(2)));
        Some((id, token))
    }
    pub(in crate::group::score) fn commit_calibration(
        &mut self,
        id: Uuid,
        token: u64,
        ctx: &ScoreSelectionContext,
        now: Instant,
    ) -> Option<Calibration> {
        let (w, baseline) = self.calibration_base(ctx, now)?;
        if w == id
            || !self.eligible(id, ctx, now)
            || self.members[&id].retry_after.is_some_and(|t| now < t)
        {
            return None;
        }
        let t = self.live.tcp.as_mut()?;
        t.preview.take_if(|(no, end)| *no == token && now < *end)?;
        self.live.last_cal = Some(now);
        t.rr = t.rr.wrapping_add(1);
        t.counter = 0;
        Some(Calibration {
            baseline,
            reason: self.members[&id].demoted,
            round: self.members[&id].round_live,
        })
    }
    pub(in crate::group::score) fn ordinary(&mut self) {
        let t = self.live.tcp.get_or_insert_default();
        t.counter = (t.counter + 1).min(64);
    }
    fn recover(&mut self, id: Uuid, now: Instant) {
        let m = self.members.get_mut(&id).unwrap();
        m.demoted = None;
        m.round_live = 0;
        m.cooldown = None;
        let Some(w) = self.winner else { return };
        let old = self.latency(&self.members[&w]);
        if old != Duration::MAX && significantly_faster(self.latency(&self.members[&id]), old) {
            self.promote(id, ScoreSwitchReason::WavePromotion, now);
            self.live.live_verified_winner = Some(id);
        }
    }
    fn recover_reply(&mut self, id: Uuid, i: usize, now: Instant) -> bool {
        let m = self.members.get_mut(&id).unwrap();
        if matches!(m.demoted, Some(Reliability | Pressure))
            || m.demoted == Some(ExitFault) && i == 0
        {
            m.recovery_ok += 1;
            if m.recovery_ok >= 3 {
                self.recover(id, now);
            }
            return true;
        }
        false
    }
    fn challenge(&mut self, id: Uuid, reason: LiveDemotionReason, win: bool, now: Instant) {
        if win {
            self.members.get_mut(&id).unwrap().demoted = None;
            self.demote(self.winner.unwrap(), reason, now);
            self.promote(id, ScoreSwitchReason::SlowEscape, now);
            self.live.live_verified_winner = Some(id);
        } else {
            let m = self.members.get_mut(&id).unwrap();
            m.retry_after = Some(now + backoff(&mut m.retry_round, FRESH, 4));
        }
    }
    fn valid_pair(&self, id: Uuid, c: Calibration, now: Instant) -> bool {
        let m = &self.members[&id];
        self.canary.is_none()
            && self.quiet(now)
            && self.contains(id)
            && self.origin_hold_until.is_none_or(|end| now >= end)
            && m.promotable(now)
            && (m.demoted, m.round_live) == (c.reason, c.round)
    }
    fn compare_reply(
        &mut self,
        id: Uuid,
        c: Calibration,
        i: usize,
        ms: u32,
        now: Instant,
    ) -> Option<TrialOutcome> {
        if !self.valid_pair(id, c, now) {
            return None;
        }
        if !matches!(c.reason, None | Some(Ttfb)) {
            return self
                .recover_reply(id, i, now)
                .then_some(TrialOutcome::Success);
        }
        let base = c.baseline?;
        let slots = &mut self.live.tcp.as_mut().unwrap().slots;
        slots.retain(|p| now < p.at + FRESH);
        let same = |p: &Pairing| p.id == id && p.family == i;
        if !slots.iter().any(same) {
            slots.truncate(2);
            slots.insert(
                0,
                Pairing {
                    id,
                    family: i,
                    at: now,
                    pairs: Vec::with_capacity(3),
                },
            );
        }
        let p = slots.iter_mut().find(|p| same(p)).unwrap();
        p.pairs.push((base, ms));
        if p.pairs.len() == 3 {
            let old = quantile::<3>(p.pairs.iter().map(|p| p.0), 2);
            let new = quantile::<3>(p.pairs.iter().map(|p| p.1), 2);
            p.pairs.clear();
            let win = better(old, new, 70, 80);
            if win || c.reason.is_none() {
                self.challenge(id, Ttfb, win, now);
                if !win {
                    return Some(TrialOutcome::Failure);
                }
            } else if new * 100 <= old * 105 {
                self.recover(id, now);
            } else {
                self.demote(id, Ttfb, now);
                return Some(TrialOutcome::Failure);
            }
        }
        Some(TrialOutcome::Success)
    }
    pub(in crate::group::score) fn compare_rate(
        &mut self,
        id: Uuid,
        c: Calibration,
        rate: [Option<u64>; 2],
        final_sample: bool,
        now: Instant,
    ) -> Option<TrialOutcome> {
        let w = self.winner?;
        if !self.valid_pair(id, c, now) {
            return None;
        }
        let mut wins = 0;
        let mut loses = false;
        let mut passed = 0;
        let mut failed = 0;
        for (d, v) in rate.into_iter().enumerate() {
            let (Some(v), Some(wr)) = (v, self.members[&w].recent(d, now)) else {
                continue;
            };
            let v = v as f64;
            if outclasses(v, wr) {
                wins |= 1 << d;
            }
            loses |= v <= wr * 1.15;
            if fast(v, self.peak(d, now)) && !outclasses(wr, v) {
                passed |= 1 << d;
            } else {
                failed |= 1 << d;
            }
        }
        // A sole losing direction cannot decide a duplex calibration.
        if !final_sample
            && match c.reason {
                Some(Slow { dirs }) => dirs & !passed != 0,
                _ => wins == 0,
            }
        {
            return None;
        }
        if let Some(Slow { dirs }) = c.reason {
            let remaining = dirs & !passed;
            if remaining == 0 {
                self.recover(id, now);
            } else if failed & dirs != 0 {
                self.demote(id, Slow { dirs: remaining }, now);
                return Some(TrialOutcome::Failure);
            } else {
                self.members.get_mut(&id).unwrap().demoted = Some(Slow { dirs: remaining });
                if remaining == dirs {
                    return None;
                }
            }
        } else if c.reason.is_none() && (wins != 0 || loses) {
            self.challenge(id, Slow { dirs: wins }, wins != 0, now);
            if wins == 0 {
                return Some(TrialOutcome::Failure);
            }
        } else {
            return None;
        }
        Some(TrialOutcome::Success)
    }
    pub(super) fn peak(&self, d: usize, now: Instant) -> f64 {
        self.live.peak[d].map_or(0., |(v, at)| decay(v, at, now))
    }
    pub(super) fn escape_alt(&self, id: Uuid, now: Instant) -> Option<Uuid> {
        let candidates = self.alternatives(Some(id), now).filter(|(r, _)| {
            *r < Duration::MAX || self.dial_only && self.network == SelectionNetwork::Tcp
        });
        let Some(cluster) = self.cluster(id) else {
            return candidates.min().map(|(_, id)| id);
        };
        self.pick_alternative(candidates, Some(cluster))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn setup() -> (Score, [Uuid; 4], ScoreSelectionContext, Instant) {
        let ids = [1, 2, 3, 4].map(Uuid::from_u128);
        let now = Instant::now();
        let mut s = Score::new(SelectionNetwork::Tcp, ids);
        s.install(ids.map(|node| Slot { node, via: None }).into(), None, now);
        for (i, k) in ids.iter().enumerate() {
            s.members.get_mut(k).unwrap().rtt = Some(Duration::from_millis((i + 1) as u64 * 10));
        }
        let ctx = ScoreSelectionContext {
            target: Some(ScoreTarget::domain("live.test", 443)),
            target_family: Some(IpVersion::V6),
            ..ScoreSelectionContext::aggregate(
                SelectionNetwork::Tcp,
                ProbeDomain::Tcp,
                IpVersion::V4,
            )
        };
        (s, ids, ctx, now)
    }
    fn fund(s: &mut Score, ctx: &ScoreSelectionContext, now: Instant) {
        for _ in 0..31 {
            s.ordinary();
        }
        let t = s.live.tcp.as_mut().unwrap();
        t.record(
            ctx.target
                .as_ref()
                .unwrap()
                .endpoint_key(ctx.target_family.unwrap()),
            450,
            now,
        );
    }
    #[test]
    fn live_rank_preview_allocation_free_and_top_two_before_backoff() {
        if crate::bootstrap::run_global_test_in_child(
            "group::score::model::live::tests::live_rank_preview_allocation_free_and_top_two_before_backoff",
        ) {
            return;
        }
        let (mut s, ids, ctx, mut t) = setup();
        let [a, b, c, _] = ids;
        assert!(s.preview_calibration(ids.into_iter(), &ctx, t).is_none());
        assert!(s.live.tcp.is_none());
        // The counters are process-wide and libtest's main thread can allocate inside a
        // region; that only ever adds to a count. The fewest of several samples is the path's own.
        let mut fewest = (usize::MAX, usize::MAX, usize::MAX);
        for _ in 0..5 {
            (s, _, _, t) = setup();
            fund(&mut s, &ctx, t);
            let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
            for n in 0..100 {
                let now = t + Duration::from_secs(2 * n);
                assert_eq!(s.rank(&ids, &ctx, now), Some(a));
                assert_eq!(
                    s.preview_calibration(ids.into_iter(), &ctx, now).unwrap().0,
                    b
                );
                assert!(s.preview_calibration(ids.into_iter(), &ctx, now).is_none());
            }
            let d = region.change();
            fewest = fewest.min((d.allocations, d.reallocations, d.bytes_allocated));
        }
        assert_eq!(fewest, (0, 0, 0));
        for id in [b, c] {
            s.members.get_mut(&id).unwrap().retry_after = Some(t + FRESH);
        }
        assert!(
            s.preview_calibration(ids.into_iter(), &ctx, t + BACKOFF)
                .is_none()
        );
    }
    #[test]
    fn live_preview_requires_recent_same_family_or_rate_and_current_tenure() {
        let (mut s, ids, mut ctx, t) = setup();
        let [a, b, _, _] = ids;
        fund(&mut s, &ctx, t);
        ctx.target_family = Some(IpVersion::V4);
        assert!(s.preview_calibration(ids.into_iter(), &ctx, t).is_none());
        ctx.target_family = Some(IpVersion::V6);
        ctx.target = Some(ScoreTarget::domain("live.test", 80));
        for _ in 0..32 {
            s.ordinary();
        }
        s.live.peak[0] = Some((80. * MIB, t));
        assert!(s.preview_calibration(ids.into_iter(), &ctx, t).is_none());
        s.members.get_mut(&a).unwrap().rates[1] = Some((5. * MIB, t));
        let (_, first) = s.preview_calibration(ids.into_iter(), &ctx, t).unwrap();
        let later = t + Duration::from_secs(3);
        assert!(s.commit_calibration(b, first, &ctx, later).is_none());
        let (_, second) = s.preview_calibration(ids.into_iter(), &ctx, later).unwrap();
        assert!(s.commit_calibration(b, first, &ctx, later).is_none());
        assert_eq!(s.live.tcp.as_ref().unwrap().preview.unwrap().0, second);
        s.align_winner(b, later);
        s.align_winner(a, later);
        fund(&mut s, &ctx, later);
        assert!(s.commit_calibration(b, second, &ctx, later).is_none());
        let (_, third) = s.preview_calibration(ids.into_iter(), &ctx, later).unwrap();
        assert!(s.commit_calibration(b, third, &ctx, later).is_some());
        fund(&mut s, &ctx, later);
        assert!(
            s.preview_calibration(ids.into_iter(), &ctx, later)
                .is_none()
        );
        s.network_changed(later);
        assert!(s.live.tcp.is_none() && s.live.peak == [None; 2]);
        assert!(
            s.members
                .values()
                .all(|m| m.rtt.is_none() && m.rates == [None; 2])
        );
    }
    #[test]
    fn live_slow_recovery_requires_each_limited_direction_and_parity() {
        let (mut s, [a, b, _, _], _, now) = setup();
        s.members.get_mut(&a).unwrap().rates = [Some((60. * MIB, now)); 2];
        let rate = |m: u64| Some(m << 20);
        for (dirs, rates, remaining) in [
            (1, [rate(10), None], 1),
            (1, [None, rate(200)], 1),
            (3, [rate(50), Some(200_000)], 2),
            (3, [rate(10), None], 3),
            (3, [rate(50), rate(50)], 0),
        ] {
            let reason = Slow { dirs };
            s.demote(b, reason, now);
            let c = Calibration {
                baseline: None,
                reason: Some(reason),
                round: s.members[&b].round_live,
            };
            let due = s.members[&b].cooldown.unwrap();
            s.members.get_mut(&a).unwrap().rates = [Some((60. * MIB, due)); 2];
            s.compare_rate(b, c, rates, true, due);
            assert!(
                s.members[&b].demoted == (remaining != 0).then_some(Slow { dirs: remaining }),
                "still outclassed or unmeasured: {rates:?}"
            );
            assert_eq!(s.winner, Some(a));
        }
        for reason in [Ttfb, Reliability, ExitFault, Pressure] {
            s.demote(b, reason, now);
            let c = Calibration {
                baseline: Some(400),
                reason: Some(reason),
                round: s.members[&b].round_live,
            };
            s.compare_rate(b, c, [rate(200); 2], true, now + SLOW_HOLD);
            assert!(s.members[&b].demoted == Some(reason));
            assert_eq!(s.winner, Some(a));
        }
    }
    #[test]
    fn live_verified_rejects_pure_pullback_and_respects_two_way_slow() {
        let (mut s, [a, b, _, _], _, t) = setup();
        s.members.get_mut(&a).unwrap().rates = [Some((10. * MIB, t)); 2];
        s.compare_rate(
            b,
            Calibration {
                baseline: None,
                reason: None,
                round: 0,
            },
            [Some(60 << 20), Some(11 << 20)],
            true,
            t,
        );
        assert_eq!((s.winner, s.live.live_verified_winner), (Some(b), Some(b)));
        assert!(s.members[&a].demoted == Some(Slow { dirs: 1 }));
        for i in [610, 611] {
            let now = t + Duration::from_secs(i);
            s.wave(
                &[
                    (a, Duration::from_millis(5)),
                    (b, Duration::from_millis(100)),
                ],
                now,
                now,
                Default::default(),
            );
        }
        assert_eq!(s.winner, Some(b));
        s.closed_rate(b, 0, 1000, t + Duration::from_secs(612));
        s.closed_rate(b, 1, 10 << 20, t + Duration::from_secs(613));
        assert_eq!(
            s.members[&b].slow_votes.as_ref().unwrap()[0]
                .iter()
                .flatten()
                .count(),
            1
        );
        s.hold(t);
        s.closed_rate(b, 0, 20 << 20, t);
        s.hold(t + SLOW_HOLD);
        assert_eq!(s.origin_hold_until, Some(t + SLOW_HOLD * 3));
    }
    #[test]
    fn live_cohort_requires_signed_median_and_retrains_after_step() {
        let (mut s, [a, b, _, _], _, t) = setup();
        let samples = |x, y| [(a, Duration::from_millis(x)), (b, Duration::from_millis(y))];
        s.observe_wan(1, &samples(40, 40), t);
        s.observe_wan(1, &samples(20, 120), t);
        assert!(s.quiet(t));
        s.observe_wan(2, &samples(200, 200), t);
        assert!(s.quiet(t));
        s.observe_wan(2, &samples(260, 260), t);
        assert!(!s.quiet(t));
        s.observe_wan(2, &samples(260, 260), t + RECENT);
        assert!(s.quiet(t + RECENT));
        assert!(s.pressure(a, None, t));
        let loss = t + Duration::from_secs(5);
        assert!(!s.pressure(a, Some(loss), loss));
        assert_eq!(s.live.loss, Some(loss));
        assert!(s.pressure(a, None, loss + CANARY * 2));
        s.wave(
            &samples(100, 130),
            loss + CANARY * 2,
            loss + CANARY * 2,
            Default::default(),
        );
        assert_eq!(s.winner, Some(a));
    }
    #[test]
    fn live_window_rolls_and_degradation_compares_before_ewma() {
        let mut r = ReliabilityWindow::default();
        assert!(size_of::<ReliabilityWindow>() <= 8);
        r.push(true);
        for _ in 0..32 {
            r.push(false);
        }
        assert_eq!((r.bits, r.len), (0, 32));
        let now = Instant::now();
        let mut t = Tcp::default();
        for key in [1, 2] {
            for _ in 0..3 {
                t.record(key, 100, now);
            }
            t.record(key, 400, now);
        }
        assert!(t.trial(None, now).is_some());
        t.record(1, 100, now);
        assert!(t.trial(None, now).is_none());
        for k in 0..1000 {
            t.record(k, 90, now);
        }
        assert_eq!(t.baseline.len(), 64);
    }
    #[test]
    fn live_footprint() {
        use crate::test_support::ALLOCATOR;
        if crate::bootstrap::run_global_test_in_child(
            "group::score::model::live::tests::live_footprint",
        ) {
            return;
        }
        let ids: [_; 100] = std::array::from_fn(|n| Uuid::from_u128(n as u128 + 1));
        let at = Instant::now();
        let region = stats_alloc::Region::new(ALLOCATOR);
        let mut shards: Vec<_> = (0..20)
            .flat_map(|_| [SelectionNetwork::Tcp, SelectionNetwork::Udp])
            .map(|net| Score::new(net, ids))
            .collect();
        let used = || {
            let d = region.change();
            d.bytes_allocated - d.bytes_deallocated
        };
        let empty = used();
        let mut high = empty;
        for step in 0..10 {
            for s in &mut shards {
                let hot: Vec<_> = ids
                    .iter()
                    .cycle()
                    .skip(step * 11)
                    .take(11)
                    .map(|&node| Slot { node, via: None })
                    .collect();
                s.canary = None;
                s.install(hot, None, at);
                for i in 0..256 {
                    let id = s.hot[i % 11].node;
                    let ctx = ScoreSelectionContext {
                        target: Some(ScoreTarget::Socket(([127, 0, 0, 1], i as u16).into())),
                        target_family: Some(IpVersion::V6),
                        ..ScoreSelectionContext::aggregate(
                            s.network,
                            ProbeDomain::Tcp,
                            IpVersion::V6,
                        )
                    };
                    s.target_fault(id, &ctx, at);
                    if i < 22 {
                        s.exit_fault(id, &ctx, at);
                        s.exit_fault(
                            id,
                            &ScoreSelectionContext {
                                target_family: Some(IpVersion::V4),
                                ..ctx
                            },
                            at,
                        );
                    }
                }
                assert!(s.faults.len() <= 24);
                if s.network == SelectionNetwork::Tcp {
                    let t = s.live.tcp.get_or_insert_default();
                    for k in 0..64 {
                        t.record(k, 400, at);
                    }
                    t.degraded = (0..4).map(|k| (k, at)).collect();
                    t.slots = (0..3)
                        .map(|i| Pairing {
                            id: ids[i],
                            family: 0,
                            at,
                            pairs: vec![(400, 200); 3],
                        })
                        .collect();
                    s.canary = Some(Box::new(Canary {
                        id: 1,
                        opened: at,
                        candidate: s.hot[0].node,
                        previous: s.hot[1].node,
                        flows: 4,
                        kind: CanaryKind::Ttfb {
                            previous: vec![(1, 900); 16],
                            current: vec![(1, 100); 5],
                        },
                    }));
                } else {
                    assert!(s.live.tcp.is_none());
                }
            }
            high = high.max(used());
            if step == 0 {
                println!("full={high}");
            }
        }
        println!(
            "Score={} Member={} Admitted={} empty={empty} rotated={} high={high}",
            size_of::<Score>(),
            size_of::<Member>(),
            size_of::<flow::Admitted>(),
            used()
        );
        assert!(high >= empty);
    }

    #[test]
    fn live_calibration_pairing_is_fenced_by_family_tenure_and_reason() {
        let (mut s, ids, ctx, t) = setup();
        let [a, b, _, _] = ids;
        for (i, family) in [0, 1, 0, 0].into_iter().enumerate() {
            fund(&mut s, &ctx, t);
            let c = Calibration {
                baseline: Some(420),
                reason: None,
                round: 0,
            };
            s.compare_reply(b, c, family, 110, t);
            if i == 3 {
                break;
            }
            assert_eq!(s.winner, Some(a));
            let n = s
                .live
                .tcp
                .as_ref()
                .unwrap()
                .slots
                .iter()
                .map(|p| p.pairs.len())
                .sum::<usize>();
            assert!(n <= 3);
            if n == 3 {
                assert_eq!(s.winner, Some(a));
            }
        }
        assert_eq!(s.winner, Some(b));
        assert_eq!(s.live.live_verified_winner, Some(b));
        assert_eq!(s.members[&a].demoted, Some(Ttfb));
        assert!(s.live.tcp.is_none());
        let later = t + SLOW_HOLD;
        s.settle_expired_canary(later);
        fund(&mut s, &ctx, later);
        let c = Calibration {
            baseline: Some(200),
            reason: Some(Ttfb),
            round: 1,
        };
        for _ in 0..3 {
            s.compare_reply(a, c, 0, 205, later);
        }
        assert!(s.members[&a].demoted.is_none());
        assert_eq!(s.winner, Some(b));
        for reason in [Reliability, ExitFault, Pressure] {
            s.demote(a, reason, t);
            let c = Calibration {
                reason: Some(reason),
                ..c
            };
            for _ in 0..2 {
                s.compare_reply(a, c, 0, 10, later);
            }
            assert_eq!(s.members[&a].demoted, Some(reason));
            assert!(
                s.live
                    .tcp
                    .as_ref()
                    .unwrap()
                    .slots
                    .iter()
                    .all(|p| p.pairs.is_empty())
            );
            s.compare_reply(a, c, 0, 10, later);
            assert!(s.members[&a].demoted.is_none());
            assert_eq!(s.winner, Some(b));
        }
    }

    #[test]
    fn live_udp_single_flow_does_not_earn_three_recoveries() {
        use honk_config::group::{Group, GroupPolicy};
        use honk_config::node::Node;
        let nodes = [1, 2].map(|id| Node {
            id: Uuid::from_u128(id),
            name: id.to_string(),
            ..Default::default()
        });
        let g = Group {
            name: "g".into(),
            nodes: nodes.iter().map(|n| n.id).collect(),
            policy: GroupPolicy::Score,
            ..Default::default()
        };
        let manager = GroupManager::new(&[g], &nodes);
        let (_, _, mut ctx, _) = setup();
        ctx.target_family = Some(IpVersion::V4);
        ctx.network = SelectionNetwork::Udp;
        ctx.probe_domain = ProbeDomain::DataUdp;
        let id = manager.selection_plan_for_target("g", &ctx).entries[0]
            .node
            .id;
        let shard = manager.shard("g", ctx.network).unwrap();
        let now = Instant::now();
        for reason in [Reliability, ExitFault, Pressure] {
            shard.lock().demote(id, reason, now);
            for (i, domain) in [
                ProbeDomain::DataUdp,
                ProbeDomain::DnsUdp,
                ProbeDomain::DataUdp,
                ProbeDomain::DataUdp,
            ]
            .into_iter()
            .enumerate()
            {
                ctx.probe_domain = domain;
                let f = manager
                    .score_route_for_group("g", id, ctx.clone())
                    .unwrap()
                    .admit(now)
                    .unwrap();
                for _ in 0..3 {
                    f.replied(now);
                }
                assert_eq!(
                    shard.lock().members[&id].demoted,
                    (i != 3).then_some(reason)
                );
            }
        }
    }
}
