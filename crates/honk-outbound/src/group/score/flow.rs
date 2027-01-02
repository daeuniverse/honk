use super::*;
use crate::proxy::PacketRejection;
use std::sync::{OnceLock, atomic::AtomicU8};

static NEXT_FLOW: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::group) enum PoolBinding {
    Exempt,
    Member,
    Relay(Option<u64>),
    Projected,
    Anchored(model::Slot),
}

#[derive(Debug, thiserror::Error)]
#[error("selected Score path requires foreground admission")]
pub struct SpeculativeIneligible;

struct Scope {
    attribution: ScoreAttribution,
    shards: Shards,
    binding: PoolBinding,
    tripped_fallback: bool,
}
struct Path {
    scopes: Box<[Scope]>,
    owner: Arc<ScoreAuthority>,
    registry: Arc<ScoreRegistry>,
    original: Arc<AtomicBool>,
}

#[derive(Default)]
struct Admission {
    claimed: AtomicBool,
    complete: AtomicBool,
    rebound: bool,
}

/// A selected route captures actual subgroup edges; a retry shares only the original business identity.
#[derive(Clone)]
pub struct ScoreRoute {
    path: Arc<Path>,
    context: ScoreSelectionContext,
    admission: Arc<Admission>,
}
impl std::fmt::Debug for ScoreRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScoreRoute")
            .field("network", &self.context.network)
            .finish_non_exhaustive()
    }
}
impl GroupManager {
    pub(in crate::group) fn score_route<'a>(
        &self,
        groups: impl Iterator<Item = (&'a str, PoolBinding, bool)>,
        id: Uuid,
        context: &ScoreSelectionContext,
        original: &mut Option<Arc<AtomicBool>>,
    ) -> Option<ScoreRoute> {
        let scopes: Box<[_]> = groups
            .filter_map(|(group, binding, tripped_fallback)| {
                Some(Scope {
                    attribution: ScoreAttribution {
                        group: group.to_owned(),
                        node_id: id,
                    },
                    shards: self.groups.get(group)?.score.clone()?,
                    binding,
                    tripped_fallback,
                })
            })
            .collect();
        (!scopes.is_empty()).then(|| ScoreRoute {
            path: Arc::new(Path {
                scopes,
                owner: self.score_authority.clone(),
                registry: self.score_state.clone(),
                original: original
                    .get_or_insert_with(|| Arc::new(AtomicBool::new(false)))
                    .clone(),
            }),
            context: context.clone(),
            admission: Arc::default(),
        })
    }
    pub fn score_route_for_node(
        &self,
        id: Uuid,
        context: ScoreSelectionContext,
    ) -> Option<ScoreRoute> {
        self.score_route(
            self.groups
                .values()
                .filter(|g| g.score.is_some() && self.group_reaches_node(&g.group.name, id))
                .map(|g| (g.group.name.as_str(), PoolBinding::Exempt, false)),
            id,
            &context,
            &mut None,
        )
    }
    pub fn score_route_for_group(
        &self,
        group: &str,
        id: Uuid,
        context: ScoreSelectionContext,
    ) -> Option<ScoreRoute> {
        self.score_route(
            std::iter::once((group, PoolBinding::Exempt, false)),
            id,
            &context,
            &mut None,
        )
    }
}
impl ScoreRoute {
    pub fn is_current(&self) -> bool {
        self.path.owner.active.load(Ordering::Acquire)
    }
    /// Only a path selected by the all-tripped walk can retry through another open circuit.
    pub fn is_tripped_fallback(&self) -> bool {
        self.path.scopes.iter().any(|s| s.tripped_fallback)
    }
    pub fn context(&self) -> &ScoreSelectionContext {
        &self.context
    }
    pub fn attributions(&self) -> impl ExactSizeIterator<Item = &ScoreAttribution> {
        self.path.scopes.iter().map(|s| &s.attribution)
    }
    pub fn origin(&self) -> Result<Self, PacketRejection> {
        self.admission
            .complete
            .load(Ordering::Acquire)
            .then(|| self.clone())
            .ok_or(PacketRejection::Cancelled)
    }
    pub(super) fn original_id(&self) -> Arc<AtomicBool> {
        self.path.original.clone()
    }
    pub fn rebind(&self, context: ScoreSelectionContext) -> Result<Self, PacketRejection> {
        self.origin()?;
        Ok(Self {
            path: self.path.clone(),
            context,
            admission: Arc::new(Admission {
                rebound: true,
                ..Default::default()
            }),
        })
    }
    pub fn speculate(&self, started: Instant) -> Result<SpeculativeScore, SpeculativeIneligible> {
        let _publication = self.path.registry.current.lock();
        let scopes = self
            .path
            .scopes
            .iter()
            .map(|scope| {
                let shard = &scope.shards[self.context.network.slot()];
                let s = shard.lock();
                let node = scope.attribution.node_id;
                let member = s.members.get(&node).ok_or(SpeculativeIneligible)?;
                if !s.current(&self.path.owner)
                    || matches!(
                        scope.binding,
                        PoolBinding::Projected
                            | PoolBinding::Anchored(_)
                            | PoolBinding::Relay(Some(_))
                    )
                    || !s.contains(node)
                    || !member.closed()
                    || s.canary_id(node, started).is_some()
                {
                    return Err(SpeculativeIneligible);
                }
                Ok(Admitted::new(shard, node, member.incarnation, s.tenure))
            })
            .collect::<Result<_, _>>()?;
        Ok(SpeculativeScore(ScoreFlow::new(self, started, scopes)))
    }

    pub fn admit(&self, now: Instant) -> Result<ScoreFlow, PacketRejection> {
        if self.admission.claimed.swap(true, Ordering::AcqRel) {
            return Err(PacketRejection::Cancelled);
        }
        let mut reservations = CanaryReservations {
            scopes: Vec::with_capacity(self.path.scopes.len()),
            fallback_writes: Vec::new(),
        };
        for (index, scope) in self.path.scopes.iter().enumerate() {
            let shard = &scope.shards[self.context.network.slot()];
            let mut s = shard.lock();
            let node = scope.attribution.node_id;
            let allowed = match &scope.binding {
                PoolBinding::Exempt => true,
                PoolBinding::Anchored(slot) => {
                    s.hot.contains(slot) && s.permits_alias(slot, node, &self.context, now)
                }
                _ => s.contains(node),
            };
            if !s.current(&self.path.owner) || !allowed {
                return Err(PacketRejection::Cancelled);
            }
            s.settle_expired_canary(now);
            // Selector ancestors add no Score scope. A ticket requires exactly one.
            let mut calibration = None;
            if let PoolBinding::Relay(token) = scope.binding
                && self.path.scopes.len() == 1
                && !self.admission.rebound
            {
                if let Some(token) = token {
                    calibration = Some(
                        s.commit_calibration(node, token, &self.context, now)
                            .ok_or(PacketRejection::Cancelled)?,
                    );
                } else if s.winner == Some(node) && s.members[&node].closed() {
                    s.ordinary();
                }
            }
            let reservation = s
                .admit(node, now, scope.tripped_fallback)
                .ok_or(PacketRejection::Cancelled)?;
            if let Some((previous, at)) = reservation.fallback
                && index + 1 < self.path.scopes.len()
            {
                reservations.fallback_writes.push((index, previous, at));
            }
            reservations.scopes.push(Admitted {
                calibration,
                lease: reservation.lease,
                canary: reservation.canary,
                tripped_fallback: reservation.fallback.is_some(),
                ..Admitted::new(shard, node, s.members[&node].incarnation, s.tenure)
            });
        }
        let flow = ScoreFlow::new(self, now, std::mem::take(&mut reservations.scopes));
        flow.count_start();
        self.admission.complete.store(true, Ordering::Release);
        Ok(flow)
    }
}

pub(super) struct Reservation {
    pub(super) lease: Option<(u64, u64)>,
    pub(super) canary: Option<u64>,
    pub(super) fallback: Option<(Option<Instant>, Instant)>,
}

// Keep undo data only while a later scope can still refuse admission.
struct CanaryReservations {
    scopes: Vec<Admitted>,
    fallback_writes: Vec<(usize, Option<Instant>, Instant)>,
}

impl Drop for CanaryReservations {
    fn drop(&mut self) {
        if self.scopes.is_empty() {
            return;
        }
        for &(index, previous, at) in &self.fallback_writes {
            let scope = &self.scopes[index];
            let mut s = scope.shard.lock();
            if let Some(m) = s.members.get_mut(&scope.node)
                && m.incarnation == scope.incarnation
                && m.recovery_tried_at == Some(at)
            {
                m.recovery_tried_at = previous;
            }
        }
        for scope in &self.scopes {
            if let Some(id) = scope.canary {
                scope.shard.lock().release_canary(id);
            }
            if let Some(lease) = scope.lease {
                scope.shard.lock().release(scope.node, lease);
            }
        }
    }
}

pub(super) struct Admitted {
    shard: Arc<Mutex<Score>>,
    pub(super) node: Uuid,
    incarnation: u64,
    pub(super) lease: Option<(u64, u64)>,
    pub(super) canary: Option<u64>,
    pub(super) tripped_fallback: bool,
    pub(super) tenure: u64,
    pub(super) calibration: Option<model::Calibration>,
    fast_seen: AtomicBool,
    consumed: OnceLock<Arc<AtomicU8>>,
    rate_settled: AtomicBool,
    trial_settled: AtomicBool,
}

impl Admitted {
    fn new(shard: &Arc<Mutex<Score>>, node: Uuid, incarnation: u64, tenure: u64) -> Self {
        Self {
            shard: shard.clone(),
            node,
            incarnation,
            tenure,
            calibration: None,
            lease: None,
            canary: None,
            tripped_fallback: false,
            fast_seen: AtomicBool::new(false),
            consumed: OnceLock::new(),
            rate_settled: AtomicBool::new(false),
            trial_settled: AtomicBool::new(false),
        }
    }
    fn is_live_tenure(&self, s: &Score) -> bool {
        self.lease.is_none()
            && !self.tripped_fallback
            && self.tenure == s.tenure
            && s.members[&self.node].closed()
    }

    fn current(&self, s: &Score) -> bool {
        !s.retired
            && s.members
                .get(&self.node)
                .is_some_and(|m| m.incarnation == self.incarnation)
    }

    fn compare(
        &self,
        s: &mut Score,
        c: model::Calibration,
        rates: &[AtomicU64; 2],
        closing: bool,
        now: Instant,
    ) {
        let rates = rates
            .each_ref()
            .map(|v| Some(v.load(Ordering::Relaxed)).filter(|v| *v != 0));
        if !self.rate_settled.load(Ordering::Relaxed)
            && rates != [None; 2]
            && let Some(result) = s.compare_rate(
                self.node,
                c,
                rates,
                closing || rates.iter().all(Option::is_some),
                now,
            )
        {
            self.rate_settled.store(true, Ordering::Relaxed);
            self.settle_trial(s, result);
        }
    }

    // Reply, transfer and close may all have a verdict for the same admission.
    pub(super) fn settle_trial(&self, s: &mut Score, outcome: model::TrialOutcome) {
        if !self.trial_settled.swap(true, Ordering::Relaxed) {
            s.record_trial(outcome);
        }
    }
}

/// Dropping a speculative attempt publishes no business evidence.
pub struct SpeculativeScore(ScoreFlow);

impl SpeculativeScore {
    pub fn settle(
        self,
        outcome: ScoreOutcome,
        setup: Option<Instant>,
        tx: Option<Instant>,
        rx: Option<Instant>,
        finished: Instant,
    ) -> bool {
        let flow = self.0;
        let registry = flow.route.path.registry.clone();
        let _publication = registry.current.lock();
        if !flow.route.is_current()
            || !flow.scopes.iter().all(|scope| {
                let s = scope.shard.lock();
                s.current(&flow.route.path.owner)
                    && s.members
                        .get(&scope.node)
                        .is_some_and(|m| m.incarnation == scope.incarnation)
            })
        {
            return false;
        }
        let reply =
            rx.filter(|rx| setup.is_some_and(|at| at <= *rx) && tx.is_some_and(|at| at <= *rx));
        if outcome == ScoreOutcome::Success {
            let Some(at) = reply else {
                return false;
            };
            flow.count_start();
            flow.replied_timed(at, None);
        }
        flow.finish(outcome, setup.is_some(), reply.is_some(), finished);
        true
    }
}

/// Owns the admitted shard leases, not I/O progress. Dropping it cannot release a replacement lease.
pub struct ScoreFlow {
    flow_id: u64,
    trial_rates: [AtomicU64; 2],
    route: ScoreRoute,
    started: Instant,
    scopes: Vec<Admitted>,
    replied: AtomicBool,
}
impl ScoreFlow {
    fn new(route: &ScoreRoute, started: Instant, scopes: Vec<Admitted>) -> Self {
        Self {
            route: route.clone(),
            started,
            scopes,
            flow_id: NEXT_FLOW.fetch_add(1, Ordering::Relaxed),
            trial_rates: Default::default(),
            replied: AtomicBool::new(false),
        }
    }
    fn count_start(&self) {
        let first = !self.route.path.original.swap(true, Ordering::AcqRel);
        if first {
            self.route
                .path
                .registry
                .starts
                .fetch_add(1, Ordering::Relaxed);
        }
        self.each(|s, _, scope| {
            s.recovery_starts += u64::from(scope.lease.is_some());
            if first {
                s.starts += 1;
            } else {
                s.retries += 1;
            }
        });
    }

    fn each(&self, mut f: impl FnMut(&mut Score, Uuid, &Admitted)) {
        for scope in &self.scopes {
            let mut s = scope.shard.lock();
            if scope.current(&s) {
                f(&mut s, scope.node, scope);
            }
        }
    }
    pub fn origin(&self) -> ScoreRoute {
        self.route.clone()
    }
    pub fn replied(&self, at: Instant) {
        self.replied_timed(at, None);
    }
    fn live(&self, mut apply: impl FnMut(&mut Score, Uuid, &Admitted)) {
        self.each(|s, id, a| {
            if a.is_live_tenure(s) {
                apply(s, id, a);
            }
        });
    }
    pub fn replied_timed(&self, at: Instant, ttfb: Option<Duration>) {
        let ctx = &self.route.context;
        if ctx.target.is_some() && !self.replied.swap(true, Ordering::Relaxed) {
            self.live(|s, _, a| s.evidence(a, ctx, ttfb, at));
        }
    }
    pub fn network(&self) -> SelectionNetwork {
        self.route.context.network
    }
    pub fn is_calibration(&self) -> bool {
        self.scopes.first().is_some_and(|a| a.calibration.is_some())
    }
    /// A completed sustained window, in bytes/s. Direction 0 is upload, 1 download.
    pub fn rate_dir(&self, dir: usize, bytes_per_sec: u64, now: Instant) {
        let host = self
            .route
            .context
            .target
            .as_ref()
            .map(ScoreTarget::host_key);
        self.live(|s, id, scope| {
            if let Some(c) = scope.calibration {
                // Calibration compares against the incumbent without training ordinary rates.
                if self.trial_rates[dir].load(Ordering::Relaxed) == 0 {
                    self.trial_rates[dir].store(bytes_per_sec, Ordering::Relaxed);
                    scope.compare(s, c, &self.trial_rates, false, now);
                }
            } else {
                s.transfer_flow(
                    id,
                    dir,
                    bytes_per_sec,
                    (self.flow_id, host, now),
                    &scope.fast_seen,
                    &scope.consumed,
                );
            }
        });
    }
    pub fn fresh_dial(&self, rtt: Duration, now: Instant) {
        self.live(|s, id, a| {
            if a.calibration.is_none() {
                s.dial(id, rtt, now);
            }
        });
    }
    /// A clean TCP FIN after accepted TX, or a DataUdp timeout after an accepted send.
    pub fn unanswered(mut self, now: Instant) {
        let tcp = self.route.context.network == SelectionNetwork::Tcp;
        let outcome = if tcp {
            ScoreOutcome::Cancelled
        } else {
            ScoreOutcome::Timeout
        };
        let eligible = tcp || self.route.context.probe_domain == ProbeDomain::DataUdp;
        self.complete(
            outcome,
            eligible && !self.replied.load(Ordering::Relaxed),
            now,
        );
    }
    pub fn finish(mut self, outcome: ScoreOutcome, setup: bool, confirmed: bool, now: Instant) {
        use ScoreOutcome::*;
        let outcome = match outcome {
            Success if !confirmed => Cancelled,
            Timeout | Io(_) | Other if !setup => NodeFailure,
            other => other,
        };
        self.complete(outcome, false, now);
    }
    fn retain_leases(&mut self) {
        self.scopes.retain(|scope| {
            if scope.calibration.is_some() {
                if !scope.trial_settled.load(Ordering::Relaxed) {
                    scope.settle_trial(&mut scope.shard.lock(), model::TrialOutcome::Cancelled);
                }
            } else if scope.lease.is_none()
                && !scope.tripped_fallback
                && let Some(m) = scope.shard.lock().members.get_mut(&scope.node)
            {
                m.remove_vote(self.flow_id);
            }
            scope.lease.is_some()
        });
    }
    fn complete(&mut self, outcome: ScoreOutcome, empty: bool, now: Instant) {
        if outcome == ScoreOutcome::Shutdown {
            self.retain_leases();
        }
        let mut wake_recovery = false;
        for scope in self.scopes.drain(..) {
            let mut s = scope.shard.lock();
            if scope.current(&s) {
                if let Some(c) = scope.calibration
                    && scope.is_live_tenure(&s)
                {
                    scope.compare(&mut s, c, &self.trial_rates, true, now);
                }
                let udp_was_closed = s.network == SelectionNetwork::Udp
                    && s.members
                        .get(&scope.node)
                        .is_some_and(model::Member::closed);
                s.settle(
                    &scope,
                    &self.route.context,
                    (outcome, empty),
                    self.started,
                    now,
                );
                // A circuit trip or reliability failover invalidates the old tenure's vote.
                if scope.calibration.is_none()
                    && scope.is_live_tenure(&s)
                    && !scope.fast_seen.load(Ordering::Relaxed)
                {
                    s.close_votes(scope.node, self.flow_id, now);
                } else if outcome != ScoreOutcome::Shutdown {
                    s.try_slow_escape(now);
                }
                wake_recovery |=
                    udp_was_closed && s.members.get(&scope.node).is_some_and(|m| !m.closed());
            } else if scope.calibration.is_some() {
                // A stale admission still owns its trial, never the new member's health.
                scope.settle_trial(&mut s, model::TrialOutcome::Cancelled);
            }
        }
        if wake_recovery {
            self.route.path.owner.notify_health_changed();
        }
    }
}

impl Drop for ScoreFlow {
    fn drop(&mut self) {
        self.retain_leases();
        if !self.scopes.is_empty() {
            self.complete(
                ScoreOutcome::Cancelled,
                false,
                Instant::now().max(self.started),
            );
        }
    }
}
