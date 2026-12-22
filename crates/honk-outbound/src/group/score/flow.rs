use super::*;
use crate::proxy::PacketRejection;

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
                Ok(Admitted {
                    shard: shard.clone(),
                    node,
                    incarnation: member.incarnation,
                    tenure: s.tenure,
                    calibration: None,
                    trial_settled: AtomicBool::new(false),
                    lease: None,
                    canary: None,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(SpeculativeScore(ScoreFlow {
            route: self.clone(),
            replied: AtomicBool::new(false),
            started,
            scopes,
        }))
    }

    pub fn admit(&self, now: Instant) -> Result<ScoreFlow, PacketRejection> {
        if self.admission.claimed.swap(true, Ordering::AcqRel) {
            return Err(PacketRejection::Cancelled);
        }
        let mut reservations = CanaryReservations(Vec::with_capacity(self.path.scopes.len()));
        for scope in &self.path.scopes {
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
            let (lease, canary) = s
                .admit(node, now, scope.tripped_fallback)
                .ok_or(PacketRejection::Cancelled)?;
            reservations.0.push(Admitted {
                shard: shard.clone(),
                node,
                incarnation: s.members[&node].incarnation,
                tenure: s.tenure,
                calibration,
                trial_settled: AtomicBool::new(false),
                lease: lease.map(|id| (id, s.lease_epoch)),
                canary,
            });
        }
        let flow = ScoreFlow {
            route: self.clone(),
            replied: AtomicBool::new(false),
            started: now,
            scopes: std::mem::take(&mut reservations.0),
        };
        flow.count_start();
        self.admission.complete.store(true, Ordering::Release);
        Ok(flow)
    }
}

// Borrow the eventual flow's slots for rollback; admission takes one shard lock at a time.
struct CanaryReservations(Vec<Admitted>);

impl Drop for CanaryReservations {
    fn drop(&mut self) {
        for scope in &self.0 {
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
    pub(super) tenure: u64,
    pub(super) calibration: Option<model::Calibration>,
    trial_settled: AtomicBool,
}

impl Admitted {
    fn current(&self, s: &Score) -> bool {
        !s.retired
            && s.members
                .get(&self.node)
                .is_some_and(|m| m.incarnation == self.incarnation)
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
    route: ScoreRoute,
    started: Instant,
    scopes: Vec<Admitted>,
    replied: AtomicBool,
}
impl ScoreFlow {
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
            if a.lease.is_none() && a.tenure == s.tenure && s.members[&id].closed() {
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
    pub fn rate(&self, sample: [Option<u64>; 2], distinct: bool, now: Instant) {
        let host = self
            .route
            .context
            .target
            .as_ref()
            .map(ScoreTarget::host_key);
        self.live(|s, id, a| match a.calibration {
            Some(c) if distinct => {
                if let Some(result) = s.compare_rate(id, c, sample, now) {
                    a.settle_trial(s, result);
                }
            }
            None => s.transfer_with_host(id, sample, distinct, host, now),
            _ => (),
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
            if scope.calibration.is_some() && !scope.trial_settled.load(Ordering::Relaxed) {
                scope.settle_trial(&mut scope.shard.lock(), model::TrialOutcome::Cancelled);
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
