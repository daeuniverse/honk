use super::*;
use crate::proxy::PacketRejection;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::group) enum PoolBinding {
    Exempt,
    Member,
    Projected,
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
        self.path.owner.0.load(Ordering::Acquire)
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
            admission: Arc::default(),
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
                    || scope.binding == PoolBinding::Projected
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
                    lease: None,
                    canary: None,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(SpeculativeScore(ScoreFlow {
            route: self.clone(),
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
            if !s.current(&self.path.owner)
                || scope.binding != PoolBinding::Exempt && !s.contains(node)
            {
                return Err(PacketRejection::Cancelled);
            }
            let (lease, canary) = s
                .admit(node, now, scope.tripped_fallback)
                .ok_or(PacketRejection::Cancelled)?;
            reservations.0.push(Admitted {
                shard: shard.clone(),
                node,
                incarnation: s.members[&node].incarnation,
                lease: lease.map(|id| HalfOpenLease {
                    shard: shard.clone(),
                    node,
                    id,
                    epoch: s.lease_epoch,
                }),
                canary,
            });
        }
        let flow = ScoreFlow {
            route: self.clone(),
            started: now,
            scopes: reservations.disarm(),
        };
        flow.count_start();
        self.admission.complete.store(true, Ordering::Release);
        Ok(flow)
    }
}

// Borrow the eventual flow's slots for rollback; admission takes one shard lock at a time.
struct CanaryReservations(Vec<Admitted>);

impl CanaryReservations {
    fn disarm(mut self) -> Vec<Admitted> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for CanaryReservations {
    fn drop(&mut self) {
        for scope in &self.0 {
            if let Some(id) = scope.canary {
                scope.shard.lock().release_canary(id);
            }
        }
    }
}

struct HalfOpenLease {
    shard: Arc<Mutex<Score>>,
    node: Uuid,
    id: u64,
    epoch: u64,
}
impl Drop for HalfOpenLease {
    fn drop(&mut self) {
        self.shard.lock().release(self.node, self.id);
    }
}
struct Admitted {
    shard: Arc<Mutex<Score>>,
    node: Uuid,
    incarnation: u64,
    lease: Option<HalfOpenLease>,
    canary: Option<u64>,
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
            flow.replied(at);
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
            if !s.retired
                && s.members
                    .get(&scope.node)
                    .is_some_and(|m| m.incarnation == scope.incarnation)
            {
                f(&mut s, scope.node, scope);
            }
        }
    }
    pub fn origin(&self) -> ScoreRoute {
        self.route.clone()
    }
    pub fn replied(&self, at: Instant) {
        if self.route.context.target.is_some() {
            self.each(|s, id, _| s.reply(id, at));
        }
    }
    pub fn rate(&self, sample: [Option<u64>; 2], distinct: bool, now: Instant) {
        self.each(|s, id, _| s.transfer(id, sample, distinct, now));
    }
    pub fn fresh_dial(&self, rtt: Duration, now: Instant) {
        self.each(|s, id, _| s.dial(id, rtt, now));
    }
    pub fn finish(self, outcome: ScoreOutcome, setup: bool, confirmed: bool, now: Instant) {
        self.each(|s, id, scope| {
            let lease = scope.lease.as_ref().map(|l| (l.id, l.epoch));
            match outcome {
                ScoreOutcome::Success if confirmed => s.success(id, lease, self.started),
                ScoreOutcome::NodeFailure | ScoreOutcome::SharedNodeFailure(_) => s.hard_failure(
                    id,
                    match outcome {
                        ScoreOutcome::SharedNodeFailure(ep) => Some(ep),
                        _ => None,
                    },
                    lease,
                    scope.canary,
                    self.started,
                    now,
                ),
                ScoreOutcome::Timeout | ScoreOutcome::Io(_) | ScoreOutcome::Other if !setup => {
                    s.hard_failure(id, None, lease, scope.canary, self.started, now);
                }
                ScoreOutcome::TargetFailure
                | ScoreOutcome::Timeout
                | ScoreOutcome::Io(_)
                | ScoreOutcome::Other => s.target_fault(id, &self.route.context, now),
                ScoreOutcome::Success
                | ScoreOutcome::Rejected
                | ScoreOutcome::Cancelled
                | ScoreOutcome::Shutdown
                | ScoreOutcome::RouteFailure => {}
            }
        });
    }
}
