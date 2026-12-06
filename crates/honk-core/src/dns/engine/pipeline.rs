use tracing::debug;

use super::{DnsEngine, PreparedQuery};
use crate::dns::cache::{CacheKey, OperationKind, PublicationEpoch};
use crate::dns::forwarder::{
    CacheAccess, DnsForwardError, DnsForwarder, HostsResolution, ResolveMode, ResolveOptions,
    is_filtered_qtype,
};
use crate::dns::outcome::{DnsOutcome, OutcomeStatus};
use crate::dns::planner::{RequestPlan, RequestScope, UpstreamTag};
use crate::dns::query::{DnsRequestMeta, IngressProfile};
use crate::dns::singleflight::{FlightKey, FlightLeader, FlightRole};

mod cache;
mod flight {
    use std::sync::Arc;

    use super::{CacheAccess, ExecutionContext, cache};
    use crate::dns::forwarder::DnsForwardError;
    use crate::dns::outcome::{
        DnsOutcome, EffectiveExpiry, OutcomeStatus, ProjectionLifetime, Provenance, ResponseClass,
    };
    use crate::dns::singleflight::{FlightAnswer, FlightLeader};

    pub(super) fn publish_outcome(leader: FlightLeader, outcome: DnsOutcome) -> DnsOutcome {
        if let Some(template) = outcome.template() {
            leader.publish(|| {
                Ok(Arc::new(FlightAnswer {
                    template: template.clone(),
                    // A waiter without a cache hit receives this template, not the leader's cache policy.
                    projection_expires_at: outcome
                        .projection_lifetime()
                        .map(|lifetime| lifetime.expires_at)
                        .or_else(|| {
                            (outcome.status() == OutcomeStatus::Accepted
                                && outcome.response_class() == ResponseClass::Positive
                                && outcome.provenance() != Provenance::Stale
                                && !crate::dns::response::is_truncated(outcome.reusable()))
                            .then(|| {
                                ProjectionLifetime::from_wire(
                                    outcome.reusable(),
                                    tokio::time::Instant::now(),
                                )
                                .expires_at
                            })
                        }),
                    provenance: outcome.provenance(),
                    final_upstream: outcome.final_upstream().map(Into::into),
                }))
            });
        }
        outcome
    }

    pub(super) async fn waiter_outcome(
        context: &ExecutionContext<'_>,
        answer: Arc<FlightAnswer>,
    ) -> Result<DnsOutcome, DnsForwardError> {
        if context.options.cache == CacheAccess::Normal
            && let Some(outcome) = cache::lookup(context, false).await?
        {
            return Ok(outcome);
        }
        let lifetime = answer
            .projection_expires_at
            .map(|expires_at| ProjectionLifetime {
                expires_at,
                source: crate::dns::outcome::ProjectionSource::SharedFlight,
            });
        context
            .forwarder
            .outcome_from_wire(
                context.engine,
                context.prepared,
                answer.template.wire(),
                None,
                OutcomeStatus::Accepted,
                answer.provenance,
                EffectiveExpiry::do_not_cache(),
                None,
                answer.final_upstream.clone(),
                Vec::new(),
                context.mode,
            )
            .map(|outcome| outcome.with_projection_lifetime(lifetime))
    }
}
mod operation;
mod plan {
    use super::super::{DnsEngine, EngineError, PreparedQuery};
    use crate::dns::forwarder::{DnsForwardError, DnsForwarder, ResolveMode, make_empty_response};
    use crate::dns::outcome::{DnsOutcome, EffectiveExpiry, OutcomeStatus, Provenance};
    use crate::dns::planner::{RequestPlan, RequestScope, UpstreamTag};

    pub(super) fn request_exchange(
        prepared: &PreparedQuery,
    ) -> Result<(UpstreamTag, &RequestScope), DnsForwardError> {
        match prepared.plan() {
            RequestPlan::Exchange(scope @ RequestScope::AsIs(_)) => {
                Ok((UpstreamTag::new("asis").map_err(EngineError::from)?, scope))
            }
            RequestPlan::Exchange(scope @ RequestScope::Upstream(upstream)) => {
                Ok((upstream.clone(), scope))
            }
            RequestPlan::Reject => Err(DnsForwardError::RejectedPlanEscaped),
        }
    }

    pub(super) fn rejected_outcome(
        forwarder: &DnsForwarder,
        engine: &DnsEngine,
        prepared: &PreparedQuery,
        raw_query: &[u8],
        mode: ResolveMode,
        status: OutcomeStatus,
    ) -> Result<DnsOutcome, DnsForwardError> {
        forwarder.outcome_from_wire(
            engine,
            prepared,
            make_empty_response(raw_query, prepared.query()),
            None,
            status,
            Provenance::Fresh,
            EffectiveExpiry::do_not_cache(),
            None,
            None,
            Vec::new(),
            mode,
        )
    }
}

use plan::{rejected_outcome, request_exchange};

pub(crate) struct ResolveExecution {
    refresh_owner: Option<FlightLeader>,
    publication_epoch: PublicationEpoch,
    refreshing: Option<u64>,
}

pub(super) struct ExecutionContext<'a> {
    pub(super) forwarder: &'a DnsForwarder,
    pub(super) engine: &'a DnsEngine,
    pub(super) prepared: &'a PreparedQuery,
    pub(super) raw_query: &'a [u8],
    pub(super) metadata: DnsRequestMeta,
    pub(super) cache_key: CacheKey,
    pub(super) logical_upstream: UpstreamTag,
    pub(super) request_scope: RequestScope,
    pub(super) capture_cache_id: bool,
    pub(super) reuse_eligible: bool,
    pub(super) options: &'a ResolveOptions,
    pub(super) mode: ResolveMode,
    pub(super) publication_epoch: PublicationEpoch,
    pub(super) refreshing: Option<u64>,
}

impl ResolveExecution {
    pub(crate) const fn foreground(publication_epoch: PublicationEpoch) -> Self {
        Self {
            refresh_owner: None,
            publication_epoch,
            refreshing: None,
        }
    }

    pub(crate) const fn refresh(
        owner: FlightLeader,
        publication_epoch: PublicationEpoch,
        refreshing: u64,
    ) -> Self {
        Self {
            refresh_owner: Some(owner),
            publication_epoch,
            refreshing: Some(refreshing),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve(
    forwarder: &DnsForwarder,
    raw_query: &[u8],
    metadata: DnsRequestMeta,
    ingress: IngressProfile,
    options: &ResolveOptions,
    mode: ResolveMode,
    publication_epoch: PublicationEpoch,
    evidence: Option<&mut crate::dns::outcome::RouteSource>,
) -> Result<DnsOutcome, DnsForwardError> {
    resolve_with_owner(
        forwarder,
        raw_query,
        metadata,
        ingress,
        options,
        mode,
        ResolveExecution::foreground(publication_epoch),
        evidence,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_with_owner(
    forwarder: &DnsForwarder,
    raw_query: &[u8],
    metadata: DnsRequestMeta,
    ingress: IngressProfile,
    options: &ResolveOptions,
    mode: ResolveMode,
    execution: ResolveExecution,
    evidence: Option<&mut crate::dns::outcome::RouteSource>,
) -> Result<DnsOutcome, DnsForwardError> {
    let ResolveExecution {
        refresh_owner,
        publication_epoch,
        refreshing,
    } = execution;
    debug!("DNS forwarder: resolving {} bytes", raw_query.len());
    let engine = forwarder.engine().await?;
    let parsed = DnsEngine::parse_query(raw_query, ingress)?;
    let qtype = parsed.qtype();
    if !is_filtered_qtype(qtype, &forwarder.strategy)
        && let Some(hosts) = forwarder.resolve_hosts(engine, &parsed, raw_query, mode)?
    {
        let outcome = match hosts {
            HostsResolution::Answered(outcome) => outcome,
            // Boxed so queries without an alias do not reserve the recursion's state.
            HostsResolution::Alias(chain) => {
                Box::pin(forwarder.resolve_hosts_alias(
                    engine,
                    &parsed,
                    raw_query,
                    &chain,
                    metadata,
                    ingress,
                    options,
                    mode,
                    publication_epoch,
                ))
                .await?
            }
        };
        crate::observe::flows::dns::source("hosts", Some("bypass"));
        return Ok(outcome);
    }
    let capture_cache_id = evidence.is_some() || crate::observe::flows::dns::cache_entry_demanded();
    let prepared = engine.prepare_parsed(
        parsed,
        metadata,
        matches!(mode, ResolveMode::Compatibility),
        options.forced_upstream.as_ref(),
        evidence,
    )?;
    crate::observe::flows::dns::source("unknown", Some("bypass"));
    let reuse_eligible = options.cache != CacheAccess::Bypass
        && prepared.is_cacheable()
        && prepared.is_coalescable();

    if is_filtered_qtype(qtype, &forwarder.strategy) {
        return rejected_outcome(
            forwarder,
            engine,
            &prepared,
            raw_query,
            mode,
            OutcomeStatus::Rejected,
        );
    }
    if matches!(prepared.plan(), RequestPlan::Reject) {
        return rejected_outcome(
            forwarder,
            engine,
            &prepared,
            raw_query,
            mode,
            OutcomeStatus::Rejected,
        );
    }

    let (logical_upstream, request_scope) = request_exchange(&prepared)?;
    let resolve_key = prepared.cache_key(request_scope.clone(), OperationKind::Resolve);
    let context = ExecutionContext {
        forwarder,
        engine,
        prepared: &prepared,
        raw_query,
        metadata,
        cache_key: resolve_key,
        logical_upstream,
        request_scope: request_scope.clone(),
        capture_cache_id,
        reuse_eligible,
        options,
        mode,
        publication_epoch,
        refreshing,
    };
    if reuse_eligible && let Some(outcome) = cache::lookup(&context, true).await? {
        return Ok(outcome);
    }

    // Miss work is boxed so cache-hit futures do not reserve its state.
    if !reuse_eligible {
        return Box::pin(operation::run(&context)).await;
    }

    if let Some(owner) = refresh_owner {
        return Box::pin(operation::run_as_leader(owner, &context)).await;
    }

    let flight_key = if options.cache == CacheAccess::Refresh {
        FlightKey::Refresh(context.cache_key.with_operation(OperationKind::Refresh))
    } else {
        FlightKey::resolve(
            context.cache_key.clone(),
            mode,
            &forwarder.strategy,
            qtype,
            metadata,
            options.forced_upstream.as_ref(),
        )
    };
    let flights = forwarder.singleflight();
    loop {
        match flights.acquire(flight_key.clone()) {
            FlightRole::Rejected => return Err(DnsForwardError::Overloaded),
            FlightRole::Waiter(waiter) => {
                crate::observe::flows::dns::source("coalesced", None);
                match waiter.receive().await {
                    Some(result) => {
                        return flight::waiter_outcome(
                            &context,
                            result.map_err(DnsForwardError::Shared)?,
                        )
                        .await;
                    }
                    None => {
                        crate::observe::flows::dns::source("unknown", None);
                        continue;
                    }
                }
            }
            FlightRole::Leader(leader) => {
                if options.cache == CacheAccess::Normal
                    && let Some(outcome) = cache::lookup(&context, true).await?
                {
                    return Ok(flight::publish_outcome(leader, outcome));
                }
                return Box::pin(operation::run_as_leader(leader, &context)).await;
            }
        }
    }
}
