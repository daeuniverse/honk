mod machine;

use crate::{
    cache::{CacheKey, CacheWrite, DnsCacheService, KeyIdentity, PublicationEpoch},
    hosts::{self, HostsTarget},
    ir::{Action, CompiledPipeline, EcsPolicy, Facts, Link, View},
    outcome::*,
    query::{DnsRequestMeta, IngressProfile, QueryContext, validate_exact_dns_query},
    response::{ResponseTemplate, make_address_response, make_error_response, response_rcode},
    singleflight::{Delivery, FlightKey, RefreshPermit, Role},
    ttl, wire,
};
use bytes::Bytes;
use honk_config::dns::{
    DnsStrategy,
    pipeline::{Prefer, Reject, Ttl},
};
use machine::{Machine, Origin, Raw};
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExchangeTarget<'a> {
    Named(&'a str),
    AsIs(SocketAddr),
}

pub struct ExchangeRequest<'a, S = ()> {
    /// One leaf owns this state across protocol and address retries.
    pub state: &'a mut S,
    pub target: ExchangeTarget<'a>,
    pub wire: &'a [u8],
    pub ingress: IngressProfile,
    pub speculative: bool,
    pub ecs: EcsPolicy,
    pub address: u8,
    pub retry: bool,
    /// Nested bootstrap sends share the execution limit, not the submission witness.
    pub budget: &'a ExchangeBudget,
    pub submitted: Submission<'a>,
}

/// Mark only after the complete DNS request was accepted by the socket or protocol stream.
#[derive(Clone, Copy, Default)]
pub struct Submission<'a>(Option<&'a std::sync::atomic::AtomicBool>);

impl Submission<'_> {
    pub fn record(self) {
        if let Some(sent) = self.0 {
            sent.store(true, Ordering::Relaxed);
        }
    }
}

struct AttemptTrace<'a> {
    trace: &'a mut BranchTrace,
    sent: std::sync::atomic::AtomicBool,
    id: u16,
    speculative: bool,
    address: u8,
}

impl Drop for AttemptTrace<'_> {
    fn drop(&mut self) {
        // A cancelled loser can have sent a request without ever returning a reply.
        if *self.sent.get_mut() {
            self.trace.dispatched();
            self.trace.step(StepTrace::Exchange {
                resolve_cache_id: self.id,
                speculative: self.speculative,
                address: self.address,
            });
        }
    }
}

pub trait Promotion: Send {
    fn promote(self);
}

pub struct ExchangeReply<P> {
    pub wire: Bytes,
    pub promotion: Option<P>,
}

/// One call is one wire attempt. A transport requests retries and address changes instead of issuing them independently.
pub trait UpstreamExchange<S: Default + Send = ()>: Sync {
    type Promotion: Promotion;
    fn exchange(
        &self,
        req: ExchangeRequest<'_, S>,
    ) -> impl Future<Output = Result<ExchangeReply<Self::Promotion>, ExchangeError>> + Send;
    /// Scope the whole leaf, including route selection and all physical retries, under one logical lookup.
    fn scope_leaf<F>(
        &self,
        _target: ExchangeTarget<'_>,
        _wire: &[u8],
        _speculative: bool,
        attempts: F,
    ) -> impl Future<Output = Result<ExchangeReply<Self::Promotion>, ExchangeError>> + Send
    where
        F: Future<Output = Result<ExchangeReply<Self::Promotion>, ExchangeError>> + Send,
    {
        attempts
    }
}

#[derive(Debug, Clone)]
pub struct TransportCause(Arc<anyhow::Error>);

impl PartialEq for TransportCause {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for TransportCause {}
impl std::fmt::Display for TransportCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}
impl std::error::Error for TransportCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref().as_ref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExchangeError {
    #[error("speculative exchange requires normal admission")]
    SpeculativeIneligible,
    #[error("wire retry requested")]
    Retry,
    #[error("next address requested")]
    NextAddress,
    #[error("missing original destination")]
    MissingOriginalDestination,
    #[error("hosts alias target is missing its original destination")]
    MissingAliasDestination,
    #[error("exchange budget exhausted")]
    BudgetExceeded,
    #[error("DNS transport refused admission")]
    Refused,
    #[error("DNS exchange timed out")]
    Timeout,
    #[error("no DNS branch matched")]
    NoMatch,
    #[error("response traversal repeated an upstream or exceeded its bound")]
    Traversal,
    #[error("invalid DNS query")]
    InvalidQuery,
    #[error("invalid DNS response")]
    InvalidResponse,
    #[error("unknown forced DNS target")]
    UnknownTarget,
    #[error("DNS flights closed")]
    Closed,
    #[error("DNS singleflight overloaded")]
    Overloaded,
    #[error("DNS refresh capacity exhausted")]
    RefreshLimit,
    #[error("DNS transport: {0}")]
    Transport(Arc<str>),
    #[error("DNS upstream: {cause}")]
    Upstream {
        #[source]
        cause: TransportCause,
        terminal: bool,
    },
}

impl ExchangeError {
    pub fn upstream(error: anyhow::Error, terminal: bool) -> Self {
        Self::Upstream {
            cause: TransportCause(Arc::new(error)),
            terminal,
        }
    }

    fn terminal(&self) -> bool {
        matches!(
            self,
            Self::Upstream { terminal: true, .. }
                | Self::Refused
                | Self::Closed
                | Self::BudgetExceeded
                | Self::RefreshLimit
                | Self::MissingOriginalDestination
                | Self::MissingAliasDestination
                | Self::Overloaded
        )
    }

    fn is_shutdown(&self) -> bool {
        matches!(self, Self::Closed | Self::BudgetExceeded)
    }

    fn is_branch_abort(&self) -> bool {
        matches!(
            self,
            Self::Upstream { terminal: true, .. } | Self::Refused | Self::Overloaded
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn exchange_attempts<S: Default + Send, E: UpstreamExchange<S>>(
    exchange: &E,
    budget: &ExchangeBudget,
    target: ExchangeTarget<'_>,
    wire: &[u8],
    ingress: IngressProfile,
    id: u16,
    ecs: EcsPolicy,
    speculative: bool,
    trace: &mut BranchTrace,
) -> Result<ExchangeReply<E::Promotion>, ExchangeError> {
    exchange
        .scope_leaf(target, wire, speculative, async {
            let mut state = S::default();
            let mut address = 0;
            let mut retry = false;
            loop {
                budget
                    .charge()
                    .inspect_err(|_| trace.events.exchange_budget_exceeded += 1)?;
                let attempt = AttemptTrace {
                    trace,
                    sent: false.into(),
                    id,
                    speculative,
                    address,
                };
                let result = exchange
                    .exchange(ExchangeRequest {
                        state: &mut state,
                        target,
                        wire,
                        ingress,
                        ecs,
                        speculative,
                        address,
                        retry,
                        budget,
                        submitted: Submission(Some(&attempt.sent)),
                    })
                    .await;
                match result {
                    Err(ExchangeError::BudgetExceeded) => {
                        attempt.trace.events.exchange_budget_exceeded += 1;
                        return Err(ExchangeError::BudgetExceeded);
                    }
                    Err(ExchangeError::SpeculativeIneligible) => {
                        budget.refund();
                        return Err(ExchangeError::SpeculativeIneligible);
                    }
                    Err(ExchangeError::Retry) if !retry => retry = true,
                    Err(ExchangeError::Retry | ExchangeError::NextAddress) if address == 0 => {
                        address = 1;
                        retry = false;
                    }
                    other => return other,
                }
            }
        })
        .await
}

pub struct ExchangeBudget(AtomicU8);

impl Default for ExchangeBudget {
    fn default() -> Self {
        Self(AtomicU8::new(12))
    }
}

impl ExchangeBudget {
    pub fn charge(&self) -> Result<(), ExchangeError> {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map(|_| ())
            .map_err(|_| ExchangeError::BudgetExceeded)
    }

    fn refund(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CacheAccess {
    #[default]
    Normal,
    Bypass,
}

#[derive(Clone, Copy)]
pub struct QueryInput<'a> {
    pub wire: &'a [u8],
    pub ingress: IngressProfile,
    pub metadata: DnsRequestMeta,
    pub forced: Option<&'a str>,
    pub cache: CacheAccess,
    pub project: bool,
    pub compatibility: bool,
    pub suppress_client_aaaa: bool,
}

impl<'a> QueryInput<'a> {
    pub fn new(wire: &'a [u8], ingress: IngressProfile) -> Self {
        Self {
            wire,
            ingress,
            metadata: DnsRequestMeta::EMPTY,
            forced: None,
            cache: CacheAccess::Normal,
            project: true,
            compatibility: false,
            suppress_client_aaaa: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Local,
    Upstream,
    Cache,
    SharedFlight,
    Stale,
}

pub struct DnsOutcome {
    pub request_source: RouteSource,
    pub domain: String,
    pub qtype: u16,
    pub answer: FlightAnswer,
    pub rendered: Vec<u8>,
    pub view: WinningView,
    pub projection: ProjectionPermission,
    pub source: Source,
    pub refresh: Option<RefreshJob>,
}

impl DnsOutcome {
    pub fn is_cached(&self) -> bool {
        matches!(self.source, Source::Cache | Source::Stale)
    }
    pub fn final_upstream(&self) -> Option<&str> {
        self.answer.leaf.as_deref()
    }
}

impl std::fmt::Debug for DnsOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsOutcome")
            .field("source", &self.source)
            .field("qtype", &self.qtype)
            .field("status", &self.answer.status)
            .finish_non_exhaustive()
    }
}

pub struct RefreshJob {
    key: CacheKey,
    epoch: PublicationEpoch,
    revision: u64,
    permit: RefreshPermit,
    wire: Vec<u8>,
    meta: DnsRequestMeta,
    compatibility: bool,
}

impl RefreshJob {
    /// The generation owner schedules and joins refresh jobs; dropping an unstarted job releases both limits synchronously.
    pub async fn run<S: Default + Send, E: UpstreamExchange<S>>(
        self,
        p: &CompiledPipeline,
        ex: &E,
        cache: &DnsCacheService,
        trace: &mut BranchTrace,
    ) -> Result<(), ExchangeError> {
        let input = QueryInput {
            metadata: self.meta,
            compatibility: self.compatibility,
            ..QueryInput::new(&self.wire, self.key.identity.ingress())
        };
        let (q, domain) = parse(input)?;
        let budget = ExchangeBudget::default();
        let m = Machine {
            verifying: false,
            state: std::marker::PhantomData,
            pipeline: p,
            exchange: ex,
            q: &q,
            domain: &domain,
            input,
            budget: &budget,
            refresh: Some(&self.permit),
            cache: None,
        };
        if p.policy != self.key.identity.policy() {
            return Err(ExchangeError::Closed);
        }
        let link = Link {
            id: self.key.resolve_cache_id,
            view: View::default(),
        };
        let r = m.run(link, false, trace).await.and_then(|r| {
            let wire = r.legacy_wire.as_deref().unwrap_or(&r.wire);
            if r.cache_off || !(r.origin == Origin::Remote || r.legacy_wire.is_some()) {
                return Err(ExchangeError::InvalidResponse);
            }
            match response_rcode(wire) {
                Ok(3) => {}
                Ok(0)
                    if wire[6..8] != [0, 0]
                        || ttl::extract_soa_negative_ttl(wire).is_some()
                        || p.fixed.get(&domain).is_some_and(|&t| t > 0) => {}
                _ => return Err(ExchangeError::InvalidResponse),
            }
            publish(
                &m,
                r,
                link,
                Some(Publication {
                    cache,
                    key: &self.key,
                    epoch: self.epoch,
                    positive: Some(self.revision),
                }),
            )
        });
        match &r {
            Err(ExchangeError::RefreshLimit | ExchangeError::Closed) => {
                trace.events.swr_refresh_dropped += 1
            }
            Err(_) => trace.events.swr_refresh_failed += 1,
            Ok(_) => {}
        }
        r.map(|_| ())
    }
}

struct Publication<'a> {
    cache: &'a DnsCacheService,
    key: &'a CacheKey,
    epoch: PublicationEpoch,
    positive: Option<u64>,
}

fn parse(input: QueryInput<'_>) -> Result<(QueryContext, String), ExchangeError> {
    validate_exact_dns_query(input.wire).ok_or(ExchangeError::InvalidQuery)?;
    let q = QueryContext::parse_with_profile(input.wire, input.ingress)
        .map_err(|_| ExchangeError::InvalidQuery)?;
    let domain = q
        .qname()
        .and_then(|n| n.to_domain_name())
        .ok_or(ExchangeError::InvalidQuery)?;
    Ok((q, domain))
}

impl BranchTrace {
    pub fn route_source(&self) -> RouteSource {
        self.first_source.unwrap_or_default()
    }
}

enum Choice<'a> {
    Local(Vec<u8>, OutcomeStatus, View),
    Alias(Vec<&'a str>, Option<Link>),
    Plan(Link),
}

impl CompiledPipeline {
    fn choose<'a>(
        &'a self,
        q: &QueryContext,
        domain: &str,
        input: QueryInput<'_>,
        trace: &mut BranchTrace,
    ) -> Result<Choice<'a>, ExchangeError> {
        let ty = q.qtype().unwrap().get();
        if input.suppress_client_aaaa
            && ty == 28
            && matches!(
                input.ingress,
                IngressProfile::Udp { .. } | IngressProfile::Tcp
            )
        {
            trace.first_source.get_or_insert(RouteSource::Default);
            return Ok(Choice::Local(
                crate::response::make_empty_response(input.wire, q),
                OutcomeStatus::Accepted,
                View::default(),
            ));
        }
        if matches!(
            (self.strategy, ty),
            (DnsStrategy::Ipv4Only, 28) | (DnsStrategy::Ipv6Only, 1)
        ) {
            trace.first_source.get_or_insert(RouteSource::Default);
            return Ok(Choice::Local(
                make_error_response(q, 0),
                OutcomeStatus::Rejected,
                View::default(),
            ));
        }
        let hosts = |link: Option<Link>| -> Result<Option<Choice<'a>>, ExchangeError> {
            let view = link.map_or(View::default(), |l| l.view);
            let spec = link.map(|l| &self.plans[l.id as usize].spec);
            if spec.is_some_and(|s| s.drop_qtype.contains(&ty)) {
                return Ok(Some(Choice::Local(
                    make_error_response(q, 0),
                    OutcomeStatus::Rejected,
                    view,
                )));
            }
            if !matches!(ty, 1 | 28) || q.qclass().unwrap().get() != 1 {
                return Ok(None);
            }
            Ok(match self.hosts.target_for(domain) {
                Some(HostsTarget::Addresses(ips)) => Some(Choice::Local(
                    make_address_response(
                        input.wire,
                        q,
                        ips,
                        spec.and_then(|s| s.ttl).map_or(60, |t| clamp_ttl(60, t)),
                    ),
                    OutcomeStatus::Accepted,
                    view,
                )),
                Some(HostsTarget::Alias(first)) => Some(Choice::Alias(
                    self.hosts
                        .alias_chain(domain, first)
                        .map_err(|_| ExchangeError::Traversal)?,
                    link,
                )),
                None => None,
            })
        };
        if self.implicit_hosts
            && let Some(choice) = hosts(None)?
        {
            trace.first_source.get_or_insert(RouteSource::Default);
            return Ok(choice);
        }
        if let Some(n) = input.forced {
            let n = if n.bytes().any(|b| b.is_ascii_uppercase()) {
                std::borrow::Cow::Owned(n.to_ascii_lowercase())
            } else {
                std::borrow::Cow::Borrowed(n)
            };
            let link = *self
                .names
                .get(n.as_ref())
                .ok_or(ExchangeError::UnknownTarget)?;
            trace.first_source.get_or_insert(RouteSource::Forced);
            if matches!(self.plans[link.id as usize].spec.action, Action::Hosts) {
                return hosts(Some(link))?.ok_or(ExchangeError::NoMatch);
            }
            return Ok(Choice::Plan(link));
        }
        let f = Facts {
            query: q,
            domain,
            meta: input.metadata,
            tags: None,
            wire: None,
            leaf: None,
        };
        let mut visited = trace.observing().then(Vec::new);
        let report = |t: &BranchTrace, v: &Option<Vec<usize>>, selected| {
            if let Some(tested) = v {
                t.record(Evidence::Decision {
                    domain,
                    qtype: ty,
                    source: input.metadata.source_ip(),
                    response: None,
                    tested,
                    selected,
                });
            }
        };
        for (i, (cs, l)) in self.request.rules.iter().enumerate() {
            let (matched, count) = self.tested(cs, &f);
            if let Some(v) = &mut visited {
                v.push(count);
            }
            if matched {
                if matches!(self.plans[l.id as usize].spec.action, Action::Hosts) {
                    if let Some(choice) = hosts(Some(*l))? {
                        report(trace, &visited, Some(i));
                        trace.rule(Some(i));
                        return Ok(choice);
                    }
                    continue;
                }
                report(trace, &visited, Some(i));
                trace.rule(Some(i));
                return Ok(Choice::Plan(*l));
            }
        }
        report(trace, &visited, None);
        trace.rule(None);
        let link = self.request.fallback.ok_or(ExchangeError::NoMatch)?;
        if matches!(self.plans[link.id as usize].spec.action, Action::Hosts) {
            return hosts(Some(link))?
                .or_else(|| self.names.get("default").copied().map(Choice::Plan))
                .ok_or(ExchangeError::NoMatch);
        }
        Ok(Choice::Plan(link))
    }

    pub fn cache_key(&self, q: &QueryContext, id: u16, meta: DnsRequestMeta) -> Option<CacheKey> {
        let p = self.plans.get(usize::from(id))?;
        Some(CacheKey {
            identity: KeyIdentity::new(q, self.policy),
            resolve_cache_id: id,
            asis_dst: if p.uses_asis {
                meta.original_dst()
            } else {
                None
            },
        })
    }

    pub async fn execute<S: Default + Send, E: UpstreamExchange<S>>(
        &self,
        ex: &E,
        cache: &DnsCacheService,
        input: QueryInput<'_>,
        trace: &mut BranchTrace,
    ) -> Result<DnsOutcome, ExchangeError> {
        self.resolve(
            ex,
            cache,
            input,
            Depth::default(),
            &ExchangeBudget::default(),
            trace,
        )
        .await
    }

    /// Only the verification caller may retry a missing original destination from request.fallback.
    pub async fn execute_verification<S: Default + Send, E: UpstreamExchange<S>>(
        &self,
        ex: &E,
        cache: &DnsCacheService,
        input: QueryInput<'_>,
        trace: &mut BranchTrace,
        attempted: &AtomicBool,
    ) -> Result<DnsOutcome, ExchangeError> {
        self.resolve(
            ex,
            cache,
            input,
            Depth {
                verification: Some(attempted),
                ..Depth::default()
            },
            &ExchangeBudget::default(),
            trace,
        )
        .await
    }

    async fn resolve<S: Default + Send, E: UpstreamExchange<S>>(
        &self,
        ex: &E,
        cache: &DnsCacheService,
        input: QueryInput<'_>,
        depth: Depth<'_>,
        budget: &ExchangeBudget,
        trace: &mut BranchTrace,
    ) -> Result<DnsOutcome, ExchangeError> {
        let (q, domain) = parse(input)?;
        let ty = q.qtype().unwrap().get();
        if input.cache == CacheAccess::Bypass {
            trace.events.cache_bypassed += 1;
        }
        let choice = match depth.retry {
            Some((root, false)) => Choice::Plan(root),
            Some((_, true)) => {
                let Some(HostsTarget::Alias(first)) = self.hosts.target_for(&domain) else {
                    return Err(ExchangeError::Traversal);
                };
                Choice::Alias(
                    self.hosts
                        .alias_chain(&domain, first)
                        .map_err(|_| ExchangeError::Traversal)?,
                    None,
                )
            }
            None => self.choose(&q, &domain, input, trace)?,
        };
        let (delivery, view, source, refresh) = match choice {
            Choice::Local(wire, status, view) => (
                local(&q, wire, status, self.default_view())?,
                view,
                Source::Local,
                None,
            ),
            Choice::Alias(chain, link) => {
                if depth.alias >= 8 {
                    return Err(ExchangeError::Traversal);
                }
                trace.step(StepTrace::Alias);
                let wire = hosts::retarget_query(input.wire, &q, chain.last().unwrap())
                    .map_err(|_| ExchangeError::InvalidQuery)?;
                let target = Box::pin(self.resolve(
                    ex,
                    cache,
                    QueryInput {
                        wire: &wire,
                        cache: if link.is_some_and(|l| self.plans[l.id as usize].spec.cache_off) {
                            CacheAccess::Bypass
                        } else {
                            input.cache
                        },
                        ..input
                    },
                    Depth {
                        alias: depth.alias + 1,
                        retry: depth.retry.map(|(root, _)| (root, false)),
                        view: link.map_or(View::default(), |l| l.view).overlay(depth.view),
                        ..depth
                    },
                    budget,
                    trace,
                ))
                .await?;
                let wire = hosts::alias_response(input.wire, &q, &chain, &target.rendered)
                    .map_err(|_| ExchangeError::InvalidResponse)?;
                let mut d = local(&q, wire, target.answer.status, target.view)?;
                d.answer.projection = target.projection;
                d.answer.leaf = target.answer.leaf;
                d.answer.fresh.expires_at = d
                    .answer
                    .fresh
                    .expires_at
                    .min(target.answer.fresh.expires_at);
                let rendered = d
                    .answer
                    .template
                    .render(&q)
                    .map_err(|_| ExchangeError::InvalidResponse)?;
                return Ok(DnsOutcome {
                    request_source: trace.route_source(),
                    domain,
                    qtype: q.qtype().expect("one question").get(),
                    projection: d.answer.projection.clone(),
                    answer: d.answer,
                    rendered,
                    view: target.view,
                    source: Source::Local,
                    refresh: target.refresh,
                });
            }
            Choice::Plan(link) => {
                let key = self.cache_key(&q, link.id, input.metadata).unwrap();
                let spec = &self.plans[link.id as usize].spec;
                if spec.cache_off && input.cache != CacheAccess::Bypass {
                    trace.events.cache_bypassed += 1;
                }
                let coalesce = input.cache == CacheAccess::Normal
                    && q.is_cacheable()
                    && !spec.cache_off
                    && (!self.plans[usize::from(link.id)].uses_asis || key.asis_dst.is_some())
                    && !spec.drop_qtype.contains(&ty)
                    && !(self.plans[usize::from(link.id)].uses_hosts
                        && matches!(ty, 1 | 28)
                        && q.qclass().is_some_and(|c| c.get() == 1)
                        && self.hosts.target_for(&domain).is_some())
                    && !matches!(
                        spec.action,
                        Action::Reply(..) | Action::Reject(_) | Action::Hosts
                    );
                let reusable = coalesce && self.cache.enabled;
                let m = Machine {
                    verifying: depth.verification.is_some(),
                    state: std::marker::PhantomData,
                    pipeline: self,
                    exchange: ex,
                    q: &q,
                    domain: &domain,
                    input,
                    budget,
                    refresh: None,
                    cache: Some(cache),
                };
                let (d, s, r) = loop {
                    let epoch = cache.epoch();
                    let flight_key = || FlightKey::Resolve(key.clone(), epoch, input.compatibility);
                    if reusable && let Some((a, refresh)) = cache.lookup(&key, Instant::now()) {
                        trace.record(Evidence::CacheHit);
                        trace.step(StepTrace::CacheHit);
                        let r = refresh.and_then(|revision| {
                            let leaf = a.leaf.clone()?;
                            let permit = cache.flights.reserve_refresh(key.clone(), epoch, leaf);
                            if permit.is_none() {
                                trace.events.swr_refresh_dropped += 1;
                            }
                            Some(RefreshJob {
                                key: key.clone(),
                                epoch,
                                revision,
                                permit: permit?,
                                wire: input.wire.to_vec(),
                                meta: input.metadata,
                                compatibility: input.compatibility,
                            })
                        });
                        break (
                            Ok(Delivery {
                                siblings: (depth.sibling == 0
                                    && needs_sibling_wave(
                                        link.view.overlay(depth.view).apply(a.winning_view).prefer,
                                        ty,
                                    ))
                                .then(|| cache.flights.rendering(flight_key())),
                                answer: a,
                            }),
                            Source::Cache,
                            r,
                        );
                    }
                    let leader = if coalesce {
                        trace.record(Evidence::CacheMiss);
                        match cache.flights.acquire(flight_key()).inspect_err(|e| {
                            if *e == ExchangeError::Overloaded {
                                trace.record(Evidence::Overloaded)
                            }
                        })? {
                            Role::Follower(mut rx) => {
                                trace.record(Evidence::Joined);
                                match rx.recv().await {
                                    Ok(result) => {
                                        break (
                                            result.map(|mut d| {
                                                d.answer.fresh.shared_flight = true;
                                                d
                                            }),
                                            Source::SharedFlight,
                                            None,
                                        );
                                    }
                                    Err(_) => {
                                        trace.record(Evidence::Retry);
                                        continue;
                                    }
                                }
                            }
                            Role::Leader(l) => Some(l),
                        }
                    } else {
                        None
                    };
                    let raw = m.run(link, false, trace).await;
                    let stale = reusable
                        && match &raw {
                            Ok(r) => {
                                !r.cache_off
                                    && r.origin == Origin::Remote
                                    && response_rcode(&r.wire) == Ok(2)
                            }
                            Err(
                                ExchangeError::Timeout
                                | ExchangeError::NextAddress
                                | ExchangeError::Retry
                                | ExchangeError::Transport(_)
                                | ExchangeError::Upstream {
                                    terminal: false, ..
                                },
                            ) => true,
                            _ => false,
                        };
                    let stale = stale
                        .then(|| {
                            cache.stale(
                                &key,
                                Instant::now(),
                                Duration::from_secs(u64::from(
                                    self.cache.policy.map_or(3600, |p| p.stale_retention),
                                )),
                            )
                        })
                        .flatten();
                    // Register before the cache becomes visible: even a leader with prefer off can have waiters with prefer on.
                    let siblings = (coalesce && matches!(ty, 1 | 28))
                        .then(|| cache.flights.rendering(flight_key()));
                    let (result, source) = if let Some(mut a) = stale {
                        trace.record(Evidence::Stale);
                        let mut wire = a.template.bytes().to_vec();
                        let ttl = if self.cache.stale_reply_ttl == 0 {
                            ttl::extract_min_ttl(&wire)
                        } else {
                            ttl::rewrite_answer_ttls(&mut wire, self.cache.stale_reply_ttl);
                            self.cache.stale_reply_ttl
                        };
                        a.template = template(&q, wire.into())?;
                        a.fresh.expires_at = Instant::now() + Duration::from_secs(u64::from(ttl));
                        a.fresh.revision = None;
                        (Ok(a), Source::Stale)
                    } else {
                        (
                            raw.and_then(|r| {
                                if r.cache_off
                                    && !spec.cache_off
                                    && input.cache != CacheAccess::Bypass
                                {
                                    trace.events.cache_bypassed += 1;
                                }
                                if depth.retry.is_some() && r.origin != Origin::Remote {
                                    return Err(ExchangeError::NoMatch);
                                }
                                publish(
                                    &m,
                                    r,
                                    link,
                                    reusable.then_some(Publication {
                                        cache,
                                        key: &key,
                                        epoch,
                                        positive: None,
                                    }),
                                )
                            }),
                            Source::Upstream,
                        )
                    };
                    let result = result.map(|answer| Delivery { answer, siblings });
                    if let Some(l) = leader {
                        l.publish(result.clone());
                    }
                    break (result, source, None);
                };
                if let Err(
                    ExchangeError::MissingOriginalDestination
                    | ExchangeError::MissingAliasDestination,
                ) = d
                    && let Some(attempted) = depth.verification
                    && let Some(root) = self.request.fallback.filter(|l| {
                        matches!(ty, 1 | 28)
                            && self.plans[usize::from(l.id)].verification_families
                                [usize::from(ty == 28)]
                    })
                {
                    attempted.store(true, Ordering::Relaxed);
                    let alias = matches!(d, Err(ExchangeError::MissingAliasDestination));
                    // Strict delivery is complete. Private answers must never settle a shared flight or rendering wave.
                    return Box::pin(self.resolve(
                        ex,
                        cache,
                        QueryInput {
                            cache: CacheAccess::Bypass,
                            project: false,
                            ..input
                        },
                        Depth {
                            verification: None,
                            retry: Some((root, alias)),
                            ..depth
                        },
                        budget,
                        trace,
                    ))
                    .await
                    .map_err(|e| {
                        if matches!(e, ExchangeError::MissingOriginalDestination) {
                            ExchangeError::NoMatch
                        } else {
                            e
                        }
                    });
                }
                (
                    d.map_err(|e| {
                        if e == ExchangeError::MissingAliasDestination {
                            ExchangeError::MissingOriginalDestination
                        } else {
                            e
                        }
                    })?,
                    link.view,
                    s,
                    r,
                )
            }
        };
        let a = delivery.answer;
        let view = view.overlay(depth.view).apply(a.winning_view);
        let sibling = match (view.prefer, ty) {
            (Prefer::Ipv4, 28) => Some(1u16),
            (Prefer::Ipv6, 1) => Some(28u16),
            _ => None,
        };
        let mut projection = a.projection.clone();
        let suppress = if depth.sibling == 0
            && let Some(sib) = sibling
            && a.status == OutcomeStatus::Accepted
            && wire::has_answer(a.template.bytes(), ty)
        {
            let mut wire = input.wire.to_vec();
            let end = q.question_offsets().unwrap().end();
            wire[end - 4..end - 2].copy_from_slice(&sib.to_be_bytes());
            let sib_input = QueryInput {
                wire: &wire,
                suppress_client_aaaa: false,
                ..input
            };
            let (sq, sd) = parse(sib_input)?;
            let key = self.sibling_key(&sq, &sd, sib_input, 0)?;
            let hit =
                if input.cache == CacheAccess::Normal && sq.is_cacheable() && self.cache.enabled {
                    key.as_ref()
                        .filter(|k| !self.plans[k.resolve_cache_id as usize].spec.cache_off)
                        .and_then(|k| {
                            cache.peek(k, Instant::now(), |a| {
                                a.status == OutcomeStatus::Accepted
                                    && wire::has_answer(a.template.bytes(), sib)
                            })
                        })
                } else {
                    None
                };
            if let Some(hit) = hit {
                hit
            } else {
                let mut fetch = async || {
                    let sibling_budget = ExchangeBudget::default();
                    let result = Box::pin(self.resolve(
                        ex,
                        cache,
                        sib_input,
                        Depth {
                            verification: depth.verification,
                            sibling: 1,
                            retry: None,
                            alias: depth.alias,
                            view: View::default(),
                        },
                        if depth.retry.is_some() {
                            budget
                        } else {
                            &sibling_budget
                        },
                        trace,
                    ))
                    .await;
                    match result {
                        Ok(o) => Ok(o.answer.status == OutcomeStatus::Accepted
                            && wire::has_answer(&o.rendered, sib)),
                        Err(e) if e.terminal() => Err(e),
                        Err(_) => Ok(false),
                    }
                };
                if let (Some(k), Some(wave), None) =
                    (key, delivery.siblings.as_ref(), depth.verification)
                {
                    wave.probe(k, fetch).await?
                } else {
                    fetch().await?
                }
            }
        } else {
            false
        };
        let rendered = if suppress {
            projection = ProjectionPermission::Retain;
            crate::response::make_empty_response(input.wire, &q)
        } else {
            a.template
                .render(&q)
                .map_err(|_| ExchangeError::InvalidResponse)?
        };
        if crate::response::is_truncated(&rendered) {
            projection = ProjectionPermission::Retain;
        }
        if a.fresh.shared_flight && a.fresh.expires_at <= Instant::now() {
            projection = ProjectionPermission::Retain;
        }
        if (!view.project || !input.project) && projection != ProjectionPermission::Retain {
            projection = ProjectionPermission::Retain;
            if depth.sibling == 0 {
                trace.events.projection_suppressed += 1;
            }
        }
        Ok(DnsOutcome {
            request_source: trace.route_source(),
            domain,
            qtype: ty,
            answer: a,
            rendered,
            view,
            projection,
            source,
            refresh,
        })
    }

    fn sibling_key(
        &self,
        q: &QueryContext,
        domain: &str,
        input: QueryInput<'_>,
        depth: u8,
    ) -> Result<Option<CacheKey>, ExchangeError> {
        match self.choose(q, domain, input, &mut BranchTrace::default())? {
            Choice::Plan(link) => Ok(self.cache_key(q, link.id, input.metadata)),
            Choice::Local(..) => Ok(None),
            Choice::Alias(chain, link) if depth < 8 => {
                if link.is_some_and(|l| self.plans[l.id as usize].spec.cache_off) {
                    return Ok(None);
                }
                let wire = hosts::retarget_query(input.wire, q, chain.last().unwrap())
                    .map_err(|_| ExchangeError::InvalidQuery)?;
                let next = QueryInput {
                    wire: &wire,
                    ..input
                };
                let (q, d) = parse(next)?;
                self.sibling_key(&q, &d, next, depth + 1)
            }
            Choice::Alias(..) => Err(ExchangeError::Traversal),
        }
    }

    pub async fn execute_node_host<S: Default + Send, E: UpstreamExchange<S>>(
        &self,
        ex: &E,
        host: &str,
        tags: Option<&[String]>,
        trace: &mut BranchTrace,
    ) -> Result<Option<Vec<IpAddr>>, ExchangeError> {
        let family = async |ty: u16, trace: &mut BranchTrace| {
            let wire = wire::build_dns_query(host, ty);
            let input = QueryInput::new(&wire, IngressProfile::Internal);
            let (q, domain) = parse(input)?;
            let (rule, link) = self.node_host.select(
                self,
                &Facts {
                    query: &q,
                    domain: &domain,
                    meta: input.metadata,
                    tags,
                    wire: None,
                    leaf: None,
                },
            );
            if trace.steps.is_some() {
                trace.step(self.node_host_step(ty, rule, link.map(|l| l.id)));
            }
            let Some(link) = link else {
                return Ok(None);
            };
            let budget = ExchangeBudget::default();
            let m = Machine {
                verifying: false,
                state: std::marker::PhantomData,
                pipeline: self,
                exchange: ex,
                q: &q,
                domain: &domain,
                input,
                budget: &budget,
                refresh: None,
                cache: None,
            };
            let mut r = m.run(link, true, trace).await?;
            if let Some(p) = r.promotion.take() {
                p.promote();
            }
            Ok::<_, ExchangeError>(Some(
                wire::extract_ips_from_dns_response(&r.wire)
                    .into_iter()
                    .filter(|ip| ip.is_ipv4() == (q.qtype().unwrap().get() == 1))
                    .collect::<Vec<_>>(),
            ))
        };
        let mut ta = BranchTrace::new(trace.steps.is_some());
        let mut tb = BranchTrace::new(trace.steps.is_some());
        let (a, b) = match self.strategy {
            DnsStrategy::Ipv4Only => (family(1, &mut ta).await, Ok(None)),
            DnsStrategy::Ipv6Only => (Ok(None), family(28, &mut tb).await),
            _ => futures_util::future::join(family(1, &mut ta), family(28, &mut tb)).await,
        };
        trace.merge(ta);
        trace.merge(tb);
        let mut ips = Vec::new();
        let mut claimed = false;
        let mut failure = None;
        for r in [a, b] {
            match r {
                Ok(Some(v)) => {
                    claimed = true;
                    ips.extend(v);
                }
                Err(e) => {
                    claimed = true;
                    if e.terminal() {
                        trace.events.node_host_lookup_failed += 1;
                        return Err(e);
                    }
                    failure = Some(e);
                }
                Ok(None) => {}
            }
        }
        if !claimed {
            return Ok(None);
        }
        if ips.is_empty() {
            trace.events.node_host_lookup_failed += 1;
            return Err(failure.unwrap_or(ExchangeError::NoMatch));
        }
        Ok(Some(ips))
    }
}

#[derive(Default, Copy, Clone)]
struct Depth<'a> {
    verification: Option<&'a AtomicBool>,
    alias: u8,
    sibling: u8,
    view: View,
    retry: Option<(Link, bool)>,
}

fn needs_sibling_wave(prefer: Prefer, qtype: u16) -> bool {
    matches!((prefer, qtype), (Prefer::Ipv4, 28) | (Prefer::Ipv6, 1))
}

fn clamp_ttl(wire: u32, t: Ttl) -> u32 {
    wire.clamp(
        t.min.map_or(0, |n| n.get()),
        t.max.map_or(u32::MAX, |n| n.get()),
    )
}

fn template(q: &QueryContext, wire: Bytes) -> Result<Arc<ResponseTemplate>, ExchangeError> {
    ResponseTemplate::validate_owned(q, wire)
        .map(Arc::new)
        .map_err(|_| ExchangeError::InvalidResponse)
}

fn local(
    q: &QueryContext,
    wire: Vec<u8>,
    status: OutcomeStatus,
    view: WinningView,
) -> Result<Delivery, ExchangeError> {
    let projection = ProjectionPermission::from_answer(q, &wire, status, false);
    let expires_at = Instant::now() + Duration::from_secs(u64::from(ttl::extract_min_ttl(&wire)));
    Ok(Delivery {
        answer: FlightAnswer {
            template: template(q, wire.into())?,
            winning_view: view,
            status,
            projection,
            fresh: FreshCacheEntry {
                revision: None,
                expires_at,
                shared_flight: false,
            },
            resolver: Arc::from("hosts"),
            leaf: None,
        },
        siblings: None,
    })
}

fn publish<S: Default + Send, E: UpstreamExchange<S>>(
    m: &Machine<'_, E, S>,
    mut raw: Raw<E::Promotion>,
    link: Link,
    publication: Option<Publication<'_>>,
) -> Result<FlightAnswer, ExchangeError> {
    let p = m.pipeline;
    let wire = raw.legacy_wire.as_deref().unwrap_or(&raw.wire);
    let code = response_rcode(wire).map_err(|_| ExchangeError::InvalidResponse)?;
    let fixed = p.fixed.get(m.domain).copied();
    let neg = p.cache.policy.map_or(300, |c| c.neg_ttl);
    let uncacheable_error = code != 0 && !matches!(code, 2 | 3);
    let negative = matches!(code, 2 | 3);
    let nodata = code == 0 && wire[6..8] == [0, 0];
    let positive = code == 0 && !nodata;
    let wire_ttl = if negative || nodata {
        let soa = ttl::extract_soa_negative_ttl(wire);
        if code == 2 {
            soa.unwrap_or(60).max(1).min(neg)
        } else {
            soa.unwrap_or(0).min(neg)
        }
    } else if positive {
        ttl::extract_min_ttl_including_zero(wire)
    } else {
        0
    };
    let selected = if uncacheable_error || negative {
        wire_ttl
    } else if nodata {
        fixed.unwrap_or(wire_ttl)
    } else if let Some(t) = raw.ttl {
        clamp_ttl(wire_ttl, t)
    } else {
        fixed.unwrap_or(if p.cache.ttl == 0 {
            wire_ttl
        } else {
            p.cache.ttl.min(u64::from(u32::MAX)) as u32
        })
    };
    let eligible = !uncacheable_error
        && (raw.origin == Origin::Remote || raw.legacy_wire.is_some())
        && !crate::response::is_truncated(&raw.wire)
        && ((positive && raw.ttl.is_some()) || fixed != Some(0));
    let retain = eligible && selected > 0;
    let publication = publication.filter(|_| !raw.cache_off);
    let lifetime = if retain && (publication.is_some() || raw.ttl.is_some()) {
        selected
    } else if positive {
        ttl::extract_min_ttl(&raw.wire)
    } else {
        0
    };
    if retain && !negative && (publication.is_some() || raw.ttl.is_some()) {
        let mut wire = raw.wire.to_vec();
        ttl::rewrite_answer_ttls(&mut wire, selected);
        raw.wire = wire.into();
    }
    let projection =
        ProjectionPermission::from_answer(m.q, &raw.wire, raw.status, raw.origin == Origin::Reply);
    let mut a = FlightAnswer {
        template: template(m.q, raw.wire)?,
        winning_view: raw.view,
        status: raw.status,
        projection,
        fresh: FreshCacheEntry {
            revision: None,
            expires_at: Instant::now() + Duration::from_secs(u64::from(lifetime)),
            shared_flight: false,
        },
        resolver: p.plans[link.id as usize].label.clone(),
        leaf: raw.leaf,
    };
    if let Some(f) = publication
        && eligible
    {
        let w = if !retain {
            CacheWrite::Clear
        } else if negative {
            CacheWrite::Negative(a.clone())
        } else {
            CacheWrite::Positive(a.clone())
        };
        a.fresh.revision = f.cache.commit(
            f.epoch,
            f.key,
            f.positive,
            w,
            p.cache.policy.is_none_or(|c| c.persist),
            |_| {},
        );
    }
    if let Some(receipt) = raw.promotion
        && a.status == OutcomeStatus::Accepted
        && matches!(code, 0 | 3)
    {
        receipt.promote();
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::dns::DnsConfig;
    use honk_matcher::geo::GeoAssets;
    use std::convert::Infallible;

    struct BothFamilies;

    impl Promotion for Infallible {
        fn promote(self) {
            match self {}
        }
    }

    impl UpstreamExchange for BothFamilies {
        type Promotion = Infallible;

        async fn exchange(
            &self,
            req: ExchangeRequest<'_>,
        ) -> Result<ExchangeReply<Infallible>, ExchangeError> {
            let q = QueryContext::parse_with_profile(req.wire, req.ingress).unwrap();
            Ok(ExchangeReply {
                wire: make_address_response(
                    req.wire,
                    &q,
                    &[IpAddr::from([192, 0, 2, 1]), "2001:db8::1".parse().unwrap()],
                    60,
                )
                .into(),
                promotion: None,
            })
        }
    }

    #[tokio::test]
    async fn warm_preferred_family_skips_rendering_wave() {
        let cfg = DnsConfig {
            strategy: DnsStrategy::PreferIpv4,
            ..Default::default()
        };
        let assets =
            GeoAssets::from_bytes(None, &Default::default(), None, &Default::default(), |_| {});
        let p = crate::compiler::compile(
            &cfg,
            &assets,
            &mut Default::default(),
            Default::default(),
            &Default::default(),
            [0; 32],
            [0; 32],
        )
        .unwrap();
        let cache = DnsCacheService::new(64, Some(p.policy));
        let mut trace = BranchTrace::default();
        let a = wire::build_dns_query("warm.test", 1);
        let aaaa = wire::build_dns_query("warm.test", 28);
        for w in [&a, &aaaa] {
            let o = p
                .execute(
                    &BothFamilies,
                    &cache,
                    QueryInput::new(w, IngressProfile::Internal),
                    &mut trace,
                )
                .await
                .unwrap();
            assert_eq!(o.source, Source::Upstream);
        }
        for (w, lookups, answers) in [(&a, 0, 1), (&aaaa, 1, 0)] {
            let before = cache.flights.wave_lookups();
            let o = p
                .execute(
                    &BothFamilies,
                    &cache,
                    QueryInput::new(w, IngressProfile::Internal),
                    &mut trace,
                )
                .await
                .unwrap();
            assert_eq!(o.source, Source::Cache);
            assert_eq!(cache.flights.wave_lookups() - before, lookups);
            assert_eq!(o.rendered[7], answers);
        }
    }
}
