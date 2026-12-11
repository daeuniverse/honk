mod machine;

use crate::{
    cache::{CacheKey, CacheWrite, DnsCacheService, KeyIdentity, PublicationEpoch},
    hosts::{self, HostsTarget},
    ir::{Action, CompiledPipeline, EcsPolicy, Facts, Link, View},
    outcome::*,
    query::{DnsRequestMeta, IngressProfile, QueryContext, validate_exact_dns_query},
    response::{ResponseTemplate, make_address_response, make_error_response, response_rcode},
    singleflight::{Delivery, FlightKey, RefreshPermit, Role, SiblingWave},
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
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExchangeTarget<'a> {
    Named(&'a str),
    AsIs(SocketAddr),
}

pub struct ExchangeRequest<'a> {
    pub target: ExchangeTarget<'a>,
    pub wire: &'a [u8],
    pub ingress: IngressProfile,
    pub speculative: bool,
    pub ecs: EcsPolicy,
    pub address: u8,
    pub retry: bool,
}

pub trait Promotion: Send {
    fn promote(self);
}

pub struct ExchangeReply<P> {
    pub wire: Bytes,
    pub promotion: Option<P>,
}

/// One call is one wire attempt. A transport requests retries and address changes instead of issuing them independently.
pub trait UpstreamExchange: Sync {
    type Promotion: Promotion;
    fn exchange(
        &self,
        req: ExchangeRequest<'_>,
    ) -> impl Future<Output = Result<ExchangeReply<Self::Promotion>, ExchangeError>> + Send;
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
}

impl ExchangeError {
    fn terminal(&self) -> bool {
        matches!(
            self,
            Self::Refused
                | Self::Closed
                | Self::BudgetExceeded
                | Self::RefreshLimit
                | Self::MissingOriginalDestination
                | Self::Overloaded
        )
    }
}

pub struct ExchangeBudget(AtomicU8);

impl Default for ExchangeBudget {
    fn default() -> Self {
        Self(AtomicU8::new(12))
    }
}

impl ExchangeBudget {
    fn charge(&self) -> Result<(), ExchangeError> {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map(|_| ())
            .map_err(|_| ExchangeError::BudgetExceeded)
    }

    fn refund(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheAccess {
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
    pub answer: FlightAnswer,
    pub rendered: Vec<u8>,
    pub view: WinningView,
    pub projection: ProjectionPermission,
    pub source: Source,
    pub refresh: Option<RefreshJob>,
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
    pub async fn run<E: UpstreamExchange>(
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
        if matches!(
            (self.strategy, ty),
            (DnsStrategy::Ipv4Only, 28) | (DnsStrategy::Ipv6Only, 1)
        ) {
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
        for (i, (cs, l)) in self.request.rules.iter().enumerate() {
            if self.matches(cs, &f) {
                if matches!(self.plans[l.id as usize].spec.action, Action::Hosts) {
                    if let Some(choice) = hosts(Some(*l))? {
                        trace.step(StepTrace::Rule(Some(i)));
                        return Ok(choice);
                    }
                    continue;
                }
                trace.step(StepTrace::Rule(Some(i)));
                return Ok(Choice::Plan(*l));
            }
        }
        trace.step(StepTrace::Rule(None));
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

    pub async fn execute<E: UpstreamExchange>(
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

    async fn resolve<E: UpstreamExchange>(
        &self,
        ex: &E,
        cache: &DnsCacheService,
        input: QueryInput<'_>,
        depth: Depth,
        budget: &ExchangeBudget,
        trace: &mut BranchTrace,
    ) -> Result<DnsOutcome, ExchangeError> {
        let (q, domain) = parse(input)?;
        if input.cache == CacheAccess::Bypass {
            trace.events.cache_bypassed += 1;
        }
        let choice = self.choose(&q, &domain, input, trace)?;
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
                let reusable = input.cache == CacheAccess::Normal
                    && q.is_cacheable()
                    && !spec.cache_off
                    && (!self.plans[usize::from(link.id)].uses_asis || key.asis_dst.is_some())
                    && self.cache.enabled
                    && !spec.drop_qtype.contains(&q.qtype().unwrap().get())
                    && !matches!(
                        spec.action,
                        Action::Reply(..) | Action::Reject(_) | Action::Hosts
                    );
                let m = Machine {
                    pipeline: self,
                    exchange: ex,
                    q: &q,
                    domain: &domain,
                    input,
                    budget,
                    refresh: None,
                    cache: Some(cache),
                };
                let epoch = cache.epoch();
                let flight_key = || FlightKey::Resolve(key.clone(), epoch, input.compatibility);
                let (d, s, r) = loop {
                    if reusable && let Some((a, refresh)) = cache.lookup(&key, Instant::now()) {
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
                            Delivery {
                                siblings: if depth.sibling == 0
                                    && link.view.overlay(depth.view).apply(a.winning_view).prefer
                                        != Prefer::Off
                                {
                                    cache.flights.rendering(flight_key())
                                } else {
                                    Arc::default()
                                },
                                answer: a,
                            },
                            Source::Cache,
                            r,
                        );
                    }
                    let leader = if reusable {
                        match cache.flights.acquire(flight_key())? {
                            Role::Follower(mut rx) => match rx.recv().await {
                                Ok(result) => {
                                    let mut d = result?;
                                    d.answer.fresh.shared_flight = true;
                                    break (d, Source::SharedFlight, None);
                                }
                                Err(_) => continue,
                            },
                            Role::Leader(l) => Some(l),
                        }
                    } else {
                        None
                    };
                    let raw = m.run(link, false, trace).await;
                    let stale = reusable
                        && match &raw {
                            Ok(r) => r.origin == Origin::Remote && response_rcode(&r.wire) == Ok(2),
                            Err(
                                ExchangeError::Timeout
                                | ExchangeError::NextAddress
                                | ExchangeError::Retry
                                | ExchangeError::Transport(_),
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
                    let siblings = if reusable {
                        cache.flights.rendering(flight_key())
                    } else {
                        Arc::default()
                    };
                    let (result, source) = if let Some(mut a) = stale {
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
                    break (result?, source, None);
                };
                (d, link.view, s, r)
            }
        };
        let a = delivery.answer;
        let view = view.overlay(depth.view).apply(a.winning_view);
        let ty = q.qtype().unwrap().get();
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
                    let result = Box::pin(self.resolve(
                        ex,
                        cache,
                        sib_input,
                        Depth {
                            sibling: 1,
                            alias: depth.alias,
                            view: View::default(),
                        },
                        &ExchangeBudget::default(),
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
                if let Some(k) = key {
                    delivery.siblings.probe(k, fetch).await?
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

    pub async fn execute_node_host<E: UpstreamExchange>(
        &self,
        ex: &E,
        host: &str,
        tags: Option<&[String]>,
        trace: &mut BranchTrace,
    ) -> Result<Option<Vec<IpAddr>>, ExchangeError> {
        let a = wire::build_dns_query(host, 1);
        let aaaa = wire::build_dns_query(host, 28);
        let family = async |wire: &[u8], trace: &mut BranchTrace| {
            let input = QueryInput::new(wire, IngressProfile::Internal);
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
            trace.step(StepTrace::NodeHost(rule));
            let Some(link) = link else {
                return Ok(None);
            };
            let budget = ExchangeBudget::default();
            let m = Machine {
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
        let (a, b) = futures_util::future::join(family(&a, &mut ta), family(&aaaa, &mut tb)).await;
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
struct Depth {
    alias: u8,
    sibling: u8,
    view: View,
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
        siblings: Arc::new(SiblingWave::default()),
    })
}

fn publish<E: UpstreamExchange>(
    m: &Machine<'_, E>,
    mut raw: Raw<E::Promotion>,
    link: Link,
    publication: Option<Publication<'_>>,
) -> Result<FlightAnswer, ExchangeError> {
    let p = m.pipeline;
    let wire = raw.legacy_wire.as_deref().unwrap_or(&raw.wire);
    let code = response_rcode(wire).map_err(|_| ExchangeError::InvalidResponse)?;
    let fixed = p.fixed.get(m.domain).copied();
    let neg = p.cache.policy.map_or(300, |c| c.neg_ttl);
    let negative = matches!(code, 2 | 3);
    let nodata = code == 0 && wire[6..8] == [0, 0];
    let wire_ttl = if negative || nodata {
        let soa = ttl::extract_soa_negative_ttl(wire);
        if code == 2 {
            soa.unwrap_or(60).max(1).min(neg)
        } else {
            soa.unwrap_or(0).min(neg)
        }
    } else if code == 0 {
        ttl::extract_min_ttl_including_zero(wire)
    } else {
        ttl::extract_min_ttl(wire)
    };
    let selected = if let Some(t) = raw.ttl {
        wire_ttl.clamp(
            t.min.map_or(0, |n| n.get()),
            t.max.map_or(u32::MAX, |n| n.get()),
        )
    } else if negative {
        wire_ttl
    } else if nodata {
        fixed.unwrap_or(wire_ttl)
    } else {
        fixed.unwrap_or(if p.cache.ttl == 0 {
            wire_ttl
        } else {
            p.cache.ttl.min(u64::from(u32::MAX)) as u32
        })
    };
    let eligible = (raw.origin == Origin::Remote || raw.legacy_wire.is_some())
        && !crate::response::is_truncated(&raw.wire)
        && (raw.ttl.is_some() || fixed != Some(0));
    let retain = eligible && selected > 0;
    let lifetime = if retain {
        selected
    } else {
        ttl::extract_min_ttl(&raw.wire)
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
        a.fresh.revision = f.cache.publish(f.epoch, f.key, f.positive, w, |_| {});
    }
    if let Some(receipt) = raw.promotion
        && a.status == OutcomeStatus::Accepted
    {
        receipt.promote();
    }
    Ok(a)
}
