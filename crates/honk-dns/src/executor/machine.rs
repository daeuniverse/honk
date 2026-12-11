use super::*;
use crate::ir::{Action, Facts, View};
use crate::response::{checked_response_rcode, make_address_response, make_error_response};
use futures_util::{
    StreamExt,
    future::{Either, select},
    stream::FuturesUnordered,
};
use std::{
    pin::pin,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{
    sync::watch,
    time::{sleep, timeout},
};

pub(super) struct Machine<'a, E> {
    pub pipeline: &'a CompiledPipeline,
    pub exchange: &'a E,
    pub q: &'a QueryContext,
    pub domain: &'a str,
    pub input: QueryInput<'a>,
    pub budget: &'a ExchangeBudget,
    pub refresh: Option<&'a RefreshPermit>,
    pub cache: Option<&'a DnsCacheService>,
}

#[derive(Clone, Copy)]
struct Settings {
    ecs: EcsPolicy,
    timeout_ms: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Origin {
    Remote,
    Rejected,
    Reply,
    Hosts,
}

pub(super) struct Raw<P> {
    pub wire: Bytes,
    pub leaf: Option<Arc<str>>,
    pub view: WinningView,
    pub status: OutcomeStatus,
    pub origin: Origin,
    pub ttl: Option<Ttl>,
    pub legacy_wire: Option<Bytes>,
    pub promotion: Option<P>,
    history: Vec<Arc<str>>,
}

impl<P> Raw<P> {
    fn new(wire: Bytes, origin: Origin, view: WinningView) -> Self {
        Self {
            wire,
            leaf: None,
            view,
            status: if origin == Origin::Rejected {
                OutcomeStatus::Rejected
            } else {
                OutcomeStatus::Accepted
            },
            origin,
            ttl: None,
            legacy_wire: None,
            promotion: None,
            history: Vec::new(),
        }
    }
}

struct Frame {
    link: Link,
    settings: Settings,
    next_response: usize,
    legacy: bool,
}

impl<E: UpstreamExchange> Machine<'_, E> {
    pub async fn run(
        &self,
        link: Link,
        node_host: bool,
        trace: &mut BranchTrace,
    ) -> Result<Raw<E::Promotion>, ExchangeError> {
        self.eval(
            Frame {
                link: Link {
                    view: View::default(),
                    ..link
                },
                settings: Settings {
                    ecs: self.pipeline.default_ecs,
                    timeout_ms: None,
                },
                next_response: 0,
                legacy: !node_host,
            },
            false,
            Vec::new(),
            0,
            trace,
        )
        .await
    }

    async fn eval(
        &self,
        first: Frame,
        speculative: bool,
        mut history: Vec<Arc<str>>,
        depth: usize,
        trace: &mut BranchTrace,
    ) -> Result<Raw<E::Promotion>, ExchangeError> {
        if depth > 16 {
            return Err(ExchangeError::Traversal);
        }
        let mut frames = vec![first];
        let mut answer: Option<Raw<E::Promotion>> = None;
        let mut entering = true;
        loop {
            let frame = frames.last_mut().expect("live DNS frame");
            let spec = &self.pipeline.plans[frame.link.id as usize].spec;
            if entering {
                entering = false;
                if spec.ecs != EcsPolicy::Inherit {
                    frame.settings.ecs = spec.ecs;
                }
                if let Some(t) = spec.timeout_ms {
                    frame.settings.timeout_ms =
                        Some(frame.settings.timeout_ms.map_or(t, |n| n.min(t)));
                }
                let view = self.pipeline.default_view();
                let qtype = self.q.qtype().expect("one question").get();
                let reject = if spec.drop_qtype.contains(&qtype) {
                    Some(Reject::Nodata)
                } else if let Action::Reject(r) = spec.action {
                    Some(r)
                } else {
                    None
                };
                if let Some(r) = reject {
                    let wire = make_error_response(
                        self.q,
                        match r {
                            Reject::Nodata => 0,
                            Reject::Nxdomain => 3,
                            Reject::Refused => 5,
                        },
                    );
                    answer = Some(Raw::new(wire.into(), Origin::Rejected, view));
                } else {
                    match &spec.action {
                        Action::Named(_) | Action::Asis => {
                            let (name, target) = match &spec.action {
                                Action::Named(n) => (n.as_str(), ExchangeTarget::Named(n)),
                                _ => match self.input.metadata.original_dst() {
                                    Some(dst) => ("asis", ExchangeTarget::AsIs(dst)),
                                    None if self.input.compatibility
                                        && self.pipeline.names.contains_key("default") =>
                                    {
                                        ("default", ExchangeTarget::Named("default"))
                                    }
                                    None => return Err(ExchangeError::MissingOriginalDestination),
                                },
                            };
                            if history.len() >= 3 || history.iter().any(|v| &**v == name) {
                                return Err(ExchangeError::Traversal);
                            }
                            let name: Arc<str> = name.into();
                            history.push(name.clone());
                            let _leaf_permit =
                                self.refresh.map(|r| r.admit_leaf(&name)).transpose()?;
                            let work = self.exchange_leaf(
                                target,
                                frame.link.id,
                                frame.settings.ecs,
                                speculative,
                                trace,
                            );
                            let exchanged = if let Some(t) = frame.settings.timeout_ms {
                                timeout(Duration::from_millis(t), work)
                                    .await
                                    .map_err(|_| ExchangeError::Timeout)??
                            } else {
                                work.await?
                            };
                            checked_response_rcode(Some(self.q), &exchanged.wire)
                                .map_err(|_| ExchangeError::InvalidResponse)?;
                            let mut r = Raw::new(exchanged.wire, Origin::Remote, view);
                            r.history = history.clone();
                            r.leaf = Some(name);
                            r.promotion = exchanged.promotion;
                            answer = Some(r);
                        }
                        Action::Group { .. } => {
                            let group = GroupRun {
                                link: frame.link,
                                settings: frame.settings,
                                speculative,
                                history: &history,
                                depth,
                            };
                            let raw = self.group(group, trace).await?;
                            history.clone_from(&raw.history);
                            answer = Some(raw);
                        }
                        Action::Reply(ips, ttl) => {
                            let wire = make_address_response(self.input.wire, self.q, ips, *ttl);
                            answer = Some(Raw::new(
                                wire.into(),
                                Origin::Reply,
                                WinningView {
                                    project: false,
                                    ..view
                                },
                            ));
                        }
                        Action::Hosts => {
                            answer = Some(
                                self.host_branch(
                                    frame.settings,
                                    speculative,
                                    &history,
                                    depth,
                                    trace,
                                )
                                .await?,
                            );
                        }
                        Action::Accept => {
                            if answer.is_none() {
                                return Err(ExchangeError::InvalidResponse);
                            }
                        }
                        Action::Reject(_) => unreachable!(),
                    }
                }
            }
            let raw = answer.as_mut().expect("a completed DNS action");
            if raw.origin == Origin::Remote {
                let phase = if let Some(&i) = spec.responses.get(frame.next_response) {
                    frame.next_response += 1;
                    Some((i, false))
                } else if std::mem::take(&mut frame.legacy)
                    && !matches!(crate::response::response_rcode(&raw.wire), Ok(2 | 3))
                {
                    self.pipeline.legacy_response.map(|i| (i, true))
                } else {
                    None
                };
                if let Some((i, legacy)) = phase {
                    let fact = Facts {
                        query: self.q,
                        domain: self.domain,
                        meta: self.input.metadata,
                        tags: None,
                        wire: Some(&raw.wire),
                        leaf: raw.leaf.as_deref(),
                    };
                    let (rule, link) = self.pipeline.tables[i].select(self.pipeline, &fact);
                    trace.step(StepTrace::Response(rule));
                    if let Some(link) = link {
                        let action = &self.pipeline.plans[usize::from(link.id)].spec.action;
                        if legacy && matches!(action, Action::Reject(_)) {
                            raw.legacy_wire = Some(raw.wire.clone());
                            raw.wire = make_error_response(self.q, 0).into();
                            raw.origin = Origin::Rejected;
                            raw.status = OutcomeStatus::Rejected;
                            raw.promotion = None;
                        } else {
                            frame.legacy = legacy && matches!(action, Action::Named(_));
                            let settings = frame.settings;
                            if frames.len() >= 32 {
                                return Err(ExchangeError::Traversal);
                            }
                            frames.push(Frame {
                                link,
                                settings,
                                next_response: 0,
                                legacy: false,
                            });
                            entering = true;
                        }
                    }
                    continue;
                }
            }
            if let Some(t) = spec.ttl {
                raw.ttl = Some(t);
            }
            raw.view = frame.link.view.apply(raw.view);
            frames.pop();
            if frames.is_empty() {
                return Ok(answer.unwrap());
            }
        }
    }

    async fn host_branch(
        &self,
        settings: Settings,
        speculative: bool,
        history: &[Arc<str>],
        depth: usize,
        trace: &mut BranchTrace,
    ) -> Result<Raw<E::Promotion>, ExchangeError> {
        if !matches!(self.q.qtype().map(|q| q.get()), Some(1 | 28))
            || self.q.qclass().is_none_or(|c| c.get() != 1)
        {
            return Err(ExchangeError::NoMatch);
        }
        let first = match self.pipeline.hosts.target_for(self.domain) {
            Some(HostsTarget::Addresses(ips)) => {
                return Ok(Raw::new(
                    make_address_response(self.input.wire, self.q, ips, 60).into(),
                    Origin::Hosts,
                    self.pipeline.default_view(),
                ));
            }
            Some(HostsTarget::Alias(first)) => first,
            None => return Err(ExchangeError::NoMatch),
        };
        let chain = self
            .pipeline
            .hosts
            .alias_chain(self.domain, first)
            .map_err(|_| ExchangeError::Traversal)?;
        let wire = hosts::retarget_query(self.input.wire, self.q, chain.last().unwrap())
            .map_err(|_| ExchangeError::InvalidQuery)?;
        let input = QueryInput {
            wire: &wire,
            ..self.input
        };
        let (q, domain) = parse(input)?;
        trace.step(StepTrace::Alias);
        let mut raw = match self.pipeline.choose(&q, &domain, input, trace)? {
            Choice::Local(data, status, view) => {
                let mut r = Raw::new(
                    data.into(),
                    Origin::Hosts,
                    view.apply(self.pipeline.default_view()),
                );
                r.status = status;
                r
            }
            Choice::Alias(..) => return Err(ExchangeError::Traversal),
            Choice::Plan(link) => {
                let plan = &self.pipeline.plans[link.id as usize];
                let hit = if input.cache == CacheAccess::Normal
                    && self.pipeline.cache.enabled
                    && q.is_cacheable()
                    && !plan.spec.cache_off
                    && let Some(cache) = self.cache
                    && let Some(key) = self.pipeline.cache_key(&q, link.id, input.metadata)
                {
                    cache.peek(&key, Instant::now(), Clone::clone)
                } else {
                    None
                };
                if let Some(a) = hit {
                    let mut r = Raw::new(
                        a.template.wire(),
                        Origin::Hosts,
                        link.view.apply(a.winning_view),
                    );
                    r.status = a.status;
                    r.leaf = a.leaf;
                    r
                } else {
                    let target = Machine {
                        q: &q,
                        domain: &domain,
                        input,
                        ..*self
                    };
                    Box::pin(target.eval(
                        Frame {
                            link,
                            settings,
                            next_response: 0,
                            legacy: true,
                        },
                        speculative,
                        history.to_vec(),
                        depth + 1,
                        trace,
                    ))
                    .await?
                }
            }
        };
        raw.wire = hosts::alias_response(self.input.wire, self.q, &chain, &raw.wire)
            .map_err(|_| ExchangeError::InvalidResponse)?
            .into();
        if raw.origin == Origin::Remote {
            raw.origin = Origin::Hosts;
        }
        raw.legacy_wire = None;
        Ok(raw)
    }

    async fn exchange_leaf(
        &self,
        target: ExchangeTarget<'_>,
        id: u16,
        ecs: EcsPolicy,
        speculative: bool,
        trace: &mut BranchTrace,
    ) -> Result<ExchangeReply<E::Promotion>, ExchangeError> {
        let mut address = 0;
        let mut retry = false;
        loop {
            self.budget
                .charge()
                .inspect_err(|_| trace.events.exchange_budget_exceeded += 1)?;
            trace.step(StepTrace::Exchange {
                resolve_cache_id: id,
                speculative,
                address,
            });
            let result = self
                .exchange
                .exchange(ExchangeRequest {
                    target,
                    wire: self.input.wire,
                    ingress: self.input.ingress,
                    ecs,
                    speculative,
                    address,
                    retry,
                })
                .await;
            match result {
                Err(ExchangeError::SpeculativeIneligible) => {
                    self.budget.refund();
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
    }

    async fn group(
        &self,
        g: GroupRun<'_>,
        trace: &mut BranchTrace,
    ) -> Result<Raw<E::Promotion>, ExchangeError> {
        let Action::Group {
            parallel,
            children,
            accept,
            wait_ms,
            primary_ms,
        } = &self.pipeline.plans[usize::from(g.link.id)].spec.action
        else {
            unreachable!()
        };
        let mut lanes: Vec<_> = children
            .iter()
            .map(|_| BranchTrace::new(trace.steps.is_some()))
            .collect();
        let active: Vec<_> = children.iter().map(|_| AtomicBool::new(false)).collect();
        let mut tx = Vec::new();
        let mut pending = FuturesUnordered::new();
        for (i, (&link, lane)) in children.iter().zip(&mut lanes).enumerate() {
            let initial = if i == 0 {
                Admission::Primary
            } else if *parallel {
                Admission::Preview
            } else {
                Admission::Waiting
            };
            let (sender, mut receiver) = watch::channel(initial);
            tx.push(sender);
            let active = &active[i];
            let history = g.history.to_vec();
            pending.push(async move {
                loop {
                    let mode = *receiver.borrow_and_update();
                    if mode != Admission::Waiting {
                        active.store(true, Ordering::Relaxed);
                        let speculative = g.speculative || mode == Admission::Preview;
                        let frame = Frame {
                            link,
                            settings: g.settings,
                            next_response: 0,
                            legacy: false,
                        };
                        let run = Box::pin(self.eval(
                            frame,
                            speculative,
                            history.clone(),
                            g.depth + 1,
                            lane,
                        ));
                        let result = if i == 0
                            && let Some(t) = primary_ms
                        {
                            timeout(Duration::from_millis(*t), run)
                                .await
                                .unwrap_or(Err(ExchangeError::Timeout))
                        } else {
                            run.await
                        };
                        active.store(false, Ordering::Relaxed);
                        if !(mode == Admission::Preview
                            && !g.speculative
                            && matches!(result, Err(ExchangeError::SpeculativeIneligible)))
                        {
                            return (i, result);
                        }
                    }
                    if receiver.changed().await.is_err() {
                        return (i, Err(ExchangeError::Closed));
                    }
                }
            });
        }
        let mut done = vec![false; children.len()];
        let mut cursor = 0;
        // With accept, a later reply owns its unsettled receipt until every earlier choice is decided.
        let mut stashed: Vec<Option<Raw<E::Promotion>>> = Vec::new();
        if !accept.is_empty() {
            stashed.resize_with(children.len(), || None);
        }
        let mut started = if *parallel { children.len() } else { 1 };
        let mut deadline = wait_ms.map(|v| Instant::now() + Duration::from_millis(v));
        let mut last = ExchangeError::NoMatch;
        let result = 'race: loop {
            let item = if !*parallel
                && started < children.len()
                && let Some(end) = deadline
            {
                let next = pin!(pending.next());
                let timer = pin!(sleep(end.saturating_duration_since(Instant::now())));
                match select(next, timer).await {
                    Either::Left((item, _)) => item,
                    Either::Right(_) => {
                        tx[started].send_replace(Admission::Preview);
                        started += 1;
                        trace.events.fallback_hedged += 1;
                        deadline = wait_ms.map(|v| Instant::now() + Duration::from_millis(v));
                        continue;
                    }
                }
            } else {
                pending.next().await
            };
            let Some((i, r)) = item else {
                break Err(last);
            };
            done[i] = true;
            match r {
                Ok(raw) if accept.is_empty() => break Ok((i, raw)),
                Ok(raw) => stashed[i] = Some(raw),
                Err(e) if e.terminal() => break Err(e),
                Err(e) => last = e,
            }
            while cursor < children.len() && done[cursor] {
                if let Some(raw) = stashed.get_mut(cursor).and_then(Option::take)
                    && (cursor + 1 == children.len()
                        || self.pipeline.matches(
                            accept,
                            &Facts {
                                query: self.q,
                                domain: self.domain,
                                meta: self.input.metadata,
                                tags: None,
                                wire: Some(&raw.wire),
                                leaf: raw.leaf.as_deref(),
                            },
                        ))
                {
                    break 'race Ok((cursor, raw));
                }
                cursor += 1;
            }
            if cursor == children.len() {
                break Err(last);
            }
            if cursor >= started {
                started = cursor + 1;
                deadline = wait_ms.map(|v| Instant::now() + Duration::from_millis(v));
            }
            if *tx[cursor].borrow() != Admission::Primary {
                tx[cursor].send_replace(Admission::Primary);
            }
        };
        let result = result.map(|(winner, raw)| {
            trace.step(StepTrace::Branch(winner));
            if *parallel {
                trace.events.parallel_loser_cancelled +=
                    active.iter().filter(|b| b.load(Ordering::Relaxed)).count() as u32;
            }
            raw
        });
        drop(pending);
        for lane in lanes {
            trace.merge(lane);
        }
        result
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Admission {
    Waiting,
    Preview,
    Primary,
}

#[derive(Clone, Copy)]
struct GroupRun<'a> {
    link: Link,
    settings: Settings,
    speculative: bool,
    history: &'a [Arc<str>],
    depth: usize,
}
