use super::background::PrefetchTasks;
use crate::dns::{
    hosts::HostsSourceSet,
    node_host::{self, NodeHostTable},
    upstream_pool::UpstreamPool,
};
use crate::routing::{GeoRequirements, GeoSourceSet, SharedMatchers, geo::GeoSnapshot};
use honk_config::{
    Config,
    dns::{DnsConfig, DnsStrategy},
};
use honk_dns::{
    cache::DnsCacheService,
    compiler::compile,
    executor::{CacheAccess, DnsOutcome, ExchangeError, QueryInput},
    hosts::NodeHostAlias,
    ir::CompiledPipeline,
    outcome::{BranchTrace, RouteSource},
    query::DnsRequestMeta,
};
use ipnet::Ipv4Net;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

pub(crate) type Prefixes = BTreeMap<Ipv4Addr, Ipv4Net>;

#[derive(Default)]
struct CountedTrace(BranchTrace);

impl Drop for CountedTrace {
    fn drop(&mut self) {
        crate::stats::dns::record_pipeline_events(&self.0.events);
    }
}

pub struct DnsResources {
    pub(crate) pipeline: Arc<CompiledPipeline>,
    pub(crate) geo: GeoSnapshot,
    pub(crate) hosts_digest: [u8; 32],
    pub(crate) prefixes: Arc<Prefixes>,
    pub(crate) strategy: DnsStrategy,
    pub(crate) ech_upstream: Option<String>,
    evidence: Arc<crate::observe::flows::dns::PolicyEvidence>,
    pub(crate) pool: Arc<UpstreamPool>,
    pub(crate) cache: Arc<DnsCacheService>,
    pub(crate) node_hosts: NodeHostTable,
    pub(crate) background: Arc<PrefetchTasks>,
    pub(crate) prefetch_tasks: Arc<PrefetchTasks>,
}

impl DnsResources {
    pub fn compiled(&self) -> &Arc<CompiledPipeline> {
        &self.pipeline
    }

    pub fn for_config(dns: &DnsConfig) -> anyhow::Result<Arc<Self>> {
        let cfg = Config {
            dns: dns.clone(),
            ..Default::default()
        };
        let req = GeoRequirements::for_dns(dns);
        let geo = GeoSourceSet::load(&req);
        let prefixes = crate::dns::ecs_probe::known_prefixes(dns);
        Self::build(
            &cfg,
            Arc::new(UpstreamPool::new(&dns.upstream)?),
            &geo,
            &mut SharedMatchers::default(),
            prefixes,
            None,
        )
    }

    pub(crate) fn build(
        cfg: &Config,
        pool: Arc<UpstreamPool>,
        sources: &GeoSourceSet,
        shared: &mut SharedMatchers,
        prefixes: Arc<Prefixes>,
        current: Option<(&Self, bool)>,
    ) -> anyhow::Result<Arc<Self>> {
        let req = GeoRequirements::for_dns(&cfg.dns);
        let fingerprint = sources.fingerprint_for(&req);
        let hosts = HostsSourceSet::load(&cfg.dns)?;
        let hosts_digest = hosts.fingerprint();
        let reusable = current.filter(|(old, cfg_equal)| {
            *cfg_equal
                && old.hosts_digest == hosts_digest
                && old.geo.fingerprint == fingerprint
                && *old.prefixes == *prefixes
        });
        let pipeline = match reusable {
            Some((old, _)) => old.pipeline.clone(),
            None => compile(
                &cfg.dns,
                &sources.assets(&req),
                shared,
                hosts.parse()?,
                &prefixes,
                hosts_digest,
                fingerprint,
            )?,
        };
        let geo = sources.freeze(req, fingerprint);
        let cache = current.map(|(r, _)| r.cache.clone()).unwrap_or_else(|| {
            Arc::new(DnsCacheService::new(
                cfg.dns.cache.max_size,
                Some(pipeline.policy),
            ))
        });
        if current.is_none() {
            cache.flights.on_cancel(|| {
                crate::stats::record_dns_event(crate::stats::DnsStatEvent::SingleflightCancel)
            });
        }
        let node_hosts = node_host::compile(node_host::index(cfg), &pipeline);
        Ok(Arc::new(Self {
            evidence: crate::observe::flows::dns::PolicyEvidence::new(&cfg.dns),
            pipeline,
            geo,
            hosts_digest,
            prefixes,
            strategy: cfg.dns.strategy,
            ech_upstream: cfg.dns.ech_upstream.clone(),
            pool,
            cache,
            node_hosts,
            background: PrefetchTasks::new(),
            prefetch_tasks: PrefetchTasks::new(),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn resolve(
        &self,
        query: &crate::observe::DnsTelemetry<'_>,
        meta: DnsRequestMeta,
        forced: Option<&str>,
        cache: CacheAccess,
        compatibility: bool,
        suppress_client_aaaa: bool,
        verification: Option<&std::sync::atomic::AtomicBool>,
        evidence: Option<&mut RouteSource>,
    ) -> Result<DnsOutcome, ExchangeError> {
        let input = QueryInput {
            wire: query.wire,
            ingress: query.ingress,
            metadata: meta,
            forced,
            cache,
            project: true,
            compatibility,
            suppress_client_aaaa,
        };
        let guard = crate::observe::flows::dns::LookupGuard::start(query, meta);
        let mut counted = CountedTrace(BranchTrace::new(guard.is_some()));
        let trace = &mut counted.0;
        trace.sink = Some(self.evidence.clone());
        let run = async {
            let result = match verification {
                Some(used) => {
                    self.pipeline
                        .execute_verification(&*self.pool, &self.cache, input, trace, used)
                        .await
                }
                None => {
                    self.pipeline
                        .execute(&*self.pool, &self.cache, input, trace)
                        .await
                }
            };
            if let Some(steps) = trace.steps.take() {
                crate::observe::flows::dns::policy(
                    query
                        .shared
                        .as_ref()
                        .and_then(|f| f.domain.as_deref())
                        .expect("lookup has a DNS name"),
                    "query",
                    || steps,
                    trace.truncated,
                );
            }
            result
        };
        let mut result = if let Some(mut g) = guard {
            // Pass a pointer through the observation scopes, not the whole DNS future.
            let (r, id) = g
                .scope(std::pin::pin!(async {
                    let result = run.await;
                    let id = result
                        .as_ref()
                        .ok()
                        .and_then(|o| o.answer.fresh.revision)
                        .map(|r| self.cache.entry_id(r));
                    (result, id)
                }))
                .await;
            g.outcome(&r, id);
            r
        } else {
            run.await
        };
        if let Some(e) = evidence {
            *e = trace.route_source();
        }
        if let Ok(o) = &mut result
            && let Some(job) = o.refresh.take()
        {
            let (pipeline, pool, cache) =
                (self.pipeline.clone(), self.pool.clone(), self.cache.clone());
            if !self.background.spawn(async move {
                let mut trace = CountedTrace::default();
                let _ = job.run(&pipeline, &*pool, &cache, &mut trace.0).await;
            }) {
                crate::stats::record_dns_event(crate::stats::DnsStatEvent::SwrRefreshDropped);
            }
        }
        use crate::stats::{DnsStatEvent as S, record_dns_event};
        record_dns_event(match &result {
            Err(_) => S::OutcomeError,
            Ok(o) if o.answer.status == honk_dns::outcome::OutcomeStatus::Rejected => {
                S::OutcomeRejected
            }
            Ok(o) => match honk_dns::response::response_rcode(&o.rendered) {
                Ok(0) if o.rendered[6..8] == [0, 0] => S::OutcomeNodata,
                Ok(0) => S::OutcomePositive,
                Ok(3) => S::OutcomeNxdomain,
                _ => S::OutcomeServfail,
            },
        });
        result
    }

    pub(crate) async fn exchange_ech(&self, name: &str) -> std::io::Result<Vec<u8>> {
        use honk_dns::{
            executor::{ExchangeBudget, ExchangeTarget, exchange_attempts},
            ir::EcsPolicy,
            query::{IngressProfile, QueryContext},
            response::{ResponseTemplate, response_rcode},
            wire::build_dns_query,
        };
        use std::io;

        let upstream = self
            .ech_upstream
            .as_deref()
            .ok_or(io::ErrorKind::Interrupted)?;
        let wire = build_dns_query(name, 65);
        let query = QueryContext::parse(&wire).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut trace = CountedTrace::default();
        let response = exchange_attempts(
            self.pool.as_ref(),
            &ExchangeBudget::default(),
            ExchangeTarget::Named(upstream),
            &wire,
            IngressProfile::Internal,
            0,
            EcsPolicy::Strip,
            false,
            &mut trace.0,
        )
        .await
        .map_err(io::Error::other)?;
        // This leaf bypasses the policy executor, not the response identity checks.
        if !response.wire.starts_with(&query.txid().get().to_be_bytes())
            || ResponseTemplate::check(&query, &response.wire).is_err()
            || !matches!(response_rcode(&response.wire), Ok(0 | 3))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DNS response for ECH discovery",
            ));
        }
        Ok(response.wire.to_vec())
    }

    pub fn prefetch(&self, domains: &[String]) {
        for domain in domains {
            let wire = honk_dns::wire::build_dns_query(domain, 1);
            let (p, ex, cache) = (self.pipeline.clone(), self.pool.clone(), self.cache.clone());
            self.prefetch_tasks.spawn(async move {
                let mut trace = CountedTrace::default();
                let _ = p
                    .execute(
                        &*ex,
                        &cache,
                        QueryInput::new(&wire, honk_dns::query::IngressProfile::Internal),
                        &mut trace.0,
                    )
                    .await;
            });
        }
    }

    pub(crate) fn node_host_alias(&self, domain: &str) -> anyhow::Result<Option<NodeHostAlias>> {
        self.pipeline.hosts.node_host_alias(domain)
    }

    pub(crate) fn claimed(&self, domain: &str) -> Option<Option<&[String]>> {
        let entry = self.node_hosts.get(domain)?;
        crate::observe::flows::dns::policy(
            domain,
            "node_host_claim",
            || {
                [1, 28]
                    .into_iter()
                    .zip(entry.choices)
                    .filter_map(|(ty, choice)| {
                        choice.map(|c| self.pipeline.node_host_step(ty, c.rule, c.target))
                    })
                    .collect()
            },
            false,
        );
        entry
            .choices
            .iter()
            .flatten()
            .any(|c| c.target.is_some())
            .then_some(entry.tags.as_deref())
    }

    pub(crate) async fn resolve_claimed(
        &self,
        domain: &str,
        tags: Option<&[String]>,
    ) -> anyhow::Result<Vec<IpAddr>> {
        let mut trace = CountedTrace(BranchTrace::new(
            honk_outbound::runtime::flow_observation::current().is_some(),
        ));
        let result =
            Box::pin(
                self.pipeline
                    .execute_node_host(&*self.pool, domain, tags, &mut trace.0),
            )
            .await;
        if let Some(steps) = trace.0.steps.take() {
            crate::observe::flows::dns::policy(
                domain,
                if result.is_err() {
                    "node_host_failed"
                } else {
                    "node_host_result"
                },
                || steps,
                trace.0.truncated,
            );
        }
        let mut ips = result
            .map_err(|error| match error {
                ExchangeError::NoMatch => anyhow::anyhow!("no A/AAAA records for {domain}"),
                cause => cause.into(),
            })?
            .ok_or_else(|| anyhow::anyhow!("no A/AAAA records for {domain}"))?;
        if self.strategy == DnsStrategy::PreferIpv6 {
            ips.sort_by_key(IpAddr::is_ipv4);
        }
        Ok(ips)
    }
}
