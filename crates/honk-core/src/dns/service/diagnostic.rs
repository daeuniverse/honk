use std::time::{Duration, Instant};

use super::super::{DnsServiceBackend, OperationToken};
use super::{
    DnsService, FamilyResponses, apply_strategy, normalize_domain, resolve_alias, resolve_bootstrap,
};
use crate::dns::DnsResources;
use honk_config::dns::DnsStrategy;
use honk_dns::{
    executor::{CacheAccess, DnsOutcome, ExchangeError},
    hosts::NodeHostAlias,
    outcome::RouteSource,
    query::{DnsRequestMeta, DnsRequestOrigin, IngressProfile},
    wire::build_dns_query,
};
use honk_outbound::bootstrap::{self, BootstrapResolver};
use std::{net::IpAddr, sync::Arc};

pub(crate) struct PinnedNameResolver {
    service: DnsService,
    runtime: Option<crate::dns::runtime::RuntimeLease>,
    pub(crate) resources: Arc<DnsResources>,
    bootstrap: Option<BootstrapResolver>,
}

impl PinnedNameResolver {
    async fn resolve_pinned_alias(
        &self,
        domain: &str,
        alias: NodeHostAlias,
    ) -> anyhow::Result<Vec<IpAddr>> {
        resolve_alias(
            &self.resources,
            domain,
            alias,
            self.bootstrap,
            async |target, upstream| self.resources.resolve_claimed(target, upstream).await,
        )
        .await
    }

    async fn resolve_unclaimed(&self, domain: &str) -> anyhow::Result<Vec<IpAddr>> {
        let mut responses = FamilyResponses {
            ipv4: None,
            ipv6: None,
        };
        let strategy = bootstrap::outbound_strategy(self.resources.strategy);
        if strategy != DnsStrategy::Ipv6Only {
            responses.ipv4 = Some(self.resolve_family(domain, 1).await);
        }
        if strategy != DnsStrategy::Ipv4Only {
            responses.ipv6 = Some(self.resolve_family(domain, 28).await);
        }
        let responses = responses.fail_on_packet_rejection()?;
        let answered = responses
            .ipv4
            .iter()
            .chain(&responses.ipv6)
            .any(Result::is_ok);
        let mut addresses = Vec::new();
        for outcome in responses.ipv4.into_iter().chain(responses.ipv6).flatten() {
            addresses.extend(honk_dns::wire::extract_ips_from_dns_response(
                &outcome.rendered,
            ));
        }
        if !answered {
            return match self.resources.node_host_alias(domain)? {
                Some(alias) => self.resolve_pinned_alias(domain, alias).await,
                None => apply_strategy(
                    &self.resources.strategy,
                    domain,
                    resolve_bootstrap(self.bootstrap, domain).await?,
                ),
            };
        }
        Ok(addresses)
    }

    /// One captured generation owns the lookup through any bootstrap fallback.
    pub(crate) async fn resolve_node_server(
        &self,
        host: &str,
        alias_first: bool,
    ) -> anyhow::Result<Vec<IpAddr>> {
        let domain = normalize_domain(host)?;
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return super::outbound_addresses(&domain, vec![ip]);
        }
        self.resolve_domain(&domain, alias_first).await
    }

    pub(crate) async fn resolve_domain(
        &self,
        domain: &str,
        alias_first: bool,
    ) -> anyhow::Result<Vec<IpAddr>> {
        let mut operation = self.service.operation();
        let claim = || {
            self.service
                .observer
                .sync(self.runtime.as_ref().map(|l| l.runtime()), || {
                    self.resources.claimed(domain)
                })
        };
        // Destinations select before admission; a physical alias selects its own target instead.
        let destination_claim = (!alias_first).then(claim);
        let lookup = Box::pin(async {
            #[cfg(feature = "socket-protect")]
            if let Some(lookup) = bootstrap::network_lookup(domain, self.resources.strategy, None) {
                return Ok(lookup.await?);
            }
            if alias_first && let Some(alias) = self.resources.node_host_alias(domain)? {
                crate::observe::flows::dns::policy(domain, "node_host_alias", Vec::new, false);
                return self.resolve_pinned_alias(domain, alias).await;
            }
            match destination_claim.unwrap_or_else(claim) {
                Some(upstream) => self.resources.resolve_claimed(domain, upstream).await,
                None => self.resolve_unclaimed(domain).await,
            }
        });
        let resolve = std::pin::pin!(operation.run(lookup));
        let result = match &self.runtime {
            Some(runtime) => {
                use honk_outbound::proxy::PacketRejection;
                use tokio::sync::TryAcquireError;
                let _permit =
                    runtime
                        .runtime()
                        .try_acquire_query()
                        .map_err(|error| match error {
                            TryAcquireError::NoPermits => PacketRejection::Capacity,
                            TryAcquireError::Closed => PacketRejection::Cancelled,
                        })?;
                self.service.observer.run(Some(runtime), resolve).await?
            }
            None => self.service.observer.run(None, resolve).await?,
        };
        // Cache invalidation skips this target, not the whole probe batch. Runtime
        // admission and resolver refusals still propagate to the caller.
        match result {
            Ok(addresses) => super::outbound_addresses(domain, addresses?),
            Err(_) => Ok(Vec::new()),
        }
    }

    async fn resolve_family(&self, domain: &str, qtype: u16) -> anyhow::Result<DnsOutcome> {
        let query = build_dns_query(domain, qtype);
        self.resources
            .resolve(
                &crate::observe::DnsTelemetry::new(&query, IngressProfile::Api, false),
                DnsRequestMeta::EMPTY.with_origin(DnsRequestOrigin::Api),
                None,
                CacheAccess::Normal,
                false,
                false,
                None,
                None,
            )
            .await
            .map_err(Into::into)
    }
}

impl DnsService {
    pub(crate) fn pin_name_resolution(
        &self,
        bootstrap: Option<BootstrapResolver>,
    ) -> anyhow::Result<PinnedNameResolver> {
        let runtime = self
            .provider()
            .map(|provider| provider.try_acquire())
            .transpose()?;
        let resources = runtime.as_ref().map_or_else(
            || self.resources(),
            |runtime| Arc::clone(runtime.runtime().resources()),
        );
        Ok(PinnedNameResolver {
            service: self.clone(),
            runtime,
            resources,
            bootstrap,
        })
    }
}

pub(crate) enum DiagnosticTarget {
    Upstream(String),
    Resolver(String),
}

#[derive(Default)]
pub(crate) struct DiagnosticOptions {
    pub cache: CacheAccess,
    pub target: Option<DiagnosticTarget>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum DiagnosticError {
    #[error("unknown configured DNS target")]
    UnknownTarget,
    #[error("DNS query admission is unavailable")]
    Unavailable,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum DiagnosticFailure {
    Timeout,
    Refused,
    Error,
}

pub(crate) struct DiagnosticAnswer {
    pub(crate) query: Vec<u8>,
    pub(crate) outcome: Result<DnsOutcome, DiagnosticFailure>,
    pub(crate) elapsed: Duration,
    pub(crate) route: RouteSource,
}

impl DnsService {
    pub(crate) async fn diagnostic(
        &self,
        domain: &str,
        types: &[u16],
        options: &DiagnosticOptions,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<DiagnosticAnswer>, DiagnosticError> {
        let mut operation = self.operation();
        match self.backend.as_ref() {
            DnsServiceBackend::Runtime(provider) => {
                let lease = provider
                    .try_acquire()
                    .map_err(|_| DiagnosticError::Unavailable)?;
                let _permit = lease
                    .runtime()
                    .try_acquire_query()
                    .map_err(|_| DiagnosticError::Unavailable)?;
                self.observer
                    .run(
                        Some(&lease),
                        std::pin::pin!(run(
                            &mut operation,
                            lease.runtime().resources(),
                            domain,
                            types,
                            options,
                            deadline,
                        )),
                    )
                    .await
                    .map_err(|_| DiagnosticError::Unavailable)?
            }
            DnsServiceBackend::Standalone(resources) => self
                .observer
                .run(
                    None,
                    std::pin::pin!(run(
                        &mut operation,
                        resources,
                        domain,
                        types,
                        options,
                        deadline
                    )),
                )
                .await
                .map_err(|_| DiagnosticError::Unavailable)?,
        }
    }
}

async fn run(
    operation: &mut OperationToken,
    resources: &DnsResources,
    domain: &str,
    types: &[u16],
    options: &DiagnosticOptions,
    deadline: tokio::time::Instant,
) -> Result<Vec<DiagnosticAnswer>, DiagnosticError> {
    let forced = match &options.target {
        None => None,
        Some(DiagnosticTarget::Upstream(name)) if resources.pool.contains_upstream(name) => {
            Some(name.as_str())
        }
        Some(DiagnosticTarget::Resolver(name))
            if resources.pipeline.resolve_cache_id(name).is_some()
                && !resources.pool.contains_upstream(name) =>
        {
            Some(name.as_str())
        }
        Some(_) => return Err(DiagnosticError::UnknownTarget),
    };
    operation
        .run(async {
            let mut results = Vec::with_capacity(types.len());
            for &qtype in types {
                let query = build_dns_query(domain.trim_end_matches('.'), qtype);
                let started = Instant::now();
                let mut route = RouteSource::Default;
                let outcome = if tokio::time::Instant::now() >= deadline {
                    Err(DiagnosticFailure::Timeout)
                } else {
                    match tokio::time::timeout_at(
                        deadline,
                        resources.resolve(
                            &crate::observe::DnsTelemetry::new(&query, IngressProfile::Api, false),
                            DnsRequestMeta::EMPTY.with_origin(DnsRequestOrigin::Api),
                            forced,
                            options.cache,
                            false,
                            false,
                            None,
                            Some(&mut route),
                        ),
                    )
                    .await
                    {
                        Err(_) => Err(DiagnosticFailure::Timeout),
                        Ok(Ok(outcome)) => Ok(outcome),
                        Ok(Err(error)) => Err(if matches!(error, ExchangeError::Overloaded) {
                            DiagnosticFailure::Refused
                        } else {
                            DiagnosticFailure::Error
                        }),
                    }
                };
                results.push(DiagnosticAnswer {
                    query,
                    outcome,
                    elapsed: started.elapsed(),
                    route,
                });
            }
            results
        })
        .await
        .map_err(|_| DiagnosticError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn forced_diagnostic_bypass_records_the_actual_leaf_and_query() {
        struct Answer;
        #[async_trait::async_trait]
        impl crate::dns::fixtures::WireFixture for Answer {
            async fn answer(&self, name: &str, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
                assert_eq!(name, "default");
                let q = honk_dns::query::QueryContext::parse(wire)?;
                Ok(honk_dns::response::make_address_response(
                    wire,
                    &q,
                    &[std::net::IpAddr::from([192, 0, 2, 9])],
                    60,
                ))
            }
        }
        let mut config = honk_config::dns::DnsConfig::default();
        config.routing.request.fallback = honk_config::dns::DnsRequestAction::Reject;
        let service =
            DnsService::standalone(crate::dns::fixtures::scripted(config, Arc::new(Answer)));
        let start = Instant::now();
        let rows = service
            .diagnostic(
                "forced.test",
                &[1],
                &DiagnosticOptions {
                    target: Some(DiagnosticTarget::Upstream("default".into())),
                    cache: CacheAccess::Bypass,
                },
                tokio::time::Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap();
        let row = rows.into_iter().next().unwrap();
        assert_eq!(row.route, RouteSource::Forced);
        assert!(row.elapsed <= start.elapsed());
        assert_eq!(row.query, build_dns_query("forced.test", 1));
        let outcome = row.outcome.unwrap();
        assert_eq!(outcome.final_upstream(), Some("default"));
        assert_eq!(
            honk_dns::wire::extract_ips_from_dns_response(&outcome.rendered),
            [std::net::IpAddr::from([192, 0, 2, 9])]
        );
        assert!(service.cache().snapshot(|_, _| true, 1).is_empty());
        assert!(matches!(
            service
                .diagnostic(
                    "forced.test",
                    &[1],
                    &DiagnosticOptions {
                        target: Some(DiagnosticTarget::Resolver("default".into())),
                        ..Default::default()
                    },
                    tokio::time::Instant::now() + Duration::from_secs(1)
                )
                .await,
            Err(DiagnosticError::UnknownTarget)
        ));
    }
}
