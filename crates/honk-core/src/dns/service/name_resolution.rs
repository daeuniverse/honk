use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use honk_config::dns::DnsStrategy;
use honk_outbound::bootstrap::{self, BootstrapResolver};
use tracing::debug;

use super::{DnsService, OperationToken};
use crate::dns::DnsResources;
use crate::dns::resolver::ResolvedAddr;
use honk_dns::{
    executor::{CacheAccess, ExchangeError},
    hosts::NodeHostAlias,
    outcome::RouteSource,
    query::{DnsRequestMeta, DnsRequestOrigin, IngressProfile},
    wire::build_dns_query,
};

#[derive(Debug, thiserror::Error)]
enum NameResolutionError {
    #[error("empty domain")]
    EmptyDomain,
    #[error("invalid domain {domain}")]
    InvalidDomain { domain: String },
    #[error("no A/AAAA records for {domain}")]
    NoAddresses { domain: String },
    #[error("resolve {domain}: {source}")]
    Bootstrap {
        domain: String,
        #[source]
        source: anyhow::Error,
    },
}

#[derive(Default)]
struct FamilyResponses<T = Vec<u8>> {
    ipv4: Option<anyhow::Result<T>>,
    ipv6: Option<anyhow::Result<T>>,
}

impl<T> FamilyResponses<T> {
    fn has_missing_original_destination(&self) -> bool {
        self.ipv4
            .iter()
            .chain(self.ipv6.iter())
            .filter_map(|response| response.as_ref().err())
            .any(|error| {
                error.chain().any(|cause| {
                    matches!(
                        cause.downcast_ref::<ExchangeError>(),
                        Some(ExchangeError::MissingOriginalDestination)
                    )
                })
            })
    }

    fn fail_on_packet_rejection(mut self) -> anyhow::Result<Self> {
        for response in [&mut self.ipv4, &mut self.ipv6] {
            let Some(Err(error)) = response.as_ref() else {
                continue;
            };
            if honk_outbound::proxy::is_packet_rejection(error) {
                let Some(Err(error)) = response.take() else {
                    unreachable!("checked family response error")
                };
                return Err(error);
            }
        }
        Ok(self)
    }
}

#[cfg(any(test, feature = "native-api"))]
#[path = "diagnostic.rs"]
pub(crate) mod diagnostic;

impl DnsService {
    pub(crate) async fn resolve_name(&self, domain: &str) -> anyhow::Result<ResolvedAddr> {
        self.resolve_name_with_fallback(domain, |name| async move {
            honk_outbound::bootstrap::resolve(&name)
                .await
                .map_err(anyhow::Error::from)
        })
        .await
    }

    pub(crate) async fn resolve_name_without_fallback(
        &self,
        domain: &str,
    ) -> anyhow::Result<ResolvedAddr> {
        let domain = normalize_domain(domain)?;
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Ok(literal(ip));
        }
        debug!(lookup_kind = "name", "DNS lookup");
        let resolved = resolved_from_responses(self.resolve_name_families(&domain, None).await?);
        if resolved.ipv4.is_empty() && resolved.ipv6.is_empty() {
            return Err(NameResolutionError::NoAddresses { domain }.into());
        }
        debug!(
            ipv4_present = !resolved.ipv4.is_empty(),
            ipv6_present = !resolved.ipv6.is_empty(),
            ttl = resolved.min_ttl,
            "DNS resolved"
        );
        Ok(resolved)
    }

    pub(crate) async fn resolve_name_for_source(
        &self,
        domain: &str,
        source: SocketAddr,
    ) -> anyhow::Result<ResolvedAddr> {
        let domain = normalize_domain(domain)?;
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Ok(literal(ip));
        }

        debug!(lookup_kind = "source_name", source_ip = %source.ip(), "DNS lookup");
        let metadata = Some((
            DnsRequestMeta::new(Some(source.ip()), None).with_origin(DnsRequestOrigin::Internal),
            source,
        ));
        let responses = self.resolve_name_families(&domain, metadata).await?;
        if responses.has_missing_original_destination() {
            return Err(ExchangeError::MissingOriginalDestination.into());
        }
        let resolved = resolved_from_responses(responses);
        if resolved.ipv4.is_empty() && resolved.ipv6.is_empty() {
            return Err(NameResolutionError::NoAddresses { domain }.into());
        }
        Ok(resolved)
    }

    pub(crate) async fn resolve_name_with_fallback<F, Fut>(
        &self,
        domain: &str,
        fallback: F,
    ) -> anyhow::Result<ResolvedAddr>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = anyhow::Result<Vec<IpAddr>>>,
    {
        let domain = normalize_domain(domain)?;
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Ok(literal(ip));
        }

        let lease = self
            .provider()
            .map(|provider| provider.try_acquire())
            .transpose()?;
        let resources = lease.as_ref().map_or_else(
            || self.resources(),
            |lease| Arc::clone(lease.runtime().resources()),
        );
        let mut operation = self.operation();
        let resolve = async {
            debug!(lookup_kind = "name", "DNS lookup");
            let responses = resolve_with_resources(self, &mut operation, &resources, &domain, None)
                .await?
                .fail_on_packet_rejection()?;
            let ipv4_eligible = responses.ipv4.is_some();
            let ipv6_eligible = responses.ipv6.is_some();
            let mut resolved = resolved_from_responses(responses);
            if resolved.ipv4.is_empty() && resolved.ipv6.is_empty() {
                let addresses =
                    operation
                        .run(fallback(domain.clone()))
                        .await?
                        .map_err(|source| NameResolutionError::Bootstrap {
                            domain: domain.clone(),
                            source,
                        })?;
                for address in addresses {
                    match address {
                        IpAddr::V4(_) if ipv4_eligible => resolved.ipv4.push(address),
                        IpAddr::V6(_) if ipv6_eligible => resolved.ipv6.push(address),
                        IpAddr::V4(_) | IpAddr::V6(_) => {}
                    }
                }
                if resolved.ipv4.is_empty() && resolved.ipv6.is_empty() {
                    return Err(NameResolutionError::NoAddresses { domain }.into());
                }
                resolved.min_ttl = 60;
            }
            debug!(
                ipv4_present = !resolved.ipv4.is_empty(),
                ipv6_present = !resolved.ipv6.is_empty(),
                ttl = resolved.min_ttl,
                "DNS resolved"
            );
            Ok(resolved)
        };
        self.observer
            .run(lease.as_ref(), std::pin::pin!(resolve))
            .await?
    }

    async fn resolve_name_families(
        &self,
        domain: &str,
        metadata: Option<(DnsRequestMeta, SocketAddr)>,
    ) -> anyhow::Result<FamilyResponses> {
        let mut operation = self.operation();
        let lease = self.provider().map(|p| p.try_acquire()).transpose()?;
        let resources = lease
            .as_ref()
            .map_or_else(|| self.resources(), |l| Arc::clone(l.runtime().resources()));
        let resolve = std::pin::pin!(resolve_with_resources(
            self,
            &mut operation,
            &resources,
            domain,
            metadata
        ));
        let responses = self.observer.run(lease.as_ref(), resolve).await??;
        responses.fail_on_packet_rejection()
    }

    /// Resolve a node server host through the hosts alias or `subtag()` rule
    /// that claims it in the current generation. An alias target resolves as
    /// a node host would: through its own `subtag()` claim, else bootstrap.
    /// `None` when nothing claims the host. Once its alias target or `subtag()`
    /// path is selected, that path's failure is authoritative.
    pub async fn resolve_node_host(&self, domain: &str) -> anyhow::Result<Option<Vec<IpAddr>>> {
        let Ok(domain) = normalize_domain(domain) else {
            return Ok(None);
        };
        let provider = self.provider();
        let lease = provider.as_ref().map(|p| p.try_acquire()).transpose();
        // Paused DNS still owns claims, including their authoritative failure.
        let paused = lease.is_err().then(|| provider.as_ref().unwrap().current());
        let runtime = lease
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map(|l| l.runtime())
            .or(paused.as_deref());
        let resources = runtime.map_or_else(|| self.resources(), |r| r.resources().clone());
        let Some(claim) = self
            .observer
            .sync(runtime, || node_host_claim(&resources, &domain))
        else {
            return Ok(None);
        };
        let lease = match &lease {
            Ok(lease) => lease.as_ref(),
            Err(error) => {
                self.node_host_failed(runtime, &domain);
                return Err((*error).into());
            }
        };
        let mut failure_counted = false;
        let resolve = async {
            let mut claimed = async |name: &str, tags: Option<&[String]>| {
                self.operation()
                    .run(std::pin::pin!(async {
                        let result = resources.resolve_claimed(name, tags).await;
                        failure_counted = result.is_err();
                        result
                    }))
                    .await?
            };
            if let NodeHostClaim::Upstream(upstream) = claim {
                return claimed(&domain, upstream).await.map(Some);
            }
            match resources.node_host_alias(&domain)? {
                Some(alias) => {
                    let resolver = lease
                        .as_ref()
                        .map_or_else(bootstrap::global, |lease| lease.runtime().bootstrap);
                    Box::pin(resolve_alias(&resources, &domain, alias, resolver, claimed))
                        .await
                        .map(Some)
                }
                None => Ok(None),
            }
        };
        let result = self
            .observer
            .run(lease, std::pin::pin!(resolve))
            .await
            .map_err(anyhow::Error::from)
            .and_then(|r| r);
        if result.is_err() && !failure_counted {
            self.node_host_failed(runtime, &domain);
        }
        result
    }

    fn node_host_failed(&self, runtime: Option<&crate::dns::runtime::DnsRuntime>, domain: &str) {
        crate::stats::record_dns_event(crate::stats::DnsStatEvent::NodeHostLookupFailed);
        self.observer.sync(runtime, || {
            crate::observe::flows::dns::policy(domain, "node_host_failed", Vec::new, false)
        });
    }

    /// Whether the current generation's hosts aliases or `subtag()` rules
    /// claim `host`.
    pub(crate) fn claims_node_host(&self, host: &str) -> bool {
        let runtime = self.provider().map(|p| p.current());
        let resources = runtime
            .as_ref()
            .map_or_else(|| self.resources(), |r| r.resources().clone());
        (resources.pipeline.hosts.has_aliases() || !resources.node_hosts.is_empty())
            && normalize_domain(host).is_ok_and(|domain| {
                self.observer.sync(runtime.as_deref(), || {
                    node_host_claim(&resources, &domain).is_some()
                })
            })
    }
}

/// How a node host is claimed: a hosts alias takes precedence over a
/// `subtag()` rule, so an aliased host never consults the rules.
enum NodeHostClaim<'f> {
    Alias,
    Upstream(Option<&'f [String]>),
}

fn node_host_claim<'f>(resources: &'f DnsResources, domain: &str) -> Option<NodeHostClaim<'f>> {
    if resources.pipeline.hosts.is_alias(domain) {
        crate::observe::flows::dns::policy(domain, "node_host_alias", Vec::new, false);
        return Some(NodeHostClaim::Alias);
    }
    resources.claimed(domain).map(NodeHostClaim::Upstream)
}

async fn resolve_alias(
    resources: &DnsResources,
    domain: &str,
    alias: NodeHostAlias,
    bootstrap: Option<BootstrapResolver>,
    claimed: impl AsyncFnOnce(&str, Option<&[String]>) -> anyhow::Result<Vec<IpAddr>>,
) -> anyhow::Result<Vec<IpAddr>> {
    let addresses = match alias {
        NodeHostAlias::Addresses(addresses) => addresses,
        NodeHostAlias::Name(target) => match resources.claimed(&target) {
            Some(upstream) => return claimed(&target, upstream).await,
            None => resolve_bootstrap(bootstrap, &target).await?,
        },
    };
    apply_strategy(&resources.strategy, domain, addresses)
}

pub(super) fn apply_strategy(
    strategy: &DnsStrategy,
    domain: &str,
    mut addresses: Vec<IpAddr>,
) -> anyhow::Result<Vec<IpAddr>> {
    match strategy {
        DnsStrategy::Ipv4Only => addresses.retain(IpAddr::is_ipv4),
        DnsStrategy::Ipv6Only => addresses.retain(IpAddr::is_ipv6),
        DnsStrategy::PreferIpv4 => addresses.sort_by_key(IpAddr::is_ipv6),
        DnsStrategy::PreferIpv6 => addresses.sort_by_key(IpAddr::is_ipv4),
        DnsStrategy::Both => {}
    }
    if addresses.is_empty() {
        return Err(NameResolutionError::NoAddresses {
            domain: domain.to_owned(),
        }
        .into());
    }
    Ok(addresses)
}

async fn resolve_bootstrap(
    resolver: Option<BootstrapResolver>,
    domain: &str,
) -> anyhow::Result<Vec<IpAddr>> {
    bootstrap::resolve_with(resolver, domain)
        .await
        .map_err(|source| {
            NameResolutionError::Bootstrap {
                domain: domain.to_owned(),
                source: source.into(),
            }
            .into()
        })
}

pub(crate) fn normalize_domain(domain: &str) -> anyhow::Result<String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Err(NameResolutionError::EmptyDomain.into());
    }
    if domain.len() > 253
        || domain
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
    {
        return Err(NameResolutionError::InvalidDomain { domain }.into());
    }
    Ok(domain)
}

async fn resolve_with_resources(
    service: &DnsService,
    operation: &mut OperationToken,
    resources: &DnsResources,
    domain: &str,
    metadata: Option<(DnsRequestMeta, SocketAddr)>,
) -> anyhow::Result<FamilyResponses> {
    operation
        .run(std::pin::pin!(exchange_families(
            service, resources, domain, metadata
        )))
        .await
        .map_err(Into::into)
}

async fn exchange_families(
    service: &DnsService,
    resources: &DnsResources,
    domain: &str,
    metadata: Option<(DnsRequestMeta, SocketAddr)>,
) -> FamilyResponses {
    let family = async |qtype| {
        resolve_family(
            service,
            resources,
            &build_dns_query(domain, qtype),
            metadata,
        )
        .await
    };
    let (ipv4, ipv6) = match resources.strategy {
        DnsStrategy::Ipv4Only => (Some(family(1).await), None),
        DnsStrategy::Ipv6Only => (None, Some(family(28).await)),
        _ => {
            let (a, aaaa) = tokio::join!(family(1), family(28));
            (Some(a), Some(aaaa))
        }
    };
    FamilyResponses { ipv4, ipv6 }
}

fn resolve_family<'a>(
    service: &'a DnsService,
    resources: &'a DnsResources,
    query: &'a [u8],
    metadata: Option<(DnsRequestMeta, SocketAddr)>,
) -> impl Future<Output = anyhow::Result<Vec<u8>>> + Send + 'a {
    // Family futures otherwise multiply through join and cancellation scopes.
    Box::pin(async move {
        let history = metadata.is_some() && service.observer.recording();
        let telemetry = crate::observe::DnsTelemetry::new(query, IngressProfile::Internal, history);
        let started = metadata.map(|(_, source)| (source, std::time::Instant::now()));
        let mut route = RouteSource::Default;
        let result = resources
            .resolve(
                &telemetry,
                metadata.map_or(DnsRequestMeta::EMPTY, |(m, _)| m),
                None,
                CacheAccess::Normal,
                metadata.is_none(),
                history.then_some(&mut route),
            )
            .await;
        if let Some((source, started)) = started
            && service.observer.recording()
        {
            let error_wire;
            let wire = match &result {
                Ok(o) => o.rendered.as_slice(),
                Err(_) => {
                    error_wire = honk_dns::response::build_dns_servfail(query);
                    &error_wire
                }
            };
            service.observer.observe_client(
                &telemetry,
                Some(source),
                (result.as_ref().ok(), route),
                wire,
                started.elapsed(),
            );
        }
        result.map(|outcome| outcome.rendered).map_err(Into::into)
    })
}

fn literal(ip: IpAddr) -> ResolvedAddr {
    match ip {
        IpAddr::V4(_) => ResolvedAddr {
            ipv4: vec![ip],
            ipv6: Vec::new(),
            min_ttl: 3600,
        },
        IpAddr::V6(_) => ResolvedAddr {
            ipv4: Vec::new(),
            ipv6: vec![ip],
            min_ttl: 3600,
        },
    }
}

fn resolved_from_responses(responses: FamilyResponses) -> ResolvedAddr {
    let (ipv4, ipv4_ttl) = parsed_family(responses.ipv4, true, "A");
    let (ipv6, ipv6_ttl) = parsed_family(responses.ipv6, false, "AAAA");
    ResolvedAddr {
        ipv4,
        ipv6,
        min_ttl: ipv4_ttl.into_iter().chain(ipv6_ttl).min().unwrap_or(60),
    }
}

fn parsed_family(
    response: Option<anyhow::Result<Vec<u8>>>,
    ipv4: bool,
    label: &str,
) -> (Vec<IpAddr>, Option<u32>) {
    let Some(response) = response else {
        return (Vec::new(), None);
    };
    let response = match response {
        Ok(response) => response,
        Err(_) => {
            debug!(
                record_type = label,
                error_kind = "lookup_failed",
                "DNS name-family lookup failed"
            );
            return (Vec::new(), None);
        }
    };
    let pairs = honk_dns::wire::extract_ips_with_ttl(&response);
    let addresses = pairs
        .iter()
        .filter(|(ip, _)| ip.is_ipv4() == ipv4)
        .map(|(ip, _)| *ip)
        .collect::<Vec<_>>();
    let ttl = (!addresses.is_empty())
        .then(|| {
            pairs
                .iter()
                .filter(|(ip, _)| ip.is_ipv4() == ipv4)
                .filter_map(|(_, ttl)| (*ttl > 0).then_some(*ttl))
                .min()
        })
        .flatten()
        .or_else(|| (!addresses.is_empty()).then_some(60));
    (addresses, ttl)
}
