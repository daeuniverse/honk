use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use honk_config::dns::DnsStrategy;
use honk_outbound::bootstrap::{self, BootstrapResolver};
use tracing::debug;

use super::DnsService;
use crate::dns::DnsResources;
use crate::dns::resolver::ResolvedAddr;
use honk_dns::{
    executor::{CacheAccess, ExchangeError},
    hosts::NodeHostAlias,
    outcome::RouteSource,
    query::{DnsRequestMeta, IngressProfile},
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
    fn fail_on_packet_rejection(self) -> anyhow::Result<Self> {
        let keep = |r: Option<anyhow::Result<T>>| match r {
            Some(Err(e)) if honk_outbound::fault::is_local_refusal(e.as_ref()) => Err(e),
            other => Ok(other),
        };
        Ok(Self {
            ipv4: keep(self.ipv4)?,
            ipv6: keep(self.ipv6)?,
        })
    }
}

#[cfg(any(test, feature = "native-api"))]
#[path = "diagnostic.rs"]
pub(crate) mod diagnostic;

impl DnsService {
    pub(crate) async fn resolve_name(&self, domain: &str) -> anyhow::Result<ResolvedAddr> {
        self.lookup_name(domain, None, true, None).await
    }

    pub(crate) async fn resolve_name_without_fallback(
        &self,
        domain: &str,
    ) -> anyhow::Result<ResolvedAddr> {
        self.lookup_name(domain, None, false, None).await
    }

    pub(crate) async fn resolve_name_for_source(
        &self,
        domain: &str,
        source: SocketAddr,
    ) -> anyhow::Result<ResolvedAddr> {
        self.lookup_name(domain, Some(source), false, None).await
    }

    pub(crate) async fn verification_answers(
        &self,
        domain: &str,
        source: SocketAddr,
        expected: IpAddr,
    ) -> anyhow::Result<(ResolvedAddr, bool)> {
        let used = AtomicBool::new(false);
        let addresses = self
            .lookup_name(
                domain,
                Some(source),
                false,
                Some((expected.to_canonical(), &used)),
            )
            .await?;
        Ok((addresses, used.into_inner()))
    }

    async fn lookup_name(
        &self,
        domain: &str,
        source: Option<SocketAddr>,
        allow_bootstrap: bool,
        verify: Option<(IpAddr, &AtomicBool)>,
    ) -> anyhow::Result<ResolvedAddr> {
        let domain = normalize_domain(domain)?;
        if let Ok(ip) = domain.parse::<IpAddr>() {
            if ip.is_ipv6()
                && bootstrap::outbound_strategy(DnsStrategy::Both) == DnsStrategy::Ipv4Only
            {
                return Err(anyhow::Error::new(
                    honk_outbound::fault::LocalRefusal::SocketProtection,
                )
                .context("IPv6 outbound addresses disabled for this tunnel"));
            }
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
            debug!(
                lookup_kind = if source.is_some() {
                    "source_name"
                } else {
                    "name"
                },
                ?source,
                "DNS lookup"
            );
            #[cfg(feature = "socket-protect")]
            if source.is_none()
                && let Some(lookup) = bootstrap::network_lookup(&domain, resources.strategy, None)
            {
                let (ipv4, ipv6) = operation
                    .run(lookup)
                    .await??
                    .into_iter()
                    .partition(IpAddr::is_ipv4);
                return Ok(ResolvedAddr {
                    ipv4,
                    ipv6,
                    min_ttl: 0,
                });
            }
            let eligible = verify
                .filter(|(expected, _)| verification_allowed(*expected))
                .map(|(_, used)| used);
            let responses = operation
                .run(std::pin::pin!(exchange_families(
                    self, &resources, &domain, source, eligible
                )))
                .await?
                .fail_on_packet_rejection()?;
            if source.is_some() {
                for (v4, family) in [(true, &responses.ipv4), (false, &responses.ipv6)] {
                    if verify.is_none_or(|(ip, _)| ip.is_ipv4() == v4)
                        && family
                            .as_ref()
                            .and_then(|r| r.as_ref().err())
                            .and_then(|e| e.downcast_ref::<ExchangeError>())
                            == Some(&ExchangeError::MissingOriginalDestination)
                    {
                        debug!(%domain, v4, reason = if verify.is_some() && eligible.is_none() {"private_destination"} else {"no_eligible_fallback"}, "DNS original destination unavailable");
                        return Err(ExchangeError::MissingOriginalDestination.into());
                    }
                }
            }
            let mut resolved = resolved_from_responses(responses);
            if resolved.ipv4.is_empty() && resolved.ipv6.is_empty() {
                if !allow_bootstrap {
                    return Err(NameResolutionError::NoAddresses { domain }.into());
                }
                let addresses =
                    operation
                        .run(bootstrap::resolve(&domain))
                        .await?
                        .map_err(|source| NameResolutionError::Bootstrap {
                            domain: domain.clone(),
                            source: source.into(),
                        })?;
                (resolved.ipv4, resolved.ipv6) =
                    apply_strategy(&resources.strategy, &domain, addresses)?
                        .into_iter()
                        .partition(IpAddr::is_ipv4);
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
        #[cfg(feature = "socket-protect")]
        if let Some(lookup) = bootstrap::network_lookup(&domain, resources.strategy, None) {
            let _lease = lease?;
            return Ok(Some(self.operation().run(lookup).await??));
        }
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
        let result =
            result.and_then(|ips| ips.map(|ips| outbound_addresses(&domain, ips)).transpose());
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

fn outbound_addresses(domain: &str, ips: Vec<IpAddr>) -> anyhow::Result<Vec<IpAddr>> {
    if bootstrap::outbound_strategy(DnsStrategy::Both) == DnsStrategy::Ipv4Only {
        apply_strategy(&DnsStrategy::Ipv4Only, domain, ips)
    } else {
        Ok(ips)
    }
}

pub(super) fn apply_strategy(
    strategy: &DnsStrategy,
    domain: &str,
    mut addresses: Vec<IpAddr>,
) -> anyhow::Result<Vec<IpAddr>> {
    match bootstrap::outbound_strategy(*strategy) {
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

fn verification_allowed(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || matches!(v4.octets(), [100, 64..=127, ..]))
        }
        IpAddr::V6(v6) => !(v6.is_unique_local() || v6.is_unicast_link_local()),
    }
}

async fn exchange_families(
    service: &DnsService,
    resources: &DnsResources,
    domain: &str,
    source: Option<SocketAddr>,
    verification: Option<&AtomicBool>,
) -> FamilyResponses {
    // Family futures otherwise multiply through join and cancellation scopes.
    let family = |qtype| {
        Box::pin(async move {
            let wire = build_dns_query(domain, qtype);
            let query = wire.as_slice();
            let history = source.is_some() && service.observer.recording();
            let telemetry =
                crate::observe::DnsTelemetry::new(query, IngressProfile::Internal, history);
            let started = source.map(|source| (source, std::time::Instant::now()));
            let mut route = RouteSource::Default;
            let result = resources
                .resolve(
                    &telemetry,
                    DnsRequestMeta::new(source.map(|s| s.ip()), None),
                    None,
                    CacheAccess::Normal,
                    source.is_none(),
                    false,
                    verification,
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
    };
    let (ipv4, ipv6) = match bootstrap::outbound_strategy(resources.strategy) {
        DnsStrategy::Ipv4Only => (Some(family(1).await), None),
        DnsStrategy::Ipv6Only => (None, Some(family(28).await)),
        _ => {
            let (a, aaaa) = tokio::join!(family(1), family(28));
            (Some(a), Some(aaaa))
        }
    };
    FamilyResponses { ipv4, ipv6 }
}

fn literal(ip: IpAddr) -> ResolvedAddr {
    let (ipv4, ipv6) = std::iter::once(ip).partition(IpAddr::is_ipv4);
    ResolvedAddr {
        ipv4,
        ipv6,
        min_ttl: 3600,
    }
}

fn resolved_from_responses(responses: FamilyResponses) -> ResolvedAddr {
    let (mut ipv4, mut ipv6) = (Vec::new(), Vec::new());
    let mut minimum = None;
    for (label, response, ips) in [
        ("A", responses.ipv4, &mut ipv4),
        ("AAAA", responses.ipv6, &mut ipv6),
    ] {
        let Some(response) = response else { continue };
        let Ok(wire) = response else {
            debug!(
                record_type = label,
                error_kind = "lookup_failed",
                "DNS name-family lookup failed"
            );
            continue;
        };
        let mut ttl = None;
        for (ip, value) in honk_dns::wire::extract_ips_with_ttl(&wire) {
            if ip.is_ipv4() == (label == "A") {
                ips.push(ip);
                if value > 0 {
                    ttl = Some(ttl.unwrap_or(u32::MAX).min(value));
                }
            }
        }
        if !ips.is_empty() {
            minimum = Some(minimum.unwrap_or(u32::MAX).min(ttl.unwrap_or(60)));
        }
    }
    ResolvedAddr {
        ipv4,
        ipv6,
        min_ttl: minimum.unwrap_or(60),
    }
}

#[cfg(all(test, feature = "socket-protect"))]
#[tokio::test]
async fn network_resolution_precedes_subtag_and_pinned_node_lookups() {
    if crate::test_support::run_exact_in_child(
        "HONK_NETWORK_DNS_CHILD",
        "dns::service::name_resolution::network_resolution_precedes_subtag_and_pinned_node_lookups",
    ) {
        return;
    }
    use honk_outbound::util::ProtectPolicy;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Answers(AtomicUsize);
    #[async_trait::async_trait]
    impl crate::dns::fixtures::WireFixture for Answers {
        async fn answer(&self, _: &str, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let query = honk_dns::query::QueryContext::parse(wire)?;
            let mut response = honk_dns::response::make_empty_response(wire, &query);
            if query.qtype().unwrap().get() == 1 {
                response
                    .extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 90]);
                response[6..8].copy_from_slice(&1u16.to_be_bytes());
            }
            Ok(response)
        }
    }
    let dns=honk_config::parser::parse_dae_config("dns {\n upstream { tagged: 'udp://127.0.0.1:53' -> direct }\n routing {\n request {\n subtag(Airport) -> tagged\n }\n }\n}").unwrap().dns;
    let count = Arc::new(Answers(AtomicUsize::new(0)));
    let mut resources = crate::dns::fixtures::scripted(dns, count.clone());
    let host = "proxy.invalid";
    let claims = crate::dns::node_host::compile(
        [(host.to_owned(), Some(vec!["Airport".into()]))].into(),
        &resources.pipeline,
    );
    Arc::get_mut(&mut resources).unwrap().node_hosts = claims;
    let service = DnsService::standalone(resources);
    assert!(service.claims_node_host(host));
    bootstrap::set_node_host_resolver(Some(crate::dns::node_host::resolver(&service)));
    let pinned = service.pin_name_resolution(None).unwrap();
    for ok in [true, false] {
        ProtectPolicy::set_engine_resolver(Some(Arc::new(move |name| {
            assert_eq!(name, "proxy.invalid");
            if ok {
                Ok(vec!["127.0.0.1".parse().unwrap()])
            } else {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        })));
        for result in [
            bootstrap::resolve(host).await.map_err(Into::into),
            service.resolve_node_host(host).await.map(Option::unwrap),
            pinned.resolve_node_server(host, true).await,
            pinned.resolve_node_server(host, false).await,
            service.resolve_name(host).await.map(|r| r.ipv4),
        ] {
            if ok {
                assert_eq!(result.unwrap(), ["127.0.0.1".parse::<IpAddr>().unwrap()]);
            } else {
                assert!(result.is_err());
            }
        }
        assert_eq!(count.0.load(Ordering::SeqCst), 0);
    }
    ProtectPolicy::set_engine_resolver(None);
    assert_eq!(
        bootstrap::resolve(host).await.unwrap(),
        ["192.0.2.90".parse::<IpAddr>().unwrap()]
    );
    assert_ne!(count.0.load(Ordering::SeqCst), 0);
}

#[cfg(test)]
#[test]
fn family_responses_propagates_socket_protection_refusal() {
    use honk_outbound::fault::{LocalRefusal, local_refusal};
    let refused = FamilyResponses::<Vec<u8>> {
        ipv4: Some(Err(anyhow::Error::new(LocalRefusal::SocketProtection))),
        ipv6: None,
    };
    let err = refused.fail_on_packet_rejection().err().unwrap();
    assert_eq!(
        local_refusal(err.as_ref()),
        Some(LocalRefusal::SocketProtection)
    );
    let ordinary = FamilyResponses::<Vec<u8>> {
        ipv4: Some(Err(anyhow::anyhow!("timeout"))),
        ipv6: None,
    };
    assert!(ordinary.fail_on_packet_rejection().is_ok());
}
