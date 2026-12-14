use std::net::{IpAddr, SocketAddr};

use honk_config::dns::DnsConfig;

use super::service::DnsService;

#[derive(Debug, Clone)]
pub struct ResolvedAddr {
    pub ipv4: Vec<IpAddr>,
    pub ipv6: Vec<IpAddr>,
    pub min_ttl: u32,
}

pub struct DnsResolver {
    service: DnsService,
}

impl DnsResolver {
    pub fn new(config: &DnsConfig) -> anyhow::Result<Self> {
        Ok(Self {
            service: DnsService::standalone(super::DnsResources::for_config(config)?),
        })
    }

    pub fn with_service(service: DnsService) -> Self {
        Self { service }
    }

    pub fn service(&self) -> &DnsService {
        &self.service
    }

    pub async fn resolve(&self, domain: &str) -> anyhow::Result<ResolvedAddr> {
        self.service.resolve_name(domain).await
    }
    /// Resolve through configured DNS without a post-query bootstrap fallback.
    pub async fn resolve_without_fallback(&self, domain: &str) -> anyhow::Result<ResolvedAddr> {
        self.service.resolve_name_without_fallback(domain).await
    }

    pub async fn resolve_for_source(
        &self,
        domain: &str,
        source: SocketAddr,
    ) -> anyhow::Result<ResolvedAddr> {
        self.service.resolve_name_for_source(domain, source).await
    }
}

#[cfg(test)]
mod tests;
