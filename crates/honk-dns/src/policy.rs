use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
};

use anyhow::{Result, ensure};
use honk_config::dns::DnsConfig;
use ipnet::Ipv4Net;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::endpoint::parse_endpoint;

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct PolicyId(pub [u8; 32]);

pub(crate) struct Canonical(Sha256);

impl Canonical {
    pub fn new() -> Self {
        Self(Sha256::new_with_prefix(b"honk-dns-policy\x04"))
    }

    pub fn bytes(&mut self, tag: u8, bytes: &[u8]) {
        self.0.update([tag]);
        self.0.update((bytes.len() as u64).to_be_bytes());
        self.0.update(bytes);
    }

    pub fn field(&mut self, tag: u8, value: impl Serialize) -> Result<()> {
        self.bytes(tag, &serde_json::to_vec(&value)?);
        Ok(())
    }

    pub fn finish(
        mut self,
        cfg: &DnsConfig,
        ecs: &BTreeMap<Ipv4Addr, Ipv4Net>,
        hosts: [u8; 32],
        geo: [u8; 32],
    ) -> Result<PolicyId> {
        fn host(s: &str) -> Result<String> {
            if let Ok(ip) = s.parse::<IpAddr>() {
                return Ok(ip.to_string());
            }
            let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
            ensure!(
                !s.contains(':')
                    && !s.chars().any(char::is_whitespace)
                    && !s.split('.').any(str::is_empty),
                "invalid upstream host"
            );
            Ok(s)
        }
        ensure!(
            !cfg.fixed_domain_ttl.contains_key(""),
            "empty DNS fixed TTL domain"
        );
        let mut upstreams: BTreeMap<&str, Vec<_>> = BTreeMap::new();
        for up in &cfg.upstream {
            ensure!(
                !up.name.is_empty() && up.outbound.as_deref() != Some(""),
                "empty DNS upstream name or outbound"
            );
            let mut ep = parse_endpoint(&up.address, up.protocol, up.tls_server_name.as_deref())?;
            ep.host = host(&ep.host)?;
            ep.sni = host(&ep.sni)?;
            upstreams
                .entry(up.name.as_str())
                .or_default()
                .push((up.protocol, ep, &up.outbound));
        }
        self.field(1, upstreams)?;
        self.field(
            2,
            (
                cfg.strategy,
                cfg.cache.enabled,
                cfg.cache.ttl.min(u64::from(u32::MAX)),
                cfg.cache.max_size.clamp(1, crate::cache::MAX_CACHE_ENTRIES),
                cfg.cache.stale_reply_ttl,
                cfg.cache.policy.map_or(300, |p| p.neg_ttl),
                cfg.cache.policy.map_or(3600, |p| p.stale_retention),
                cfg.cache.policy.is_none_or(|p| p.persist),
            ),
        )?;
        self.field(3, cfg.fixed_domain_ttl.iter().collect::<BTreeMap<_, _>>())?;
        self.field(4, ecs)?;
        self.bytes(5, &hosts);
        self.bytes(6, &geo);
        Ok(PolicyId(self.0.finalize().into()))
    }
}
