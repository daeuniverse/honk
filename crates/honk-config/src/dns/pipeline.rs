//! Configuration-only DNS policies. No transport, geodata loading or runtime selection.

mod check;
mod wire;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};

use super::{DnsCacheConfig, DnsConfig, DnsDomainMatcher, DnsTagMatcher};
use crate::diagnostic::{DetailedDiagnostic, SafeValue, SettingPath, SourceRef};
use crate::error::{DetailedConfigError, ErrorCategory};
use crate::parser::lexer::{Source, Span};

pub(super) use wire::ascii_name;

pub(crate) fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(super) fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    serde_yaml::with::singleton_map_recursive::deserialize(d).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Resolvers(pub Vec<(String, Vec<StageExpr>)>);

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuleTable {
    pub rules: Vec<Rule>,
    pub fallback: Option<Vec<StageExpr>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub conditions: Vec<Condition>,
    pub target: Vec<StageExpr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    #[serde(default)]
    pub not: bool,
    pub predicate: Predicate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Predicate {
    Qname(Vec<DnsDomainMatcher>),
    Qtype(Vec<u16>),
    Qclass(Vec<u16>),
    Sip(Vec<IpNet>),
    Ingress(Vec<Ingress>),
    Subtag(Vec<DnsTagMatcher>),
    HasResp,
    HasWantedAns,
    Rcode(Vec<u16>),
    RespIp {
        cidrs: Vec<IpNet>,
        geoip: Vec<String>,
    },
    Cname(Vec<DnsDomainMatcher>),
    Upstream(#[serde(deserialize_with = "wire::ascii_names")] Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ingress {
    Transparent,
    Bind,
    Internal,
    Api,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StageExpr {
    CacheOff,
    DropQtype(Vec<u16>),
    Ecs(Ecs),
    Forward(#[serde(deserialize_with = "ascii_name")] String),
    Asis,
    Hosts,
    Accept,
    Reject(Reject),
    Reply {
        addresses: Vec<IpAddr>,
        ttl: Option<NonZeroU32>,
    },
    Fallback(Branches),
    Parallel(Branches),
    Timeout(u64),
    Response(RuleTable),
    Ttl(Ttl),
    Prefer(Prefer),
    Project(bool),
}

impl StageExpr {
    pub(crate) fn order(&self) -> u8 {
        match self {
            Self::CacheOff => 0,
            Self::DropQtype(_) => 1,
            Self::Ecs(_) => 2,
            Self::Forward(_)
            | Self::Asis
            | Self::Hosts
            | Self::Accept
            | Self::Reject(_)
            | Self::Reply { .. }
            | Self::Fallback(_)
            | Self::Parallel(_) => 3,
            Self::Timeout(_) => 4,
            Self::Response(_) => 5,
            Self::Ttl(_) => 6,
            Self::Prefer(_) => 7,
            Self::Project(_) => 8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Branches {
    pub branches: Vec<Vec<StageExpr>>,
    pub wait_ms: Option<u64>,
    pub primary_timeout_ms: Option<u64>,
    #[serde(default)]
    pub accept: Vec<Condition>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecs {
    Auto(Ipv4Addr),
    Strip,
    Preset(Ipv4Net),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reject {
    Nodata,
    Nxdomain,
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Prefer {
    Ipv4,
    Ipv6,
    #[serde(alias = "none")]
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ttl {
    pub min: Option<NonZeroU32>,
    pub max: Option<NonZeroU32>,
}

impl Ttl {
    pub(crate) fn valid(self) -> bool {
        (self.min.is_some() || self.max.is_some())
            && self.min.zip(self.max).is_none_or(|(min, max)| min <= max)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachePolicy {
    pub neg_ttl: u32,
    pub stale_retention: u32,
    pub persist: bool,
}

impl DnsCacheConfig {
    pub(crate) fn flat() -> Self {
        Self {
            ttl: 0,
            policy: Some(CachePolicy {
                neg_ttl: 300,
                stale_retention: 3600,
                persist: true,
            }),
            ..Self::default()
        }
    }
}

/// Effective modifiers on one path, composed from the winning leaf out to the rule.
#[derive(Debug, Default)]
pub struct PathPolicy<'a> {
    pub cache_off: bool,
    pub drop_qtype: Vec<u16>,
    pub ecs: Option<Ecs>,
    pub timeout_ms: Option<u64>,
    pub responses: Vec<&'a RuleTable>,
    pub ttl: Option<Ttl>,
    pub prefer: Option<Prefer>,
    pub project: Option<bool>,
}

impl<'a> PathPolicy<'a> {
    pub fn from_leaf(
        stages: impl IntoIterator<Item = &'a [StageExpr]>,
        transport_ms: Option<u64>,
    ) -> Self {
        let mut p = Self {
            timeout_ms: transport_ms,
            ..Self::default()
        };
        for chain in stages {
            for s in chain {
                match s {
                    StageExpr::CacheOff => p.cache_off = true,
                    StageExpr::DropQtype(types) => p.drop_qtype.extend_from_slice(types),
                    StageExpr::Ecs(v) => {
                        p.ecs.get_or_insert(*v);
                    }
                    StageExpr::Timeout(ms) => {
                        p.timeout_ms = Some(p.timeout_ms.map_or(*ms, |n| n.min(*ms)))
                    }
                    StageExpr::Response(t) => p.responses.push(t),
                    StageExpr::Ttl(t) => p.ttl = Some(*t),
                    StageExpr::Prefer(v) => p.prefer = Some(*v),
                    StageExpr::Project(v) => p.project = Some(*v),
                    _ => {}
                }
            }
        }
        p.drop_qtype.sort_unstable();
        p.drop_qtype.dedup();
        p
    }

    pub fn effective_ttl(&self, wire: u32, fixed: Option<u32>, cache: u32) -> u32 {
        match self.ttl {
            Some(t) => wire.clamp(
                t.min.map_or(0, NonZeroU32::get),
                t.max.map_or(u32::MAX, NonZeroU32::get),
            ),
            None => fixed.unwrap_or(if cache == 0 { wire } else { cache }),
        }
    }
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Place(pub &'static str, pub Option<usize>);

#[derive(Debug, Clone)]
struct Location {
    source: SourceRef,
    span: Span,
    start: (usize, usize),
    end: (usize, usize),
}

#[derive(Debug, Default, Clone)]
pub struct Sources {
    locations: BTreeMap<Place, Location>,
    legacy_cache: bool,
    folded_conflict: Option<(usize, usize)>,
}

// Source coordinates and pre-normalization spelling are not effective configuration.
impl PartialEq for Sources {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Sources {}

impl Sources {
    pub(crate) fn record(
        &mut self,
        place: Place,
        source: &Source<'_>,
        span: Span,
        origin: SourceRef,
    ) {
        self.locations.insert(
            place,
            Location {
                source: origin,
                span,
                start: source.location(span.start),
                end: source.location(span.end),
            },
        );
    }

    fn locate(&self, place: Place, row: &mut DetailedDiagnostic) {
        if let Some(loc) = self.locations.get(&place) {
            row.source = loc.source.clone();
            row.span = Some(loc.span.start..loc.span.end);
            row.line = Some(loc.start.0);
            row.byte_column = Some(loc.start.1);
            row.span_end = Some(loc.end);
        }
    }
}

impl Place {
    fn setting(self) -> SettingPath {
        let path = SettingPath::new("dns").field(self.0);
        match self.1 {
            Some(i) => path.index(i + 1),
            None => path,
        }
    }

    fn error(
        self,
        cfg: &DnsConfig,
        source: &SourceRef,
        code: &'static str,
        msg: &'static str,
    ) -> DetailedConfigError {
        let mut e = DetailedConfigError::new(
            ErrorCategory::Validation,
            code,
            source.clone(),
            self.setting(),
            msg,
        );
        e.diagnostic.entry_index = self.1.map(|i| i + 1);
        cfg.pipeline_sources.locate(self, &mut e.diagnostic);
        e
    }

    fn warning(
        self,
        cfg: &DnsConfig,
        source: &SourceRef,
        code: &'static str,
        msg: &'static str,
    ) -> DetailedDiagnostic {
        let mut d = DetailedDiagnostic::warning(
            code,
            source.clone(),
            self.setting(),
            SafeValue::Redacted,
            msg,
        );
        d.entry_index = self.1.map(|i| i + 1);
        cfg.pipeline_sources.locate(self, &mut d);
        d
    }
}

impl DnsConfig {
    pub fn pipeline_field(&self) -> Option<&'static str> {
        if self.resolver.is_some() {
            Some("resolver")
        } else if self.node_host.is_some() {
            Some("node_host")
        } else if self.routing.flat.is_some() {
            Some("routing")
        } else if self.cache.policy.is_some() {
            Some("cache")
        } else {
            None
        }
    }

    /// Attach source coordinates if this setting came from a dae document.
    pub fn locate_dns_field(&self, field: &'static str, diagnostic: &mut DetailedDiagnostic) {
        self.pipeline_sources.locate(Place(field, None), diagnostic);
    }

    pub(crate) fn is_resolver(&self, target: &str) -> bool {
        self.resolver
            .as_ref()
            .is_some_and(|r| r.0.iter().any(|(n, _)| n == target))
    }

    /// Visits declarations, not expanded references: each occurrence is reported once.
    pub fn visit_pipeline_geo(&self, mut geosite: impl FnMut(&str), mut geoip: impl FnMut(&str)) {
        fn conditions(conds: &[Condition], site: &mut impl FnMut(&str), ip: &mut impl FnMut(&str)) {
            for c in conds {
                match &c.predicate {
                    Predicate::Qname(values) | Predicate::Cname(values) => {
                        for v in values {
                            if let DnsDomainMatcher::Geosite(code) = v {
                                site(code);
                            }
                        }
                    }
                    Predicate::RespIp { geoip, .. } => geoip.iter().for_each(|v| ip(v)),
                    _ => {}
                }
            }
        }

        fn table(t: &RuleTable, site: &mut impl FnMut(&str), ip: &mut impl FnMut(&str)) {
            for r in &t.rules {
                conditions(&r.conditions, site, ip);
                stages(&r.target, site, ip);
            }
            if let Some(f) = &t.fallback {
                stages(f, site, ip);
            }
        }

        fn stages(expr: &[StageExpr], site: &mut impl FnMut(&str), ip: &mut impl FnMut(&str)) {
            for stage in expr {
                match stage {
                    StageExpr::Response(t) => table(t, site, ip),
                    StageExpr::Fallback(b) | StageExpr::Parallel(b) => {
                        conditions(&b.accept, site, ip);
                        for branch in &b.branches {
                            stages(branch, site, ip);
                        }
                    }
                    _ => {}
                }
            }
        }

        for t in self.routing.flat.iter().chain(&self.node_host) {
            table(t, &mut geosite, &mut geoip);
        }
        if let Some(r) = &self.resolver {
            for (_, chain) in &r.0 {
                stages(chain, &mut geosite, &mut geoip);
            }
        }
    }
}
