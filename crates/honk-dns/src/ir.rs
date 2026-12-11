use crate::{
    hosts::HostsTable,
    outcome::WinningView,
    policy::PolicyId,
    query::{DnsRequestMeta, DnsRequestOrigin, QueryContext},
    response::{is_truncated, response_rcode},
    wire::{extract_ips_with_ttl, has_answer},
};
use honk_config::dns::{
    DnsCacheConfig, DnsStrategy,
    pipeline::{Ingress, Prefer, Reject, Ttl},
};
use honk_matcher::{domain::DomainSet, lpm::BinaryLpmTrie};
use ipnet::Ipv4Net;
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::Arc,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct View {
    pub prefer: Option<Prefer>,
    pub project: Option<bool>,
}

impl View {
    pub fn overlay(self, outer: Self) -> Self {
        Self {
            prefer: outer.prefer.or(self.prefer),
            project: outer.project.or(self.project),
        }
    }

    pub fn apply(self, v: WinningView) -> WinningView {
        WinningView {
            prefer: self.prefer.unwrap_or(v.prefer),
            project: self.project.unwrap_or(v.project),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct Link {
    pub id: u16,
    pub view: View,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum EcsPolicy {
    Inherit,
    Strip,
    Set(Ipv4Net),
}

#[derive(Clone, Debug, Serialize)]
pub(crate) enum Action {
    Named(String),
    Asis,
    Hosts,
    Accept,
    Reject(Reject),
    Reply(Vec<IpAddr>, u32),
    Group {
        parallel: bool,
        children: Vec<Link>,
        wait_ms: Option<u64>,
        primary_ms: Option<u64>,
        accept: Vec<usize>,
    },
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Spec {
    pub action: Action,
    pub cache_off: bool,
    pub drop_qtype: Vec<u16>,
    pub ecs: EcsPolicy,
    pub timeout_ms: Option<u64>,
    pub responses: Vec<usize>,
    pub ttl: Option<Ttl>,
}

impl Spec {
    pub fn new(action: Action) -> Self {
        Self {
            action,
            cache_off: false,
            drop_qtype: Vec::new(),
            ecs: EcsPolicy::Inherit,
            timeout_ms: None,
            responses: Vec::new(),
            ttl: None,
        }
    }
}

pub(crate) struct Plan {
    pub spec: Spec,
    pub label: Arc<str>,
    pub uses_asis: bool,
    pub direct_safe: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub(crate) struct Table {
    pub rules: Vec<(Vec<usize>, Link)>,
    pub fallback: Option<Link>,
}

impl Table {
    pub(crate) fn select(
        &self,
        p: &CompiledPipeline,
        ctx: &Facts<'_>,
    ) -> (Option<usize>, Option<Link>) {
        self.rules
            .iter()
            .enumerate()
            .find(|(_, (conds, _))| p.matches(conds, ctx))
            .map_or((None, self.fallback), |(n, (_, link))| {
                (Some(n), Some(*link))
            })
    }
}

pub struct CompiledPipeline {
    pub policy: PolicyId,
    pub hosts: HostsTable,
    pub(crate) names: BTreeMap<String, Link>,
    pub(crate) plans: Vec<Plan>,
    pub(crate) conditions: Vec<(bool, Matcher)>,
    pub(crate) tables: Vec<Table>,
    pub(crate) request: Table,
    pub(crate) node_host: Table,
    pub(crate) legacy_response: Option<usize>,
    pub(crate) strategy: DnsStrategy,
    pub(crate) default_ecs: EcsPolicy,
    pub(crate) cache: DnsCacheConfig,
    pub(crate) fixed: HashMap<String, u32>,
    pub(crate) implicit_hosts: bool,
}

pub(crate) struct Facts<'a> {
    pub query: &'a QueryContext,
    pub domain: &'a str,
    pub meta: DnsRequestMeta,
    pub tags: Option<&'a [String]>,
    pub wire: Option<&'a [u8]>,
    pub leaf: Option<&'a str>,
}

pub(crate) enum Matcher {
    Name(DomainSet),
    Cname(DomainSet),
    Qtype(Vec<u16>),
    Qclass(Vec<u16>),
    Sip(Arc<BinaryLpmTrie>),
    Ingress(Vec<Ingress>),
    Subtag(regex::Regex),
    HasResp,
    HasWantedAns,
    Rcode(Vec<u16>),
    Ip(Arc<BinaryLpmTrie>),
    Upstream(Vec<String>),
}

impl CompiledPipeline {
    pub fn resolve_cache_id(&self, name: &str) -> Option<u16> {
        self.names.get(name).map(|l| l.id)
    }

    pub fn default_view(&self) -> WinningView {
        WinningView {
            prefer: match self.strategy {
                DnsStrategy::PreferIpv4 => Prefer::Ipv4,
                DnsStrategy::PreferIpv6 => Prefer::Ipv6,
                _ => Prefer::Off,
            },
            project: true,
        }
    }

    pub(crate) fn matches(&self, conditions: &[usize], ctx: &Facts<'_>) -> bool {
        conditions.iter().all(|&i| {
            let (not, m) = &self.conditions[i];
            let wire = ctx.wire.unwrap_or_default();
            let matched = match m {
                Matcher::Name(set) => set.matches(ctx.domain),
                Matcher::Cname(set) => {
                    !is_truncated(wire) && crate::wire::any_cname(wire, |s| set.matches(s))
                }
                Matcher::Qtype(t) => ctx.query.qtype().is_some_and(|v| t.contains(&v.get())),
                Matcher::Qclass(t) => ctx.query.qclass().is_some_and(|v| t.contains(&v.get())),
                Matcher::Sip(t) => {
                    return ctx
                        .meta
                        .source_ip()
                        .is_some_and(|ip| t.matches(&ip) != *not);
                }
                Matcher::Subtag(r) => {
                    return ctx
                        .tags
                        .is_some_and(|t| t.iter().any(|s| r.is_match(s)) != *not);
                }
                Matcher::Ingress(t) => t.contains(&match ctx.meta.origin() {
                    DnsRequestOrigin::Internal => Ingress::Internal,
                    DnsRequestOrigin::Api => Ingress::Api,
                    DnsRequestOrigin::Transparent => Ingress::Transparent,
                    DnsRequestOrigin::Bind => Ingress::Bind,
                }),
                Matcher::HasResp => ctx.wire.is_some(),
                Matcher::HasWantedAns => {
                    ctx.query.qtype().is_some_and(|q| has_answer(wire, q.get()))
                }
                Matcher::Rcode(t) => response_rcode(wire).is_ok_and(|c| t.contains(&c)),
                Matcher::Ip(t) => {
                    !is_truncated(wire)
                        && extract_ips_with_ttl(wire)
                            .iter()
                            .any(|(ip, _)| t.matches(ip))
                }
                Matcher::Upstream(t) => ctx.leaf.is_some_and(|l| t.iter().any(|s| s == l)),
            };
            matched != *not
        })
    }
}
