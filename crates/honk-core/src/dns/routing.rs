//! DNS request/response routing.
//!
//! Routes DNS queries by domain, qtype, logical client source, response IPs, and upstream metadata.

mod compiler {

    use honk_config::dns::{
        DnsCond, DnsDomainMatcher, DnsRequestAction, DnsRequestRouting, DnsResponseAction,
        DnsResponseRouting, DnsTagMatcher,
    };

    use super::matcher::CompiledCond;
    use crate::routing::{GeoRequirements, parse_ip_net_str};
    use honk_matcher::{
        domain::{DomainPattern, DomainSet},
        geo::GeoAssets,
        ip::SharedMatchers,
    };

    #[derive(Clone)]
    pub(super) struct CompiledRule<A> {
        pub(super) conditions: Vec<CompiledCond>,
        pub(super) action: A,
        pub(super) source_conditions: Vec<honk_config::dns::DnsCond>,
    }

    pub(super) struct CompiledRouting {
        pub(super) request_rules: Vec<CompiledRule<DnsRequestAction>>,
        pub(super) response_rules: Vec<CompiledRule<DnsResponseAction>>,
    }

    pub(super) fn requirements(
        request: &DnsRequestRouting,
        response: &DnsResponseRouting,
    ) -> GeoRequirements {
        let mut requirements = GeoRequirements::default();
        for conditions in request
            .rules
            .iter()
            .map(|rule| rule.conditions.as_slice())
            .chain(response.rules.iter().map(|rule| rule.conditions.as_slice()))
        {
            collect_cond_codes(conditions, &mut requirements);
        }
        requirements
    }

    pub(super) fn compile(
        request: &DnsRequestRouting,
        response: &DnsResponseRouting,
        assets: &GeoAssets,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<CompiledRouting> {
        let request_rules = request
            .rules
            .iter()
            .map(|rule| {
                Ok(CompiledRule {
                    conditions: compile_conditions(&rule.conditions, assets, shared, true)?,
                    action: rule.action.clone(),
                    source_conditions: rule.conditions.clone(),
                })
            })
            .collect::<anyhow::Result<_>>()?;
        let response_rules = response
            .rules
            .iter()
            .map(|rule| {
                Ok(CompiledRule {
                    conditions: compile_conditions(&rule.conditions, assets, shared, false)?,
                    action: rule.action.clone(),
                    source_conditions: rule.conditions.clone(),
                })
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(CompiledRouting {
            request_rules,
            response_rules,
        })
    }

    fn collect_cond_codes(conditions: &[DnsCond], requirements: &mut GeoRequirements) {
        for condition in conditions {
            match condition {
                DnsCond::Qname { matchers, .. } => {
                    for matcher in matchers {
                        if let DnsDomainMatcher::Geosite(code) = matcher {
                            requirements.add_geosite(code);
                        }
                    }
                }
                DnsCond::Ip { geoip: codes, .. } => {
                    for code in codes {
                        requirements.add_geoip(code);
                    }
                }
                DnsCond::Sip { .. }
                | DnsCond::Qtype { .. }
                | DnsCond::Upstream { .. }
                | DnsCond::Subtag { .. } => {}
            }
        }
    }

    fn compile_conditions(
        conditions: &[DnsCond],
        assets: &GeoAssets,
        shared: &mut SharedMatchers,
        allow_sip: bool,
    ) -> anyhow::Result<Vec<CompiledCond>> {
        conditions
            .iter()
            .map(|condition| match condition {
                DnsCond::Qname { not, matchers } => Ok(CompiledCond::Qname {
                    not: *not,
                    set: DomainSet(
                        matchers
                            .iter()
                            .map(|matcher| compile_domain_matcher(matcher, assets, shared))
                            .collect::<anyhow::Result<_>>()?,
                    ),
                }),
                DnsCond::Qtype { not, types } => Ok(CompiledCond::Qtype {
                    not: *not,
                    types: types.clone(),
                }),
                DnsCond::Sip { not, cidrs } => {
                    if !allow_sip {
                        anyhow::bail!("DNS sip() condition is request-only");
                    }
                    if cidrs.is_empty() {
                        anyhow::bail!("DNS sip() condition requires at least one IP or CIDR");
                    }
                    let nets = cidrs
                        .iter()
                        .map(|value| {
                            let net = parse_ip_net_str(value)
                                .ok_or_else(|| anyhow::anyhow!("invalid DNS source IP or CIDR"))?;
                            if let ipnet::IpNet::V6(v6) = net
                                && let Some(prefix) = v6.prefix_len().checked_sub(96)
                                && let Some(ip) = v6.addr().to_ipv4_mapped()
                            {
                                return Ok(ipnet::Ipv4Net::new(ip, prefix)?.into());
                            }
                            Ok(net)
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    Ok(CompiledCond::Sip {
                        not: *not,
                        trie: shared.trie(nets),
                    })
                }
                DnsCond::Subtag { not, tags } => {
                    if !allow_sip {
                        anyhow::bail!("DNS subtag() condition is request-only");
                    }
                    Ok(CompiledCond::Subtag {
                        not: *not,
                        pattern: compile_tag_matchers(tags)?,
                    })
                }
                DnsCond::Upstream { not, names } => Ok(CompiledCond::Upstream {
                    not: *not,
                    names: names.clone(),
                }),
                DnsCond::Ip { not, cidrs, geoip } => {
                    let mut nets = cidrs
                        .iter()
                        .map(|value| {
                            parse_ip_net_str(value)
                                .ok_or_else(|| anyhow::anyhow!("invalid DNS response IP or CIDR"))
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    nets.extend(assets.geoip_nets(geoip));
                    Ok(CompiledCond::Ip {
                        not: *not,
                        trie: shared.trie(nets),
                    })
                }
            })
            .collect()
    }

    fn compile_domain_matcher(
        matcher: &DnsDomainMatcher,
        assets: &GeoAssets,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<DomainPattern> {
        Ok(match matcher {
            DnsDomainMatcher::Full(value) => DomainPattern::Literal(value.to_lowercase()),
            DnsDomainMatcher::Suffix(value) => {
                DomainPattern::LabelSuffix(value.trim_start_matches('.').to_lowercase())
            }
            DnsDomainMatcher::Keyword(value) => DomainPattern::Keyword(value.clone()),
            DnsDomainMatcher::Regex(pattern) => {
                DomainPattern::Regex(regex::Regex::new(pattern).map_err(|error| {
                    anyhow::anyhow!("Invalid DNS regex '{}': {}", pattern, error)
                })?)
            }
            DnsDomainMatcher::Geosite(code) => DomainPattern::Geosite(shared.geosite(code, assets)),
        })
    }

    /// One alternation with the group filter's `subtag(...)` semantics.
    fn compile_tag_matchers(tags: &[DnsTagMatcher]) -> anyhow::Result<regex::Regex> {
        let pattern = tags
            .iter()
            .map(|tag| match tag {
                DnsTagMatcher::Exact(value) => format!("^(?:{})$", regex::escape(value)),
                DnsTagMatcher::Keyword(value) => regex::escape(value),
                DnsTagMatcher::Regex(value) => format!("(?:{value})"),
            })
            .collect::<Vec<_>>()
            .join("|");
        regex::Regex::new(&pattern)
            .map_err(|error| anyhow::anyhow!("Invalid DNS subtag pattern: {error}"))
    }
}
mod config {
    use honk_config::dns::{DnsRequestAction, DnsResponseAction};

    pub(super) fn request_upstream(action: &DnsRequestAction) -> Option<&str> {
        match action {
            DnsRequestAction::Reject | DnsRequestAction::AsIs => None,
            DnsRequestAction::Upstream(name) => Some(name),
        }
    }

    pub(super) fn response_upstream(action: &DnsResponseAction) -> Option<&str> {
        match action {
            DnsResponseAction::Accept | DnsResponseAction::Reject => None,
            DnsResponseAction::Upstream(name) => Some(name),
        }
    }
}
mod matcher {
    use std::net::IpAddr;
    use std::sync::Arc;

    use honk_matcher::{domain::DomainSet, lpm::BinaryLpmTrie};

    #[derive(Clone)]
    pub(super) enum CompiledCond {
        Qname { not: bool, set: DomainSet },
        Qtype { not: bool, types: Vec<u16> },
        Sip { not: bool, trie: Arc<BinaryLpmTrie> },
        Upstream { not: bool, names: Vec<String> },
        Subtag { not: bool, pattern: regex::Regex },
        Ip { not: bool, trie: Arc<BinaryLpmTrie> },
    }

    pub(super) struct Evaluation<'a> {
        domain: &'a str,
        qtype: u16,
        source_ip: Option<IpAddr>,
        subscriptions: Option<&'a [String]>,
        answer_ips: &'a [IpAddr],
        from_upstream: &'a str,
    }

    impl<'a> Evaluation<'a> {
        pub(super) fn request(domain: &'a str, qtype: u16, source_ip: Option<IpAddr>) -> Self {
            Self {
                domain,
                qtype,
                source_ip,
                subscriptions: None,
                answer_ips: &[],
                from_upstream: "",
            }
        }

        /// A node server host lookup: the qname and the node's subscription
        /// tags, without a client or query type.
        pub(super) fn node_host(domain: &'a str, subscriptions: &'a [String]) -> Self {
            Self {
                domain,
                qtype: 0,
                source_ip: None,
                subscriptions: Some(subscriptions),
                answer_ips: &[],
                from_upstream: "",
            }
        }

        pub(super) fn response(
            domain: &'a str,
            qtype: u16,
            answer_ips: &'a [IpAddr],
            from_upstream: &'a str,
        ) -> Self {
            Self {
                domain,
                qtype,
                source_ip: None,
                subscriptions: None,
                answer_ips,
                from_upstream,
            }
        }
    }

    impl CompiledCond {
        pub(super) fn matches(&self, value: &Evaluation<'_>) -> bool {
            match self {
                Self::Qname { not, set } => set.matches(value.domain) != *not,
                Self::Qtype { not, types } => types.contains(&value.qtype) != *not,
                Self::Sip { not, trie } => {
                    value.source_ip.is_some_and(|ip| trie.matches(&ip) != *not)
                }
                Self::Subtag { not, pattern } => value
                    .subscriptions
                    .is_some_and(|tags| tags.iter().any(|tag| pattern.is_match(tag)) != *not),
                Self::Upstream { not, names } => {
                    names.iter().any(|name| name == value.from_upstream) != *not
                }
                Self::Ip { not, trie } => {
                    value.answer_ips.iter().any(|ip| trie.matches(ip)) != *not
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use honk_config::dns::{
    DnsConfig, DnsRequestAction, DnsResponseAction, DnsResponseRouting, DnsRouting,
};
use tracing::debug;

use self::compiler::{CompiledRule, compile, requirements};
use self::config::{request_upstream, response_upstream};
use self::matcher::Evaluation;
use crate::dns::outcome::RouteSource;
use crate::observe::flows::dns::RuleCapture;
use crate::routing::{GeoRequirements, GeoSourceSet};
use honk_matcher::eval::{NoopTraceSink, TraceSink, eval_table};
use honk_matcher::ip::SharedMatchers;

/// Output of request routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRequestDecision {
    Reject,
    AsIs,
    Upstream(String),
}

/// Output of response routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsResponseDecision {
    Accept,
    Reject,
    Requery(String),
}

/// DNS router that selects upstreams based on domain, qtype, logical client source, and response metadata.
#[derive(Clone)]
pub struct DnsRouter {
    request_rules: Vec<CompiledRule<DnsRequestAction>>,
    request_fallback: DnsRequestAction,
    response_rules: Vec<CompiledRule<DnsResponseAction>>,
    response_fallback: DnsResponseAction,
    fixed_domain_ttl: HashMap<String, u32>,
    rule_count: usize,
    geo: crate::routing::geo::GeoSnapshot,
}

fn eval_dns_table<'a, A>(
    rules: &'a [CompiledRule<A>],
    fallback: &'a A,
    value: &Evaluation<'_>,
    sink: &mut impl TraceSink<honk_config::dns::DnsCond>,
) -> (&'a A, RouteSource) {
    let Ok(hit) = eval_table(
        rules,
        sink,
        |index, rule, sink| {
            sink.begin_rule(Some(index), &rule.source_conditions);
            let matched = rule.conditions.iter().enumerate().all(|(i, cond)| {
                let matched = cond.matches(value);
                sink.condition(index, i, Some(matched));
                matched
            });
            Ok::<_, std::convert::Infallible>(Some(matched))
        },
        |_| {},
    );
    hit.map_or((fallback, RouteSource::Default), |rule| {
        (&rule.action, RouteSource::Routing)
    })
}

fn select_action<'a, A>(
    rules: &'a [CompiledRule<A>],
    fallback: &'a A,
    value: Evaluation<'_>,
    capture: Option<RuleCapture>,
    evidence: impl FnOnce(&A) -> (&'static str, Option<&str>),
) -> (&'a A, RouteSource) {
    let Some(mut capture) = capture else {
        return eval_dns_table(rules, fallback, &value, &mut NoopTraceSink);
    };
    let (action, source) = eval_dns_table(rules, fallback, &value, &mut capture);
    let (kind, upstream) = evidence(action);
    capture.finish(kind, upstream);
    (action, source)
}

impl DnsRouter {
    pub fn new(config: &DnsRouting) -> anyhow::Result<Self> {
        Self::new_with_fixed_ttl(config, &HashMap::new())
    }

    pub fn new_with_fixed_ttl(
        config: &DnsRouting,
        fixed_domain_ttl: &HashMap<String, u32>,
    ) -> anyhow::Result<Self> {
        let request = config.effective_request();
        let requirements = requirements(&request, &config.response);
        let sources = GeoSourceSet::load(&requirements);
        Self::build(
            &request,
            &config.response,
            fixed_domain_ttl,
            &requirements,
            &sources,
            &mut SharedMatchers::default(),
        )
    }

    pub fn new_from_dns_config(dns_config: &DnsConfig) -> anyhow::Result<Self> {
        let request = dns_config.routing.effective_request();
        let requirements = requirements(&request, &dns_config.routing.response);
        let sources = GeoSourceSet::load(&requirements);
        Self::build(
            &request,
            &dns_config.routing.response,
            &dns_config.fixed_domain_ttl,
            &requirements,
            &sources,
            &mut SharedMatchers::default(),
        )
    }

    pub(crate) fn geo_requirements(dns_config: &DnsConfig) -> GeoRequirements {
        let request = dns_config.routing.effective_request();
        requirements(&request, &dns_config.routing.response)
    }

    pub(crate) fn new_with_geo_sources(
        dns_config: &DnsConfig,
        geo_sources: &GeoSourceSet,
    ) -> anyhow::Result<Self> {
        Self::new_sharing(dns_config, geo_sources, &mut SharedMatchers::default())
    }

    /// Builds with matchers shared with the traffic router of the same build.
    pub(crate) fn new_sharing(
        dns_config: &DnsConfig,
        geo_sources: &GeoSourceSet,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<Self> {
        let request = dns_config.routing.effective_request();
        let requirements = requirements(&request, &dns_config.routing.response);
        Self::build(
            &request,
            &dns_config.routing.response,
            &dns_config.fixed_domain_ttl,
            &requirements,
            geo_sources,
            shared,
        )
    }

    fn build(
        request: &honk_config::dns::DnsRequestRouting,
        response: &DnsResponseRouting,
        fixed_domain_ttl: &HashMap<String, u32>,
        requirements: &GeoRequirements,
        geo_sources: &GeoSourceSet,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<Self> {
        let assets = geo_sources.assets(requirements);
        let compiled = compile(request, response, &assets, shared)?;
        Ok(Self {
            rule_count: compiled.request_rules.len() + compiled.response_rules.len(),
            request_rules: compiled.request_rules,
            request_fallback: request.fallback.clone(),
            response_rules: compiled.response_rules,
            response_fallback: response.fallback.clone(),
            fixed_domain_ttl: fixed_domain_ttl.clone(),
            geo: geo_sources.freeze(
                requirements.clone(),
                geo_sources.fingerprint_for(requirements),
            ),
        })
    }

    /// Select a request route for a domain that has already been normalized to
    /// ASCII lowercase by the DNS query parser.
    pub(crate) fn select_request_normalized(
        &self,
        domain: &str,
        qtype: u16,
        source_ip: Option<IpAddr>,
    ) -> DnsRequestDecision {
        self.select_request_with_source(domain, qtype, source_ip).0
    }

    pub(crate) fn select_request_with_source(
        &self,
        domain: &str,
        qtype: u16,
        source_ip: Option<IpAddr>,
    ) -> (DnsRequestDecision, RouteSource) {
        let (action, source) = select_action(
            &self.request_rules,
            &self.request_fallback,
            Evaluation::request(domain, qtype, source_ip),
            RuleCapture::request(domain, qtype, source_ip),
            request_evidence,
        );
        debug!(
            qtype,
            ?action,
            fallback = (source == RouteSource::Default),
            "DNS request route selected"
        );
        (map_request_action(action), source)
    }

    pub fn select_request(&self, domain: &str, qtype: u16) -> DnsRequestDecision {
        self.select_request_normalized(&domain.to_ascii_lowercase(), qtype, None)
    }

    /// Select a response route for a domain that has already been normalized
    /// to ASCII lowercase by the DNS query parser.
    pub(crate) fn select_response_normalized(
        &self,
        domain: &str,
        qtype: u16,
        answer_ips: &[IpAddr],
        from_upstream: &str,
    ) -> DnsResponseDecision {
        let (action, source) = select_action(
            &self.response_rules,
            &self.response_fallback,
            Evaluation::response(domain, qtype, answer_ips, from_upstream),
            RuleCapture::response(domain, qtype, answer_ips, from_upstream),
            response_evidence,
        );
        debug!(
            qtype,
            upstream = from_upstream,
            ?action,
            fallback = (source == RouteSource::Default),
            "DNS response route selected"
        );
        map_response_action(action)
    }

    pub fn select_response(
        &self,
        domain: &str,
        qtype: u16,
        answer_ips: &[IpAddr],
        from_upstream: &str,
    ) -> DnsResponseDecision {
        self.select_response_normalized(
            &domain.to_ascii_lowercase(),
            qtype,
            answer_ips,
            from_upstream,
        )
    }

    pub fn fixed_ttl(&self, domain: &str) -> Option<u32> {
        self.fixed_domain_ttl.get(domain).copied()
    }

    pub(crate) fn upstream_names(&self) -> BTreeSet<String> {
        let request = self
            .request_rules
            .iter()
            .filter_map(|rule| request_upstream(&rule.action))
            .chain(request_upstream(&self.request_fallback));
        let response = self
            .response_rules
            .iter()
            .filter_map(|rule| response_upstream(&rule.action))
            .chain(response_upstream(&self.response_fallback));
        request
            .chain(response)
            .chain(std::iter::once("default"))
            .map(str::to_owned)
            .collect()
    }

    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    pub(crate) fn geo(&self) -> &crate::routing::geo::GeoSnapshot {
        &self.geo
    }

    #[cfg(test)]
    pub(crate) fn geosite_matchers(
        &self,
    ) -> Vec<&std::sync::Arc<honk_matcher::domain::GeositeMatcher>> {
        self.request_rules
            .iter()
            .flat_map(|rule| &rule.conditions)
            .chain(self.response_rules.iter().flat_map(|rule| &rule.conditions))
            .filter_map(|condition| match condition {
                matcher::CompiledCond::Qname { set, .. } => Some(set),
                _ => None,
            })
            .flat_map(crate::routing::geosites)
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn answer_ip_tries(&self) -> Vec<&std::sync::Arc<honk_matcher::lpm::BinaryLpmTrie>> {
        self.response_rules
            .iter()
            .flat_map(|rule| &rule.conditions)
            .filter_map(|condition| match condition {
                matcher::CompiledCond::Ip { trie, .. } => Some(trie),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn select_upstream_normalized(&self, domain: &str) -> &str {
        let evaluation = Evaluation::request(domain, 1, None);
        let (action, source) = eval_dns_table(
            &self.request_rules,
            &self.request_fallback,
            &evaluation,
            &mut NoopTraceSink,
        );
        request_action_name(action, source == RouteSource::Default)
    }

    pub fn select_upstream(&self, domain: &str) -> &str {
        self.select_upstream_normalized(&domain.to_ascii_lowercase())
    }

    pub(crate) fn has_node_rules(&self) -> bool {
        self.request_rules.iter().any(|rule| {
            rule.conditions
                .iter()
                .any(|condition| matches!(condition, matcher::CompiledCond::Subtag { .. }))
        })
    }

    /// The upstream of the first `subtag()` request rule matching a node's
    /// lowercase server host and subscription tags. Rules without `subtag()`
    /// never claim node hosts: those keep the bootstrap resolver.
    pub(crate) fn select_node_upstream(
        &self,
        domain: &str,
        subscriptions: &[String],
    ) -> Option<&str> {
        let evaluation = Evaluation::node_host(domain, subscriptions);
        self.request_rules
            .iter()
            .filter(|rule| {
                rule.conditions
                    .iter()
                    .any(|condition| matches!(condition, matcher::CompiledCond::Subtag { .. }))
            })
            .find(|rule| {
                rule.conditions
                    .iter()
                    .all(|condition| condition.matches(&evaluation))
            })
            .and_then(|rule| request_upstream(&rule.action))
    }
}

fn map_request_action(action: &DnsRequestAction) -> DnsRequestDecision {
    match action {
        DnsRequestAction::Reject => DnsRequestDecision::Reject,
        DnsRequestAction::AsIs => DnsRequestDecision::AsIs,
        DnsRequestAction::Upstream(name) => DnsRequestDecision::Upstream(name.clone()),
    }
}

fn map_response_action(action: &DnsResponseAction) -> DnsResponseDecision {
    match action {
        DnsResponseAction::Accept => DnsResponseDecision::Accept,
        DnsResponseAction::Reject => DnsResponseDecision::Reject,
        DnsResponseAction::Upstream(name) => DnsResponseDecision::Requery(name.clone()),
    }
}

fn request_action_name(action: &DnsRequestAction, fallback: bool) -> &str {
    match action {
        DnsRequestAction::Upstream(name) => {
            debug!(upstream = %name, fallback, "DNS request route selected");
            name
        }
        DnsRequestAction::Reject => {
            debug!(action = "reject", fallback, "DNS request route selected");
            "reject"
        }
        DnsRequestAction::AsIs => {
            debug!(action = "asis", fallback, "DNS request route selected");
            "asis"
        }
    }
}

fn request_evidence(action: &DnsRequestAction) -> (&'static str, Option<&str>) {
    match action {
        DnsRequestAction::Reject => ("reject", None),
        DnsRequestAction::AsIs => ("asis", None),
        DnsRequestAction::Upstream(name) => ("upstream", Some(name)),
    }
}

fn response_evidence(action: &DnsResponseAction) -> (&'static str, Option<&str>) {
    match action {
        DnsResponseAction::Accept => ("accept", None),
        DnsResponseAction::Reject => ("reject", None),
        DnsResponseAction::Upstream(name) => ("requery", Some(name)),
    }
}
