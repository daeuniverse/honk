//! Routing engine: compiles rules and determines outbound for connections.

use honk_config::routing::{RoutingConfig, RoutingRule};
use honk_ebpf_common::DomainRouting;
use std::{net::IpAddr, sync::Arc};

mod domain;
mod fingerprint;
pub(crate) mod geo;
mod ir;
#[cfg(any(feature = "legacy-tc", test))]
mod lan_protection;

pub(crate) mod native;
pub(crate) use domain::DomainFacts;
#[cfg(feature = "native-api")]
pub(crate) use domain::DomainLimit;
use domain::DomainRegistry;
pub(crate) use geo::{GeoRequirements, GeoSourceSet};
pub use honk_matcher::ip::IpMatcher;
pub(crate) use honk_matcher::ip::SharedMatchers;
use honk_matcher::{
    domain::DomainSet,
    eval::{self, bounded_any},
    geo::GeoAssets,
};
#[cfg(test)]
pub(crate) use honk_matcher::{domain::GeositeMatcher, lpm::BinaryLpmTrie};
pub use ir::{CompiledCondition, CompiledPredicate, PortRange};

// Read-only dat scan API consumed by honk-tool (`geosite`/`geoip`
// subcommands); separate from the routing hot path.
pub use geo::{
    GeoipCategory, GeoipScan, GeositeCategory, GeositeEntry, GeositeKind, GeositeScan,
    find_geoip_dat, find_geosite_dat,
};
const KERNEL_COMM_VISIBLE_LEN: usize = honk_ebpf_common::TASK_COMM_LEN - 1;

fn normalize_process_matcher(name: &str) -> String {
    let bytes = name.as_bytes();
    let len = bytes.len().min(KERNEL_COMM_VISIBLE_LEN);
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteAction {
    pub outbound: String,
    pub must: bool,
    pub mark: Option<u32>,
    pub direct_mark_index: Option<u8>,
}

impl RouteAction {
    pub fn is_terminal_direct_mark(&self) -> bool {
        self.must && self.outbound == "direct" && self.mark.is_some_and(|mark| mark != 0)
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pub id: u32,
    pub name: String,
    /// Clash-style matched-rule type and payload (`clash_rule_parts`).
    pub rule_type: String,
    pub rule_payload: String,
    pub priority: u32,
    pub conditions: Vec<CompiledCondition>,
    pub action: RouteAction,
    pub(crate) source_index: usize,
    source: Box<[native::SourceCondition]>,
}

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub domain: Option<String>,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub protocol: &'static str,
    pub process_name: Option<String>,
    pub mac: Option<[u8; 6]>,
    pub dscp: Option<u8>,
}

#[derive(Clone, Copy)]
pub(crate) struct PredicateInput<'a> {
    pub(crate) domain: Option<&'a str>,
    pub(crate) dst_ip: Option<IpAddr>,
    pub(crate) dst_port: Option<u16>,
    pub(crate) src_ip: Option<IpAddr>,
    pub(crate) src_port: Option<u16>,
    pub(crate) protocol: &'a str,
    pub(crate) process_name: Option<&'a str>,
    pub(crate) mac: Option<[u8; 6]>,
    pub(crate) dscp: Option<u8>,
}

/// Human-readable connection identity for routing debug logs.
///
/// Domain-only probes (DNS snoop) used to log as `0.0.0.0:0`, which looked
/// like a broken TPROXY original-destination. Prefer the domain name when
/// the 5-tuple is unspecified.
fn conn_log_id(conn: &ConnectionInfo) -> String {
    match &conn.domain {
        Some(d) if conn.dst_ip.is_unspecified() && conn.dst_port == 0 => {
            format!("domain '{d}'")
        }
        Some(d) => format!("{}:{} (domain '{d}')", conn.dst_ip, conn.dst_port),
        None => format!("{}:{}", conn.dst_ip, conn.dst_port),
    }
}

#[derive(Debug, Clone)]
struct CompiledRoutes {
    routes: Arc<[CompiledRoute]>,
    geo: geo::GeoSnapshot,
}

impl From<Vec<CompiledRoute>> for CompiledRoutes {
    fn from(routes: Vec<CompiledRoute>) -> Self {
        let requirements = GeoRequirements::default();
        let sources = GeoSourceSet::load(&requirements);
        Self {
            routes: routes.into(),
            geo: sources.freeze(requirements, sources.fingerprint()),
        }
    }
}

impl std::ops::Deref for CompiledRoutes {
    type Target = Arc<[CompiledRoute]>;

    fn deref(&self) -> &Self::Target {
        &self.routes
    }
}

impl AsRef<[CompiledRoute]> for CompiledRoutes {
    fn as_ref(&self) -> &[CompiledRoute] {
        &self.routes
    }
}

#[derive(Debug, Clone)]
pub struct Router {
    routes: CompiledRoutes,
    fallback: RouteAction,
    domain_matchers: Arc<[DomainSet]>,
    direct_marks: Arc<[u32]>,
    policy_fingerprint: [u8; 32],
}

impl Router {
    /// Ad-hoc rule set; its fallback carries no configured `must` or mark.
    pub fn new(rules: &[RoutingRule], plain_fallback: &str) -> anyhow::Result<Self> {
        let sources = GeoSourceSet::load(&GeoRequirements::for_traffic(rules));
        Self::build(
            rules,
            RouteAction {
                outbound: plain_fallback.to_owned(),
                must: false,
                mark: None,
                direct_mark_index: None,
            },
            &sources,
            &mut SharedMatchers::default(),
            crate::DatapathProfile::Daemon,
        )
    }

    pub fn from_config(routing: &RoutingConfig) -> anyhow::Result<Self> {
        let sources = GeoSourceSet::load(&GeoRequirements::for_traffic(&routing.rules));
        Self::from_config_with_geo_sources(routing, &sources)
    }

    pub(crate) fn from_config_with_geo_sources(
        routing: &RoutingConfig,
        geo_sources: &GeoSourceSet,
    ) -> anyhow::Result<Self> {
        Self::from_config_sharing(
            routing,
            geo_sources,
            &mut SharedMatchers::default(),
            crate::DatapathProfile::Daemon,
        )
    }

    /// Builds with matchers shared with the other router of the same build.
    pub(crate) fn from_config_sharing(
        routing: &RoutingConfig,
        geo_sources: &GeoSourceSet,
        shared: &mut SharedMatchers,
        profile: crate::DatapathProfile,
    ) -> anyhow::Result<Self> {
        let fallback = RouteAction {
            outbound: routing.default_outbound.clone(),
            must: routing.default_must,
            mark: routing.default_mark,
            direct_mark_index: None,
        };
        Self::build(&routing.rules, fallback, geo_sources, shared, profile)
    }

    fn build(
        rules: &[RoutingRule],
        mut fallback: RouteAction,
        geo_sources: &GeoSourceSet,
        shared: &mut SharedMatchers,
        profile: crate::DatapathProfile,
    ) -> anyhow::Result<Self> {
        let requirements = GeoRequirements::for_traffic(rules);
        let assets = geo_sources.assets(&requirements);
        let geo_fingerprint = geo_sources.fingerprint_for(&requirements);
        let mut registry = DomainRegistry::new(profile);
        let mut compiled = Vec::with_capacity(rules.len());

        for (source_index, rule) in rules.iter().enumerate() {
            registry.rule = source_index + 1;
            let mut conditions = Vec::new();
            for not in [false, true] {
                append_conditions(
                    &mut conditions,
                    not,
                    &rule.condition,
                    &assets,
                    &mut registry,
                    shared,
                )?;
            }

            let outbound = rule.outbound.as_str().to_owned();
            let (rule_type, rule_payload) = rule
                .condition
                .clash_rule_parts()
                .map(|(kind, payload)| (kind.to_owned(), payload))
                .unwrap_or_else(|| ("Match".to_owned(), String::new()));
            compiled.push(CompiledRoute {
                id: source_index as u32,
                name: rule.name.clone(),
                rule_type,
                rule_payload,
                priority: rule.priority,
                source_index,
                source: conditions
                    .iter()
                    .map(|c| native::SourceCondition::new(c, &rule.condition))
                    .collect(),
                conditions,
                action: RouteAction {
                    outbound,
                    must: rule.must,
                    mark: rule.mark,
                    direct_mark_index: None,
                },
            });
        }

        compiled.sort_unstable_by_key(|route| (route.priority, route.source_index));
        for (id, route) in compiled.iter_mut().enumerate() {
            route.id = id as u32;
        }
        let mut direct_marks: Vec<u32> = compiled
            .iter()
            .map(|route| &route.action)
            .chain(std::iter::once(&fallback))
            .filter(|action| action.is_terminal_direct_mark())
            .filter_map(|action| action.mark)
            .collect();
        direct_marks.sort_unstable();
        direct_marks.dedup();
        anyhow::ensure!(
            direct_marks.len() <= 256,
            "terminal direct mark capacity exceeded ({} > 256 distinct nonzero marks)",
            direct_marks.len()
        );
        let index_for = |action: &mut RouteAction| {
            if action.is_terminal_direct_mark() {
                action.direct_mark_index =
                    Some(direct_marks.binary_search(&action.mark.unwrap()).unwrap() as u8);
            }
        };
        for route in &mut compiled {
            index_for(&mut route.action);
        }
        index_for(&mut fallback);

        let policy_fingerprint =
            fingerprint::policy(&compiled, &registry.keys, &fallback, geo_fingerprint);
        Ok(Self {
            routes: CompiledRoutes {
                routes: compiled.into(),
                geo: geo_sources.freeze(requirements, geo_fingerprint),
            },
            fallback,
            domain_matchers: registry.matchers.into(),
            direct_marks: direct_marks.into(),
            policy_fingerprint,
        })
    }

    pub fn fallback(&self) -> &RouteAction {
        &self.fallback
    }

    /// Resolve a terminal direct packet's mark index in this immutable generation.
    pub fn direct_mark(&self, index: u8) -> Option<u32> {
        self.direct_marks.get(usize::from(index)).copied()
    }

    pub fn has_direct_marks(&self) -> bool {
        self.fallback.outbound == "direct" && self.fallback.mark.is_some_and(|mark| mark != 0)
            || self.routes.iter().any(|route| {
                route.action.outbound == "direct" && route.action.mark.is_some_and(|mark| mark != 0)
            })
    }

    /// Whether any rule has a `pname()` condition, positive or negated.
    pub(crate) fn uses_process_name(&self) -> bool {
        self.routes.iter().any(|route| {
            route
                .conditions
                .iter()
                .any(|condition| matches!(condition.predicate, CompiledPredicate::ProcessName(_)))
        })
    }

    pub(crate) fn geo(&self) -> &geo::GeoSnapshot {
        &self.routes.geo
    }

    pub fn policy_fingerprint(&self) -> [u8; 32] {
        self.policy_fingerprint
    }

    #[cfg(test)]
    pub(crate) fn geosite_matchers(&self) -> Vec<&Arc<GeositeMatcher>> {
        self.domain_matchers.iter().flat_map(geosites).collect()
    }

    pub fn domain_predicate_count(&self) -> usize {
        self.domain_matchers.len()
    }

    /// Kernel map export only. A userspace-only policy cannot be narrowed to an ABI row.
    pub fn domain_bitmap(&self, domain: &str) -> Option<DomainRouting> {
        self.domain_facts(domain)?.kernel()
    }

    pub(crate) fn domain_facts(&self, domain: &str) -> Option<DomainFacts> {
        if self.domain_matchers.is_empty() {
            return None;
        }
        let mut bitmap = DomainFacts::new(self.domain_matchers.len());
        let words = bitmap.words_mut();
        for (id, matcher) in self.domain_matchers.iter().enumerate() {
            if matcher.matches(domain) {
                words[id / 32] |= 1 << (id % 32);
            }
        }
        Some(bitmap)
    }

    pub fn route(&self, conn: &ConnectionInfo) -> &str {
        let (action, matched) = self.route_action(conn);
        if matched.is_none() {
            tracing::debug!(
                "Connection {} → default outbound '{}'",
                conn_log_id(conn),
                action.outbound
            );
        }
        &action.outbound
    }

    /// First matching rule's action, else the configured fallback action.
    pub fn route_action<'a>(
        &'a self,
        conn: &ConnectionInfo,
    ) -> (&'a RouteAction, Option<RouteMatch<'a>>) {
        match self.route_full(conn) {
            Some(hit) => (hit.action, Some(hit)),
            None => (self.fallback(), None),
        }
    }

    pub fn route_full<'a>(&'a self, conn: &ConnectionInfo) -> Option<RouteMatch<'a>> {
        self.route_full_with_domain_bitmap(conn, None)
    }

    pub fn route_full_with_domain_bitmap<'a>(
        &'a self,
        conn: &ConnectionInfo,
        domain_bitmap: Option<&DomainRouting>,
    ) -> Option<RouteMatch<'a>> {
        self.route_with_sink(
            conn,
            domain_bitmap.map(|row| row.bitmap.as_slice()),
            &mut eval::NoopTraceSink,
        )
    }

    #[inline]
    pub(crate) fn route_with_sink<'a>(
        &'a self,
        conn: &ConnectionInfo,
        domain_bitmap: Option<&[u32]>,
        sink: &mut (impl eval::TraceSink<CompiledCondition> + ?Sized),
    ) -> Option<RouteMatch<'a>> {
        let input = PredicateInput {
            domain: conn.domain.as_deref(),
            dst_ip: Some(conn.dst_ip),
            dst_port: Some(conn.dst_port),
            src_ip: Some(conn.src_ip),
            src_port: Some(conn.src_port),
            protocol: conn.protocol,
            process_name: conn.process_name.as_deref(),
            mac: conn.mac,
            dscp: conn.dscp,
        };
        let Ok(winner) = self.evaluate_routes(
            sink,
            |predicate| {
                // Production absence is false before negation; simulation preserves unknown.
                Ok::<_, std::convert::Infallible>(Some(
                    self.evaluate_predicate::<false>(predicate, input, domain_bitmap, None)
                        .unwrap_or(false),
                ))
            },
            |_| {},
        );
        winner.map(|route| {
            tracing::debug!(
                "Connection {} matched rule '{}' → '{}' (must={}, mark={})",
                conn_log_id(conn),
                route.name,
                route.action.outbound,
                route.action.must,
                route.action.mark.unwrap_or(0)
            );
            RouteMatch {
                rule_id: route.id,
                action: &route.action,
                rule_name: &route.name,
                rule_type: &route.rule_type,
                rule_payload: &route.rule_payload,
            }
        })
    }

    #[inline]
    pub(crate) fn evaluate_routes<'a, E>(
        &'a self,
        sink: &mut (impl eval::TraceSink<CompiledCondition> + ?Sized),
        mut predicate: impl FnMut(&CompiledPredicate) -> Result<Option<bool>, E>,
        unknown: impl FnMut(&'a CompiledRoute),
    ) -> Result<Option<&'a CompiledRoute>, E> {
        eval::eval_table(
            &self.routes,
            sink,
            |rule_index, route, sink| {
                if route.conditions.is_empty() {
                    return Ok(Some(false));
                }
                eval::kleene::<false, E>(route.conditions.iter().enumerate().map(
                    |(index, cond)| {
                        let value = predicate(&cond.predicate)?.map(|v| v != cond.not);
                        sink.condition(rule_index, index, value);
                        Ok(value)
                    },
                ))
            },
            unknown,
        )
    }

    pub(crate) fn evaluate_predicate<const BOUNDED: bool>(
        &self,
        predicate: &CompiledPredicate,
        input: PredicateInput<'_>,
        domain_bitmap: Option<&[u32]>,
        deadline: Option<std::time::Instant>,
    ) -> Option<bool> {
        match predicate {
            CompiledPredicate::Domain(id) => domain_bitmap
                .map(|bitmap| {
                    let id = *id as usize;
                    bitmap
                        .get(id / 32)
                        .is_some_and(|word| word & (1 << (id % 32)) != 0)
                })
                .or_else(|| {
                    input.domain.map(|domain| {
                        self.domain_matchers
                            .get(*id as usize)
                            .is_some_and(|matcher| {
                                matcher.matches_bounded::<BOUNDED>(domain, deadline)
                            })
                    })
                }),
            CompiledPredicate::DestinationIp(matcher) => {
                input.dst_ip.map(|ip| matcher.matches(&ip))
            }
            CompiledPredicate::SourceIp(matcher) => input.src_ip.map(|ip| matcher.matches(&ip)),
            CompiledPredicate::DestinationPort(ranges) => input.dst_port.map(|port| {
                bounded_any::<BOUNDED, _>(ranges, deadline, |range| range.contains(port))
            }),
            CompiledPredicate::SourcePort(ranges) => input.src_port.map(|port| {
                bounded_any::<BOUNDED, _>(ranges, deadline, |range| range.contains(port))
            }),
            CompiledPredicate::Protocol(mask) => Some(protocol_value(input.protocol) & *mask != 0),
            CompiledPredicate::IpVersion(mask) => input.dst_ip.map(|ip| {
                let version = if ip.is_ipv4() { 1 } else { 2 };
                *mask & version != 0
            }),
            CompiledPredicate::Dscp(values) => input
                .dscp
                .map(|dscp| bounded_any::<BOUNDED, _>(values, deadline, |value| *value == dscp)),
            CompiledPredicate::ProcessName(patterns) => input.process_name.map(|name| {
                bounded_any::<BOUNDED, _>(patterns, deadline, |pattern| name.contains(pattern))
            }),
            CompiledPredicate::Mac(macs) => input
                .mac
                .map(|mac| bounded_any::<BOUNDED, _>(macs, deadline, |value| *value == mac)),
        }
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    pub fn compiled_routes(&self) -> &[CompiledRoute] {
        self.routes.as_ref()
    }

    pub(crate) fn ip_matchers(&self) -> impl Iterator<Item = &Arc<IpMatcher>> {
        self.compiled_routes()
            .iter()
            .flat_map(|route| &route.conditions)
            .filter_map(|condition| match &condition.predicate {
                CompiledPredicate::DestinationIp(matcher)
                | CompiledPredicate::SourceIp(matcher) => Some(matcher),
                _ => None,
            })
    }
}

#[derive(Debug, Clone)]
pub struct RouteMatch<'a> {
    pub rule_id: u32,
    pub action: &'a RouteAction,
    pub rule_name: &'a str,
    pub rule_type: &'a str,
    pub rule_payload: &'a str,
}

#[cfg(test)]
pub(crate) fn geosites(set: &DomainSet) -> impl Iterator<Item = &Arc<GeositeMatcher>> {
    set.0.iter().filter_map(|pattern| match pattern {
        honk_matcher::domain::DomainPattern::Geosite(matcher) => Some(matcher),
        _ => None,
    })
}

fn append_conditions(
    conditions: &mut Vec<CompiledCondition>,
    not: bool,
    condition: &honk_config::routing::RoutingCondition,
    assets: &GeoAssets,
    registry: &mut DomainRegistry,
    shared: &mut SharedMatchers,
) -> anyhow::Result<()> {
    macro_rules! field {
        ($name:ident) => {
            if not {
                &condition.not.$name
            } else {
                &condition.$name
            }
        };
    }
    let domains = field!(domain);
    let domain_suffixes = field!(domain_suffix);
    let domain_keywords = field!(domain_keyword);
    let domain_regex = field!(domain_regex);
    let ips = field!(ip);
    let source_ips = field!(source_ip);
    let ports = field!(port);
    let source_ports = field!(source_port);
    let protocols = field!(protocol);
    let process_names = field!(process_name);
    let macs = field!(mac);
    let geo_ips = field!(geo_ip);
    let geosites = field!(geosite);
    let ip_versions = field!(ip_version);
    let dscps = field!(dscp);
    if !domains.is_empty()
        || !domain_suffixes.is_empty()
        || !domain_keywords.is_empty()
        || !domain_regex.is_empty()
        || !geosites.is_empty()
    {
        let single = if domains.is_empty()
            && domain_suffixes.is_empty()
            && domain_keywords.is_empty()
            && domain_regex.is_empty()
        {
            shared.single_geosite(geosites, assets)
        } else {
            None
        };
        let id = if let Some((digest, matcher)) = single {
            registry.intern_single(digest, matcher)?
        } else {
            registry.intern(DomainSet::from_selectors(
                domains,
                domain_suffixes,
                domain_keywords,
                domain_regex,
                geosites,
                assets,
                shared,
            )?)?
        };
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::Domain(id),
        });
    }
    if !ips.is_empty() || !geo_ips.is_empty() {
        let mut nets: Vec<_> = ips
            .iter()
            .filter_map(|value| parse_ip_net_str(value))
            .collect();
        nets.extend(assets.geoip_nets(geo_ips));
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::DestinationIp(shared.ip(nets)),
        });
    }
    if !source_ips.is_empty() {
        let nets = source_ips
            .iter()
            .filter_map(|value| parse_ip_net_str(value))
            .collect();
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::SourceIp(shared.ip(nets)),
        });
    }
    if !ports.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::DestinationPort(parse_port_ranges(ports)?),
        });
    }
    if !source_ports.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::SourcePort(parse_port_ranges(source_ports)?),
        });
    }
    if !protocols.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::Protocol(protocol_mask(protocols)),
        });
    }
    if !process_names.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::ProcessName(
                process_names
                    .iter()
                    .map(|name| normalize_process_matcher(name))
                    .collect(),
            ),
        });
    }
    if !macs.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::Mac(
                macs.iter()
                    .filter_map(|mac| normalize_mac_bytes(mac))
                    .collect(),
            ),
        });
    }
    if !ip_versions.is_empty() {
        let mask = ip_versions
            .iter()
            .filter_map(|value| parse_ip_version(value))
            .fold(0, |mask, version| mask | if version == 4 { 1 } else { 2 });
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::IpVersion(mask),
        });
    }
    if !dscps.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::Dscp(
                dscps
                    .iter()
                    .filter_map(|value| {
                        let value = value.trim();
                        value
                            .strip_prefix("0x")
                            .or_else(|| value.strip_prefix("0X"))
                            .map_or_else(|| value.parse(), |hex| u8::from_str_radix(hex, 16))
                            .ok()
                    })
                    .collect(),
            ),
        });
    }
    Ok(())
}

fn protocol_mask(protocols: &[String]) -> u8 {
    protocols.iter().fold(0, |mask, protocol| {
        mask | if protocol.eq_ignore_ascii_case("tcp") {
            1
        } else if protocol.eq_ignore_ascii_case("udp") {
            2
        } else {
            0
        }
    })
}

fn protocol_value(protocol: &str) -> u8 {
    if protocol.eq_ignore_ascii_case("tcp") {
        1
    } else if protocol.eq_ignore_ascii_case("udp") {
        2
    } else {
        0
    }
}

pub(crate) fn mac_string(mac: [u8; 6]) -> String {
    let mut text = String::with_capacity(17);
    for byte in mac_text(mac) {
        text.push(char::from(byte));
    }
    text
}

fn mac_text(mac: [u8; 6]) -> [u8; 17] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [b':'; 17];
    for (index, byte) in mac.into_iter().enumerate() {
        bytes[index * 3] = HEX[(byte >> 4) as usize];
        bytes[index * 3 + 1] = HEX[(byte & 15) as usize];
    }
    bytes
}

/// Six hex pairs (colon, hyphen or bare) or three dotted groups of four.
pub(crate) fn normalize_mac_bytes(text: &str) -> Option<[u8; 6]> {
    let bytes = text.as_bytes();
    let offsets = match bytes.len() {
        12 => [0, 2, 4, 6, 8, 10],
        14 if bytes[4] == b'.' && bytes[9] == b'.' => [0, 2, 5, 7, 10, 12],
        17 if matches!(bytes[2], b':' | b'-')
            && [5, 8, 11, 14].into_iter().all(|i| bytes[i] == bytes[2]) =>
        {
            [0, 3, 6, 9, 12, 15]
        }
        _ => return None,
    };
    let mut mac = [0; 6];
    for (byte, i) in mac.iter_mut().zip(offsets) {
        let high = char::from(bytes[i]).to_digit(16)?;
        let low = char::from(bytes[i + 1]).to_digit(16)?;
        *byte = ((high << 4) | low) as u8;
    }
    Some(mac)
}

fn parse_ip_version(s: &str) -> Option<u8> {
    match s.trim().to_lowercase().as_str() {
        "4" | "ipv4" => Some(4),
        "6" | "ipv6" => Some(6),
        _ => None,
    }
}

/// Decode a dae IP host or CIDR using the shared configuration conversion.
pub(crate) fn parse_ip_net_str(s: &str) -> Option<ipnet::IpNet> {
    honk_config::dns::decode_ip_or_cidr(s).map(|decoded| decoded.network)
}

fn parse_port_ranges(ports: &[String]) -> anyhow::Result<Vec<PortRange>> {
    let mut ranges = Vec::new();
    for port_str in ports {
        if let Some((start, end)) = port_str.split_once('-') {
            let start: u16 = start
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid port: {}", port_str))?;
            let end: u16 = end
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid port: {}", port_str))?;
            ranges.push(PortRange { start, end });
        } else {
            let port: u16 = port_str
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid port: {}", port_str))?;
            ranges.push(PortRange {
                start: port,
                end: port,
            });
        }
    }
    Ok(ranges)
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
pub(crate) mod golden;
