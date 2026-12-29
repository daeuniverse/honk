use std::collections::{HashMap, HashSet};

use super::*;
use crate::dns::{DnsCond, DnsRequestAction, DnsUpstream};
use crate::types::DnsProtocol;

const RESERVED: &[&str] = &[
    "asis",
    "hosts",
    "reject",
    "reply",
    "accept",
    "direct",
    "fallback",
    "parallel",
    "forward",
    "cache",
    "prefer",
    "project",
    "ttl",
    "ecs",
    "drop_qtype",
    "response",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    Request,
    Response,
    NodeHost,
}

#[derive(Clone, Copy, Default, Hash, PartialEq, Eq)]
struct Path {
    direct: bool,
    branch: bool,
    parallel: bool,
    short_wait: bool,
    ecs: bool,
    ttl: bool,
    drop_families: u8,
    prefer: Option<u8>,
}

type Result<T> = std::result::Result<T, DetailedConfigError>;

struct Check<'a, F> {
    cfg: &'a DnsConfig,
    source: &'a SourceRef,
    leaves: HashMap<&'a str, Vec<&'a DnsUpstream>>,
    names: HashMap<&'a str, usize>,
    active: Vec<bool>,
    widths: HashMap<(usize, Path, usize), usize>,
    warned: HashSet<(Place, &'static str)>,
    bootstrap: bool,
    warn: F,
}

impl DnsConfig {
    pub(crate) fn fold_upstream_names(&mut self) {
        if let Some(name) = &mut self.ech_upstream {
            name.make_ascii_lowercase();
        }
        let mixed = |name: &str| name.bytes().any(|b| b.is_ascii_uppercase());
        if !self.upstream.iter().any(|u| mixed(&u.name)) {
            return;
        }
        if self.pipeline_field().is_none() && self.upstream.len() > 1 {
            let mut first = HashMap::new();
            self.pipeline_sources.folded_conflict =
                self.upstream.iter().enumerate().find_map(|(i, u)| {
                    let key = if mixed(&u.name) {
                        std::borrow::Cow::Owned(u.name.to_ascii_lowercase())
                    } else {
                        std::borrow::Cow::Borrowed(u.name.as_str())
                    };
                    let j = *first.entry(key).or_insert(i);
                    (self.upstream[j].name != u.name).then_some((j, i))
                });
        }
        for u in &mut self.upstream {
            u.name.make_ascii_lowercase();
        }
    }

    fn upstream_conflict(
        &self,
        first: usize,
        later: usize,
        source: &SourceRef,
        mut warn: impl FnMut(DetailedDiagnostic),
    ) -> DetailedConfigError {
        let mut error = Place("upstream", Some(later)).error(
            self,
            source,
            "dns-name-conflict",
            "DNS upstream name conflicts with an earlier declaration",
        );
        error.diagnostic.related_indices.push(first + 1);
        if error.diagnostic.span.is_some() {
            warn(Place("upstream", Some(first)).warning(
                self,
                source,
                "dns-name-first-declaration",
                "first declaration of the conflicting DNS upstream name",
            ));
        }
        error
    }

    pub(crate) fn validate_pipeline(
        &self,
        source: &SourceRef,
        bootstrap: bool,
        warn: impl FnMut(DetailedDiagnostic),
    ) -> Result<()> {
        if let Some(name) = &self.ech_upstream {
            let invalid = |reason| {
                Place("ech_upstream", None).error(self, source, "invalid-ech-upstream", reason)
            };
            if name.trim().is_empty() {
                return Err(invalid("the ECH upstream name must not be empty"));
            }
            if RESERVED.iter().any(|word| word.eq_ignore_ascii_case(name)) {
                return Err(invalid("the ECH upstream name is reserved"));
            }
            let mut matching = self
                .upstream
                .iter()
                .filter(|up| up.name.eq_ignore_ascii_case(name));
            let Some(up) = matching.next() else {
                return Err(invalid(
                    "ECH discovery requires a declared DNS upstream, not a resolver pipeline",
                ));
            };
            if up.name != *name
                || matching.next().is_some()
                || self
                    .resolver
                    .as_ref()
                    .is_some_and(|r| r.0.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)))
            {
                return Err(invalid(
                    "ECH discovery requires one uniquely named upstream matching the configured name",
                ));
            }
            if !up
                .outbound
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("direct"))
            {
                return Err(invalid("the ECH upstream must explicitly select direct"));
            }
            if !matches!(
                up.protocol,
                DnsProtocol::Https | DnsProtocol::Tls | DnsProtocol::Quic | DnsProtocol::H3
            ) {
                return Err(invalid("the ECH upstream must use HTTPS, TLS, QUIC or H3"));
            }
        }
        if self.pipeline_field().is_none() {
            if let Some((first, later)) = self.pipeline_sources.folded_conflict {
                self.validate_node_host_rules_detailed(source)?;
                return Err(self.upstream_conflict(first, later, source, warn));
            }
            return Ok(());
        }
        if self.cache.policy.is_some() && self.pipeline_sources.legacy_cache {
            return Err(Place("cache", None).error(
                self,
                source,
                "mixed-dns-cache",
                "legacy cache fields cannot be combined with a flat cache",
            ));
        }
        if self.cache.policy.is_some() && self.cache.max_size == 0 {
            return Err(Place("cache", None).error(
                self,
                source,
                "invalid-dns-cache",
                "DNS cache size must be positive",
            ));
        }
        let mut leaves: HashMap<&str, Vec<_>> = HashMap::new();
        for up in &self.upstream {
            leaves.entry(&up.name).or_default().push(up);
        }
        let declarations = self.resolver.as_ref().map_or(&[][..], |r| r.0.as_slice());
        let mut names = HashMap::with_capacity(declarations.len());
        for (i, (name, _)) in declarations.iter().enumerate() {
            if !identifier(name)
                || name == "default"
                || RESERVED.contains(&name.as_str())
                || leaves.contains_key(name.as_str())
                || names.insert(name.as_str(), i).is_some()
            {
                return Err(Place("resolver", Some(i)).error(
                    self,
                    source,
                    "dns-name-conflict",
                    "DNS resolver name is reserved or already declared",
                ));
            }
        }
        let mut check = Check {
            cfg: self,
            source,
            leaves,
            names,
            active: vec![false; declarations.len()],
            widths: HashMap::new(),
            warned: HashSet::new(),
            bootstrap,
            warn,
        };
        if let Some(t) = &self.node_host {
            check.table(
                t,
                Context::NodeHost,
                Place("node_host", None),
                Path {
                    direct: true,
                    ..Path::default()
                },
                0,
            )?;
        }
        if let Some(t) = &self.routing.flat {
            if !self.routing.request.is_default()
                || !self.routing.response.is_default()
                || !self.routing.rules.is_empty()
                || self.routing.fallback != crate::dns::default_fallback()
            {
                return Err(check.error(
                    Place("routing", None),
                    "mixed-dns-routing",
                    "flat and legacy DNS routing cannot be combined",
                ));
            }
            check.table(
                t,
                Context::Request,
                Place("routing", None),
                Path::default(),
                0,
            )?;
            if t.fallback.is_none() && !check.leaves.contains_key("default") {
                return Err(check.error(
                    Place("routing", None),
                    "missing-dns-fallback",
                    "flat DNS routing requires a fallback or a default upstream",
                ));
            }
        }
        for (i, r) in self.routing.request.rules.iter().enumerate() {
            if r.conditions
                .iter()
                .any(|c| matches!(c, DnsCond::Subtag { .. }))
            {
                let p = Place("request", Some(i));
                if self.node_host.is_some() {
                    return Err(check.error(p, "mixed-dns-node-host", "move legacy subtag rules into node_host before combining these declarations"));
                }
                if let DnsRequestAction::Upstream(name) = &r.action {
                    check.reference(
                        name,
                        p,
                        Path {
                            direct: true,
                            ..Path::default()
                        },
                        0,
                    )?;
                }
            }
        }
        for (i, r) in self.routing.response.rules.iter().enumerate() {
            for c in &r.conditions {
                if let DnsCond::Upstream { names, .. } = c
                    && names.iter().any(|n| !check.leaves.contains_key(n.as_str()))
                {
                    return Err(check.error(
                        Place("response", Some(i)),
                        "dns-response-upstream",
                        "upstream() must name a declared leaf upstream",
                    ));
                }
            }
        }
        for (i, _) in declarations.iter().enumerate() {
            check.named(i, Path::default(), 0)?;
        }
        let mut seen = HashMap::new();
        for (i, leaf) in self.upstream.iter().enumerate() {
            if RESERVED.contains(&leaf.name.as_str()) {
                return Err(check.error(
                    Place("upstream", Some(i)),
                    "dns-name-conflict",
                    "DNS upstream name is reserved",
                ));
            }
            if let Some(first) = seen.insert(leaf.name.as_str(), i) {
                return Err(self.upstream_conflict(first, i, source, &mut check.warn));
            }
        }
        self.validate_upstream_references_detailed(source)?;
        self.validate_node_host_rules_detailed(source)
    }
}

impl<F: FnMut(DetailedDiagnostic)> Check<'_, F> {
    fn error(&self, p: Place, code: &'static str, msg: &'static str) -> DetailedConfigError {
        p.error(self.cfg, self.source, code, msg)
    }

    fn warning(&mut self, p: Place, code: &'static str, msg: &'static str) {
        if self.warned.insert((p, code)) {
            (self.warn)(p.warning(self.cfg, self.source, code, msg));
        }
    }

    fn conditions(&self, cs: &[Condition], cx: Context, p: Place) -> Result<()> {
        let regex_ok = |s: &str| regex::Regex::new(s).is_ok();
        for c in cs {
            let valid = match &c.predicate {
                Predicate::Subtag(_) if cx != Context::NodeHost => {
                    return Err(self.error(
                        p,
                        "dns-subtag-context",
                        "subtag() belongs in node_host, not client or response routing",
                    ));
                }
                Predicate::Sip(_) | Predicate::Ingress(_) if cx == Context::Response => false,
                Predicate::Rcode(_)
                | Predicate::RespIp { .. }
                | Predicate::Cname(_)
                | Predicate::Upstream(_)
                | Predicate::HasResp
                | Predicate::HasWantedAns
                    if cx != Context::Response =>
                {
                    false
                }
                Predicate::Upstream(v) => {
                    !v.is_empty() && v.iter().all(|n| self.leaves.contains_key(n.as_str()))
                }
                Predicate::RespIp { cidrs, geoip } => {
                    (!cidrs.is_empty() || !geoip.is_empty()) && geoip.iter().all(|s| !s.is_empty())
                }
                Predicate::Sip(v) => !v.is_empty(),
                Predicate::Qname(v) | Predicate::Cname(v) => {
                    !v.is_empty()
                        && v.iter().all(|m| match m {
                            DnsDomainMatcher::Regex(s) => !s.is_empty() && regex_ok(s),
                            DnsDomainMatcher::Geosite(s)
                            | DnsDomainMatcher::Full(s)
                            | DnsDomainMatcher::Suffix(s)
                            | DnsDomainMatcher::Keyword(s) => !s.is_empty(),
                        })
                }
                Predicate::Subtag(v) => {
                    !v.is_empty()
                        && v.iter().all(|m| match m {
                            DnsTagMatcher::Regex(s) => !s.is_empty() && regex_ok(s),
                            DnsTagMatcher::Keyword(s) | DnsTagMatcher::Exact(s) => !s.is_empty(),
                        })
                }
                Predicate::Rcode(v) => !v.is_empty() && v.iter().all(|n| *n <= 4095),
                Predicate::Qtype(v) | Predicate::Qclass(v) => !v.is_empty(),
                Predicate::Ingress(v) => !v.is_empty(),
                Predicate::HasResp | Predicate::HasWantedAns => true,
            };
            if !valid {
                return Err(self.error(p, "invalid-dns-predicate", "DNS predicate has invalid arguments or is not valid in this table; upstream() accepts only leaf names"));
            }
        }
        Ok(())
    }

    fn table(
        &mut self,
        t: &RuleTable,
        cx: Context,
        p: Place,
        path: Path,
        depth: usize,
    ) -> Result<usize> {
        let mut width = 1;
        for (i, rule) in t.rules.iter().enumerate() {
            let place = if p.0 == "resolver" {
                p
            } else {
                Place(p.0, Some(i))
            };
            if rule.conditions.is_empty() {
                return Err(self.error(place, "invalid-dns-rule", "DNS rule requires a condition"));
            }
            self.conditions(&rule.conditions, cx, place)?;
            width =
                width.max(self.chain(&rule.target, place, path, depth, cx == Context::Response)?);
        }
        if let Some(f) = &t.fallback {
            width = width.max(self.chain(f, p, path, depth, cx == Context::Response)?);
        }
        Ok(width)
    }

    fn named(&mut self, i: usize, path: Path, depth: usize) -> Result<usize> {
        let place = Place("resolver", Some(i));
        if self.active[i] {
            return Err(self.error(
                place,
                "dns-resolver-cycle",
                "DNS resolver graph contains a cycle",
            ));
        }
        if depth >= 8 {
            return Err(self.error(
                place,
                "dns-resolver-depth",
                "DNS resolver depth exceeds eight",
            ));
        }
        let key = (i, path, depth);
        if let Some(w) = self.widths.get(&key) {
            return Ok(*w);
        }
        self.active[i] = true;
        let chain = &self.cfg.resolver.as_ref().unwrap().0[i].1;
        let width = self.chain(chain, place, path, depth + 1, false)?;
        self.active[i] = false;
        self.widths.insert(key, width);
        Ok(width)
    }

    fn reference(&mut self, name: &str, p: Place, path: Path, depth: usize) -> Result<usize> {
        if let Some(i) = self.names.get(name) {
            return self.named(*i, path, depth);
        }
        let Some(leaves) = self.leaves.get(name) else {
            return Err(self.error(
                p,
                "unknown-dns-target",
                "DNS pipeline references an undeclared target",
            ));
        };
        if path.direct
            && leaves.iter().any(|u| {
                !u.outbound
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case("direct"))
            })
        {
            return Err(self.error(
                p,
                "dns-direct-safe",
                "every declaration reachable from node_host must explicitly select direct",
            ));
        }
        let slow = path.short_wait
            && leaves
                .iter()
                .any(|u| matches!(u.protocol, DnsProtocol::Tcp | DnsProtocol::Tls));
        let domain = path.direct
            && !self.bootstrap
            && leaves.iter().any(|u| {
                let authority = u.address.split('/').next().unwrap_or("");
                let host = authority
                    .strip_prefix('[')
                    .and_then(|s| s.split_once(']').map(|(h, _)| h))
                    .or_else(|| {
                        authority
                            .rsplit_once(':')
                            .and_then(|(h, port)| port.parse::<u16>().ok().map(|_| h))
                    })
                    .unwrap_or(authority);
                authority.parse::<IpAddr>().is_err() && host.parse::<IpAddr>().is_err()
            });
        if slow {
            self.warning(
                p,
                "short-dns-secondary-wait",
                "short branch wait may expire before the secondary TCP or TLS handshake finishes",
            );
        }
        if domain {
            self.warning(
                p,
                "node-host-needs-bootstrap",
                "domain upstream used by node_host has no explicit bootstrap resolver",
            );
        }
        Ok(1)
    }

    fn chain(
        &mut self,
        chain: &[StageExpr],
        p: Place,
        mut path: Path,
        depth: usize,
        response: bool,
    ) -> Result<usize> {
        if depth > 8 {
            return Err(self.error(p, "dns-resolver-depth", "DNS resolver depth exceeds eight"));
        }
        let mut slots = 0u16;
        let mut target = None;
        let mut responses = None;
        for stage in chain {
            let bit = 1 << stage.order();
            if slots & bit != 0 {
                return Err(self.error(
                    p,
                    "duplicate-dns-stage",
                    "only one target and one declaration per DNS stage are allowed",
                ));
            }
            slots |= bit;
            if path.direct
                && !matches!(
                    stage,
                    StageExpr::Forward(_)
                        | StageExpr::Parallel(_)
                        | StageExpr::Fallback(_)
                        | StageExpr::Ecs(_)
                        | StageExpr::Timeout(_)
                )
            {
                return Err(self.error(
                    p,
                    "dns-direct-safe",
                    "node_host target contains a stage that is not direct-safe",
                ));
            }
            match stage {
                StageExpr::CacheOff if path.branch => {
                    return Err(self.error(
                        p,
                        "dns-branch-cache",
                        "cache off belongs on the combination, not inside a branch",
                    ));
                }
                StageExpr::Ecs(_) => {
                    if path.ecs {
                        self.warning(
                            p,
                            "shadowed-ecs-policy",
                            "the ECS policy closest to the upstream takes precedence",
                        );
                    }
                    path.ecs = true;
                }
                StageExpr::Ttl(t) => {
                    if !t.valid() {
                        return Err(self.error(
                            p,
                            "invalid-dns-ttl",
                            "DNS TTL bounds must be positive and ordered",
                        ));
                    }
                    if path.ttl {
                        self.warning(
                            p,
                            "shadowed-ttl-policy",
                            "the outer resolver TTL overrides the inner TTL",
                        );
                    }
                    path.ttl = true;
                }
                StageExpr::DropQtype(v) => {
                    if v.is_empty() {
                        return Err(self.error(
                            p,
                            "invalid-dns-qtype",
                            "drop_qtype needs at least one type",
                        ));
                    }
                    path.drop_families |=
                        u8::from(v.contains(&1)) | (u8::from(v.contains(&28)) << 1);
                }
                StageExpr::Prefer(pref) => {
                    path.prefer.get_or_insert(match pref {
                        Prefer::Ipv4 => 1,
                        Prefer::Ipv6 => 2,
                        Prefer::Off => 0,
                    });
                }
                StageExpr::Timeout(0) => {
                    return Err(self.error(
                        p,
                        "invalid-dns-timeout",
                        "DNS timeout must be positive",
                    ));
                }
                StageExpr::Accept if !response => {
                    return Err(self.error(
                        p,
                        "invalid-dns-target",
                        "accept is only a response action",
                    ));
                }
                StageExpr::Reply { addresses, .. } if addresses.is_empty() => {
                    return Err(self.error(
                        p,
                        "invalid-dns-reply",
                        "reply requires at least one address",
                    ));
                }
                StageExpr::Response(table) => responses = Some(table),
                stage if stage.order() == 3 => target = Some(stage),
                _ => {}
            }
        }
        if path.prefer.unwrap_or(0) & path.drop_families != 0 {
            self.warning(
                p,
                "drop-preferred-qtype",
                "drop_qtype removes the preferred address family",
            );
        }
        let mut width = match target {
            None => {
                return Err(self.error(
                    p,
                    "missing-dns-target",
                    "DNS chain requires exactly one upstream or terminal target",
                ));
            }
            Some(StageExpr::Forward(name)) => self.reference(name, p, path, depth)?,
            Some(stage @ (StageExpr::Parallel(b) | StageExpr::Fallback(b))) => {
                let parallel = matches!(stage, StageExpr::Parallel(_));
                if parallel && path.parallel {
                    return Err(self.error(
                        p,
                        "nested-dns-parallel",
                        "parallel cannot contain another parallel",
                    ));
                }
                if b.branches.len() < 2 || b.primary_timeout_ms == Some(0) || b.wait_ms == Some(0) {
                    return Err(self.error(
                        p,
                        "invalid-dns-branches",
                        "DNS combinations need at least two branches and positive times",
                    ));
                }
                self.conditions(&b.accept, Context::Response, p)?;
                let mut width = 0;
                for (i, branch) in b.branches.iter().enumerate() {
                    let branch_path = Path {
                        parallel: path.parallel || parallel,
                        branch: true,
                        short_wait: path.short_wait
                            || (i > 0 && b.wait_ms.is_some_and(|ms| ms < 500)),
                        ..path
                    };
                    width += self.chain(branch, p, branch_path, depth + 1, false)?;
                    if width > 4 {
                        return Err(self.error(
                            p,
                            "dns-branch-width",
                            "DNS pipeline exceeds four concurrent leaves",
                        ));
                    }
                }
                width
            }
            Some(_) => 1,
        };
        if let Some(t) = responses {
            width = width.max(self.table(t, Context::Response, p, path, depth + 1)?);
        }
        Ok(width)
    }
}
