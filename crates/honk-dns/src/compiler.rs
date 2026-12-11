use crate::{hosts::HostsTable, ir::*, policy::Canonical};
use anyhow::{Context, Result, bail, ensure};
use honk_config::dns::{pipeline::*, *};
use honk_matcher::{
    domain::{DomainPattern, DomainSet},
    geo::GeoAssets,
    ip::SharedMatchers,
};
use ipnet::{IpNet, Ipv4Net};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::Ipv4Addr,
    sync::Arc,
};

type Prefixes = BTreeMap<Ipv4Addr, Ipv4Net>;

pub fn compile(
    cfg: &DnsConfig,
    assets: &GeoAssets,
    shared: &mut SharedMatchers,
    hosts: HostsTable,
    prefixes: &Prefixes,
    hosts_digest: [u8; 32],
    geo_digest: [u8; 32],
) -> Result<Arc<CompiledPipeline>> {
    let resolvers = cfg
        .resolver
        .iter()
        .flat_map(|r| &r.0)
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect::<BTreeMap<_, _>>();
    let mut leaves = BTreeMap::new();
    for u in &cfg.upstream {
        *leaves.entry(u.name.as_str()).or_insert(true) &= u
            .outbound
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("direct"));
    }
    let mut b = Builder {
        assets,
        shared,
        prefixes,
        resolvers,
        leaves,
        names: BTreeMap::new(),
        plans: Vec::new(),
        keys: HashMap::new(),
        predicates: Vec::new(),
        pred_keys: HashMap::new(),
        tables: Vec::new(),
        table_keys: HashMap::new(),
        active: HashSet::new(),
        canonical: Canonical::new(),
    };
    let names = b
        .leaves
        .keys()
        .copied()
        .chain(b.resolvers.keys().copied())
        .collect::<std::collections::BTreeSet<_>>();
    for n in names {
        b.named(n, 0)?;
    }
    let (request, legacy_node, legacy_response) = if let Some(flat) = &cfg.routing.flat {
        (b.table(flat, 0)?, Table::default(), None)
    } else {
        let mut requests = RuleTable::default();
        let mut nodes = RuleTable::default();
        let req = cfg.routing.effective_request();
        for r in &req.rules {
            let node = r
                .conditions
                .iter()
                .any(|c| matches!(c, DnsCond::Subtag { .. }));
            let table = if node { &mut nodes } else { &mut requests };
            table.rules.push(Rule {
                conditions: legacy_conditions(&r.conditions, true)?,
                target: vec![request_action(&r.action)],
            });
        }
        requests.fallback = Some(vec![request_action(&req.fallback)]);
        let resp = &cfg.routing.response;
        let legacy = {
            let table = RuleTable {
                rules: resp
                    .rules
                    .iter()
                    .map(|r| {
                        Ok(Rule {
                            conditions: legacy_conditions(&r.conditions, false)?,
                            target: vec![response_action(&r.action)],
                        })
                    })
                    .collect::<Result<_>>()?,
                fallback: Some(vec![response_action(&resp.fallback)]),
            };
            Some(b.response(&table, 0)?)
        };
        let mut request = b.table(&requests, 0)?;
        if resp
            .rules
            .iter()
            .map(|r| &r.action)
            .chain([&resp.fallback])
            .any(|a| matches!(a, DnsResponseAction::Upstream(_)))
        {
            let links = request
                .rules
                .iter_mut()
                .map(|r| &mut r.1)
                .chain(&mut request.fallback);
            let targets = requests
                .rules
                .iter()
                .map(|r| &r.target)
                .chain(&requests.fallback);
            for (link, target) in links.zip(targets) {
                if let [StageExpr::Forward(n)] = target.as_slice()
                    && b.resolvers.contains_key(n.as_str())
                    && !matches!(b.plans[usize::from(link.id)].spec.action, Action::Hosts)
                {
                    *link = b.intern(Spec::new(Action::Invoke(*link)), n.as_str())?;
                }
            }
        }
        (request, b.table(&nodes, 0)?, legacy)
    };
    let node_host = if let Some(t) = &cfg.node_host {
        b.table(t, 0)?
    } else {
        legacy_node
    };
    for link in node_host
        .rules
        .iter()
        .map(|r| r.1)
        .chain(node_host.fallback)
    {
        ensure!(
            b.plans[usize::from(link.id)].direct_safe && link.view == View::default(),
            "node_host requires direct-safe stages and upstreams"
        );
    }
    let mut request = request;
    if request.fallback.is_none() {
        request.fallback = Some(b.named("default", 0)?);
    }
    let implicit_hosts = !request
        .rules
        .iter()
        .map(|r| r.1)
        .chain(request.fallback)
        .any(|l| b.plans[usize::from(l.id)].uses_hosts);
    let default_ecs = match cfg.client_subnet_mode()? {
        Some(DnsClientSubnet::Preset(n)) => EcsPolicy::Set(n),
        Some(DnsClientSubnet::Auto { target }) => prefixes
            .get(&target)
            .copied()
            .map_or(EcsPolicy::Inherit, EcsPolicy::Set),
        None => EcsPolicy::Inherit,
    };
    b.canonical.field(
        11,
        (
            &b.names,
            &request,
            &node_host,
            legacy_response,
            default_ecs,
            implicit_hosts,
        ),
    )?;
    let policy = b
        .canonical
        .finish(cfg, prefixes, hosts_digest, geo_digest)?;
    Ok(Arc::new(CompiledPipeline {
        policy,
        hosts,
        names: b.names,
        plans: b.plans,
        conditions: b.predicates,
        tables: b.tables,
        request,
        node_host,
        legacy_response,
        strategy: cfg.strategy,
        default_ecs,
        cache: cfg.cache.clone(),
        fixed: cfg.fixed_domain_ttl.clone(),
        implicit_hosts,
    }))
}

fn request_action(a: &DnsRequestAction) -> StageExpr {
    match a {
        DnsRequestAction::AsIs => StageExpr::Asis,
        DnsRequestAction::Reject => StageExpr::Reject(Reject::Nodata),
        DnsRequestAction::Upstream(n) => StageExpr::Forward(n.clone()),
    }
}

fn response_action(a: &DnsResponseAction) -> StageExpr {
    match a {
        DnsResponseAction::Accept => StageExpr::Accept,
        DnsResponseAction::Reject => StageExpr::Reject(Reject::Nodata),
        DnsResponseAction::Upstream(n) => StageExpr::Forward(n.clone()),
    }
}

fn legacy_conditions(cs: &[DnsCond], request: bool) -> Result<Vec<Condition>> {
    fn nets(v: &[String]) -> Result<Vec<IpNet>> {
        v.iter()
            .map(|s| Ok(decode_ip_or_cidr(s).context("invalid DNS network")?.network))
            .collect()
    }
    cs.iter()
        .map(|c| {
            let (not, predicate) = match c {
                DnsCond::Qname { not, matchers } => (*not, Predicate::Qname(matchers.clone())),
                DnsCond::Qtype { not, types } => (*not, Predicate::Qtype(types.clone())),
                DnsCond::Sip { not, cidrs } => {
                    ensure!(
                        request && !cidrs.is_empty(),
                        "DNS sip() requires at least one request source network"
                    );
                    (*not, Predicate::Sip(nets(cidrs)?))
                }
                DnsCond::Subtag { not, tags } => {
                    ensure!(request, "DNS subtag() is request-only");
                    (*not, Predicate::Subtag(tags.clone()))
                }
                DnsCond::Ip { not, cidrs, geoip } => (
                    *not,
                    Predicate::RespIp {
                        cidrs: nets(cidrs)?,
                        geoip: geoip.clone(),
                    },
                ),
                DnsCond::Upstream { not, names } => (*not, Predicate::Upstream(names.clone())),
            };
            Ok(Condition { not, predicate })
        })
        .collect()
}

struct Builder<'a> {
    assets: &'a GeoAssets,
    shared: &'a mut SharedMatchers,
    prefixes: &'a Prefixes,
    resolvers: BTreeMap<&'a str, &'a [StageExpr]>,
    leaves: BTreeMap<&'a str, bool>,
    names: BTreeMap<String, Link>,
    plans: Vec<Plan>,
    keys: HashMap<Vec<u8>, u16>,
    predicates: Vec<(bool, Matcher)>,
    pred_keys: HashMap<Vec<u8>, usize>,
    tables: Vec<Table>,
    table_keys: HashMap<Vec<u8>, usize>,
    active: HashSet<String>,
    canonical: Canonical,
}

impl Builder<'_> {
    fn named(&mut self, n: &str, depth: usize) -> Result<Link> {
        if let Some(l) = self.names.get(n) {
            return Ok(*l);
        }
        ensure!(self.active.insert(n.into()), "cyclic DNS resolver {n}");
        let link = if let Some(&chain) = self.resolvers.get(n) {
            self.chain(chain, n, depth + 1)?
        } else {
            ensure!(self.leaves.contains_key(n), "undeclared DNS upstream {n}");
            self.intern(Spec::new(Action::Named(n.into())), n)?
        };
        self.active.remove(n);
        self.names.insert(n.into(), link);
        Ok(link)
    }

    fn chain(&mut self, stages: &[StageExpr], label: &str, depth: usize) -> Result<Link> {
        ensure!(depth <= 8, "DNS expression depth exceeded");
        let mut target = None;
        let mut wrapped_resolver = false;
        for s in stages {
            let action = match s {
                StageExpr::Forward(n) => {
                    ensure!(target.is_none(), "multiple resolver targets");
                    wrapped_resolver = self.resolvers.contains_key(n.as_str());
                    target = Some(self.named(n, depth)?);
                    continue;
                }
                StageExpr::Asis => Action::Asis,
                StageExpr::Hosts => Action::Hosts,
                StageExpr::Accept => Action::Accept,
                StageExpr::Reply { addresses, ttl } => {
                    Action::Reply(addresses.clone(), ttl.map_or(60, |n| n.get()))
                }
                StageExpr::Reject(r) => Action::Reject(*r),
                StageExpr::Parallel(b) | StageExpr::Fallback(b) => {
                    ensure!((2..=4).contains(&b.branches.len()), "invalid group width");
                    Action::Group {
                        parallel: matches!(s, StageExpr::Parallel(_)),
                        children: b
                            .branches
                            .iter()
                            .map(|c| self.chain(c, label, depth + 1))
                            .collect::<Result<_>>()?,
                        wait_ms: b.wait_ms,
                        primary_ms: b.primary_timeout_ms,
                        accept: self.conditions(&b.accept)?,
                    }
                }
                _ => continue,
            };
            ensure!(target.is_none(), "multiple resolver targets");
            target = Some(self.intern(Spec::new(action), label)?);
        }
        let link = target.context("missing DNS target")?;
        let has_response = stages.iter().any(|s| matches!(s, StageExpr::Response(_)));
        let (mut spec, mut view) = if wrapped_resolver && has_response {
            (Spec::new(Action::Invoke(link)), View::default())
        } else {
            (self.plans[usize::from(link.id)].spec.clone(), link.view)
        };
        for s in stages {
            match s {
                StageExpr::CacheOff => spec.cache_off = true,
                StageExpr::DropQtype(t) => spec.drop_qtype.extend(t),
                StageExpr::Timeout(t) => {
                    spec.timeout_ms = Some(spec.timeout_ms.map_or(*t, |i| i.min(*t)))
                }
                StageExpr::Response(t) => spec.responses.push(self.response(t, depth + 1)?),
                StageExpr::Ttl(t) => {
                    ensure!(
                        t.min.zip(t.max).is_none_or(|(a, b)| a <= b),
                        "invalid DNS TTL interval"
                    );
                    spec.ttl = Some(*t)
                }
                StageExpr::Prefer(p) => view.prefer = Some(*p),
                StageExpr::Project(p) => view.project = Some(*p),
                StageExpr::Ecs(e) if spec.ecs == EcsPolicy::Inherit => {
                    spec.ecs = match e {
                        Ecs::Strip => EcsPolicy::Strip,
                        Ecs::Preset(n) => EcsPolicy::Set(n.trunc()),
                        Ecs::Auto(t) => self
                            .prefixes
                            .get(t)
                            .copied()
                            .map_or(EcsPolicy::Strip, EcsPolicy::Set),
                    }
                }
                _ => {}
            }
        }
        spec.drop_qtype.sort_unstable();
        spec.drop_qtype.dedup();
        let mut link = self.intern(spec, label)?;
        link.view = view;
        Ok(link)
    }

    fn intern(&mut self, spec: Spec, label: &str) -> Result<Link> {
        let key = serde_json::to_vec(&spec)?;
        if let Some(&id) = self.keys.get(&key) {
            return Ok(Link {
                id,
                view: View::default(),
            });
        }
        ensure!(
            self.plans.len() < usize::from(u16::MAX),
            "too many DNS resolve graphs"
        );
        let id = self.plans.len() as u16;
        let (mut uses_asis, mut uses_hosts, safe) = match &spec.action {
            Action::Asis => (true, false, false),
            Action::Hosts => (false, true, false),
            Action::Named(n) => (false, false, self.leaves[n.as_str()]),
            Action::Invoke(inner) => {
                let p = &self.plans[usize::from(inner.id)];
                (
                    p.uses_asis,
                    p.uses_hosts,
                    inner.view == View::default() && p.direct_safe,
                )
            }
            Action::Group { children, .. } => (
                children.iter().any(|l| self.plans[l.id as usize].uses_asis),
                children
                    .iter()
                    .any(|l| self.plans[l.id as usize].uses_hosts),
                children
                    .iter()
                    .all(|l| l.view == View::default() && self.plans[l.id as usize].direct_safe),
            ),
            _ => (false, false, false),
        };
        for &i in &spec.responses {
            let t = &self.tables[i];
            for l in t.rules.iter().map(|r| r.1).chain(t.fallback) {
                let p = &self.plans[usize::from(l.id)];
                uses_asis |= p.uses_asis;
                uses_hosts |= p.uses_hosts;
            }
        }
        let direct_safe = safe
            && !spec.cache_off
            && spec.drop_qtype.is_empty()
            && spec.ttl.is_none()
            && spec.responses.is_empty();
        self.canonical.bytes(8, &key);
        self.keys.insert(key, id);
        let verification_families = [1, 28].map(|ty| {
            let reachable = |link: &Link| {
                self.plans[usize::from(link.id)].verification_families[usize::from(ty == 28)]
            };
            !spec.drop_qtype.contains(&ty)
                && match &spec.action {
                    Action::Named(_) => true,
                    Action::Invoke(inner) => reachable(inner),
                    Action::Group { children, .. } => children.iter().any(reachable),
                    _ => false,
                }
        });
        self.plans.push(Plan {
            verification_families,
            spec,
            label: if matches!(label, "routing" | "fallback") {
                format!("{label}#{id}").into()
            } else {
                Arc::from(label)
            },
            uses_asis,
            uses_hosts,
            direct_safe,
        });
        Ok(Link {
            id,
            view: View::default(),
        })
    }

    fn table(&mut self, t: &RuleTable, depth: usize) -> Result<Table> {
        let rules = t
            .rules
            .iter()
            .map(|r| {
                Ok((
                    self.conditions(&r.conditions)?,
                    self.chain(&r.target, "routing", depth)?,
                ))
            })
            .collect::<Result<_>>()?;
        let fallback = t
            .fallback
            .as_ref()
            .map(|c| self.chain(c, "fallback", depth))
            .transpose()?;
        Ok(Table { rules, fallback })
    }

    fn response(&mut self, t: &RuleTable, depth: usize) -> Result<usize> {
        let table = self.table(t, depth)?;
        let key = serde_json::to_vec(&table)?;
        if let Some(&i) = self.table_keys.get(&key) {
            return Ok(i);
        }
        let i = self.tables.len();
        self.canonical.bytes(9, &key);
        self.table_keys.insert(key, i);
        self.tables.push(table);
        Ok(i)
    }

    fn domains(&mut self, ms: &[DnsDomainMatcher]) -> Result<DomainSet> {
        Ok(DomainSet(
            ms.iter()
                .map(|m| {
                    Ok(match m {
                        DnsDomainMatcher::Full(s) => DomainPattern::Literal(s.clone()),
                        DnsDomainMatcher::Suffix(s) => DomainPattern::LabelSuffix(s.clone()),
                        DnsDomainMatcher::Regex(s) => DomainPattern::Regex(regex::Regex::new(s)?),
                        DnsDomainMatcher::Keyword(s) => DomainPattern::Keyword(s.clone()),
                        DnsDomainMatcher::Geosite(s) => {
                            DomainPattern::Geosite(self.shared.geosite(s, self.assets))
                        }
                    })
                })
                .collect::<Result<_>>()?,
        ))
    }

    fn conditions(&mut self, cs: &[Condition]) -> Result<Vec<usize>> {
        cs.iter()
            .map(|c| {
                // Intern the same spelling the domain matcher executes, not a case-sensitive copy.
                let mut normalized;
                let c = if let Predicate::Qname(ms) | Predicate::Cname(ms) = &c.predicate
                    && ms.iter().any(|m| match m {
                        DnsDomainMatcher::Full(s) => s.chars().any(char::is_uppercase),
                        DnsDomainMatcher::Suffix(s) => {
                            s.starts_with('.') || s.chars().any(char::is_uppercase)
                        }
                        _ => false,
                    }) {
                    normalized = c.clone();
                    if let Predicate::Qname(ms) | Predicate::Cname(ms) = &mut normalized.predicate {
                        for m in ms {
                            match m {
                                DnsDomainMatcher::Full(s) => *s = s.to_lowercase(),
                                DnsDomainMatcher::Suffix(s) => {
                                    *s = s.trim_start_matches('.').to_lowercase()
                                }
                                _ => {}
                            }
                        }
                    }
                    &normalized
                } else {
                    c
                };
                let key = serde_json::to_vec(c)?;
                if let Some(&i) = self.pred_keys.get(&key) {
                    if let Predicate::Qname(ms) | Predicate::Cname(ms) = &c.predicate {
                        for m in ms {
                            if let DnsDomainMatcher::Geosite(code) = m {
                                self.shared.geosite(code, self.assets);
                            }
                        }
                    }
                    return Ok(i);
                }
                let m = match &c.predicate {
                    Predicate::Qname(v) => Matcher::Name(self.domains(v)?),
                    Predicate::Cname(v) => Matcher::Cname(self.domains(v)?),
                    Predicate::Qtype(v) => Matcher::Qtype(v.clone()),
                    Predicate::Qclass(v) => Matcher::Qclass(v.clone()),
                    Predicate::HasResp => Matcher::HasResp,
                    Predicate::HasWantedAns => Matcher::HasWantedAns,
                    Predicate::Rcode(v) => Matcher::Rcode(v.clone()),
                    Predicate::Upstream(v) => Matcher::Upstream(v.clone()),
                    Predicate::Ingress(v) => Matcher::Ingress(v.clone()),
                    Predicate::Subtag(v) => {
                        if v.is_empty() {
                            bail!("empty subscription matcher");
                        }
                        Matcher::Subtag(regex::Regex::new(
                            &v.iter()
                                .map(|t| match t {
                                    DnsTagMatcher::Exact(s) => {
                                        format!("^(?:{})$", regex::escape(s))
                                    }
                                    DnsTagMatcher::Keyword(s) => regex::escape(s),
                                    DnsTagMatcher::Regex(s) => format!("(?:{s})"),
                                })
                                .collect::<Vec<_>>()
                                .join("|"),
                        )?)
                    }
                    Predicate::RespIp { cidrs, geoip } => {
                        let mut nets = cidrs.clone();
                        nets.extend(self.assets.geoip_nets(geoip));
                        Matcher::Ip(self.shared.trie(nets))
                    }
                    Predicate::Sip(v) => Matcher::Sip(
                        self.shared.trie(
                            v.iter()
                                .map(|&n| {
                                    if let IpNet::V6(v) = n
                                        && let Some(bits) = v.prefix_len().checked_sub(96)
                                        && let Some(ip) = v.addr().to_ipv4_mapped()
                                    {
                                        IpNet::V4(Ipv4Net::new(ip, bits).expect("mapped prefix"))
                                    } else {
                                        n
                                    }
                                })
                                .collect(),
                        ),
                    ),
                };
                self.canonical.bytes(7, &key);
                let i = self.predicates.len();
                self.pred_keys.insert(key, i);
                self.predicates.push((c.not, m));
                Ok(i)
            })
            .collect()
    }
}
