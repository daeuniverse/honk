use futures_util::future::{join, join_all};
use honk_config::dns::{pipeline::*, *};
use honk_dns::{
    cache::{CacheWrite, DnsCacheService},
    compiler::compile,
    executor::*,
    hosts::HostsTable,
    ir::{CompiledPipeline, EcsPolicy},
    outcome::*,
    query::{DnsRequestMeta, DnsRequestOrigin, IngressProfile, QueryContext},
    response::{ResponseTemplate, make_address_response, make_error_response, response_rcode},
    wire::{build_dns_query, extract_ips_with_ttl},
};
use honk_matcher::{geo::GeoAssets, ip::SharedMatchers};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

fn forward(n: &str) -> StageExpr {
    StageExpr::Forward(n.into())
}

fn exact_ttl(seconds: u32) -> StageExpr {
    StageExpr::Ttl(Ttl {
        min: NonZeroU32::new(seconds),
        max: NonZeroU32::new(seconds),
    })
}

fn cond(p: Predicate) -> Condition {
    Condition {
        not: false,
        predicate: p,
    }
}

fn table(rules: Vec<(Condition, Vec<StageExpr>)>, fallback: Vec<StageExpr>) -> RuleTable {
    RuleTable {
        rules: rules
            .into_iter()
            .map(|(c, target)| Rule {
                conditions: vec![c],
                target,
            })
            .collect(),
        fallback: Some(fallback),
    }
}

fn group(parallel: bool, names: &[&str], wait: Option<u64>, accept: Vec<Condition>) -> StageExpr {
    let b = Branches {
        branches: names.iter().map(|n| vec![forward(n)]).collect(),
        wait_ms: wait,
        primary_timeout_ms: None,
        accept,
    };
    if parallel {
        StageExpr::Parallel(b)
    } else {
        StageExpr::Fallback(b)
    }
}

fn config(names: &[&str]) -> DnsConfig {
    let mut c = DnsConfig::default();
    c.upstream = names
        .iter()
        .map(|n| DnsUpstream {
            name: n.to_string(),
            outbound: Some("direct".into()),
            ..c.upstream[0].clone()
        })
        .collect();
    c
}

fn build(c: &DnsConfig, hosts: HostsTable) -> Arc<CompiledPipeline> {
    let assets =
        GeoAssets::from_bytes(None, &Default::default(), None, &Default::default(), |_| {});
    compile(
        c,
        &assets,
        &mut Default::default(),
        hosts,
        &BTreeMap::new(),
        [1; 32],
        [2; 32],
    )
    .unwrap()
}

struct Fixture {
    p: Arc<CompiledPipeline>,
    c: DnsCacheService,
    ex: LoopbackExchange,
}

impl Fixture {
    fn new(cfg: &DnsConfig) -> Self {
        Self::hosts(cfg, Default::default())
    }

    fn hosts(cfg: &DnsConfig, hosts: HostsTable) -> Self {
        let p = build(cfg, hosts);
        Self {
            c: DnsCacheService::new(cfg.cache.max_size, Some(p.policy)),
            p,
            ex: Default::default(),
        }
    }

    async fn run(&self, input: QueryInput<'_>) -> Result<DnsOutcome, ExchangeError> {
        let mut trace = BranchTrace::new(true);
        let f = self.p.execute(&self.ex, &self.c, input, &mut trace);
        fn send<T: Send>(f: T) -> T {
            f
        }
        send(f).await
    }
}

fn input(w: &[u8]) -> QueryInput<'_> {
    QueryInput::new(w, IngressProfile::Internal)
}

#[derive(Clone, Copy, Default)]
enum Behavior {
    #[default]
    Address,
    Ipv4([u8; 4]),
    Ip(IpAddr),
    Code(u8),
    Soa(u8),
    Timeout,
    Empty,
    NxDomain,
    Slow,
    Yield,
    Ineligible,
    RetryAll,
    Refuse,
    Cname,
    Truncated,
}

#[derive(Clone, Debug)]
struct Attempt {
    domain: String,
    target: String,
    ty: u16,
    speculative: bool,
    address: u8,
    retry: bool,
    ecs: EcsPolicy,
}

#[derive(Default)]
struct LoopbackExchange {
    calls: Mutex<Vec<Attempt>>,
    settled: Arc<Mutex<Vec<String>>>,
    scripts: HashMap<(String, u16), Behavior>,
    gates: HashMap<(String, u16), Arc<tokio::sync::Semaphore>>,
}

struct Receipt(Arc<Mutex<Vec<String>>>, String);

impl Promotion for Receipt {
    fn promote(self) {
        self.0.lock().push(self.1);
    }
}

impl LoopbackExchange {
    fn script(&mut self, n: &str, ty: u16, b: Behavior) {
        self.scripts.insert((n.to_string(), ty), b);
    }

    fn gate(&mut self, name: &str, ty: u16) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        self.gates.insert((name.into(), ty), gate.clone());
        gate
    }

    fn count(&self, n: &str, ty: u16) -> usize {
        self.calls
            .lock()
            .iter()
            .filter(|c| c.target == n && c.ty == ty)
            .count()
    }
}

impl UpstreamExchange for LoopbackExchange {
    type Promotion = Receipt;
    async fn exchange(
        &self,
        req: ExchangeRequest<'_>,
    ) -> Result<ExchangeReply<Receipt>, ExchangeError> {
        let q = QueryContext::parse_with_profile(req.wire, req.ingress).unwrap();
        let ty = q.qtype().unwrap().get();
        let name = match req.target {
            ExchangeTarget::Named(n) => n.into(),
            ExchangeTarget::AsIs(dst) => dst.to_string(),
        };
        self.calls.lock().push(Attempt {
            domain: q.qname().unwrap().to_domain_name().unwrap(),
            target: name.clone(),
            ty,
            speculative: req.speculative,
            address: req.address,
            retry: req.retry,
            ecs: req.ecs,
        });
        if let Some(gate) = self.gates.get(&(name.clone(), ty)) {
            gate.acquire().await.unwrap().forget();
        }
        let behavior = self
            .scripts
            .get(&(name.clone(), ty))
            .copied()
            .unwrap_or_default();
        if !req.speculative || !matches!(behavior, Behavior::Ineligible) {
            req.submitted.record();
        }
        let wire = match behavior {
            Behavior::Ipv4(ip) => make_address_response(req.wire, &q, &[IpAddr::from(ip)], 17),
            Behavior::Ip(ip) => make_address_response(req.wire, &q, &[ip], 17),
            Behavior::Code(code) => make_error_response(&q, code),
            Behavior::Soa(code) => {
                let mut w = make_error_response(&q, code);
                w[9] = 1;
                w.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 45, 0, 22]);
                w.extend_from_slice(&[0; 18]);
                w.extend_from_slice(&45u32.to_be_bytes());
                w
            }
            Behavior::Timeout => return Err(ExchangeError::Timeout),
            Behavior::Empty => make_error_response(&q, 0),
            Behavior::NxDomain => make_error_response(&q, 3),
            Behavior::Ineligible if req.speculative => {
                return Err(ExchangeError::SpeculativeIneligible);
            }
            Behavior::Slow => std::future::pending().await,
            Behavior::Refuse => return Err(ExchangeError::Refused),
            Behavior::RetryAll => return Err(ExchangeError::Retry),
            Behavior::Cname => {
                let mut w = make_error_response(&q, 0);
                w[7] = 1;
                w.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 2, b'o', b'k', 0]);
                w
            }
            Behavior::Truncated => {
                let mut w = make_error_response(&q, 0);
                w[2] |= 2;
                w
            }
            _ => {
                if matches!(behavior, Behavior::Yield) {
                    tokio::task::yield_now().await;
                }
                make_address_response(
                    req.wire,
                    &q,
                    &[IpAddr::from([192, 0, 2, 5]), "2001:db8::5".parse().unwrap()],
                    17,
                )
            }
        };
        Ok(ExchangeReply {
            wire: wire.into(),
            promotion: Some(Receipt(self.settled.clone(), name)),
        })
    }
}

#[tokio::test]
async fn three_tiers_preserve_default_leaf_wire_and_effective_ttl() {
    let mut c = DnsConfig::default();
    let w = build_dns_query("MiXeD.example", 1);
    for tier in 0..3 {
        if tier == 1 {
            c.resolver = Some(Resolvers(vec![("same".into(), vec![forward("default")])]));
            c.routing.request.fallback = DnsRequestAction::Upstream("same".into());
        }
        if tier == 2 {
            c.routing.flat = Some(table(vec![], vec![forward("same")]));
            c.cache.ttl = 0;
            c.cache.policy = Some(CachePolicy {
                persist: true,
                stale_retention: 3600,
                neg_ttl: 300,
            });
        }
        let f = Fixture::new(&c);
        let first = f.run(input(&w)).await.unwrap();
        let hit = f.run(input(&w)).await.unwrap();
        assert_eq!(first.rendered, hit.rendered);
        assert_eq!(hit.source, Source::Cache);
        assert_eq!(f.ex.count("default", 1), 1);
        assert_eq!(
            extract_ips_with_ttl(&hit.rendered)[0].1,
            if tier == 2 { 17 } else { 600 }
        );
    }
}

#[tokio::test]
async fn exact_keys_view_dedup_and_asis_scope() {
    let mut cfg = config(&["default"]);
    cfg.resolver = Some(Resolvers(vec![
        ("plain".into(), vec![forward("default")]),
        (
            "visible".into(),
            vec![forward("plain"), StageExpr::Project(false)],
        ),
        (
            "short".into(),
            vec![
                forward("plain"),
                StageExpr::Ttl(Ttl {
                    min: NonZeroU32::new(3),
                    max: NonZeroU32::new(3),
                }),
            ],
        ),
        ("orig".into(), vec![StageExpr::Asis]),
    ]));
    let f = Fixture::new(&cfg);
    let mut w = build_dns_query("MiXeD.example", 1);
    let first = f.run(input(&w)).await.unwrap();
    let i = f.p.resolve_cache_id("plain").unwrap();
    assert_eq!(Some(i), f.p.resolve_cache_id("visible"));
    assert_ne!(Some(i), f.p.resolve_cache_id("short"));
    w[..2].copy_from_slice(&37u16.to_be_bytes());
    let hidden = f
        .run(QueryInput {
            forced: Some("visible"),
            ..input(&w)
        })
        .await
        .unwrap();
    assert_eq!(hidden.source, Source::Cache);
    assert_eq!(hidden.projection, ProjectionPermission::Retain);
    assert_eq!(hidden.answer.fresh.revision, first.answer.fresh.revision);
    assert_eq!(&hidden.rendered[..2], &[0, 37]);
    let short = f
        .run(QueryInput {
            forced: Some("short"),
            ..input(&w)
        })
        .await
        .unwrap();
    assert_eq!(extract_ips_with_ttl(&short.rendered)[0].1, 3);
    assert_eq!(f.ex.count("default", 1), 2);
    for change in [13, 3] {
        w[change] ^= if change == 3 { 16 } else { 32 };
        assert_eq!(f.run(input(&w)).await.unwrap().source, Source::Upstream);
    }
    let orig = |dst| QueryInput {
        forced: Some("orig"),
        metadata: DnsRequestMeta::new(None, dst),
        ..input(&w)
    };
    assert!(matches!(
        f.run(orig(None)).await,
        Err(ExchangeError::MissingOriginalDestination)
    ));
    assert!(
        f.run(QueryInput {
            compatibility: true,
            ..orig(None)
        })
        .await
        .is_ok()
    );
    assert!(matches!(
        f.run(orig(None)).await,
        Err(ExchangeError::MissingOriginalDestination)
    ));
    for (scope, expected) in [
        (7, Source::Upstream),
        (8, Source::Upstream),
        (7, Source::Cache),
    ] {
        let dst = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            53,
            0,
            scope,
        ));
        let out = f.run(orig(Some(dst))).await.unwrap();
        assert_eq!(out.source, expected, "IPv6 scope must partition asis");
    }
}

#[tokio::test]
async fn prefer_coalesces_257_waiters_after_an_uncacheable_empty_sibling() {
    let mut cfg = DnsConfig {
        strategy: DnsStrategy::PreferIpv4,
        ..Default::default()
    };
    cfg.cache.ttl = 0;
    let mut f = Fixture::new(&cfg);
    f.ex.script("default", 28, Behavior::Yield);
    f.ex.script("default", 1, Behavior::Empty);
    let wires: Vec<_> = (0u16..257)
        .map(|i| {
            let mut w = build_dns_query("wave.test", 28);
            w[..2].copy_from_slice(&i.to_be_bytes());
            w
        })
        .collect();
    let results = join_all(wires.iter().map(|w| f.run(input(w)))).await;
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r,Ok(x) if x.source==Source::SharedFlight))
            .count(),
        256
    );
    for (i, r) in results.into_iter().enumerate() {
        let o = r.unwrap();
        assert_eq!(response_rcode(&o.rendered), Ok(0));
        assert_eq!(o.rendered[7], 1);
        assert_eq!(&o.rendered[..2], &(i as u16).to_be_bytes());
        assert_eq!(o.answer.winning_view.encode(), [1, 1]);
    }
    assert_eq!(f.ex.count("default", 28), 1);
    assert_eq!(
        f.ex.count("default", 1),
        1,
        "same wave must retain the empty sibling result"
    );
    assert_eq!(f.c.flights.cancellations(), 0);
}

#[tokio::test]
async fn sibling_uses_its_own_source_forced_origin_and_family_depth() {
    let mut cfg = config(&["default", "empty", "other"]);
    let v4 = StageExpr::Prefer(Prefer::Ipv4);
    let v6 = StageExpr::Prefer(Prefer::Ipv6);
    let rule = |c, n: &str| Rule {
        conditions: vec![cond(Predicate::Qtype(vec![1])), cond(c)],
        target: vec![forward(n), v6.clone()],
    };
    cfg.routing.flat = Some(RuleTable {
        rules: vec![
            rule(
                Predicate::Sip(vec!["192.0.2.0/24".parse().unwrap()]),
                "empty",
            ),
            rule(Predicate::Ingress(vec![Ingress::Bind]), "other"),
            Rule {
                conditions: vec![cond(Predicate::Qtype(vec![1]))],
                target: vec![forward("default"), v6],
            },
        ],
        fallback: Some(vec![forward("default"), v4]),
    });
    let mut f = Fixture::new(&cfg);
    f.ex.script("empty", 1, Behavior::Empty);
    f.ex.script("default", 28, Behavior::Yield);
    let w = build_dns_query("r.test", 28);
    let a = build_dns_query("r.test", 1);
    let src = QueryInput {
        metadata: DnsRequestMeta::new(Some([192, 0, 2, 1].into()), None),
        ..input(&w)
    };
    let bind = QueryInput {
        metadata: DnsRequestMeta::EMPTY.with_origin(DnsRequestOrigin::Bind),
        ..input(&w)
    };
    let (x, (y, z)) = tokio::time::timeout(
        Duration::from_secs(2),
        join(f.run(src), join(f.run(bind), f.run(input(&a)))),
    )
    .await
    .expect("mutual family probes must not deadlock");
    assert_eq!(x.unwrap().rendered[7], 1);
    assert_eq!(y.unwrap().rendered[7], 0);
    assert_eq!(z.unwrap().rendered[7], 0);
    assert_eq!(f.ex.count("other", 1), 1);
    assert_eq!(f.ex.count("empty", 1), 1);
    let forced = f
        .run(QueryInput {
            forced: Some("empty"),
            ..bind
        })
        .await
        .unwrap();
    assert_eq!(forced.rendered[7], 1);
}

#[tokio::test]
async fn rejected_waiters_keep_status_permission_and_view() {
    let mut cfg = DnsConfig::default();
    cfg.routing.flat = Some(table(
        vec![],
        vec![
            forward("default"),
            StageExpr::Response(table(
                vec![],
                vec![
                    StageExpr::Reject(Reject::Nodata),
                    StageExpr::Prefer(Prefer::Ipv6),
                    StageExpr::Project(false),
                ],
            )),
        ],
    ));
    let mut f = Fixture::new(&cfg);
    f.ex.script("default", 1, Behavior::Yield);
    let w = build_dns_query("r.test", 1);
    let (a, b) = join(f.run(input(&w)), f.run(input(&w))).await;
    let b = b.unwrap();
    assert_eq!(b.source, Source::SharedFlight);
    for o in [a.unwrap(), b] {
        assert_eq!(
            o.answer.status,
            OutcomeStatus::Rejected,
            "shared synthetic reject must not become NODATA"
        );
        assert_eq!(o.answer.winning_view.encode(), [2, 0]);
        assert_eq!(o.projection, ProjectionPermission::Retain);
        assert_eq!(o.rendered[7], 0);
        assert!(o.answer.fresh.revision.is_none());
    }
    assert_eq!(f.ex.count("default", 1), 1);
    assert_eq!(f.run(input(&w)).await.unwrap().source, Source::Upstream);
}

#[tokio::test]
async fn reply_filters_family_and_never_withdraws_or_projects_special_ips() {
    for ipv4 in [false, true] {
        let mut cfg = DnsConfig::default();
        let ips = if ipv4 {
            vec!["127.1.2.3", "0.0.0.0", "192.0.2.9"]
        } else {
            vec![
                "::1",
                "::",
                "::ffff:127.1.2.3",
                "::ffff:0.0.0.0",
                "2001:db8::9",
            ]
        };
        cfg.routing.flat = Some(table(
            vec![],
            vec![
                StageExpr::Reply {
                    addresses: ips.iter().map(|s| s.parse().unwrap()).collect(),
                    ttl: NonZeroU32::new(13),
                },
                StageExpr::Project(true),
            ],
        ));
        let f = Fixture::new(&cfg);
        for ty in [1, 28] {
            let w = build_dns_query("reply.test", ty);
            let out = f.run(input(&w)).await.unwrap();
            if (ty == 1) == ipv4 {
                assert_eq!(usize::from(out.rendered[7]), ips.len());
                assert_eq!(extract_ips_with_ttl(&out.rendered)[0].1, 13);
                assert_eq!(
                    out.projection,
                    ProjectionPermission::Positive(
                        vec![ips.last().unwrap().parse().unwrap()].into()
                    ),
                    "local or unspecified IP reached projection"
                );
            } else {
                assert_eq!(out.rendered[7], 0);
                assert_eq!(
                    out.projection,
                    ProjectionPermission::Retain,
                    "synthetic NODATA cannot withdraw a family"
                );
            }
            assert!(out.answer.fresh.revision.is_none());
        }
    }
}

#[tokio::test]
async fn response_authority_and_smart_non_address_routes() {
    let mut cfg = config(&["default", "smart"]);
    let mut not = cond(Predicate::Qtype(vec![1, 28]));
    not.not = true;
    cfg.routing.flat = Some(table(
        vec![
            (
                cond(Predicate::Qtype(vec![64, 65])),
                vec![StageExpr::Reject(Reject::Nodata)],
            ),
            (not, vec![forward("default")]),
        ],
        vec![group(
            true,
            &["smart", "default"],
            None,
            vec![cond(Predicate::HasWantedAns)],
        )],
    ));
    let mut f = Fixture::new(&cfg);
    f.ex.script("smart", 1, Behavior::Empty);
    for ty in [16, 15, 33, 64, 65, 1] {
        let w = build_dns_query("smart.test", ty);
        let out = f.run(input(&w)).await.unwrap();
        if matches!(ty, 64 | 65) {
            assert_eq!(out.answer.status, OutcomeStatus::Rejected);
            assert_eq!(out.projection, ProjectionPermission::Retain);
            assert!(out.answer.fresh.revision.is_none());
        } else {
            assert_eq!(out.answer.status, OutcomeStatus::Accepted);
            assert_eq!(f.ex.count("default", ty), 1);
        }
    }
    let w = build_dns_query("n.test", 1);
    for (behavior, expected) in [
        (Behavior::Empty, ProjectionPermission::ClearFamily),
        (Behavior::NxDomain, ProjectionPermission::ClearName),
        (Behavior::Truncated, ProjectionPermission::Retain),
    ] {
        let mut f = Fixture::new(&DnsConfig::default());
        f.ex.script("default", 1, behavior);
        let o = f
            .run(QueryInput {
                ingress: IngressProfile::Udp {
                    advertised_size: 512,
                },
                ..input(&w)
            })
            .await
            .unwrap();
        assert_eq!(o.projection, expected);
    }
}

#[tokio::test]
async fn node_host_negative_subtag_requires_a_subscription_and_bypasses_cache() {
    let mut cfg = config(&["default"]);
    cfg.node_host = Some(RuleTable {
        rules: vec![Rule {
            conditions: vec![Condition {
                not: true,
                predicate: Predicate::Subtag(vec![DnsTagMatcher::Exact("bad".into())]),
            }],
            target: vec![forward("default")],
        }],
        fallback: None,
    });
    use honk_config::dns::DnsStrategy::*;
    for (strategy, a, aaaa) in [
        (Ipv4Only, 1, 0),
        (Ipv6Only, 0, 1),
        (Both, 1, 1),
        (PreferIpv4, 1, 1),
        (PreferIpv6, 1, 1),
    ] {
        cfg.strategy = strategy;
        let f = Fixture::new(&cfg);
        let mut trace = BranchTrace::new(true);
        assert_eq!(
            f.p.execute_node_host(&f.ex, "node.test", None, &mut trace)
                .await
                .unwrap(),
            None
        );
        for _ in 0..2 {
            assert_eq!(
                f.p.execute_node_host(&f.ex, "node.test", Some(&[]), &mut trace)
                    .await
                    .unwrap()
                    .unwrap()
                    .len(),
                a + aaaa
            );
        }
        assert_eq!(f.ex.count("default", 1), 2 * a);
        assert_eq!(f.ex.count("default", 28), 2 * aaaa);
    }
}

#[tokio::test]
async fn branch_winner_promotes_only_after_arbitration_and_ineligible_takes_over() {
    let mut cfg = config(&["default", "b"]);
    cfg.routing.flat = Some(table(
        vec![],
        vec![group(true, &["default", "b"], None, vec![])],
    ));
    let mut f = Fixture::new(&cfg);
    let w = build_dns_query("b.test", 1);
    f.ex.script("default", 1, Behavior::Slow);
    let mut trace = BranchTrace::new(true);
    let o =
        f.p.execute(&f.ex, &f.c, input(&w), &mut trace)
            .await
            .unwrap();
    assert_eq!(o.answer.leaf.as_deref(), Some("b"));
    assert_eq!(trace.events.parallel_loser_cancelled, 1);
    assert_eq!(f.ex.settled.lock().as_slice(), ["b"]);
    cfg.routing.flat.as_mut().unwrap().fallback = Some(vec![StageExpr::Parallel(Branches {
        branches: vec![vec![forward("default")], vec![forward("b")]],
        primary_timeout_ms: Some(5),
        wait_ms: None,
        accept: vec![],
    })]);
    let mut f = Fixture::new(&cfg);
    f.ex.script("default", 1, Behavior::Slow);
    f.ex.script("b", 1, Behavior::Ineligible);
    let o = f.run(input(&w)).await.unwrap();
    assert_eq!(o.answer.leaf.as_deref(), Some("b"));
    assert_eq!(
        f.ex.calls
            .lock()
            .iter()
            .filter(|a| a.target == "b")
            .map(|a| a.speculative)
            .collect::<Vec<_>>(),
        [true, false]
    );
    assert_eq!(f.ex.settled.lock().as_slice(), ["b"]);
    cfg.routing.flat.as_mut().unwrap().fallback =
        Some(vec![group(false, &["default", "b"], Some(1), vec![])]);
    let mut f = Fixture::new(&cfg);
    f.ex.script("default", 1, Behavior::Slow);
    let mut trace = BranchTrace::default();
    assert!(
        f.p.execute(&f.ex, &f.c, input(&w), &mut trace)
            .await
            .is_ok()
    );
    assert_eq!(trace.events.fallback_hedged, 1);
    assert_eq!(f.ex.settled.lock().as_slice(), ["b"]);
}

#[tokio::test]
async fn budget_and_address_limits_apply_across_branches() {
    let names = ["default", "b", "c", "d"];
    let mut cfg = config(&names);
    cfg.routing.flat = Some(table(vec![], vec![group(false, &names, None, vec![])]));
    let mut f = Fixture::new(&cfg);
    let w = build_dns_query("budget.test", 1);
    for n in names {
        f.ex.script(n, 1, Behavior::RetryAll);
    }
    let mut t = BranchTrace::default();
    assert!(
        matches!(
            f.p.execute(&f.ex, &f.c, input(&w), &mut t).await,
            Err(ExchangeError::BudgetExceeded)
        ),
        "the thirteenth physical attempt must be refused"
    );
    let attempts = f.ex.calls.lock();
    assert_eq!(attempts.len(), 12);
    assert!(attempts.iter().all(|a| a.address < 2));
    assert_eq!(attempts.iter().filter(|a| a.retry).count(), 6);
    assert_eq!(t.events.exchange_budget_exceeded, 1);
    assert!(f.ex.settled.lock().is_empty());
}

#[tokio::test]
async fn response_redirects_use_validated_cname_rcode_and_leaf() {
    let mut cfg = config(&["default", "b", "c", "d"]);
    let redo = |n: &str| StageExpr::Response(table(vec![], vec![forward(n)]));
    let cs = vec![
        cond(Predicate::HasResp),
        cond(Predicate::Rcode(vec![0])),
        cond(Predicate::Cname(vec![DnsDomainMatcher::Full("ok".into())])),
        cond(Predicate::Upstream(vec!["default".into()])),
    ];
    let r = StageExpr::Response(RuleTable {
        rules: vec![Rule {
            conditions: cs,
            target: vec![forward("b"), redo("c")],
        }],
        fallback: None,
    });
    cfg.routing.flat = Some(table(vec![], vec![forward("default"), r.clone()]));
    let mut f = Fixture::new(&cfg);
    f.ex.script("default", 1, Behavior::Cname);
    let w = build_dns_query("response.test", 1);
    assert_eq!(
        f.run(input(&w)).await.unwrap().answer.leaf.as_deref(),
        Some("c")
    );
    assert_eq!(f.ex.settled.lock().as_slice(), ["c"]);
    for n in ["d", "default"] {
        cfg.routing.flat = Some(table(
            vec![],
            vec![
                forward("default"),
                StageExpr::Response(table(
                    vec![],
                    vec![
                        forward("b"),
                        StageExpr::Response(table(vec![], vec![forward("c"), redo(n)])),
                    ],
                )),
            ],
        ));
        let f = Fixture::new(&cfg);
        assert!(matches!(
            f.run(input(&w)).await,
            Err(ExchangeError::Traversal)
        ));
        assert_eq!(f.ex.calls.lock().len(), 3);
        assert!(f.ex.settled.lock().is_empty());
    }
}

#[tokio::test]
async fn bypass_transmits_through_alias_and_sibling_and_projection_is_independent() {
    let cfg = DnsConfig {
        strategy: DnsStrategy::PreferIpv4,
        ..Default::default()
    };
    let hosts = HostsTable::from_texts([(true, "full:alias.test target.test")]).unwrap();
    let mut f = Fixture::hosts(&cfg, hosts);
    let a = build_dns_query("target.test", 1);
    let v6 = build_dns_query("alias.test", 28);
    let pre = f.run(input(&a)).await.unwrap();
    assert!(matches!(pre.projection, ProjectionPermission::Positive(_)));
    f.ex.script("default", 1, Behavior::Empty);
    let mut trace = BranchTrace::default();
    let o =
        f.p.execute(
            &f.ex,
            &f.c,
            QueryInput {
                cache: CacheAccess::Bypass,
                project: false,
                ..input(&v6)
            },
            &mut trace,
        )
        .await
        .unwrap();
    assert_eq!(o.rendered[7], 2);
    assert_eq!(o.projection, ProjectionPermission::Retain);
    assert_eq!(
        f.ex.count("default", 1),
        2,
        "bypass alias sibling read the warm positive"
    );
    assert_eq!(trace.events.cache_bypassed, 3);
    assert_eq!(trace.events.projection_suppressed, 1);
    f.ex.script("default", 1, Behavior::Refuse);
    assert!(matches!(
        f.run(QueryInput {
            cache: CacheAccess::Bypass,
            ..input(&v6)
        })
        .await,
        Err(ExchangeError::Refused)
    ));
}

#[tokio::test]
async fn cache_overlay_and_refresh_fences_preserve_positive_version() {
    let cfg = DnsConfig {
        cache: DnsCacheConfig {
            ttl: 100,
            ..Default::default()
        },
        ..Default::default()
    };
    let f = Fixture::new(&cfg);
    let w = build_dns_query("refresh.test", 1);
    let q = QueryContext::parse(&w).unwrap();
    let a = f.run(input(&w)).await.unwrap().answer;
    let key =
        f.p.cache_key(
            &q,
            f.p.resolve_cache_id("default").unwrap(),
            DnsRequestMeta::EMPTY,
        )
        .unwrap();
    let epoch = f.c.epoch();
    let pos = a.fresh.revision.unwrap();
    let negative = |p: Prefer| {
        let mut n = a.clone();
        n.winning_view = WinningView {
            prefer: p,
            project: false,
        };
        n.template = Arc::new(ResponseTemplate::validate(&q, &make_error_response(&q, 2)).unwrap());
        n
    };
    let neg = negative(Prefer::Ipv6);
    assert!(
        f.c.publish(epoch, &key, None, CacheWrite::Negative(neg.clone()), |_| {})
            .is_some()
    );
    let rows = f.c.snapshot(|_, _| true, 8);
    let slot = &rows[0].1;
    assert_eq!(
        slot.negative.as_ref().unwrap().answer.winning_view.encode(),
        [2, 0]
    );
    let positive = slot.positive.as_ref().unwrap();
    assert_eq!(positive.answer.winning_view.encode(), [0, 1]);
    let lead = (positive.answer.fresh.expires_at - positive.refresh_after).as_secs_f64();
    assert!((8.99..=11.01).contains(&lead));
    assert_ne!(slot.revision, pos);
    assert_eq!(positive.positive_revision, pos);
    assert_eq!(
        f.c.lookup(&key, Instant::now())
            .unwrap()
            .0
            .winning_view
            .encode(),
        [2, 0]
    );
    let next =
        f.c.publish(
            epoch,
            &key,
            Some(pos),
            CacheWrite::Positive(a.clone()),
            |_| {},
        )
        .expect("negative overlay must not fence its own positive");
    assert_ne!(next, pos);
    for write in [
        CacheWrite::Negative(neg),
        CacheWrite::Clear,
        CacheWrite::Positive(a.clone()),
    ] {
        assert!(
            f.c.publish(epoch, &key, Some(pos), write, |_| {}).is_none(),
            "old refresh overwrote a newer positive"
        );
    }
    let row = f.c.snapshot(|_, _| true, 1).pop().unwrap().1;
    assert_eq!(row.revision, next);
    let cut = f.c.invalidate_slots(|k, _| k == &key, |_| {});
    assert!(
        f.c.restore_if_current(epoch, f.p.policy, || Some((key.clone(), a.clone()))) != Some(true)
    );
    assert!(
        f.c.restore_if_current(cut, f.p.policy, || Some((key.clone(), a.clone()))) != Some(true)
    );
    assert!(f.c.acknowledge(cut));
    assert!(
        f.c.restore_if_current(cut, f.p.policy, || Some((key.clone(), a.clone()))) == Some(true)
    );
    f.c.publish_policy(None);
    assert!(
        f.c.restore_if_current(f.c.epoch(), f.p.policy, || Some((key.clone(), a))) != Some(true)
    );
    for (p, bytes) in [
        (Prefer::Ipv4, [1, 1]),
        (Prefer::Ipv6, [2, 1]),
        (Prefer::Off, [0, 1]),
    ] {
        let v = WinningView {
            prefer: p,
            project: true,
        };
        assert_eq!(WinningView::decode(bytes), Some(v));
        assert_eq!(v.encode(), bytes);
    }
    assert_eq!(WinningView::decode([3, 0]), None);
    assert_eq!(WinningView::decode([2, 2]), None);
}

#[test]
fn swr_reserves_global_and_leaf_before_creating_a_refresh_flight() {
    let f = Fixture::new(&DnsConfig::default());
    let make = |n| {
        let w = build_dns_query(&format!("r{n}.test"), 1);
        f.p.cache_key(
            &QueryContext::parse(&w).unwrap(),
            f.p.resolve_cache_id("default").unwrap(),
            DnsRequestMeta::EMPTY,
        )
        .unwrap()
    };
    let epoch = f.c.epoch();
    let mut permits = Vec::new();
    for n in 0..32 {
        permits.push(
            f.c.flights
                .reserve_refresh(make(n), epoch, format!("leaf{}", n / 8).into())
                .unwrap(),
        );
        if n == 7 {
            assert!(
                f.c.flights
                    .reserve_refresh(make(40), epoch, "leaf0".into())
                    .is_none()
            );
        }
    }
    assert!(
        f.c.flights
            .reserve_refresh(make(40), epoch, "unused".into())
            .is_none()
    );
    permits.pop();
    assert!(
        f.c.flights
            .reserve_refresh(make(0), epoch, "unused".into())
            .is_none()
    );
    let free =
        f.c.flights
            .reserve_refresh(make(40), epoch, "unused".into())
            .unwrap();
    drop((free, permits));
    assert_eq!(f.c.flights.cancellations(), 0);
    f.c.flights.close();
    assert!(
        f.c.flights
            .reserve_refresh(make(41), epoch, "leaf".into())
            .is_none()
    );
}

#[tokio::test]
async fn policy_fingerprints_are_ordered_and_change_with_effective_graph() {
    let mut cfg = DnsConfig {
        resolver: Some(Resolvers(vec![
            ("a".into(), vec![forward("default")]),
            (
                "b".into(),
                vec![
                    forward("a"),
                    StageExpr::Ecs(Ecs::Auto(Ipv4Addr::new(1, 1, 1, 1))),
                ],
            ),
        ])),
        ..Default::default()
    };
    let f = Fixture::new(&cfg);
    let w = build_dns_query("ecs.test", 1);
    f.run(QueryInput {
        forced: Some("b"),
        ..input(&w)
    })
    .await
    .unwrap();
    assert_eq!(f.ex.calls.lock()[0].ecs, EcsPolicy::Strip);
    let assets =
        GeoAssets::from_bytes(None, &Default::default(), None, &Default::default(), |_| {});
    let id = |cfg: &DnsConfig, ecs: &BTreeMap<_, _>, h, g| {
        compile(
            cfg,
            &assets,
            &mut SharedMatchers::default(),
            HostsTable::default(),
            ecs,
            h,
            g,
        )
        .unwrap()
        .policy
    };
    let e = BTreeMap::new();
    let original = id(&cfg, &e, [0; 32], [0; 32]);
    cfg.resolver.as_mut().unwrap().0.reverse();
    assert_eq!(id(&cfg, &e, [0; 32], [0; 32]), original);
    assert_ne!(id(&cfg, &e, [1; 32], [0; 32]), original);
    assert_ne!(id(&cfg, &e, [0; 32], [1; 32]), original);
    let ecs = BTreeMap::from([([1, 1, 1, 1].into(), "192.0.2.0/24".parse().unwrap())]);
    assert_ne!(id(&cfg, &ecs, [0; 32], [0; 32]), original);
    cfg.cache.ttl = 61;
    assert_ne!(id(&cfg, &e, [0; 32], [0; 32]), original);
}

#[path = "pipeline/cache_and_hosts.rs"]
mod cache_and_hosts;

#[path = "pipeline/arbitration.rs"]
mod arbitration;

#[path = "pipeline/answers.rs"]
mod answers;

#[path = "pipeline/verification.rs"]
mod verification;
