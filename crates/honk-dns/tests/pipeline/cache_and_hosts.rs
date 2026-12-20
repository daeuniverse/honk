use super::*;

#[tokio::test]
async fn near_expiry_schedules_one_fenced_refresh_and_counts_refusals() {
    let f = Fixture::new(&DnsConfig::default());
    let w = build_dns_query("near.test", 1);
    let mut a = f.run(input(&w)).await.unwrap().answer;
    let q = QueryContext::parse(&w).unwrap();
    let k =
        f.p.cache_key(
            &q,
            f.p.resolve_cache_id("default").unwrap(),
            DnsRequestMeta::EMPTY,
        )
        .unwrap();
    a.fresh.expires_at = Instant::now() + Duration::from_millis(500);
    let epoch = f.c.epoch();
    let revision =
        f.c.publish(epoch, &k, None, CacheWrite::Positive(a), |_| {})
            .unwrap();
    let refresh = f.run(input(&w)).await.unwrap().refresh.unwrap();
    let mut trace = BranchTrace::default();
    let other =
        f.p.execute(&f.ex, &f.c, input(&w), &mut trace)
            .await
            .unwrap();
    assert!(other.refresh.is_none());
    assert_eq!(trace.events.swr_refresh_dropped, 1);
    refresh.run(&f.p, &f.ex, &f.c, &mut trace).await.unwrap();
    let after = f.run(input(&w)).await.unwrap();
    assert_ne!(after.answer.fresh.revision, Some(revision));
    assert!(after.refresh.is_none());
    assert_eq!(f.ex.count("default", 1), 2);
    assert_eq!(f.c.flights.cancellations(), 0);
}

#[tokio::test]
async fn legacy_response_reject_retains_original_lifetime_only_in_legacy_table() {
    let mut cfg = DnsConfig::default();
    cfg.routing.response.fallback = DnsResponseAction::Reject;
    let f = Fixture::new(&cfg);
    let w = build_dns_query("legacy.test", 1);
    let original = f.run(input(&w)).await.unwrap();
    let cached = f.run(input(&w)).await.unwrap();
    assert_eq!(original.answer.status, OutcomeStatus::Rejected);
    assert_eq!(cached.answer.status, OutcomeStatus::Rejected);
    assert_eq!(
        original.answer.fresh.expires_at,
        cached.answer.fresh.expires_at
    );
    assert_eq!(cached.projection, ProjectionPermission::Retain);
    assert_eq!(cached.source, Source::Cache);
    assert_eq!(f.ex.count("default", 1), 1);
}

#[tokio::test]
async fn drop_in_accepting_composition_never_enters_cache() {
    for parallel in [true, false] {
        let mut cfg = config(&["default", "b"]);
        cfg.resolver = Some(Resolvers(vec![(
            "dropped".into(),
            vec![forward("default"), StageExpr::DropQtype(vec![1])],
        )]));
        cfg.routing.flat = Some(table(
            vec![],
            vec![group(parallel, &["dropped", "b"], None, vec![])],
        ));
        let f = Fixture::new(&cfg);
        let w = build_dns_query("drop.test", 1);
        for _ in 0..2 {
            let o = f.run(input(&w)).await.unwrap();
            assert_eq!(o.answer.status, OutcomeStatus::Rejected);
            assert_eq!(o.projection, ProjectionPermission::Retain);
            assert!(o.answer.fresh.revision.is_none());
            assert_ne!(o.source, Source::Cache);
        }
        assert!(f.c.snapshot(|_, _| true, 10).is_empty());
        assert_eq!(f.ex.count("default", 1), 0);
    }
}

#[tokio::test]
async fn hosts_fall_through_on_miss_family_gate_precedes_hosts_and_eight_aliases_are_allowed() {
    let mut cfg = config(&["default"]);
    cfg.routing.flat = Some(table(
        vec![(
            cond(Predicate::Ingress(vec![Ingress::Bind])),
            vec![StageExpr::Hosts],
        )],
        vec![forward("default")],
    ));
    let f = Fixture::hosts(
        &cfg,
        HostsTable::from_texts([(true, "local.test 192.0.2.8 192.0.2.9")]).unwrap(),
    );
    for (name, count, source) in [
        ("local.test", 2, Source::Local),
        ("other.test", 1, Source::Upstream),
    ] {
        let w = build_dns_query(name, 1);
        let o = f
            .run(QueryInput {
                metadata: DnsRequestMeta::EMPTY.with_origin(DnsRequestOrigin::Bind),
                ..input(&w)
            })
            .await
            .unwrap();
        assert_eq!(o.rendered[7], count);
        assert_eq!(o.source, source);
    }
    let cfg = DnsConfig {
        strategy: DnsStrategy::Ipv4Only,
        ..Default::default()
    };
    let text = (0..8)
        .map(|i| format!("a{i}.test a{}.test\n", i + 1))
        .collect::<String>()
        + "a8.test 2001:db8::1";
    let hosts = HostsTable::from_texts([(true, text.as_str())]).unwrap();
    assert!(
        matches!(hosts.node_host_alias("a0.test").unwrap(),Some(honk_dns::hosts::NodeHostAlias::Addresses(v)) if v.len()==1)
    );
    assert!(
        HostsTable::from_texts([(true, ("start.test a0.test\n".to_owned() + &text).as_str())])
            .is_err()
    );
    assert!(HostsTable::from_texts([(true, "a.test b.test\nb.test a.test")]).is_err());
    let f = Fixture::hosts(&cfg, hosts);
    let w = build_dns_query("a8.test", 28);
    let o = f.run(input(&w)).await.unwrap();
    assert_eq!(o.answer.status, OutcomeStatus::Rejected);
    assert_eq!(o.rendered[7], 0);
    assert!(f.ex.calls.lock().is_empty());
}

#[tokio::test]
async fn small_cache_and_peek_preserve_capacity_and_lru_order() {
    let f = Fixture::new(&DnsConfig::default());
    let cache = DnsCacheService::new(1, Some(f.p.policy));
    let mut t = BranchTrace::default();
    for n in ["a.test", "b.test", "a.test"] {
        let w = build_dns_query(n, 1);
        assert_eq!(
            f.p.execute(&f.ex, &cache, input(&w), &mut t)
                .await
                .unwrap()
                .source,
            Source::Upstream
        );
    }
    assert_eq!(cache.snapshot(|_, _| true, 20).len(), 1);
    let cache = DnsCacheService::new(32, Some(f.p.policy));
    let mut keys = Vec::new();
    for i in 0..10000 {
        let w = build_dns_query(&format!("s{i}.test"), 1);
        let k =
            f.p.cache_key(
                &QueryContext::parse(&w).unwrap(),
                f.p.resolve_cache_id("default").unwrap(),
                DnsRequestMeta::EMPTY,
            )
            .unwrap();
        if cache.shard_index(&k) == 0 {
            keys.push((w, k));
            if keys.len() == 3 {
                break;
            }
        }
    }
    assert_eq!(keys.len(), 3);
    for (w, _) in &keys[..2] {
        f.p.execute(&f.ex, &cache, input(w), &mut t).await.unwrap();
    }
    assert!(cache.peek(&keys[0].1, Instant::now(), |_| ()).is_some());
    f.p.execute(&f.ex, &cache, input(&keys[2].0), &mut t)
        .await
        .unwrap();
    assert!(cache.peek(&keys[0].1, Instant::now(), |_| ()).is_none());
    assert!(cache.peek(&keys[1].1, Instant::now(), |_| ()).is_some());
}

#[tokio::test]
async fn forced_and_routed_waiters_share_wire_but_render_different_siblings() {
    let mut cfg = config(&["default", "empty"]);
    cfg.strategy = DnsStrategy::PreferIpv4;
    cfg.routing.flat = Some(table(
        vec![(cond(Predicate::Qtype(vec![1])), vec![forward("empty")])],
        vec![forward("default")],
    ));
    let mut f = Fixture::new(&cfg);
    f.ex.script("empty", 1, Behavior::Empty);
    f.ex.script("default", 28, Behavior::Yield);
    let q = build_dns_query("forced.test", 28);
    let (routed, forced) = join(
        f.run(input(&q)),
        f.run(QueryInput {
            forced: Some("default"),
            ..input(&q)
        }),
    )
    .await;
    assert_eq!(routed.unwrap().rendered[7], 1);
    assert_eq!(forced.unwrap().rendered[7], 0);
    assert_eq!(f.ex.count("default", 28), 1);
    assert_eq!(f.ex.count("empty", 1), 1);
    assert_eq!(f.ex.count("default", 1), 1);
}

#[tokio::test]
async fn stale_zero_keeps_wire_ttl_and_retention_is_bounded() {
    let cfg = DnsConfig {
        cache: DnsCacheConfig {
            ttl: 77,
            stale_reply_ttl: 0,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut f = Fixture::new(&cfg);
    let w = build_dns_query("stale.test", 1);
    let q = QueryContext::parse(&w).unwrap();
    let k =
        f.p.cache_key(
            &q,
            f.p.resolve_cache_id("default").unwrap(),
            DnsRequestMeta::EMPTY,
        )
        .unwrap();
    let mut a = f.run(input(&w)).await.unwrap().answer;
    let now = Instant::now();
    a.fresh.expires_at = now - Duration::from_secs(2);
    f.c.publish(f.c.epoch(), &k, None, CacheWrite::Positive(a), |_| {})
        .unwrap();
    f.ex.script("default", 1, Behavior::RetryAll);
    let o = f.run(input(&w)).await.unwrap();
    assert_eq!(o.source, Source::Stale);
    assert_eq!(extract_ips_with_ttl(&o.rendered)[0].1, 77);
    assert!(
        f.c.stale(
            &k,
            now + Duration::from_secs(3599),
            Duration::from_secs(3600)
        )
        .is_none()
    );
}

#[tokio::test]
async fn alias_branch_respects_explicit_hosts_and_keeps_its_promotion_provisional() {
    let mut cfg = config(&["default", "other"]);
    cfg.routing.flat = Some(table(
        vec![
            (
                cond(Predicate::Ingress(vec![Ingress::Bind])),
                vec![StageExpr::Hosts, StageExpr::Project(false)],
            ),
            (
                cond(Predicate::Qname(vec![DnsDomainMatcher::Full(
                    "a.test".into(),
                )])),
                vec![StageExpr::Fallback(Branches {
                    branches: vec![vec![StageExpr::Hosts], vec![forward("other")]],
                    wait_ms: None,
                    primary_timeout_ms: None,
                    accept: vec![],
                })],
            ),
        ],
        vec![forward("default")],
    ));
    let f = Fixture::hosts(
        &cfg,
        HostsTable::from_texts([(true, "a.test target.test")]).unwrap(),
    );
    let w = build_dns_query("a.test", 1);
    let o = f.run(input(&w)).await.unwrap();
    assert_eq!(o.rendered[7], 2);
    assert_eq!(o.answer.leaf.as_deref(), Some("default"));
    assert!(o.answer.fresh.revision.is_none());
    assert_eq!(f.ex.settled.lock().as_slice(), ["default"]);
    let bind = f
        .run(QueryInput {
            metadata: DnsRequestMeta::EMPTY.with_origin(DnsRequestOrigin::Bind),
            ..input(&w)
        })
        .await
        .unwrap();
    assert_eq!(bind.projection, ProjectionPermission::Retain);
}

#[tokio::test]
async fn publication_callback_observes_live_writes_not_restore_and_ack_survives_reload() {
    use honk_dns::cache::{CacheKey, CachedEntry, PositivePublication, PublicationEpoch};
    struct Rows(Arc<Mutex<Vec<u64>>>);
    impl PositivePublication for Rows {
        fn committed(&self, _: PublicationEpoch, _: &CacheKey, row: &CachedEntry) {
            self.0.lock().push(row.positive_revision);
        }
    }
    let f = Fixture::new(&DnsConfig::default());
    let w = build_dns_query("sink.test", 1);
    let revisions = Arc::new(Mutex::new(Vec::new()));
    f.c.set_positive_publication(Some(Box::new(Rows(revisions.clone()))));
    let a = f.run(input(&w)).await.unwrap().answer;
    let key =
        f.p.cache_key(
            &QueryContext::parse(&w).unwrap(),
            f.p.resolve_cache_id("default").unwrap(),
            DnsRequestMeta::EMPTY,
        )
        .unwrap();
    assert_eq!(*revisions.lock(), [a.fresh.revision.unwrap()]);
    let cut = f.c.invalidate(|k| k == &key, |_| {});
    f.c.publish_policy(Some(f.p.policy));
    assert!(
        f.c.restore_if_current(f.c.epoch(), f.p.policy, || Some((key.clone(), a.clone())))
            != Some(true)
    );
    assert!(f.c.acknowledge(cut));
    assert!(
        f.c.restore_if_current(cut, f.p.policy, || Some((key.clone(), a.clone()))) != Some(true)
    );
    assert!(
        f.c.restore_if_current(f.c.epoch(), f.p.policy, || Some((key.clone(), a))) == Some(true)
    );
    assert_eq!(revisions.lock().len(), 1);
}

#[tokio::test]
async fn legacy_domain_identity_tracks_exact_matching_and_endpoint_equivalence() {
    let matcher = |m| {
        let mut cfg = config(&["default"]);
        cfg.routing.request.fallback = DnsRequestAction::AsIs;
        cfg.routing.request.rules = vec![DnsRequestRule {
            conditions: vec![DnsCond::Qname {
                not: false,
                matchers: vec![m],
            }],
            action: DnsRequestAction::Reject,
        }];
        cfg
    };
    let wire = build_dns_query("ads.example", 1);
    for (left, right, same, first, second) in [
        (
            DnsDomainMatcher::Full("ads.example".into()),
            DnsDomainMatcher::Full("ADS.EXAMPLE".into()),
            true,
            "reject",
            "reject",
        ),
        (
            DnsDomainMatcher::Suffix(".EXAMPLE".into()),
            DnsDomainMatcher::Suffix("example".into()),
            true,
            "reject",
            "reject",
        ),
        (
            DnsDomainMatcher::Full("ads.example".into()),
            DnsDomainMatcher::Full("ads.example.".into()),
            false,
            "reject",
            "asis",
        ),
        (
            DnsDomainMatcher::Keyword("ads".into()),
            DnsDomainMatcher::Keyword("ADS".into()),
            false,
            "reject",
            "asis",
        ),
    ] {
        let a = Fixture::new(&matcher(left));
        let b = Fixture::new(&matcher(right));
        assert_eq!(a.p.policy == b.p.policy, same);
        for (f, expected) in [(&a, first), (&b, second)] {
            let result = f.run(input(&wire)).await;
            if expected == "asis" {
                assert_eq!(
                    result.unwrap_err(),
                    ExchangeError::MissingOriginalDestination
                );
            } else {
                assert_eq!(result.unwrap().answer.status, OutcomeStatus::Rejected);
            }
        }
    }
    let mut cfg = config(&["default"]);
    cfg.upstream[0].address = "DNS.Google".into();
    cfg.upstream[0].tls_server_name = Some("DNS.Google.".into());
    let policy = |c: &DnsConfig| build(c, HostsTable::default()).policy;
    let initial = policy(&cfg);
    cfg.upstream[0].address = "dns.google:53".into();
    cfg.upstream[0].tls_server_name = Some("dns.google".into());
    assert_eq!(initial, policy(&cfg));
    cfg.fixed_domain_ttl.insert("ads.example".into(), 42);
    let lower = policy(&cfg);
    for key in ["ADS.EXAMPLE", "ads.example."] {
        cfg.fixed_domain_ttl.clear();
        cfg.fixed_domain_ttl.insert(key.into(), 42);
        assert_ne!(policy(&cfg), lower);
    }
}

#[test]
fn invalid_legacy_policy_material_is_rejected_at_compile_time() {
    let assets =
        GeoAssets::from_bytes(None, &Default::default(), None, &Default::default(), |_| {});
    let invalid = |cfg: &DnsConfig| {
        compile(
            cfg,
            &assets,
            &mut Default::default(),
            HostsTable::default(),
            &Default::default(),
            [0; 32],
            [0; 32],
        )
        .is_err()
    };
    let mut cfg = config(&["default"]);
    cfg.upstream[0].address = "[invalid".into();
    assert!(invalid(&cfg));
    let mut cfg = config(&["default"]);
    cfg.fixed_domain_ttl.insert(String::new(), 42);
    assert!(invalid(&cfg));
    for condition in [
        DnsCond::Qname {
            not: false,
            matchers: vec![DnsDomainMatcher::Regex("(".into())],
        },
        DnsCond::Sip {
            not: false,
            cidrs: vec![],
        },
        DnsCond::Sip {
            not: false,
            cidrs: vec!["bad-cidr".into()],
        },
    ] {
        let mut cfg = config(&["default"]);
        cfg.routing.request.rules.push(DnsRequestRule {
            conditions: vec![condition],
            action: DnsRequestAction::Reject,
        });
        assert!(invalid(&cfg));
    }
}

async fn warm_until(f: &Fixture, w: &[u8], expiry: Instant) -> (honk_dns::cache::CacheKey, u64) {
    let mut a = f.run(input(w)).await.unwrap().answer;
    assert!(a.fresh.revision.is_some());
    let (key, _) = f.c.snapshot(|_, _| true, 1).pop().unwrap();
    a.fresh.expires_at = expiry;
    let revision =
        f.c.publish(f.c.epoch(), &key, None, CacheWrite::Positive(a), |_| {})
            .unwrap();
    (key, revision)
}

#[tokio::test]
async fn refresh_preserves_live_answers_on_transient_errors_and_accepts_authority() {
    let w = build_dns_query("refresh.test", 1);
    for (legacy, fixed, initial, refresh, fail) in [
        (false, false, Behavior::Address, Behavior::Code(2), true),
        (false, false, Behavior::Address, Behavior::Empty, true),
        (true, false, Behavior::Address, Behavior::Address, false),
        (false, true, Behavior::Empty, Behavior::Empty, false),
    ] {
        let mut cfg = DnsConfig::default();
        if legacy {
            cfg.resolver = Some(Resolvers(vec![("local".into(), vec![forward("default")])]));
            cfg.routing.request.fallback = DnsRequestAction::Upstream("local".into());
            cfg.routing.response.fallback = DnsResponseAction::Reject;
        }
        if fixed {
            cfg.fixed_domain_ttl.insert("refresh.test".into(), 60);
        }
        let mut f = Fixture::new(&cfg);
        f.ex.script("default", 1, initial);
        let (k, rev) = warm_until(&f, &w, Instant::now() + Duration::from_millis(800)).await;
        let job = f.run(input(&w)).await.unwrap().refresh.unwrap();
        f.ex.script("default", 1, refresh);
        let mut trace = BranchTrace::default();
        let result = job.run(&f.p, &f.ex, &f.c, &mut trace).await;
        let (answer, _) = f.c.lookup(&k, Instant::now()).unwrap();
        assert_eq!(trace.events.swr_refresh_failed, u32::from(fail));
        if fail {
            assert_eq!(result, Err(ExchangeError::InvalidResponse));
            assert_eq!(answer.fresh.revision, Some(rev));
            assert_eq!(
                extract_ips_with_ttl(answer.template.bytes())[0].0,
                IpAddr::from([192, 0, 2, 5])
            );
        } else {
            result.unwrap();
            assert_ne!(answer.fresh.revision, Some(rev));
            assert_eq!(answer.status == OutcomeStatus::Rejected, legacy);
            assert_eq!(answer.template.bytes()[7], 0);
        }
    }
}

#[tokio::test]
async fn refused_answers_neither_publish_nor_supersede_stale_data() {
    use honk_dns::cache::{CacheKey, CachedEntry, PositivePublication, PublicationEpoch};
    struct UnexpectedPut;
    impl PositivePublication for UnexpectedPut {
        fn committed(&self, _: PublicationEpoch, _: &CacheKey, _: &CachedEntry) {
            panic!("error reply reached positive publication");
        }
    }
    let mut f = Fixture::new(&DnsConfig::default());
    let w = build_dns_query("refused.test", 1);
    let (k, rev) = warm_until(&f, &w, Instant::now() - Duration::from_secs(1)).await;
    f.c.set_positive_publication(Some(Box::new(UnexpectedPut)));
    for code in [5, 1, 4] {
        f.ex.script("default", 1, Behavior::Code(code));
        let o = f.run(input(&w)).await.unwrap();
        assert_eq!(response_rcode(&o.rendered), Ok(code.into()));
        assert!(o.answer.fresh.revision.is_none());
        assert!(f.c.lookup(&k, Instant::now()).is_none());
        let stale =
            f.c.stale(&k, Instant::now(), Duration::from_secs(3600))
                .unwrap();
        assert_eq!(stale.fresh.revision, Some(rev));
    }
}

#[tokio::test]
async fn resolver_ttl_never_extends_negative_or_empty_answers() {
    let mut cfg = config(&["default"]);
    cfg.resolver = Some(Resolvers(vec![(
        "cn".into(),
        vec![
            forward("default"),
            StageExpr::Ttl(Ttl {
                min: NonZeroU32::new(60),
                max: NonZeroU32::new(3600),
            }),
        ],
    )]));
    cfg.routing.flat = Some(table(vec![], vec![forward("cn")]));
    cfg.cache.policy = Some(CachePolicy {
        neg_ttl: 30,
        persist: true,
        stale_retention: 3600,
    });
    cfg.fixed_domain_ttl.insert("off.test".into(), 0);
    for (domain, behavior, code, cached) in [
        ("empty.test", Behavior::Empty, 0, false),
        ("failure.test", Behavior::Code(2), 2, true),
        ("off.test", Behavior::Code(2), 2, false),
        ("off.test", Behavior::Soa(3), 3, false),
    ] {
        let mut f = Fixture::new(&cfg);
        f.ex.script("default", 1, behavior);
        let w = build_dns_query(domain, 1);
        let before = Instant::now();
        let a = f.run(input(&w)).await.unwrap().answer;
        assert_eq!(response_rcode(a.template.bytes()), Ok(code));
        assert_eq!(
            f.run(input(&w)).await.unwrap().source == Source::Cache,
            cached
        );
        if cached {
            assert!(a.fresh.expires_at >= before + Duration::from_secs(30));
            assert!(a.fresh.expires_at <= Instant::now() + Duration::from_secs(30));
        } else {
            assert!(f.c.snapshot(|_, _| true, 1).is_empty());
        }
    }
}

#[tokio::test]
async fn response_cache_off_preserves_wire_policy_and_disables_stale() {
    let w = build_dns_query("off.test", 1);
    for (target, expected_ttl) in [
        (vec![StageExpr::Accept], 17),
        (vec![forward("remote"), exact_ttl(30)], 30),
    ] {
        let mut cfg = config(&["default", "remote"]);
        let mut target = target;
        target.insert(0, StageExpr::CacheOff);
        cfg.routing.flat = Some(table(
            vec![],
            vec![
                forward("default"),
                StageExpr::Response(table(vec![], target)),
            ],
        ));
        let f = Fixture::new(&cfg);
        let mut trace = BranchTrace::default();
        let o =
            f.p.execute(&f.ex, &f.c, input(&w), &mut trace)
                .await
                .unwrap();
        assert_eq!(trace.events.cache_bypassed, 1);
        assert_eq!(extract_ips_with_ttl(&o.rendered)[0].1, expected_ttl);
        assert!(f.c.snapshot(|_, _| true, 1).is_empty());
    }
    let mut cfg = config(&["default"]);
    cfg.routing.flat = Some(table(
        vec![],
        vec![
            forward("default"),
            StageExpr::Response(table(
                vec![(
                    cond(Predicate::Rcode(vec![2])),
                    vec![StageExpr::CacheOff, StageExpr::Accept],
                )],
                vec![StageExpr::Accept],
            )),
        ],
    ));
    let mut f = Fixture::new(&cfg);
    let (k, rev) = warm_until(&f, &w, Instant::now() - Duration::from_secs(1)).await;
    f.ex.script("default", 1, Behavior::Code(2));
    let mut trace = BranchTrace::default();
    let o =
        f.p.execute(&f.ex, &f.c, input(&w), &mut trace)
            .await
            .unwrap();
    assert_eq!(
        (
            response_rcode(&o.rendered),
            o.source,
            trace.events.cache_bypassed
        ),
        (Ok(2), Source::Upstream, 1)
    );
    assert_eq!(
        f.c.stale(&k, Instant::now(), Duration::from_secs(60))
            .unwrap()
            .fresh
            .revision,
        Some(rev)
    );
}

#[tokio::test]
async fn authoritative_nxdomain_retires_stale_and_reload_purges_old_slots() {
    let mut f = Fixture::new(&DnsConfig::default());
    let w = build_dns_query("retire.test", 1);
    let (k, _) = warm_until(&f, &w, Instant::now() - Duration::from_secs(1)).await;
    f.ex.script("default", 1, Behavior::Soa(3));
    assert_eq!(
        response_rcode(&f.run(input(&w)).await.unwrap().rendered),
        Ok(3)
    );
    assert!(
        f.c.stale(&k, Instant::now(), Duration::from_secs(60))
            .is_none()
    );
    let epoch = f.c.epoch();
    f.c.publish_policy(Some(f.p.policy));
    assert_ne!(epoch, f.c.epoch());
    assert!(f.c.lookup(&k, Instant::now()).is_some());
    f.c.publish_policy(Some(honk_dns::policy::PolicyId([17; 32])));
    assert!(f.c.snapshot(|_, _| true, 1).is_empty());
}

#[tokio::test]
async fn cancelled_leaders_waiter_reacquires_the_current_epoch() {
    use futures_util::poll;
    let mut f = Fixture::new(&DnsConfig::default());
    let gate = f.ex.gate("default", 1);
    let w = build_dns_query("retry.test", 1);
    let mut leader = Box::pin(f.run(input(&w)));
    let mut follower = Box::pin(f.run(input(&w)));
    assert!(poll!(leader.as_mut()).is_pending());
    assert!(poll!(follower.as_mut()).is_pending());
    f.c.publish_policy(Some(f.p.policy));
    drop(leader);
    gate.add_permits(1);
    let answer = follower.await.unwrap();
    assert_eq!(answer.source, Source::Upstream);
    assert!(answer.answer.fresh.revision.is_some());
    assert_eq!(f.run(input(&w)).await.unwrap().source, Source::Cache);
}

#[tokio::test]
async fn suppress_client_aaaa_precedes_cache_and_preserves_other_purposes() {
    let cfg = DnsConfig {
        strategy: DnsStrategy::PreferIpv6,
        ..Default::default()
    };
    let mut f = Fixture::new(&cfg);
    f.ex.script("default", 1, Behavior::Ipv4([192, 0, 2, 1]));
    f.ex.script("default", 28, Behavior::Ip("2001:db8::1".parse().unwrap()));
    let aaaa = build_dns_query("example.com", 28);
    let warm = f
        .run(QueryInput::new(&aaaa, IngressProfile::Tcp))
        .await
        .unwrap();
    assert_eq!(warm.rendered[7], 1);
    let before = f.ex.count("default", 28);
    for ingress in [
        IngressProfile::Tcp,
        IngressProfile::Udp {
            advertised_size: 512,
        },
    ] {
        let mut q = QueryInput::new(&aaaa, ingress);
        q.suppress_client_aaaa = true;
        let out = f.run(q).await.unwrap();
        assert_eq!(out.source, Source::Local);
        assert_eq!(out.answer.status, OutcomeStatus::Accepted);
        assert!(out.final_upstream().is_none());
        assert_eq!(response_rcode(&out.rendered), Ok(0));
        assert_eq!(out.rendered[7], 0);
    }
    assert_eq!(f.ex.count("default", 28), before);
    for ingress in [IngressProfile::Api, IngressProfile::Internal] {
        let mut q = QueryInput::new(&aaaa, ingress);
        q.suppress_client_aaaa = true;
        let out = f.run(q).await.unwrap();
        assert_eq!(out.rendered[7], 1);
    }
    let mut edns = aaaa.clone();
    edns[10..12].copy_from_slice(&1u16.to_be_bytes());
    let opt = [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0];
    edns.extend_from_slice(&opt);
    let mut q = QueryInput::new(&edns, IngressProfile::Tcp);
    q.suppress_client_aaaa = true;
    let out = f.run(q).await.unwrap();
    assert_eq!(out.rendered[7], 0);
    assert_eq!(&out.rendered[10..12], &[0, 1]);
    assert!(out.rendered.ends_with(&opt));
    let a = build_dns_query("example.com", 1);
    let mut q = QueryInput::new(&a, IngressProfile::Tcp);
    q.suppress_client_aaaa = true;
    let out = f.run(q).await.unwrap();
    assert_eq!(
        out.rendered[7], 0,
        "PreferIpv6 must still see the real sibling AAAA answer"
    );
}
