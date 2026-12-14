use super::*;
use honk_dns::cache::{CacheKey, CachedEntry, PositivePublication, PublicationEpoch};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

async fn verify(
    f: &Fixture,
    wire: &[u8],
    attempted: &AtomicBool,
) -> Result<DnsOutcome, ExchangeError> {
    f.p.execute_verification(
        &f.ex,
        &f.c,
        input(wire),
        &mut BranchTrace::new(true),
        attempted,
    )
    .await
}

fn missing_a(root: Vec<StageExpr>) -> DnsConfig {
    let mut cfg = config(&["unused", "ali", "v6"]);
    cfg.routing.flat = Some(table(
        vec![
            (cond(Predicate::Qtype(vec![1])), vec![StageExpr::Asis]),
            (cond(Predicate::Qtype(vec![28])), vec![forward("v6")]),
        ],
        root,
    ));
    cfg
}

#[tokio::test]
async fn verification_bypass_preserves_same_slot_and_never_joins_or_publishes() {
    struct Writes(Arc<AtomicUsize>);
    impl PositivePublication for Writes {
        fn committed(&self, _: PublicationEpoch, _: &CacheKey, _: &CachedEntry) {
            self.0.fetch_add(1, Relaxed);
        }
    }
    for warm in [true, false] {
        let mut f = Fixture::new(&missing_a(vec![forward("ali")]));
        let writes = Arc::new(AtomicUsize::new(0));
        f.c.set_positive_publication(Some(Box::new(Writes(writes.clone()))));
        let wire = build_dns_query("slot.test", 1);
        let slot = || {
            f.c.snapshot(|_, _| true, 8)
                .into_iter()
                .map(|(k, s)| {
                    (
                        k,
                        s.revision,
                        s.positive.unwrap().answer.winning_view.encode(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let normal = QueryInput {
            forced: Some("ali"),
            ..input(&wire)
        };
        if warm {
            f.ex.script("ali", 1, Behavior::Ipv4([192, 0, 2, 7]));
            f.run(normal).await.unwrap();
        }
        let before = slot();
        assert_eq!(before.len(), usize::from(warm));
        let prior_writes = writes.load(Relaxed);
        f.ex.script("ali", 1, Behavior::Ipv4([192, 0, 2, 9]));
        let gate = f.ex.gate("ali", 1);
        let used = AtomicBool::new(false);
        let mut left = Box::pin(verify(&f, &wire, &used));
        let mut right = Box::pin(verify(&f, &wire, &used));
        assert!(
            futures_util::poll!(left.as_mut()).is_pending(),
            "verification consumed the shared cache slot"
        );
        assert!(futures_util::poll!(right.as_mut()).is_pending());
        assert_eq!(
            f.ex.count("ali", 1),
            2 + usize::from(warm),
            "verification joined a shared flight"
        );
        assert_eq!(
            (f.c.flights.active_len(), f.c.flights.followers_total()),
            (0, 0)
        );
        gate.add_permits(2);
        for result in [left.await, right.await] {
            let o = result.unwrap();
            assert!(used.load(Relaxed));
            assert_eq!(
                extract_ips_with_ttl(&o.rendered)[0].0,
                IpAddr::from([192, 0, 2, 9])
            );
            assert_eq!(o.projection, ProjectionPermission::Retain);
            assert!(o.refresh.is_none());
        }
        assert_eq!(slot(), before);
        assert_eq!(writes.load(Relaxed), prior_writes);
        let v6 = build_dns_query("slot.test", 28);
        let used = AtomicBool::new(false);
        verify(&f, &v6, &used).await.unwrap();
        assert_eq!(verify(&f, &v6, &used).await.unwrap().source, Source::Cache);
        assert!(!used.load(Relaxed));
    }
}

#[tokio::test]
async fn verification_respects_the_failed_alias_and_prefer_sibling() {
    let mut cfg = missing_a(vec![forward("ali")]);
    cfg.strategy = DnsStrategy::PreferIpv4;
    let f = Fixture::hosts(
        &cfg,
        HostsTable::from_texts([(true, "full:alias.test target.test")]).unwrap(),
    );
    let used = AtomicBool::new(false);
    let w = build_dns_query("alias.test", 28);
    let result = verify(&f, &w, &used).await.unwrap();
    assert!(used.load(Relaxed));
    assert!(extract_ips_with_ttl(&result.rendered).is_empty());
    assert_eq!(
        f.ex.calls
            .lock()
            .iter()
            .map(|a| (a.domain.clone(), a.target.clone(), a.ty))
            .collect::<Vec<_>>(),
        [
            ("target.test".into(), "v6".into(), 28),
            ("target.test".into(), "ali".into(), 1)
        ]
    );
    assert_eq!(
        f.run(input(&w)).await.unwrap_err(),
        ExchangeError::MissingOriginalDestination
    );
}

#[tokio::test]
async fn verification_plan_uses_request_edges_not_response_or_local_answers() {
    let w = build_dns_query("root.test", 1);
    for parallel in [false, true] {
        let branches = Branches {
            branches: vec![vec![StageExpr::Asis], vec![forward("ali")]],
            wait_ms: None,
            primary_timeout_ms: None,
            accept: vec![],
        };
        let g = if parallel {
            StageExpr::Parallel(branches)
        } else {
            StageExpr::Fallback(branches)
        };
        let mut cfg = missing_a(vec![forward("wrapped")]);
        cfg.resolver = Some(Resolvers(vec![(
            "wrapped".into(),
            vec![
                g.clone(),
                StageExpr::Response(table(vec![], vec![StageExpr::Accept])),
            ],
        )]));
        for strict in [false, true] {
            if strict {
                cfg.routing.flat.as_mut().unwrap().rules[0].target = vec![g.clone()];
            }
            let f = Fixture::new(&cfg);
            let used = AtomicBool::new(false);
            assert_eq!(
                verify(&f, &w, &used).await.unwrap().final_upstream(),
                Some("ali")
            );
            assert_eq!(used.load(Relaxed), !strict);
            assert_eq!(f.ex.count("ali", 1), 1);
        }
    }
    for root in [
        vec![StageExpr::Asis],
        vec![StageExpr::Reply {
            addresses: vec![IpAddr::from([192, 0, 2, 9])],
            ttl: None,
        }],
        vec![StageExpr::Hosts],
        vec![StageExpr::Reject(Reject::Nodata)],
        vec![forward("wrapped"), StageExpr::DropQtype(vec![1])],
        vec![
            StageExpr::Asis,
            StageExpr::Response(table(vec![], vec![forward("ali")])),
        ],
    ] {
        let mut cfg = missing_a(root);
        cfg.resolver = Some(Resolvers(vec![(
            "wrapped".into(),
            vec![
                forward("ali"),
                StageExpr::Response(table(vec![], vec![StageExpr::Accept])),
            ],
        )]));
        let f = Fixture::new(&cfg);
        let used = AtomicBool::new(false);
        assert_eq!(
            verify(&f, &w, &used).await.unwrap_err(),
            ExchangeError::MissingOriginalDestination
        );
        assert!(!used.load(Relaxed));
        assert!(f.ex.calls.lock().is_empty());
    }
    let local = StageExpr::Reply {
        addresses: vec![IpAddr::from([192, 0, 2, 9])],
        ttl: None,
    };
    let cfg = missing_a(vec![StageExpr::Fallback(Branches {
        branches: vec![vec![local], vec![forward("ali")]],
        wait_ms: None,
        primary_timeout_ms: None,
        accept: vec![],
    })]);
    let f = Fixture::new(&cfg);
    let used = AtomicBool::new(false);
    assert_eq!(
        verify(&f, &w, &used).await.unwrap_err(),
        ExchangeError::NoMatch
    );
    assert!(used.load(Relaxed));
    assert!(f.ex.calls.lock().is_empty());
}

#[tokio::test]
async fn verification_does_not_refill_the_subquery_exchange_budget() {
    let mut cfg = missing_a(vec![forward("ali")]);
    let branches = Branches {
        branches: vec![vec![forward("unused")]; 3]
            .into_iter()
            .chain([vec![StageExpr::Asis]])
            .collect(),
        wait_ms: None,
        primary_timeout_ms: None,
        accept: vec![],
    };
    cfg.routing.flat.as_mut().unwrap().rules[0].target = vec![StageExpr::Fallback(branches)];
    let mut f = Fixture::new(&cfg);
    f.ex.script("unused", 1, Behavior::RetryAll);
    let used = AtomicBool::new(false);
    assert_eq!(
        verify(&f, &build_dns_query("budget.test", 1), &used)
            .await
            .unwrap_err(),
        ExchangeError::BudgetExceeded
    );
    assert!(used.load(Relaxed));
    assert_eq!(f.ex.count("unused", 1), 12);
    assert_eq!(f.ex.count("ali", 1), 0);
}
