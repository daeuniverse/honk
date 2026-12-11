use super::*;
use futures_util::poll;
use honk_dns::singleflight::FlightKey;

const CN: [u8; 4] = [203, 0, 113, 1];
const NON_CN: [u8; 4] = [198, 51, 100, 3];
const US: [u8; 4] = [192, 0, 2, 5];

fn smart(parallel: bool) -> Fixture {
    // A complete in-memory GeoIPList: category CN contains only 203.0.113.0/24.
    let geo = b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\xcb\x00\x71\x00\x10\x18";
    let assets = GeoAssets::from_bytes(
        None,
        &Default::default(),
        Some(geo),
        &["cn".to_owned()].into(),
        |_| {},
    );
    let mut cfg = config(&["cn", "overseas"]);
    let accept = vec![
        cond(Predicate::HasWantedAns),
        cond(Predicate::RespIp {
            cidrs: vec![],
            geoip: vec!["cn".into()],
        }),
    ];
    cfg.resolver = Some(Resolvers(vec![(
        "smart".into(),
        vec![group(parallel, &["cn", "overseas"], None, accept)],
    )]));
    cfg.routing.flat = Some(table(vec![], vec![forward("smart")]));
    let p = compile(
        &cfg,
        &assets,
        &mut Default::default(),
        Default::default(),
        &Default::default(),
        [0; 32],
        [1; 32],
    )
    .unwrap();
    Fixture {
        c: DnsCacheService::new(16, Some(p.policy)),
        p,
        ex: Default::default(),
    }
}

async fn ordered_case(primary_ip: [u8; 4], secondary: Behavior, secondary_first: bool) {
    let mut f = smart(true);
    f.ex.script("cn", 1, Behavior::Ipv4(primary_ip));
    f.ex.script("overseas", 1, secondary);
    let cn = f.ex.gate("cn", 1);
    let overseas = f.ex.gate("overseas", 1);
    let w = build_dns_query("order.test", 1);
    let mut trace = BranchTrace::new(true);
    let mut run = Box::pin(f.p.execute(&f.ex, &f.c, input(&w), &mut trace));
    assert!(poll!(run.as_mut()).is_pending());
    assert_eq!((f.ex.count("cn", 1), f.ex.count("overseas", 1)), (1, 1));
    if secondary_first {
        overseas.add_permits(1);
        assert!(
            poll!(run.as_mut()).is_pending(),
            "early secondary bypassed the pending primary"
        );
        assert!(f.ex.settled.lock().is_empty());
        assert_eq!(f.ex.count("overseas", 1), 1);
    }
    cn.add_permits(1);
    if primary_ip != CN && (!secondary_first || matches!(secondary, Behavior::Ineligible)) {
        assert!(poll!(run.as_mut()).is_pending());
        assert!(f.ex.settled.lock().is_empty());
        overseas.add_permits(1);
    }
    let answer = tokio::time::timeout(Duration::from_secs(2), run)
        .await
        .expect("resolution stalled")
        .expect("ordered fallback lost a usable answer");
    let winner = if primary_ip == CN { "cn" } else { "overseas" };
    assert_eq!(answer.answer.leaf.as_deref(), Some(winner));
    assert_eq!(
        extract_ips_with_ttl(&answer.rendered)[0].0,
        IpAddr::from(if primary_ip == CN { CN } else { US })
    );
    assert_eq!(f.ex.settled.lock().as_slice(), [winner]);
    assert_eq!(
        trace
            .steps
            .unwrap()
            .iter()
            .filter_map(|s| if let StepTrace::Branch(i) = s {
                Some(*i)
            } else {
                None
            })
            .collect::<Vec<_>>(),
        [usize::from(primary_ip != CN)]
    );
    assert_eq!(
        trace.events.parallel_loser_cancelled,
        u32::from(primary_ip == CN && !secondary_first)
    );
    let attempts = f.ex.calls.lock();
    let previews: Vec<_> = attempts
        .iter()
        .filter(|a| a.target == "overseas")
        .map(|a| a.speculative)
        .collect();
    assert_eq!(
        previews,
        if matches!(secondary, Behavior::Ineligible) {
            &[true, false][..]
        } else {
            &[true][..]
        }
    );
}

#[tokio::test]
async fn primary_hit_cancels_active_secondary() {
    ordered_case(CN, Behavior::Ipv4(US), false).await;
}

#[tokio::test]
async fn primary_hit_discards_stashed_secondary() {
    ordered_case(CN, Behavior::Ipv4(US), true).await;
}

#[tokio::test]
async fn primary_miss_accepts_last_nonmatching_answer() {
    ordered_case(NON_CN, Behavior::Ipv4(US), false).await;
}

#[tokio::test]
async fn primary_miss_uses_early_stashed_nonmatching_answer() {
    ordered_case(NON_CN, Behavior::Ipv4(US), true).await;
}

#[tokio::test]
async fn ineligible_secondary_takes_over_without_another_accept_filter() {
    ordered_case(NON_CN, Behavior::Ineligible, true).await;
}

#[tokio::test]
async fn matching_early_secondary_still_waits_for_primary() {
    ordered_case(CN, Behavior::Ipv4([203, 0, 113, 2]), true).await;
}

#[tokio::test]
async fn sequential_fallback_never_returns_the_rejected_primary() {
    for (secondary, failure) in [
        (Behavior::Ipv4(US), None),
        (Behavior::RetryAll, Some(ExchangeError::Retry)),
    ] {
        let mut f = smart(false);
        f.ex.script("cn", 1, Behavior::Ipv4(NON_CN));
        f.ex.script("overseas", 1, secondary);
        let w = build_dns_query("last.test", 1);
        let result = f.run(input(&w)).await;
        if let Some(err) = failure {
            assert!(matches!(result, Err(e) if e == err));
            assert!(f.ex.settled.lock().is_empty());
        } else {
            assert_eq!(
                result
                    .expect("ordered fallback lost a usable answer")
                    .answer
                    .leaf
                    .as_deref(),
                Some("overseas")
            );
            assert_eq!(f.ex.settled.lock().as_slice(), ["overseas"]);
        }
    }
}

#[tokio::test]
async fn terminal_primary_error_discards_a_completed_fallback() {
    let mut f = smart(true);
    f.ex.script("cn", 1, Behavior::Refuse);
    let gate = f.ex.gate("cn", 1);
    let w = build_dns_query("terminal.test", 1);
    let mut run = Box::pin(f.run(input(&w)));
    assert!(poll!(run.as_mut()).is_pending());
    assert_eq!(f.ex.count("overseas", 1), 1);
    gate.add_permits(1);
    assert!(matches!(run.await, Err(ExchangeError::Refused)));
    assert!(f.ex.settled.lock().is_empty());
}

#[tokio::test]
async fn cached_handoff_shares_the_waiters_probe_but_not_the_next_wave() {
    let cfg = DnsConfig {
        resolver: Some(Resolvers(vec![(
            "prefer_v4".into(),
            vec![forward("default"), StageExpr::Prefer(Prefer::Ipv4)],
        )])),
        ..Default::default()
    };
    let mut f = Fixture::new(&cfg);
    let aaaa = f.ex.gate("default", 28);
    let a = f.ex.gate("default", 1);
    f.ex.script("default", 1, Behavior::Empty);
    let queries: Vec<_> = (0u16..258)
        .map(|id| {
            let mut q = build_dns_query("handoff.test", 28);
            q[..2].copy_from_slice(&id.to_be_bytes());
            q
        })
        .collect();
    let preferred = |id: usize| QueryInput {
        forced: Some("prefer_v4"),
        ..input(&queries[id])
    };
    let mut leader = Box::pin(f.run(input(&queries[0])));
    assert!(poll!(leader.as_mut()).is_pending());
    let mut followers: Vec<_> = (1..256).map(|i| Box::pin(f.run(preferred(i)))).collect();
    for follower in &mut followers {
        assert!(poll!(follower.as_mut()).is_pending());
    }
    let key =
        f.p.cache_key(
            &QueryContext::parse(&queries[0]).unwrap(),
            f.p.resolve_cache_id("default").unwrap(),
            DnsRequestMeta::EMPTY,
        )
        .unwrap();
    assert_eq!(
        f.c.flights
            .followers(&FlightKey::Resolve(key, f.c.epoch(), false)),
        255
    );
    let check = |o: DnsOutcome, source, id: usize| {
        assert_eq!(o.source, source);
        assert_eq!(response_rcode(&o.rendered), Ok(0));
        assert_eq!(o.rendered[7], 1);
        assert_eq!(&o.rendered[..2], &queries[id][..2]);
    };
    aaaa.add_permits(1);
    check(leader.await.unwrap(), Source::Upstream, 0);
    assert_eq!(
        f.ex.count("default", 1),
        0,
        "the base resolver has prefer off"
    );
    let mut first = followers.remove(0);
    let mut held = followers.remove(0);
    assert!(poll!(first.as_mut()).is_pending());
    assert!(poll!(held.as_mut()).is_pending());
    assert_eq!(f.ex.count("default", 1), 1);
    // Both followers have consumed Delivery. Leave the second parked until the cache-hit caller finishes.
    a.add_permits(258);
    check(first.await.unwrap(), Source::SharedFlight, 1);
    for (i, r) in join_all(followers).await.into_iter().enumerate() {
        check(r.unwrap(), Source::SharedFlight, i + 3);
    }
    check(f.run(preferred(256)).await.unwrap(), Source::Cache, 256);
    assert_eq!(
        f.ex.count("default", 1),
        1,
        "cache handoff started a second sibling probe"
    );
    check(held.await.unwrap(), Source::SharedFlight, 2);
    check(f.run(preferred(257)).await.unwrap(), Source::Cache, 257);
    assert_eq!(
        f.ex.count("default", 1),
        2,
        "empty sibling survived the last renderer"
    );
    assert_eq!(f.ex.count("default", 28), 1);
    assert_eq!(f.c.flights.cancellations(), 0);
}
