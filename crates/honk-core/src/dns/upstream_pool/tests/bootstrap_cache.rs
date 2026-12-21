use super::*;
use crate::dns::{
    DnsService,
    fixtures::{TestExchange, before_resolution, bootstrap_reply},
    service::cache_control::CacheInvalidation,
    transport::DnsSocketBudget,
};
use honk_dns::{executor::*, ir::EcsPolicy, outcome::BranchTrace, query::IngressProfile};
use honk_outbound::{
    bootstrap::BootstrapResolver,
    proxy::{PacketRejection, packet_rejection},
};
use std::net::{IpAddr, SocketAddr};
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout},
};

const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

async fn setup(limit: usize, port: u16) -> (Arc<UpstreamPool>, UdpSocket) {
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = BootstrapResolver::parse(&dns.local_addr().unwrap().to_string());
    let pool = UpstreamPool::new_with_proxy_and_bootstrap(
        &[
            make_upstream("a", &format!("Test.Example.:{port}"), DnsProtocol::Udp),
            make_upstream("b", "test.example:853", DnsProtocol::Tls),
        ],
        None,
        vec![],
        vec![],
        resolver,
        DnsStrategy::Ipv4Only,
    )
    .unwrap()
    .with_timeouts(Duration::from_secs(120), Duration::from_secs(3))
    .with_socket_budget(DnsSocketBudget::new(limit));
    (Arc::new(pool), dns)
}

impl UpstreamPool {
    pub(crate) async fn bootstrap_peer_addr(&self, name: &str) -> anyhow::Result<SocketAddr> {
        self.resolve_upstream_addr(&self.entries[name]).await
    }
}

fn budget(left: usize) -> ExchangeBudget {
    let b = ExchangeBudget::default();
    for _ in left..12 {
        b.charge().unwrap();
    }
    b
}

#[tokio::test]
async fn same_budget_on_first_resend_and_tcp_upgrade() {
    let (pool, dns) = setup(2, 53).await;
    let q = mock_dns_query(1);
    for (left, tc) in [(1, false), (2, false), (2, true), (3, true)] {
        let b = budget(left);
        let mut trace = BranchTrace::new(true);
        let attempt = exchange_attempts(
            &*pool,
            &b,
            ExchangeTarget::Named("a"),
            &q,
            IngressProfile::Internal,
            0,
            EcsPolicy::Inherit,
            false,
            &mut trace,
        );
        let serve = async {
            let mut buf = [0; 512];
            for send in 1..left {
                let (n, peer) = dns.recv_from(&mut buf).await.unwrap();
                assert_eq!(buf[n - 3], 1);
                if tc && send == left - 1 {
                    buf[2] = 0x83;
                    dns.send_to(&buf[..n], peer).await.unwrap();
                }
            }
        };
        let (result, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(attempt, serve)
        })
        .await
        .unwrap();
        assert_eq!(result.err(), Some(ExchangeError::BudgetExceeded));
        assert_eq!(trace.events.exchange_budget_exceeded, 1);
        assert!(trace.steps.unwrap().is_empty());
        assert!(dns.try_recv_from(&mut [0; 512]).is_err());
    }
}

#[tokio::test]
async fn leader_releases_credits_and_only_one_waiter_takes_over() {
    let (pool, dns) = setup(2, 53).await;
    let entry = &pool.entries["a"];
    let deadline = Instant::now() + Duration::from_secs(3);
    let b = budget(1);
    let mut leader = Box::pin(pool.resolve_host(entry, 0, &b, deadline));
    let mut packet = [0; 512];
    before_resolution(&mut leader, dns.recv_from(&mut packet))
        .await
        .unwrap();
    assert_eq!(pool.socket_budget.available_sockets(), 0);
    let short = pool.resolve_host(entry, 0, &b, Instant::now() + Duration::from_millis(15));
    assert_eq!(short.await.err(), Some(ExchangeError::Timeout));
    use honk_outbound::runtime::flow_observation::{FlowContext, FlowEvent, FlowObserver};
    let facts = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let events = facts.clone();
    let observer = FlowObserver::new(
        FlowContext {
            flow_id: uuid::Uuid::new_v4(),
            generation: 7,
            attempt_id: None,
            lookup_id: None,
            dns_purpose: "query",
        },
        Arc::new(move |_, event| {
            if let FlowEvent::Dns(fact) = event {
                assert_eq!(fact.purpose, "proxy_server");
                events.lock().push((fact.status, fact.selected_ip));
            }
        }),
    );
    let joined = futures::future::join_all((0..8).map(|_| pool.bootstrap_peer_addr("b")));
    let mut waiting = Box::pin(observer.scope(joined));
    assert!(futures::poll!(&mut waiting).is_pending());
    drop(leader);
    assert_eq!(pool.socket_budget.available_sockets(), 2);
    let (answers, ()) = tokio::join!(waiting, bootstrap_reply(&dns, &[IP]));
    for answer in answers {
        assert_eq!(answer.unwrap(), SocketAddr::new(IP, 853));
    }
    assert!(dns.try_recv_from(&mut packet).is_err());
    assert_eq!(
        *facts.lock(),
        [
            ("started", None),
            ("succeeded", None),
            ("succeeded", Some(IP))
        ]
    );
    let registry = honk_outbound::runtime::OutboundRuntimeRegistry::build(&[]).unwrap();
    let pin = IpAddr::from([192, 0, 2, 3]);
    let pinned = registry.scope_pinned_dials("test.example", pin, pool.bootstrap_peer_addr("a"));
    let (local, shared) = tokio::join!(pinned, pool.bootstrap_peer_addr("a"));
    assert_eq!(local.unwrap().ip(), pin);
    assert_eq!(shared.unwrap(), SocketAddr::new(IP, 53));
    assert!(pool.resolve_host(entry, 0, &b, deadline).await.is_ok());
    assert_eq!(b.charge(), Err(ExchangeError::BudgetExceeded));
}

#[tokio::test]
async fn private_exhaustion_reelects_and_shared_errors_keep_capacity() {
    let (pool, dns) = setup(2, 53).await;
    let held = pool.socket_budget.try_acquire().unwrap();
    let entry = &pool.entries["a"];
    let zero = budget(0);
    let end = Instant::now() + Duration::from_secs(2);
    let mut first = Box::pin(pool.resolve_host(entry, 0, &zero, end));
    let mut next = Box::pin(pool.bootstrap_peer_addr("b"));
    assert!(futures::poll!(&mut first).is_pending());
    assert!(futures::poll!(&mut next).is_pending());
    drop(held);
    assert_eq!(first.await.err(), Some(ExchangeError::BudgetExceeded));
    let (result, ()) = tokio::join!(next, bootstrap_reply(&dns, &[IP]));
    assert_eq!(result.unwrap().port(), 853);
    pool.invalidate();
    let held = pool.socket_budget.try_acquire().unwrap();
    let end = Instant::now() + Duration::from_millis(30);
    let lookup = pool.resolve_host(entry, pool.addr_cache.epoch(), &zero, end);
    let (leader, join) = tokio::join!(biased; lookup, pool.bootstrap_peer_addr("b"));
    for e in [leader.err().unwrap().into(), join.unwrap_err()] {
        assert_eq!(packet_rejection(&e), Some(PacketRejection::Capacity));
        assert!(e.chain().any(|c| c.is::<honk_outbound::SharedError>()));
    }
    drop(held);
    let (fresh, ()) = tokio::join!(pool.bootstrap_peer_addr("a"), bootstrap_reply(&dns, &[IP]));
    assert_eq!(fresh.unwrap().ip(), IP);
}

#[tokio::test]
async fn late_success_and_drop_do_not_touch_successor_or_block_drain() {
    let (pool, dns) = setup(6, 53).await;
    for cancel in [false, true] {
        pool.invalidate();
        let mut old = Box::pin(pool.bootstrap_peer_addr("a"));
        before_resolution(&mut old, bootstrap_reply(&dns, &[IP])).await;
        let mut follower = Box::pin(pool.bootstrap_peer_addr("b"));
        assert!(futures::poll!(&mut follower).is_pending());
        let permit = pool.admission.admit().unwrap();
        let mut reset = Box::pin(pool.invalidate_for_network_change());
        let before = pool.addr_cache.epoch();
        assert!(futures::poll!(&mut reset).is_pending());
        assert_ne!(pool.addr_cache.epoch(), before);
        drop(permit);
        timeout(Duration::from_secs(1), reset)
            .await
            .unwrap()
            .unwrap();
        let mut current = Box::pin(pool.bootstrap_peer_addr("a"));
        assert!(futures::poll!(&mut current).is_pending());
        if cancel {
            drop(old);
        } else {
            assert_eq!(
                packet_rejection(&old.await.unwrap_err()),
                Some(PacketRejection::Cancelled)
            );
        }
        assert_eq!(
            packet_rejection(&follower.await.unwrap_err()),
            Some(PacketRejection::Cancelled)
        );
        let new = IpAddr::from([127, 0, 0, 2]);
        let (r, ()) = tokio::join!(current, bootstrap_reply(&dns, std::slice::from_ref(&new)));
        assert_eq!(r.unwrap().ip(), new);
        assert_eq!(pool.bootstrap_peer_addr("b").await.unwrap().ip(), new);
    }
}

#[tokio::test]
async fn live_udp_preference_cannot_cross_all_or_expiry() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (pool, dns) = setup(8, peer.local_addr().unwrap().port()).await;
    let service = DnsService::standalone(crate::dns::fixtures::bound(
        Default::default(),
        pool.clone(),
    ));
    let entry = &pool.entries["a"];
    let wire = mock_dns_query(42);
    let mut buf = [0; 512];
    for turn in 0..4 {
        let mut op = Box::pin(pool.query("a", &wire));
        if turn != 1 {
            before_resolution(&mut op, bootstrap_reply(&dns, &[IP])).await;
        }
        let (n, from) = before_resolution(&mut op, peer.recv_from(&mut buf))
            .await
            .unwrap();
        if turn == 1 {
            service.flush_cache().await.unwrap();
        }
        if turn == 2 {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(60)).await;
            tokio::time::resume();
        }
        buf[2] = 0x81;
        peer.send_to(&buf[..n], from).await.unwrap();
        let result = op.await;
        if turn == 1 {
            assert_eq!(
                packet_rejection(&result.unwrap_err()),
                Some(PacketRejection::Cancelled)
            );
        } else {
            result.unwrap();
        }
        if turn == 0 {
            for exact in [
                CacheInvalidation::Id("missing"),
                ("test.example".to_string(), vec![]).into(),
            ] {
                service.invalidate_cache(exact).await.unwrap();
            }
        }
        let winner = entry.udp.lock().version.upgrade();
        let epoch = pool.addr_cache.epoch();
        assert_eq!(
            winner.is_some_and(|a| pool.addr_cache.live(epoch, &entry.host_key, &a)),
            turn == 0 || turn == 3
        );
        if turn == 2 {
            assert!(entry.udp.lock().version.upgrade().is_none());
        }
    }
    pool.close().await;
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn network_resolver_caches_and_honors_prefer_ipv6_strategy() {
    use honk_outbound::util::ProtectPolicy;
    use std::sync::atomic::{AtomicUsize, Ordering};

    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "dns::upstream_pool::tests::bootstrap_cache::network_resolver_caches_and_honors_prefer_ipv6_strategy",
    ) {
        return;
    }
    let v4 = IpAddr::from([192, 0, 2, 10]);
    let v6: IpAddr = "2001:db8::10".parse().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    ProtectPolicy::set_engine_resolver(Some(Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(vec![v4, v6])
    })));
    let pool = UpstreamPool::new_with_proxy_and_bootstrap(
        &[make_upstream("a", "resolver.example:53", DnsProtocol::Udp)],
        None,
        vec![],
        vec![],
        None,
        DnsStrategy::PreferIpv6,
    )
    .unwrap();
    for _ in 0..10 {
        let addr = pool.bootstrap_peer_addr("a").await.unwrap();
        assert_eq!(
            addr,
            SocketAddr::new(v6, 53),
            "PreferIpv6 must sort NetworkResolver answer v6-first"
        );
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "NetworkResolver answer must populate AddrCache across sequential resolves"
    );
    pool.invalidate();
    assert_eq!(
        pool.bootstrap_peer_addr("a").await.unwrap(),
        SocketAddr::new(v6, 53)
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "invalidate() must clear cached NetworkResolver answer immediately"
    );
    let v4_pool = UpstreamPool::new_with_proxy_and_bootstrap(
        &[make_upstream("a", "resolver.example:53", DnsProtocol::Udp)],
        None,
        vec![],
        vec![],
        None,
        DnsStrategy::PreferIpv4,
    )
    .unwrap();
    ProtectPolicy::set_engine_resolver(Some(Arc::new(move |_| Ok(vec![v6, v4]))));
    assert_eq!(
        v4_pool.bootstrap_peer_addr("a").await.unwrap(),
        SocketAddr::new(v4, 53)
    );
    ProtectPolicy::set_engine_resolver(None);
    pool.close().await;
    v4_pool.close().await;
}
