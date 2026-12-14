use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use honk_config::dns::DnsStrategy;
use tokio::sync::{Notify, Semaphore};

use super::{address_response, resolver_with_config, resolver_with_strategy};
use crate::dns::fixtures::WireFixture;
use honk_dns::wire::parse_dns_question;

use crate::dns::service::DnsService;

#[derive(Clone, Copy)]
enum Reply {
    Address(u32),
    Empty,
    Nxdomain,
    Failure,
    Rejection,
}

struct ScriptedPool {
    replies: [Reply; 2],
    calls: [AtomicUsize; 2],
    entered: Notify,
    release: Option<Semaphore>,
}

impl ScriptedPool {
    fn new(ipv4: Reply, ipv6: Reply) -> Arc<Self> {
        Arc::new(Self {
            replies: [ipv4, ipv6],
            calls: [AtomicUsize::new(0), AtomicUsize::new(0)],
            entered: Notify::new(),
            release: None,
        })
    }

    fn blocked() -> Arc<Self> {
        Arc::new(Self {
            replies: [Reply::Address(300), Reply::Address(90)],
            calls: [AtomicUsize::new(0), AtomicUsize::new(0)],
            entered: Notify::new(),
            release: Some(Semaphore::new(0)),
        })
    }

    fn blocked_rejection() -> Arc<Self> {
        Arc::new(Self {
            replies: [Reply::Rejection, Reply::Empty],
            calls: [AtomicUsize::new(0), AtomicUsize::new(0)],
            entered: Notify::new(),
            release: Some(Semaphore::new(0)),
        })
    }

    fn counts(&self) -> [usize; 2] {
        self.calls
            .each_ref()
            .map(|count| count.load(Ordering::SeqCst))
    }
}

#[async_trait]
impl WireFixture for ScriptedPool {
    async fn answer(&self, _upstream_name: &str, query: &[u8]) -> anyhow::Result<Vec<u8>> {
        let (_, qtype) = parse_dns_question(query).ok_or_else(|| anyhow::anyhow!("question"))?;
        let index = match qtype {
            1 => 0,
            28 => 1,
            other => anyhow::bail!("unexpected qtype {other}"),
        };
        if self.calls[index].fetch_add(1, Ordering::SeqCst) == 0
            && self.calls[1 - index].load(Ordering::SeqCst) > 0
        {
            self.entered.notify_waiters();
        }
        if let Some(release) = &self.release {
            release.acquire().await?.forget();
        }
        match self.replies[index] {
            Reply::Address(ttl) => Ok(address_response(query, qtype, ttl)),
            Reply::Empty => Ok(empty_response(query, false)),
            Reply::Nxdomain => Ok(empty_response(query, true)),
            Reply::Rejection => Err(anyhow::Error::new(
                honk_outbound::proxy::PacketRejection::Policy,
            )
            .context("scripted packet rejection context")),
            Reply::Failure => anyhow::bail!("scripted {qtype} failure"),
        }
    }
}

fn empty_response(query: &[u8], nxdomain: bool) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2] = 0x81;
    response[3] = if nxdomain { 0x83 } else { 0x80 };
    response
}

fn service(strategy: DnsStrategy, pool: Arc<dyn WireFixture>) -> DnsService {
    let config = honk_config::dns::DnsConfig {
        strategy,
        ..Default::default()
    };
    let forwarder = {
        let mut dns = honk_config::dns::DnsConfig::clone(&config);
        dns.strategy = config.strategy;
        dns.cache.max_size = 32;
        dns.cache.ttl = 0;
        crate::dns::fixtures::scripted(dns, pool)
    };
    DnsService::standalone(forwarder)
}

#[tokio::test]
async fn strategies_issue_exact_eligible_branches_and_preserve_prefer_semantics() {
    for (strategy, expected, expected_lengths) in [
        (DnsStrategy::Both, [1, 1], [1, 1]),
        (DnsStrategy::PreferIpv4, [1, 1], [1, 0]),
        (DnsStrategy::PreferIpv6, [1, 1], [0, 1]),
        (DnsStrategy::Ipv4Only, [1, 0], [1, 0]),
        (DnsStrategy::Ipv6Only, [0, 1], [0, 1]),
    ] {
        let pool = ScriptedPool::new(Reply::Address(300), Reply::Address(90));
        let resolved = resolver_with_strategy(pool.clone(), strategy)
            .resolve("example.com")
            .await
            .expect("strategy result");
        assert_eq!(pool.counts(), expected);
        assert_eq!([resolved.ipv4.len(), resolved.ipv6.len()], expected_lengths);
        assert_eq!(
            resolved.min_ttl,
            if expected_lengths[1] == 1 { 90 } else { 300 }
        );
    }
}

#[tokio::test]
async fn one_usable_family_survives_sibling_failure_or_nxdomain() {
    let ipv6_pool = ScriptedPool::new(Reply::Failure, Reply::Address(90));
    let ipv6 = resolver_with_strategy(ipv6_pool.clone(), DnsStrategy::Both)
        .resolve("example.com")
        .await
        .expect("AAAA partial success");
    assert!(ipv6.ipv4.is_empty());
    assert_eq!(ipv6.ipv6.len(), 1);
    assert_eq!(ipv6.min_ttl, 90);
    assert_eq!(ipv6_pool.counts(), [1, 1]);

    let ipv4_pool = ScriptedPool::new(Reply::Address(300), Reply::Nxdomain);
    let ipv4 = resolver_with_strategy(ipv4_pool.clone(), DnsStrategy::Both)
        .resolve("example.com")
        .await
        .expect("A partial success");
    assert_eq!(ipv4.ipv4.len(), 1);
    assert!(ipv4.ipv6.is_empty());
    assert_eq!(ipv4.min_ttl, 300);
    assert_eq!(ipv4_pool.counts(), [1, 1]);
}

#[tokio::test]
async fn fallback_runs_once_only_when_both_families_are_unusable() {
    use honk_outbound::bootstrap::{self, BootstrapResolver, NodeHostLookup, NodeHostResolver};
    let Some(peer) = crate::dns::fixtures::bootstrap_peer().await else {
        return;
    };
    // An authoritative empty/error lookup cannot escape to /etc/resolv.conf.
    struct Claimed(BootstrapResolver);
    impl NodeHostResolver for Claimed {
        fn lookup(&self, host: &str) -> Option<NodeHostLookup> {
            if !matches!(host, "empty.test" | "malformed.test") {
                return None;
            }
            let host = host.to_owned();
            let resolver = self.0;
            Some(Box::pin(async move { resolver.query(&host).await }))
        }
    }
    bootstrap::set_node_host_resolver(Some(Arc::new(Claimed(bootstrap::global().unwrap()))));
    for (domain, strategy, reply) in [
        ("answers.test", DnsStrategy::Both, Reply::Empty),
        ("malformed.test", DnsStrategy::Both, Reply::Failure),
        ("empty.test", DnsStrategy::Both, Reply::Nxdomain),
        ("ipv6-only.test", DnsStrategy::Ipv4Only, Reply::Empty),
    ] {
        let svc = service(strategy, ScriptedPool::new(reply, Reply::Failure));
        let serve = async {
            let mut types = Vec::new();
            for _ in 0..2 {
                let mut wire = [0; 512];
                let (len, addr) = peer.recv_from(&mut wire).await.unwrap();
                let query = &wire[..len];
                let (name, ty) = parse_dns_question(query).unwrap();
                assert_eq!(name.trim_end_matches('.'), domain);
                types.push(ty);
                let response = match (domain, ty) {
                    ("malformed.test", _) => {
                        let mut r = address_response(query, ty, 60);
                        r.pop();
                        r
                    }
                    ("empty.test", _) | ("ipv6-only.test", 1) => empty_response(query, false),
                    _ => address_response(query, ty, 60),
                };
                peer.send_to(&response, addr).await.unwrap();
            }
            types.sort();
            assert_eq!(types, [1, 28]);
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(svc.resolve_name(domain), serve)
        })
        .await
        .unwrap();
        match domain {
            "answers.test" => {
                let a = result.unwrap();
                assert_eq!((a.ipv4.len(), a.ipv6.len(), a.min_ttl), (1, 1, 60));
            }
            "malformed.test" => {
                assert!(format!("{:#}", result.unwrap_err()).contains("truncated rdata"))
            }
            _ => assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("no A/AAAA records")
            ),
        }
        assert!(peer.try_recv_from(&mut [0; 512]).is_err());
    }
}

#[tokio::test]
async fn packet_rejection_survives_no_fallback_and_source_resolution() {
    let error = service(
        DnsStrategy::Ipv4Only,
        ScriptedPool::new(Reply::Rejection, Reply::Failure),
    )
    .resolve_name_without_fallback("example.com")
    .await
    .expect_err("no-fallback packet rejection");
    assert!(honk_outbound::proxy::is_packet_rejection(&error));

    let error = service(
        DnsStrategy::Ipv4Only,
        ScriptedPool::new(Reply::Rejection, Reply::Failure),
    )
    .resolve_name_for_source("example.com", "192.0.2.1:12345".parse().unwrap())
    .await
    .expect_err("source-specific packet rejection");
    assert!(honk_outbound::proxy::is_packet_rejection(&error));
}

#[tokio::test]
async fn shared_packet_rejection_skips_bootstrap_fallback() {
    let pool = ScriptedPool::blocked_rejection();
    let service = service(DnsStrategy::Both, pool.clone());
    let flights = service.cache().flights.clone();
    let Some(peer) = crate::dns::fixtures::bootstrap_peer().await else {
        return;
    };
    let both_entered = pool.entered.notified();
    tokio::pin!(both_entered);

    let first_service = service.clone();
    let first = tokio::spawn(async move { first_service.resolve_name("example.test").await });
    tokio::time::timeout(Duration::from_secs(1), &mut both_entered)
        .await
        .expect("both family exchanges entered");

    let second = tokio::spawn(async move { service.resolve_name("example.test").await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while flights.followers_total() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both family exchanges shared");
    pool.release
        .as_ref()
        .expect("blocked rejection release")
        .add_permits(2);

    let errors = [
        first
            .await
            .expect("first lookup task")
            .expect_err("first rejection"),
        second
            .await
            .expect("second lookup task")
            .expect_err("shared rejection"),
    ];
    assert_eq!(
        peer.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(errors.iter().all(honk_outbound::proxy::is_packet_rejection));
    assert_eq!(pool.counts(), [1, 1]);
    assert!(
        errors
            .iter()
            .all(|error| format!("{error:#}").contains("scripted packet rejection context"))
    );
}

#[tokio::test]
async fn source_specific_resolution_is_strict_and_uses_sip() {
    let pool = ScriptedPool::new(Reply::Address(300), Reply::Failure);
    let mut config = honk_config::dns::DnsConfig {
        strategy: DnsStrategy::Ipv4Only,
        ..Default::default()
    };
    config.routing.request.rules = vec![honk_config::dns::DnsRequestRule {
        conditions: vec![honk_config::dns::DnsCond::Sip {
            not: false,
            cidrs: vec!["192.0.2.0/24".into()],
        }],
        action: honk_config::dns::DnsRequestAction::Upstream("default".into()),
    }];
    config.routing.request.fallback = honk_config::dns::DnsRequestAction::Reject;
    let resolver = resolver_with_config(pool.clone(), &config);

    let resolved = resolver
        .resolve_for_source("example.com", "192.0.2.10:12345".parse().unwrap())
        .await
        .expect("matching source");
    let rejected = resolver
        .resolve_for_source("example.com", "198.51.100.10:12345".parse().unwrap())
        .await;

    assert_eq!(resolved.ipv4, ["192.0.2.10".parse::<IpAddr>().unwrap()]);
    assert!(rejected.is_err());
    assert_eq!(pool.counts(), [1, 0]);

    config.routing.request.rules[0].action = honk_config::dns::DnsRequestAction::AsIs;
    config.routing.request.fallback =
        honk_config::dns::DnsRequestAction::Upstream("default".into());
    let asis_pool = ScriptedPool::new(Reply::Address(300), Reply::Failure);
    let asis = resolver_with_config(asis_pool.clone(), &config)
        .resolve_for_source("example.com", "192.0.2.10:12345".parse().unwrap())
        .await;
    assert!(asis.is_err());
    assert_eq!(asis_pool.counts(), [0, 0]);
}

#[tokio::test]
async fn source_resolution_rejects_asis_from_either_family() {
    let pool = ScriptedPool::new(Reply::Address(300), Reply::Address(300));
    let mut config = honk_config::dns::DnsConfig {
        strategy: DnsStrategy::Both,
        ..Default::default()
    };
    config.routing.request.rules = vec![honk_config::dns::DnsRequestRule {
        conditions: vec![
            honk_config::dns::DnsCond::Sip {
                not: false,
                cidrs: vec!["192.0.2.0/24".into()],
            },
            honk_config::dns::DnsCond::Qtype {
                not: false,
                types: vec![1],
            },
        ],
        action: honk_config::dns::DnsRequestAction::AsIs,
    }];
    config.routing.request.fallback =
        honk_config::dns::DnsRequestAction::Upstream("default".into());

    let error = resolver_with_config(pool.clone(), &config)
        .resolve_for_source("example.com", "192.0.2.10:12345".parse().unwrap())
        .await
        .expect_err("A asis without an original destination must fail the whole lookup");

    assert!(error.to_string().contains("original destination"));
    assert_eq!(pool.counts(), [0, 1]);
}

#[tokio::test]
async fn parent_cancellation_drops_both_flights_and_waiters() {
    let pool = ScriptedPool::blocked();
    let both_entered = pool.entered.notified();
    tokio::pin!(both_entered);
    let service = service(DnsStrategy::Both, pool.clone());
    let flights = service.cache().flights.clone();
    let lookup_service = service.clone();
    let lookup = tokio::spawn(async move { lookup_service.resolve_name("example.com").await });
    tokio::time::timeout(Duration::from_secs(1), &mut both_entered)
        .await
        .expect("both branches entered");
    assert_eq!(flights.active_len(), 2);
    lookup.abort();
    let _ = lookup.await;
    tokio::task::yield_now().await;
    assert_eq!(flights.active_len(), 0);
}

#[tokio::test]
async fn literal_ip_skips_dns_and_fallback() {
    let pool = ScriptedPool::new(Reply::Failure, Reply::Failure);
    let Some(peer) = crate::dns::fixtures::bootstrap_peer().await else {
        return;
    };
    let resolved = service(DnsStrategy::Both, pool.clone())
        .resolve_name("192.0.2.44")
        .await
        .expect("literal");
    assert_eq!(resolved.ipv4.len(), 1);
    assert_eq!(pool.counts(), [0, 0]);
    assert_eq!(
        peer.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn node_host_lookup_uses_its_subtag_upstream_without_response_requery_or_cache() {
    struct NamedPool(std::sync::Mutex<Vec<String>>);

    #[async_trait]
    impl WireFixture for NamedPool {
        async fn answer(&self, upstream_name: &str, query: &[u8]) -> anyhow::Result<Vec<u8>> {
            self.0.lock().unwrap().push(upstream_name.to_owned());
            let (_, qtype) =
                parse_dns_question(query).ok_or_else(|| anyhow::anyhow!("question"))?;
            Ok(address_response(query, qtype, 300))
        }
    }

    // The response rule would send every provider answer through a proxied
    // upstream, whose dial could need this very node host.
    let mut config = honk_config::parser::parse_dae_config(
        "dns {\n routing {\n  request {\n   qname(suffix: example) -> ordinary\n   subtag(MyAirport) && qname(suffix: private.example) -> providerdoh\n   subtag(Shared) -> shared\n  }\n  response {\n   upstream(providerdoh) -> proxied\n  }\n }\n}\n",
    )
    .unwrap()
    .dns;
    config.strategy = DnsStrategy::Ipv4Only;
    let pool = Arc::new(NamedPool(std::sync::Mutex::default()));
    let router = Arc::new(honk_config::dns::DnsConfig::clone(&config));
    let forwarder = {
        let mut dns = (*(router.clone())).clone();
        dns.strategy = config.strategy;
        dns.cache.max_size = 32;
        dns.cache.ttl = 0;
        let mut r = crate::dns::fixtures::scripted(dns, pool.clone());
        let tags: std::collections::HashMap<String, Vec<String>> = [
            ("node.private.example", vec!["MyAirport"]),
            ("shared.private.example", vec!["Shared", "MyAirport"]),
            ("node.public.example", vec!["MyAirport"]),
            ("other.private.example", vec!["Other"]),
        ]
        .into_iter()
        .map(|(host, tags)| {
            (
                host.to_owned(),
                tags.into_iter().map(str::to_owned).collect(),
            )
        })
        .collect();
        let hosts = crate::dns::node_host::compile(
            tags.into_iter().map(|(h, t)| (h, Some(t))).collect(),
            &r.pipeline,
        );
        Arc::get_mut(&mut r).unwrap().node_hosts = hosts;
        r
    };
    use crate::dns::runtime::{
        DnsRuntime, DnsRuntimeParts, DnsServiceProvider, RoutingProjectionSnapshot,
        RuntimeGeneration,
    };
    let runtime = |generation, forwarder| {
        DnsRuntime::new(DnsRuntimeParts {
            generation: RuntimeGeneration::new(generation),
            resources: forwarder,
            routing_projection: Arc::new(RoutingProjectionSnapshot::new(
                generation,
                Arc::new(crate::routing::Router::new(&[], "direct").unwrap()),
            )),
            outbound_runtime: None,
            transport: Arc::new(crate::dns::upstream_pool::UpstreamPool::new(&[]).unwrap()),
        })
    };
    let provider = Arc::new(DnsServiceProvider::new(runtime(1, forwarder)));
    let service = DnsService::with_provider(provider.clone());
    let pinned = service.pin_name_resolution(None).unwrap();

    for _ in 0..2 {
        for host in ["Node.Private.Example.", "shared.private.example"] {
            let addresses = service
                .resolve_node_host(host)
                .await
                .expect("node host lookup")
                .expect("claimed by the first matching subtag rule");
            assert_eq!(addresses.len(), 1);
        }
    }
    assert_eq!(
        *pool.0.lock().unwrap(),
        ["providerdoh", "providerdoh", "providerdoh", "providerdoh"],
        "each lookup reaches only its own upstream and none is served from cache"
    );
    for unclaimed in [
        "node.public.example",
        "other.private.example",
        "unindexed.private.example",
    ] {
        assert!(
            service
                .resolve_node_host(unclaimed)
                .await
                .unwrap()
                .is_none(),
            "{unclaimed}"
        );
    }
    assert_eq!(pool.0.lock().unwrap().len(), 4);

    let pending = service.resolve_node_host("node.private.example");
    let replacement = {
        let mut dns = (*(router.clone())).clone();
        dns.strategy = config.strategy;
        dns.cache.max_size = 32;
        dns.cache.ttl = 0;
        let mut r = crate::dns::fixtures::scripted(dns, pool.clone());
        let tags: std::collections::HashMap<String, Vec<String>> = [
            ("node.private.example".to_owned(), vec!["Other".to_owned()]),
            (
                "shared.private.example".to_owned(),
                vec!["Shared".to_owned()],
            ),
        ]
        .into();
        let hosts = crate::dns::node_host::compile(
            tags.into_iter().map(|(h, t)| (h, Some(t))).collect(),
            &r.pipeline,
        );
        Arc::get_mut(&mut r).unwrap().node_hosts = hosts;
        r
    };
    provider.publish(runtime(2, replacement));
    assert!(pending.await.unwrap().is_none());
    let hook = crate::dns::node_host::resolver(&service);
    assert!(hook.lookup("node.private.example").is_none());
    assert!(hook.lookup("shared.private.example").is_some());
    assert!(
        service
            .resolve_node_host("shared.private.example")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(pool.0.lock().unwrap().last().unwrap(), "shared");
    {
        assert_eq!(
            pinned
                .resolve_node_server("node.private.example", false)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(pool.0.lock().unwrap().last().unwrap(), "providerdoh");
        drop(pinned);
    }
    provider.shutdown().await;
}

#[tokio::test]
async fn claimed_node_host_reports_the_exchange_failure_not_an_empty_answer() {
    let config = honk_config::parser::parse_dae_config(
        "dns {\n routing {\n  request {\n   subtag(MyAirport) -> providerdoh\n  }\n }\n}\n",
    )
    .unwrap()
    .dns;
    for (replies, expected) in [
        ([Reply::Failure, Reply::Failure], "scripted"),
        ([Reply::Empty, Reply::Failure], "scripted 28 failure"),
        ([Reply::Empty, Reply::Empty], "no A/AAAA records"),
    ] {
        let forwarder = {
            let mut dns = honk_config::dns::DnsConfig::clone(&config);
            dns.strategy = DnsStrategy::Both;
            dns.cache.max_size = 32;
            dns.cache.ttl = 0;
            let mut r =
                crate::dns::fixtures::scripted(dns, ScriptedPool::new(replies[0], replies[1]));
            let tags: std::collections::HashMap<String, Vec<String>> =
                [("node.example".to_owned(), vec!["MyAirport".to_owned()])]
                    .into_iter()
                    .collect();
            let hosts = crate::dns::node_host::compile(
                tags.into_iter().map(|(h, t)| (h, Some(t))).collect(),
                &r.pipeline,
            );
            Arc::get_mut(&mut r).unwrap().node_hosts = hosts;
            r
        };
        let error = DnsService::standalone(forwarder)
            .resolve_node_host("node.example")
            .await
            .expect_err("a claimed lookup without addresses fails");
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
}

#[tokio::test]
async fn claimed_node_host_keeps_both_families_under_a_prefer_strategy() {
    let config = honk_config::parser::parse_dae_config(
        "dns {\n routing {\n  request {\n   subtag(MyAirport) -> providerdoh\n  }\n }\n}\n",
    )
    .unwrap()
    .dns;
    let pool = ScriptedPool::new(Reply::Address(300), Reply::Address(300));
    let forwarder = {
        let mut dns = honk_config::dns::DnsConfig::clone(&config);
        dns.strategy = DnsStrategy::PreferIpv4;
        dns.cache.max_size = 32;
        dns.cache.ttl = 0;
        let mut r = crate::dns::fixtures::scripted(dns, pool.clone());
        let tags: std::collections::HashMap<String, Vec<String>> =
            [("node.example".to_owned(), vec!["MyAirport".to_owned()])]
                .into_iter()
                .collect();
        let hosts = crate::dns::node_host::compile(
            tags.into_iter().map(|(h, t)| (h, Some(t))).collect(),
            &r.pipeline,
        );
        Arc::get_mut(&mut r).unwrap().node_hosts = hosts;
        r
    };
    let addresses = DnsService::standalone(forwarder)
        .resolve_node_host("node.example")
        .await
        .expect("node host lookup")
        .expect("claimed");
    // The claimed lookup orders families itself; an uncached sibling probe
    // would be a third exchange that could empty the other family.
    assert!(
        addresses[0].is_ipv4() && addresses[1].is_ipv6(),
        "{addresses:?}"
    );
    assert_eq!(pool.counts(), [1, 1]);
}
#[tokio::test]
async fn node_alias_addresses_follow_the_configured_family_order() {
    use std::net::IpAddr;
    let v4: IpAddr = "192.0.2.1".parse().unwrap();
    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    for (strategy, input, want) in [
        (DnsStrategy::Ipv4Only, [v6, v4], vec![v4]),
        (DnsStrategy::PreferIpv6, [v4, v6], vec![v6, v4]),
    ] {
        let hosts = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            hosts.path(),
            format!(
                "full:entry.test target.test\nfull:target.test {} {}\n",
                input[0], input[1]
            ),
        )
        .unwrap();
        let dns = honk_config::dns::DnsConfig {
            strategy,
            hosts: vec![hosts.path().to_str().unwrap().to_owned()],
            ..Default::default()
        };
        let service = DnsService::standalone(crate::dns::DnsResources::for_config(&dns).unwrap());
        assert_eq!(
            service
                .resolve_node_host("entry.test")
                .await
                .unwrap()
                .unwrap(),
            want
        );
    }
}
