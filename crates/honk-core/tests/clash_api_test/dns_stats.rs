use super::*;
use honk_dns::query::{IngressProfile, QueryContext};
use honk_dns::response::{make_address_response, make_error_response};
use serde_json::Value;
use tokio::net::{TcpListener, UdpSocket};

#[tokio::test]
async fn stats_count_executed_dns_pipeline_events() {
    let app = spawn_app("", "").await;
    let client = http_client();
    let scrape = async || {
        client
            .get(app.url("/stats"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    let before = scrape().await;
    let slow = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (bad_tcp, bad_udp) = {
        let mut pair = None;
        for _ in 0..16 {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            match UdpSocket::bind(tcp.local_addr().unwrap()).await {
                Ok(udp) => {
                    pair = Some((tcp, udp));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => (),
                Err(e) => panic!("{e}"),
            }
        }
        pair.expect("no shared TCP/UDP port")
    };
    let good = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = good.local_addr().unwrap();
    let b = bad_udp.local_addr().unwrap();
    let s = slow.local_addr().unwrap();
    let mut config = honk_config::parser::parse_dae_config(&format!(
        r#"dns {{
    cache {{ ttl: 0 }}
    upstream {{
        default: 'udp://{a}' -> direct
        slow: 'udp://{s}' -> direct
        b1: 'udp://{b}' -> direct
        b2: 'udp://{b}' -> direct
        b3: 'udp://{b}' -> direct
        b4: 'udp://{b}' -> direct
    }}
    routing {{
        qname(full: budget.test) -> fallback(b1, b2, b3, b4)
        qname(full: hedge.test) -> fallback(slow, default, wait: 2ms)
        qname(full: race.test) -> parallel(slow, default)
        qname(full: policy.test) -> default -> cache(off) -> project(off)
        qname(full: refresh.test) -> default -> timeout(350ms)
        fallback: default
    }}
    node_host {{ qname(full: peer.test) -> default }}
}}"#
    ))
    .unwrap();
    let mut node = make_node("peer");
    node.address = "peer.test".into();
    node.id = node.derive_id();
    config.nodes.push(node);
    config.ensure_builtin_nodes();
    config.global.nfqueue_enable = false;
    let plane = honk_core::control::ControlPlane::new(
        config,
        Box::new(honk_core::ebpf::mock::MockEbpfBackend::new()),
        honk_core::routing::Router::new(&[], "direct").unwrap(),
        Arc::new(ProxyRegistry::default_resolver().unwrap()),
    )
    .unwrap();
    let service = plane.dns_service();
    let db = CacheDb::open(Arc::new(StateDb::open(&app.data_dir).unwrap())).unwrap();
    let persister = honk_core::dns::persist::DnsCachePersister::spawn(Arc::new(db));
    service
        .cache()
        .set_positive_publication(Some(Box::new(persister.clone())));
    let tcp = tokio::spawn(async move {
        loop {
            drop(bad_tcp.accept().await.unwrap());
        }
    });
    let udp = tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, peer) = bad_udp.recv_from(&mut buf).await.unwrap();
            buf[2..4].copy_from_slice(&[0x83, 0x80]);
            bad_udp.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    let gate = Arc::new(tokio::sync::Notify::new());
    let release = gate.clone();
    let server = tokio::spawn(async move {
        let mut count = 0;
        let mut buf = [0; 512];
        loop {
            let (n, peer) = good.recv_from(&mut buf).await.unwrap();
            let wire = &buf[..n];
            let q = QueryContext::parse(wire).unwrap();
            let name = q.qname().unwrap().to_domain_name().unwrap();
            let reply = match name.as_str() {
                "peer.test" => make_error_response(&q, 3),
                "large.test" => {
                    make_address_response(wire, &q, &vec!["192.0.2.9".parse().unwrap(); 280], 300)
                }
                "refresh.test" if count > 0 => {
                    release.notified().await;
                    let mut r = make_error_response(&q, 0);
                    r[7] = 1;
                    r.extend_from_slice(&[0xc0, 12, 0, 1]);
                    r
                }
                _ => {
                    if name == "refresh.test" {
                        count += 1;
                    }
                    make_address_response(
                        wire,
                        &q,
                        &["192.0.2.7".parse().unwrap()],
                        if name == "refresh.test" { 1 } else { 300 },
                    )
                }
            };
            good.send_to(&reply, peer).await.unwrap();
        }
    });
    let resolve = async |name: &str| {
        service
            .resolve(&build_dns_query(name, 1), IngressProfile::Internal)
            .await
    };
    for name in ["policy.test", "race.test", "hedge.test", "large.test"] {
        assert!(!resolve(name).await.unwrap().is_empty());
    }
    let err = resolve("budget.test").await.unwrap_err();
    assert_eq!(
        err.downcast_ref::<honk_dns::executor::ExchangeError>(),
        Some(&honk_dns::executor::ExchangeError::BudgetExceeded),
        "{err:#}"
    );
    assert!(service.resolve_node_host("peer.test").await.is_err());
    resolve("refresh.test").await.unwrap();
    tokio::time::sleep(Duration::from_millis(180)).await;
    resolve("refresh.test").await.unwrap();
    resolve("refresh.test").await.unwrap();
    gate.notify_one();
    let after = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let v = scrape().await;
            if v["dns"]["swr_refresh_failed"].as_u64()
                > before["dns"]["swr_refresh_failed"].as_u64()
            {
                break v;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("background refresh failure did not reach /stats");
    for name in [
        "exchange_budget_exceeded",
        "parallel_loser_cancelled",
        "fallback_hedged",
        "persistence_oversize_dropped",
        "swr_refresh_dropped",
        "swr_refresh_failed",
        "node_host_lookup_failed",
        "cache_bypassed",
        "projection_suppressed",
    ] {
        let old = before["dns"][name]
            .as_u64()
            .unwrap_or_else(|| panic!("missing /stats.dns.{name}"));
        assert!(
            after["dns"][name].as_u64().unwrap() > old,
            "/stats.dns.{name} did not count its event: {after}"
        );
    }
    for t in [server, tcp, udp] {
        t.abort();
        let _ = t.await;
    }
    persister.shutdown().await.unwrap();
}
