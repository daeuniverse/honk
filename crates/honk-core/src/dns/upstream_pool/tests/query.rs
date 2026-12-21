use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use honk_config::dns::DnsStrategy;
use honk_config::node::{OutboundConfig, TlsOptions, Udp443Policy, VlessConfig, VlessMultiplex};
use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};
use honk_config::types::NodeProtocol;
use honk_outbound::proxy::{
    PacketOutbound, PacketTransport, ProtocolEntry, ProxyStream, TcpOutbound,
};

use super::*;
use crate::dns::fixtures::TestExchange;
use crate::routing::Router;

#[derive(Debug)]
struct CountingVlessHandler {
    packet_dials: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl TcpOutbound for CountingVlessHandler {
    async fn dial(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::bail!("unexpected TCP dial")
    }
}

#[async_trait::async_trait]
impl PacketOutbound for CountingVlessHandler {
    async fn dial_udp_transport(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.packet_dials.fetch_add(1, Ordering::SeqCst);
        anyhow::bail!("allowed VLESS packet dial reached")
    }
}

#[derive(Debug)]
struct RefusingTcpHandler {
    calls: AtomicUsize,
    failures_before_refusal: usize,
}

#[async_trait::async_trait]
impl TcpOutbound for RefusingTcpHandler {
    async fn dial(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        if self.calls.fetch_add(1, Ordering::SeqCst) < self.failures_before_refusal {
            return Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into());
        }
        Err(honk_outbound::proxy::PacketRejection::Capacity.into())
    }
}

#[tokio::test]
async fn udp_proxy_refusal_stops_cold_and_cached_attempts() {
    for cached in [false, true] {
        check_udp_proxy_refusal(cached, 0).await;
    }
}

#[tokio::test]
async fn udp_proxy_retry_preserves_terminal_cause() {
    // The TCP transport retries a reset once before the outer address retry.
    check_udp_proxy_refusal(false, 2).await;
}

async fn check_udp_proxy_refusal(cached: bool, failures_before_refusal: usize) {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = make_upstream(
        "refusal",
        &server.local_addr().unwrap().to_string(),
        DnsProtocol::Udp,
    );
    let node = Node::from_share_link("socks5://127.0.0.1:1080#refusing-proxy").unwrap();
    let handler = Arc::new(RefusingTcpHandler {
        calls: AtomicUsize::new(0),
        failures_before_refusal,
    });
    let mut registry = crate::proxy::ProxyRegistry::new();
    registry.register(ProtocolEntry::new(
        NodeProtocol::Socks5,
        Arc::clone(&handler),
    ));
    let traffic = Arc::new(Router::new(&[], "direct").unwrap());
    let pool = UpstreamPool::new_with_proxy(
        &[upstream],
        Some(Arc::new(registry)),
        vec![node.clone()],
        vec![],
    )
    .unwrap()
    .with_traffic_router_snapshot(traffic);
    let query = mock_dns_query(0x1234);
    if cached {
        let reply = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (_, peer) = server.recv_from(&mut buf).await.unwrap();
            let response = mock_dns_response(u16::from_be_bytes([buf[0], buf[1]]));
            server.send_to(&response, peer).await.unwrap();
        });
        assert_eq!(
            pool.query("refusal", &query).await.unwrap(),
            mock_dns_response(0x1234)
        );
        reply.await.unwrap();
    }
    pool.set_traffic_router_snapshot(Arc::new(Router::new(&[], &node.name).unwrap()));
    let error = pool.query("refusal", &query).await.unwrap_err();
    assert_eq!(
        honk_outbound::proxy::packet_rejection(&error),
        Some(honk_outbound::proxy::PacketRejection::Capacity),
        "cached={cached}, prior failures={failures_before_refusal}: {error:#}",
    );
    assert_eq!(
        handler.calls.load(Ordering::SeqCst),
        failures_before_refusal + 1
    );
    pool.close().await;
}

async fn bind_matching_tcp_udp(
    tcp_ip: IpAddr,
    udp_ip: IpAddr,
) -> (TcpListener, UdpSocket, SocketAddr) {
    const MAX_ATTEMPTS: usize = 8;
    let mut last_error = None;

    for _ in 0..MAX_ATTEMPTS {
        let tcp = TcpListener::bind(SocketAddr::new(tcp_ip, 0)).await.unwrap();
        let address = SocketAddr::new(udp_ip, tcp.local_addr().unwrap().port());
        match UdpSocket::bind(address).await {
            Ok(udp) => return (tcp, udp, address),
            Err(error) => last_error = Some(error),
        }
    }

    panic!(
        "could not bind matching TCP/UDP listeners after {MAX_ATTEMPTS} attempts: {}",
        last_error.unwrap()
    );
}

#[tokio::test]
async fn test_udp_query() {
    let response = mock_dns_response(0x1234);
    let response_clone = response.clone();
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = server.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        let (length, source) = server.recv_from(&mut buffer).await.unwrap();
        assert!(length > 0);
        let mut response = response_clone;
        response[..2].copy_from_slice(&buffer[..2]);
        server.send_to(&response, source).await.unwrap();
    });

    let upstream = make_upstream("test-udp", &server_address.to_string(), DnsProtocol::Udp);
    let pool = UpstreamPool::new(&[upstream]).unwrap();
    let result = pool
        .query("test-udp", &mock_dns_query(0x1234))
        .await
        .expect("UDP query should succeed");

    assert_eq!(result, response);
    server_handle.await.unwrap();
}

#[tokio::test]
async fn configured_ecs_is_added_for_direct_route() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = server.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        let (length, source) = server.recv_from(&mut buffer).await.unwrap();
        let request = buffer[..length].to_vec();
        let mut response = request.clone();
        response[2] |= 0x80;
        server.send_to(&response, source).await.unwrap();
        request
    });

    let upstream = DnsUpstream {
        outbound: Some("direct".into()),
        ..make_upstream("ecs-direct", &server_address.to_string(), DnsProtocol::Udp)
    };
    let pool = UpstreamPool::new(&[upstream])
        .unwrap()
        .with_client_subnet(Some("203.0.113.0/24".parse().unwrap()));
    let query = mock_dns_query(0x1234);
    let response = pool.query("ecs-direct", &query).await.unwrap();

    let seen = server_handle.await.unwrap();
    assert!(seen.ends_with(&[0, 8, 0, 7, 0, 1, 24, 0, 203, 0, 113]));
    let mut expected = query;
    expected[2] |= 0x80;
    assert_eq!(response, expected);
}

#[tokio::test]
async fn udp_prefer_ipv6_falls_back_to_ipv4_and_reuses_winner() {
    let upstream_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream_server.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        for _ in 0..2 {
            let (_, source) = upstream_server.recv_from(&mut buffer).await.unwrap();
            let mut response = mock_dns_response(0);
            response[..2].copy_from_slice(&buffer[..2]);
            upstream_server.send_to(&response, source).await.unwrap();
        }
    });
    let (bootstrap_address, bootstrap_task) = spawn_dual_stack_bootstrap(2).await;
    let resolver =
        honk_outbound::bootstrap::BootstrapResolver::parse(&format!("udp://{bootstrap_address}"));
    let upstream = make_upstream(
        "dual",
        &format!("dual.test:{}", upstream_address.port()),
        DnsProtocol::Udp,
    );
    let pool = UpstreamPool::new_with_proxy_and_bootstrap(
        &[upstream],
        None,
        Vec::new(),
        Vec::new(),
        resolver,
        DnsStrategy::PreferIpv6,
    )
    .unwrap()
    .with_timeouts(Duration::from_millis(50), Duration::from_millis(100));

    for transaction_id in [0x1234, 0x5678] {
        let response = pool
            .query("dual", &mock_dns_query(transaction_id))
            .await
            .expect("IPv4 fallback response");
        assert_eq!(response, mock_dns_response(transaction_id));
    }
    assert!(pool.entries["dual"].udp.lock().current.unwrap().is_ipv4());

    pool.close().await;
    upstream_task.await.unwrap();
    bootstrap_task.await.unwrap();
}

#[tokio::test]
async fn udp_cold_retry_rechecks_route_for_alternate_address() {
    let (tcp_server, udp_server, upstream_address) =
        bind_matching_tcp_udp(Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()).await;
    let upstream_port = upstream_address.port();
    let udp_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        let (length, _) = udp_server.recv_from(&mut buffer).await.unwrap();
        buffer[..length].to_vec()
    });
    let tcp_task = tokio::spawn(async move {
        let (mut stream, _) = tcp_server.accept().await.unwrap();
        let mut length = [0_u8; 2];
        stream.read_exact(&mut length).await.unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut query).await.unwrap();
        let response = mock_dns_response(u16::from_be_bytes([query[0], query[1]]));
        stream
            .write_all(&(response.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&response).await.unwrap();
        query
    });
    let (bootstrap_address, bootstrap_task) = spawn_dual_stack_bootstrap(2).await;
    let resolver =
        honk_outbound::bootstrap::BootstrapResolver::parse(&format!("udp://{bootstrap_address}"));
    let node = Node {
        outbound: honk_config::node::OutboundConfig::from_protocol(
            honk_config::types::NodeProtocol::Direct,
        ),
        ..test_node("retry-proxy")
    };
    let traffic = Arc::new(
        Router::new(
            &[RoutingRule {
                name: "alternate-proxy".into(),
                condition: RoutingCondition {
                    ip: vec!["::1/128".into()],
                    ..Default::default()
                },
                outbound: RoutingOutbound::Simple(node.name.clone()),
                priority: 0,
                must: false,
                mark: None,
            }],
            "direct",
        )
        .unwrap(),
    );
    let upstream = make_upstream(
        "route-diff",
        &format!("route-diff.test:{upstream_port}"),
        DnsProtocol::Udp,
    );
    let pool = UpstreamPool::new_with_proxy_and_bootstrap(
        &[upstream],
        Some(Arc::new(
            crate::proxy::ProxyRegistry::default_resolver().expect("proxy registry"),
        )),
        vec![node],
        Vec::new(),
        resolver,
        DnsStrategy::PreferIpv4,
    )
    .unwrap()
    .with_traffic_router_snapshot(traffic)
    .with_timeouts(Duration::from_millis(50), Duration::from_secs(1))
    .with_client_subnet(Some("203.0.113.0/24".parse().unwrap()));

    let query = mock_dns_query(0x1234);
    let response = pool
        .query("route-diff", &query)
        .await
        .expect("alternate address follows its proxy route");
    assert_eq!(response, mock_dns_response(0x1234));

    let direct_query = udp_task.await.unwrap();
    let proxy_query = tcp_task.await.unwrap();
    assert!(direct_query.ends_with(&[0, 8, 0, 7, 0, 1, 24, 0, 203, 0, 113]));
    assert_eq!(proxy_query[2..], query[2..]);
    pool.close().await;
    bootstrap_task.await.unwrap();
}

#[tokio::test]
async fn doh3_explicit_udp443_refusal_stops_resolved_route_fallback() {
    let (bootstrap_address, bootstrap_task) = spawn_dual_stack_bootstrap(2).await;
    let resolver =
        honk_outbound::bootstrap::BootstrapResolver::parse(&format!("udp://{bootstrap_address}"));
    let mut denied = Node {
        name: "denied-vision".into(),
        address: "127.0.0.1:443".into(),
        host: "127.0.0.1".into(),
        port: 443,
        outbound: OutboundConfig::Vless(VlessConfig {
            uuid: Some("00000000-0000-4000-8000-000000000001".into()),
            flow: Some("xtls-rprx-vision".into()),
            multiplex: VlessMultiplex::xray(-1, -1, Udp443Policy::Reject),
            tls: TlsOptions {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    denied.id = denied.derive_id();
    let mut allowed = denied.clone();
    allowed.name = "allowed-vision".into();
    allowed.vless_mut().unwrap().multiplex = VlessMultiplex::Off;
    allowed.id = allowed.derive_id();
    let route = |ip: &str, outbound: &str| RoutingRule {
        name: format!("route-{outbound}"),
        condition: RoutingCondition {
            ip: vec![ip.into()],
            ..Default::default()
        },
        outbound: RoutingOutbound::Simple(outbound.into()),
        priority: 0,
        must: false,
        mark: None,
    };
    let traffic = Arc::new(
        Router::new(
            &[
                route("127.0.0.1/32", &denied.name),
                route("::1/128", &allowed.name),
            ],
            "direct",
        )
        .unwrap(),
    );
    let packet_dials = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(CountingVlessHandler {
        packet_dials: Arc::clone(&packet_dials),
    });
    let mut registry = crate::proxy::ProxyRegistry::new();
    registry.register(
        ProtocolEntry::new(NodeProtocol::VLess, Arc::clone(&handler)).with_packet(handler),
    );
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(&[denied.clone(), allowed.clone()])
            .unwrap(),
    );
    let upstream = make_upstream("vision-h3", "vision-h3.test/dns-query", DnsProtocol::H3);
    let pool = UpstreamPool::new_with_proxy_and_bootstrap(
        &[upstream],
        Some(Arc::new(registry)),
        vec![denied, allowed],
        Vec::new(),
        resolver,
        DnsStrategy::PreferIpv4,
    )
    .unwrap()
    .with_traffic_router_snapshot(traffic);
    pool.set_runtime_generation(generation).unwrap();

    let error = pool
        .query("vision-h3", &mock_dns_query(0x1234))
        .await
        .expect_err("explicit policy must refuse DoH3 UDP/443 without route fallback");

    assert!(honk_outbound::proxy::is_packet_rejection(&error));
    assert_eq!(
        error
            .root_cause()
            .downcast_ref::<honk_outbound::proxy::PacketRejection>(),
        Some(&honk_outbound::proxy::PacketRejection::Policy)
    );
    assert_eq!(
        packet_dials.load(Ordering::SeqCst),
        0,
        "the allowed sibling route must not dial"
    );

    pool.close().await;
    bootstrap_task.await.unwrap();
}

#[tokio::test]
async fn udp_warm_pool_answers_after_bootstrap_stops() {
    let upstream_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream_server.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        for _ in 0..2 {
            let (_, source) = upstream_server.recv_from(&mut buffer).await.unwrap();
            let mut response = mock_dns_response(0);
            response[..2].copy_from_slice(&buffer[..2]);
            upstream_server.send_to(&response, source).await.unwrap();
        }
    });
    let (bootstrap_address, bootstrap_task) = spawn_dual_stack_bootstrap(2).await;
    let resolver =
        honk_outbound::bootstrap::BootstrapResolver::parse(&format!("udp://{bootstrap_address}"));
    let upstream = make_upstream(
        "warm",
        &format!("warm.test:{}", upstream_address.port()),
        DnsProtocol::Udp,
    );
    let pool = UpstreamPool::new_with_proxy_and_bootstrap(
        &[upstream],
        None,
        Vec::new(),
        Vec::new(),
        resolver,
        DnsStrategy::PreferIpv4,
    )
    .unwrap()
    .with_timeouts(Duration::from_millis(100), Duration::from_millis(100));

    let first = pool
        .query("warm", &mock_dns_query(0x1234))
        .await
        .expect("initial UDP response");
    assert_eq!(first, mock_dns_response(0x1234));
    bootstrap_task.await.unwrap();

    let second = pool
        .query("warm", &mock_dns_query(0x5678))
        .await
        .expect("warm UDP response without bootstrap");
    assert_eq!(second, mock_dns_response(0x5678));

    pool.close().await;
    upstream_task.await.unwrap();
}

async fn bind_dual_udp() -> (UdpSocket, std::net::UdpSocket) {
    const MAX_ATTEMPTS: usize = 8;
    let mut last_error = None;

    for _ in 0..MAX_ATTEMPTS {
        let alternate = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let address = SocketAddr::new(
            Ipv4Addr::LOCALHOST.into(),
            alternate.local_addr().unwrap().port(),
        );
        match UdpSocket::bind(address).await {
            Ok(server) => return (server, alternate),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                last_error = Some(error);
            }
            Err(error) => panic!("bind IPv4 upstream: {error}"),
        }
    }

    panic!(
        "could not bind matching IPv4/IPv6 UDP listeners after {MAX_ATTEMPTS} attempts: {}",
        last_error.unwrap()
    );
}

#[tokio::test]
async fn warm_route_failure_tries_other_family_then_rebuilds_first_family() {
    let (v4, v6) = bind_dual_udp().await;
    v6.set_nonblocking(true).unwrap();
    let v6 = UdpSocket::from_std(v6).unwrap();
    let (bootstrap, task) = spawn_dual_stack_bootstrap(2).await;
    let upstream = make_upstream(
        "dual",
        &format!("dual.test:{}", v4.local_addr().unwrap().port()),
        DnsProtocol::Udp,
    );
    let pool = UpstreamPool::new_with_proxy_and_bootstrap(
        &[upstream],
        None,
        Vec::new(),
        Vec::new(),
        honk_outbound::bootstrap::BootstrapResolver::parse(&format!("udp://{bootstrap}")),
        DnsStrategy::PreferIpv4,
    )
    .unwrap();
    let entry = &pool.entries["dual"];
    let mut old = Vec::new();
    for (id, server) in [(1, &v4), (2, &v6), (3, &v4)] {
        let address = server.local_addr().unwrap();
        let serve = async {
            let mut wire = [0; 512];
            let (_, from) = server.recv_from(&mut wire).await.unwrap();
            let response = mock_dns_response(u16::from_be_bytes([wire[0], wire[1]]));
            server.send_to(&response, from).await.unwrap();
        };
        let wire = mock_dns_query(id);
        let (reply, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(pool.query("dual", &wire), serve)
        })
        .await
        .unwrap();
        assert_eq!(reply.unwrap(), mock_dns_response(id));
        assert_eq!(entry.udp.lock().current_address(), Some(address));
        let shard = pool
            .select_udp_pool(entry, address, &[], false)
            .await
            .unwrap();
        if id != 3 {
            shard.fail_next_send(std::io::Error::from_raw_os_error(libc::ENETUNREACH));
            old.push(shard);
        } else {
            assert!(!Arc::ptr_eq(&old[0], &shard));
        }
    }
    assert!(old.iter().all(|shard| shard.reusable_pending().is_none()));
    drop(old);
    task.await.unwrap();
    pool.close().await;
}

#[tokio::test]
async fn udp_closed_current_rebuilds_without_alternate_attempt() {
    let (server, alternate) = bind_dual_udp().await;
    alternate.set_nonblocking(true).unwrap();
    let address = server.local_addr().unwrap();
    let (bootstrap_address, bootstrap_task) = spawn_dual_stack_bootstrap(4).await;
    let resolver =
        honk_outbound::bootstrap::BootstrapResolver::parse(&format!("udp://{bootstrap_address}"));
    let upstream = make_upstream(
        "rebuild",
        &format!("rebuild.test:{}", address.port()),
        DnsProtocol::Udp,
    );
    let pool = UpstreamPool::new_with_proxy_and_bootstrap(
        &[upstream],
        None,
        Vec::new(),
        Vec::new(),
        resolver,
        DnsStrategy::PreferIpv4,
    )
    .unwrap()
    .with_timeouts(Duration::from_millis(100), Duration::from_millis(100));

    let result = tokio::time::timeout(Duration::from_secs(5), async {
        for transaction_id in [0x1234, 0x5678] {
            let query = mock_dns_query(transaction_id);
            let response = pool.query("rebuild", &query);
            let serve = async {
                let mut buffer = [0_u8; 512];
                let (_, source) = server.recv_from(&mut buffer).await.unwrap();
                let mut response = mock_dns_response(0);
                response[..2].copy_from_slice(&buffer[..2]);
                server.send_to(&response, source).await.unwrap();
            };
            let (response, ()) = tokio::join!(response, serve);
            assert_eq!(
                response.expect("the retained IPv4 upstream should answer"),
                mock_dns_response(transaction_id)
            );

            if transaction_id == 0x1234 {
                let old_pool = pool
                    .select_udp_pool(&pool.entries["rebuild"], address, &[], false)
                    .await
                    .unwrap();
                old_pool.close().await;
            }
        }
    })
    .await;

    bootstrap_task.abort();
    let _ = bootstrap_task.await;
    pool.close().await;
    result.expect("both IPv4 exchanges must finish within the peer deadline");
    let mut buffer = [0_u8; 512];
    assert_eq!(
        alternate.recv_from(&mut buffer).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "rebuilding the current pool must not consume the alternate attempt"
    );
}

#[tokio::test]
async fn udp_literals_respect_strict_family_strategy() {
    for (address, strategy) in [
        ("127.0.0.1:9", DnsStrategy::Ipv6Only),
        ("[::1]:9", DnsStrategy::Ipv4Only),
    ] {
        let upstream = make_upstream("literal", address, DnsProtocol::Udp);
        let pool = UpstreamPool::new_with_proxy_and_bootstrap(
            &[upstream],
            None,
            Vec::new(),
            Vec::new(),
            None,
            strategy,
        )
        .unwrap();

        let error = pool
            .query("literal", &mock_dns_query(0x1234))
            .await
            .expect_err("opposite-family literal must be rejected");
        assert!(
            error.to_string().contains("no addresses allowed"),
            "unexpected family-filter error: {error:#}"
        );
    }
}

#[tokio::test]
async fn replacing_same_family_pool_preserves_in_flight_exchange() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let replacement_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let replacement_address = replacement_server.local_addr().unwrap();
    let (in_flight_tx, in_flight_rx) = tokio::sync::oneshot::channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let server_release = Arc::clone(&release);
    let server_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 512];

        let (_, source) = server.recv_from(&mut buffer).await.unwrap();
        let mut response = mock_dns_response(0);
        response[..2].copy_from_slice(&buffer[..2]);
        server.send_to(&response, source).await.unwrap();

        let (_, source) = server.recv_from(&mut buffer).await.unwrap();
        in_flight_tx.send(()).unwrap();
        server_release.notified().await;
        let mut response = mock_dns_response(0);
        response[..2].copy_from_slice(&buffer[..2]);
        server.send_to(&response, source).await.unwrap();
    });
    let upstream = make_upstream("replace", &address.to_string(), DnsProtocol::Udp);
    let pool = Arc::new(
        UpstreamPool::new(&[upstream])
            .unwrap()
            .with_timeouts(Duration::from_secs(1), Duration::from_secs(1)),
    );
    pool.query("replace", &mock_dns_query(0x1234))
        .await
        .expect("initial UDP response");

    let query_pool = Arc::clone(&pool);
    let in_flight =
        tokio::spawn(async move { query_pool.query("replace", &mock_dns_query(0x5678)).await });
    in_flight_rx.await.unwrap();

    let replacement = pool
        .select_udp_pool(&pool.entries["replace"], replacement_address, &[], false)
        .await
        .unwrap();
    release.notify_one();

    let response = in_flight
        .await
        .expect("query task")
        .expect("in-flight exchange survives replacement");
    assert_eq!(response, mock_dns_response(0x5678));
    {
        let state = pool.entries["replace"].udp.lock();
        assert_eq!(state.current, None);
        assert_eq!(
            state.pools[0].as_ref().map(|family| family.address),
            Some(replacement_address)
        );
    }

    drop(replacement);
    pool.close().await;
    server_task.await.unwrap();
}

async fn spawn_dual_stack_bootstrap(
    requests: usize,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let task = tokio::spawn(async move {
        for _ in 0..requests {
            let mut query = [0_u8; 512];
            let (length, source) =
                tokio::time::timeout(Duration::from_secs(5), server.recv_from(&mut query))
                    .await
                    .expect("missing dual-stack bootstrap query")
                    .unwrap();
            let query = &query[..length];
            let qtype = u16::from_be_bytes([query[length - 4], query[length - 3]]);
            let mut response = query.to_vec();
            response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            response[6..8].copy_from_slice(&1_u16.to_be_bytes());
            if qtype == 1 {
                response.extend_from_slice(&[
                    0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0,
                    0, 1,
                ]);
            } else {
                response.extend_from_slice(&[
                    0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]);
            }
            server.send_to(&response, source).await.unwrap();
        }
    });
    (address, task)
}

#[tokio::test]
async fn test_tcp_query_pooled() {
    let response = mock_dns_response(0x5678);
    let response_clone = response.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_address = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for _ in 0..2 {
            let mut length_buffer = [0_u8; 2];
            stream.read_exact(&mut length_buffer).await.unwrap();
            let query_length = usize::from(u16::from_be_bytes(length_buffer));
            let mut query_buffer = vec![0_u8; query_length];
            stream.read_exact(&mut query_buffer).await.unwrap();
            assert!(!query_buffer.is_empty());

            let response_length = u16::try_from(response_clone.len()).unwrap();
            stream
                .write_all(&response_length.to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&response_clone).await.unwrap();
        }
    });

    let upstream = make_upstream("test-tcp", &server_address.to_string(), DnsProtocol::Tcp);
    let pool = UpstreamPool::new(&[upstream]).unwrap();
    let query = mock_dns_query(0x5678);
    let first = pool.query("test-tcp", &query).await.expect("TCP query 1");
    let second = pool.query("test-tcp", &query).await.expect("TCP query 2");
    assert_eq!(first, response);
    assert_eq!(second, response);
    server_handle.await.unwrap();
}

#[tokio::test]
async fn tcp_dns_through_a_chain_or_group_exit_crosses_both_hops_after_traffic_retirement() {
    use crate::dns::transport::{read_length_prefixed_into, write_length_prefixed};
    use crate::test_support::{socks5_chain, socks5_relay};
    use honk_outbound::group::GroupManager;
    use honk_outbound::runtime::OutboundRuntimeRegistry;

    #[cfg(feature = "socket-protect")]
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "dns::upstream_pool::tests::query::tcp_dns_through_a_chain_or_group_exit_crosses_both_hops_after_traffic_retirement",
    ) {
        return;
    }
    #[cfg(feature = "socket-protect")]
    let protected = crate::test_support::socket_protect::recorder(false);
    for (outbound, id) in [("via", 0x4321), ("proxy", 0x4322)] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let front = socks5_relay().await;
            let land = socks5_relay().await;
            #[cfg(feature = "socket-protect")]
            let front = crate::test_support::Socks5Relay {
                addr: SocketAddr::from(([0, 0, 0, 0], front.addr.port())),
                ..front
            };
            #[cfg(feature = "socket-protect")]
            let before = protected.load(Ordering::SeqCst);
            let [chain, front_node, exit_node] = socks5_chain(&front, &land);
            let groups = if outbound == "proxy" {
                vec![Group {
                    name: outbound.into(),
                    nodes: vec![front_node.id],
                    exit: Some(exit_node.name.clone()),
                    ..Default::default()
                }]
            } else {
                Vec::new()
            };
            let mut nodes = vec![front_node, exit_node];
            if outbound == "via" {
                nodes.push(chain);
            }
            let generation = Arc::new(OutboundRuntimeRegistry::build(&nodes).unwrap());
            let manager = Arc::new(GroupManager::new(&groups, &nodes));
            let pool = UpstreamPool::new_with_proxy(
                &[make_upstream(
                    "private",
                    &address.to_string(),
                    DnsProtocol::Tcp,
                )],
                Some(Arc::new(
                    crate::proxy::ProxyRegistry::default_resolver().unwrap(),
                )),
                nodes,
                groups,
            )
            .unwrap()
            .with_group_manager_snapshot(manager)
            .with_traffic_router_snapshot(Arc::new(Router::new(&[], outbound).unwrap()));
            pool.set_runtime_generation(Arc::clone(&generation))
                .unwrap();
            generation.begin_retirement();

            let query = mock_dns_query(id);
            let response = mock_dns_response(id);
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut received = Vec::new();
                read_length_prefixed_into(&mut stream, &mut received, None)
                    .await
                    .unwrap();
                assert_eq!(received[2..], query[2..]);
                let mut answer = response.clone();
                answer[..2].copy_from_slice(&received[..2]);
                write_length_prefixed(&mut stream, &answer).await.unwrap();
                let mut remaining = [0_u8; 1];
                assert_eq!(stream.read(&mut remaining).await.unwrap(), 0);
            };
            let exchange = async {
                assert_eq!(pool.query("private", &query).await.unwrap(), response);
                #[cfg(feature = "socket-protect")]
                assert_eq!(
                    protected.load(Ordering::SeqCst) - before,
                    1,
                    "only the physical carrier is protected"
                );
                assert_eq!(*front.requests.lock(), [land.addr]);
                assert_eq!(*land.requests.lock(), [address]);
                pool.close().await;
                assert_eq!(pool.lifecycle_stats().close_count, 1);
            };
            tokio::join!(server, exchange);
        })
        .await
        .unwrap_or_else(|_| panic!("{outbound}: DNS exchange or joined close stalled"));
    }
}

#[tokio::test]
async fn test_udp_hedged_retry_on_loss() {
    let response = mock_dns_response(0x1234);
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = server.local_addr().unwrap();
    let response_clone = response.clone();
    tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        let _ = server.recv_from(&mut buffer).await.unwrap();
        let (_, source) = server.recv_from(&mut buffer).await.unwrap();
        let mut response = response_clone;
        response[..2].copy_from_slice(&buffer[..2]);
        server.send_to(&response, source).await.unwrap();
    });

    let upstream = make_upstream("hedged", &server_address.to_string(), DnsProtocol::Udp);
    let pool = UpstreamPool::new(&[upstream]).unwrap();
    let result = pool
        .query("hedged", &mock_dns_query(0x1234))
        .await
        .expect("hedged retry should succeed");
    assert_eq!(result, response);
}

#[tokio::test]
async fn test_udp_txid_mismatch_discarded() {
    let wrong = mock_dns_response(0x9999);
    let right = mock_dns_response(0x1234);
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = server.local_addr().unwrap();
    let right_clone = right.clone();
    tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        let (_, source) = server.recv_from(&mut buffer).await.unwrap();
        server.send_to(&wrong, source).await.unwrap();
        let mut response = right_clone;
        response[..2].copy_from_slice(&buffer[..2]);
        server.send_to(&response, source).await.unwrap();
    });

    let upstream = make_upstream("txid", &server_address.to_string(), DnsProtocol::Udp);
    let pool = UpstreamPool::new(&[upstream]).unwrap();
    let result = pool
        .query("txid", &mock_dns_query(0x1234))
        .await
        .expect("query should succeed");
    assert_eq!(result, right);
}

#[tokio::test]
async fn udp_truncated_fallback_reuses_tcp_connection_and_closes_once() {
    let mut truncated = mock_dns_response(0x1234);
    truncated[2] |= 0x02;
    let full = mock_dns_response(0x1234);
    let (tcp_listener, udp_server, address) =
        bind_matching_tcp_udp(Ipv4Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()).await;
    let udp_responder = tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        for _ in 0..2 {
            let (_, source) = udp_server.recv_from(&mut buffer).await.unwrap();
            let mut response = truncated.clone();
            response[..2].copy_from_slice(&buffer[..2]);
            udp_server.send_to(&response, source).await.unwrap();
        }
    });
    let full_clone = full.clone();
    let tcp_responder = tokio::spawn(async move {
        let (mut stream, _) = tcp_listener.accept().await.unwrap();
        for _ in 0..2 {
            let mut length_buffer = [0_u8; 2];
            stream.read_exact(&mut length_buffer).await.unwrap();
            let query_length = usize::from(u16::from_be_bytes(length_buffer));
            let mut query_buffer = vec![0_u8; query_length];
            stream.read_exact(&mut query_buffer).await.unwrap();
            let response_length = u16::try_from(full_clone.len()).unwrap();
            stream
                .write_all(&response_length.to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&full_clone).await.unwrap();
        }
    });

    let upstream = make_upstream("tc", &address.to_string(), DnsProtocol::Udp);
    let pool = UpstreamPool::new(&[upstream]).unwrap();
    let query = mock_dns_query(0x1234);
    for _ in 0..2 {
        let result = pool
            .query("tc", &query)
            .await
            .expect("TC upgrade should succeed");
        assert_eq!(result, full);
    }
    assert_eq!(pool.lifecycle_stats().init_count, 1);

    pool.close().await;
    udp_responder.await.unwrap();
    tcp_responder.await.unwrap();
    let stats = pool.lifecycle_stats();
    assert_eq!(stats.close_count, 1);
    assert_eq!(stats.tasks, 0);
}

#[test]
fn parses_encrypted_upstream_at_construction() {
    let upstreams = [
        make_upstream("dot", "dns.google", DnsProtocol::Tls),
        make_upstream("doh", "cloudflare-dns.com/dns-query", DnsProtocol::Https),
        make_upstream("doq", "dns.adguard.com", DnsProtocol::Quic),
        make_upstream("h3", "cloudflare-dns.com/dns-query", DnsProtocol::H3),
    ];
    let pool = UpstreamPool::new(&upstreams).unwrap();
    assert_eq!(pool.upstream_count(), 4);
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn network_change_retires_dns_sockets_and_clears_answers() {
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "dns::upstream_pool::tests::query::network_change_retires_dns_sockets_and_clears_answers",
    ) {
        return;
    }
    use crate::dns::DnsService;
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = SocketAddr::from(([0, 0, 0, 0], server.local_addr().unwrap().port()));
    let calls = crate::test_support::socket_protect::recorder(false);
    let pool = Arc::new(
        UpstreamPool::new(&[make_upstream("dns", &dst.to_string(), DnsProtocol::Udp)]).unwrap(),
    );
    let service = DnsService::standalone({
        let dns = honk_config::dns::DnsConfig::default();
        crate::dns::fixtures::bound(dns, pool.clone())
    });
    async fn roundtrip(pool: &UpstreamPool, server: &UdpSocket, id: u16) {
        let q = mock_dns_query(id);
        let exchange = pool.query("dns", &q);
        let reply = async {
            let mut buf = [0; 512];
            let (n, addr) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(buf[2..n], q[2..]);
            server
                .send_to(
                    &mock_dns_response(u16::from_be_bytes([buf[0], buf[1]])),
                    addr,
                )
                .await
                .unwrap();
        };
        let (response, _) = tokio::join!(exchange, reply);
        assert_eq!(response.unwrap(), mock_dns_response(id));
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        roundtrip(&pool, &server, 1).await;
        roundtrip(&pool, &server, 2).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let cache = service.cache();
        let r = service.resources();
        let k = r
            .pipeline
            .cache_key(
                &honk_dns::query::QueryContext::parse(&mock_dns_query(2)).unwrap(),
                r.pipeline.resolve_cache_id("default").unwrap(),
                Default::default(),
            )
            .unwrap();
        crate::dns::fixtures::put(&cache, &k, mock_dns_response(2));
        honk_outbound::util::advance_network_epoch();
        service.invalidate_for_network_change().await.unwrap();
        assert!(cache.lookup(&k, tokio::time::Instant::now()).is_none());
        roundtrip(&pool, &server, 3).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        pool.close().await;
    })
    .await
    .unwrap();
}
