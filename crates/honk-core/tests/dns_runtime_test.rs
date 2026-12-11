use std::sync::Arc;

use honk_config::Config;
use honk_config::node::Node;
use honk_core::control::ControlPlane;
use honk_core::dns;
use honk_core::dns::DnsResolver;
use honk_core::ebpf::mock::MockEbpfBackend;
use honk_core::proxy::ProxyRegistry;
use honk_core::routing::Router;
use tempfile::NamedTempFile;

mod dns_surface_support {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::Notify;
    use tokio::task::JoinHandle;

    pub struct LoopbackServer {
        pub address: SocketAddr,
        calls: Arc<AtomicUsize>,
        task: JoinHandle<()>,
    }

    impl LoopbackServer {
        pub fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl Drop for LoopbackServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    pub async fn spawn_udp_server(ip: [u8; 4]) -> LoopbackServer {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind UDP");
        let address = socket.local_addr().expect("UDP address");
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let task = tokio::spawn(async move {
            let mut buffer = [0_u8; 4096];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                observed.fetch_add(1, Ordering::SeqCst);
                let response = a_response(&buffer[..length], ip);
                if socket.send_to(&response, peer).await.is_err() {
                    return;
                }
            }
        });
        LoopbackServer {
            address,
            calls,
            task,
        }
    }

    pub async fn gated_udp(
        ip: [u8; 4],
        entered: Arc<Notify>,
        release: Arc<Notify>,
    ) -> LoopbackServer {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = sock.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let task = tokio::spawn(async move {
            let mut buf = [0; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                seen.fetch_add(1, Ordering::Relaxed);
                entered.notify_one();
                release.notified().await;
                sock.send_to(&a_response(&buf[..n], ip), peer)
                    .await
                    .unwrap();
            }
        });
        LoopbackServer {
            address,
            calls,
            task,
        }
    }

    pub async fn spawn_tcp_server(ip: [u8; 4]) -> LoopbackServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind TCP");
        let address = listener.local_addr().expect("TCP address");
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let observed = Arc::clone(&observed);
                tokio::spawn(async move {
                    let length = match stream.read_u16().await {
                        Ok(length) => usize::from(length),
                        Err(_) => return,
                    };
                    let mut query = vec![0_u8; length];
                    if stream.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    observed.fetch_add(1, Ordering::SeqCst);
                    let response = a_response(&query, ip);
                    if let Ok(length) = u16::try_from(response.len()) {
                        let _ = stream.write_u16(length).await;
                        let _ = stream.write_all(&response).await;
                    }
                });
            }
        });
        LoopbackServer {
            address,
            calls,
            task,
        }
    }

    pub fn a_response(raw_query: &[u8], ip: [u8; 4]) -> Vec<u8> {
        a_response_with_ttl(raw_query, ip, 300)
    }

    pub fn a_response_with_ttl(raw_query: &[u8], ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let question = honk_dns::query::QueryContext::parse(raw_query).unwrap();
        honk_dns::response::make_address_response(raw_query, &question, &[ip.into()], ttl)
    }
}

use dns_surface_support::{a_response, a_response_with_ttl, spawn_tcp_server, spawn_udp_server};
use honk_config::dns::DnsUpstream;
use honk_config::types::DnsProtocol;
use honk_dns::query::IngressProfile;
use honk_dns::wire::build_dns_query;

fn resources(config: &Config, addr: std::net::SocketAddr) -> Arc<honk_core::dns::DnsResources> {
    let mut c = config.dns.clone();
    c.upstream[0].address = addr.to_string();
    c.upstream[0].protocol = DnsProtocol::Udp;
    honk_core::dns::DnsResources::for_config(&c).unwrap()
}

fn config_for_upstream(address: std::net::SocketAddr, protocol: DnsProtocol) -> Config {
    let mut config = Config::default();
    config.dns.upstream = vec![DnsUpstream {
        name: "default".into(),
        address: address.to_string(),
        protocol,
        tls_server_name: None,
        outbound: None,
    }];
    config.dns.cache.enabled = true;
    config.dns.cache.ttl = 300;
    config
}

fn control_plane(mut config: Config, resources: Arc<honk_core::dns::DnsResources>) -> ControlPlane {
    config.global.nfqueue_enable = false;
    ControlPlane::new_with_dns(
        config.clone(),
        Box::new(MockEbpfBackend::new()),
        Router::new(&config.routing.rules, &config.routing.default_outbound).expect("router"),
        Arc::new(ProxyRegistry::default_resolver().expect("proxy registry")),
        resources,
    )
    .expect("control plane")
}

async fn reload_config(control: &ControlPlane, config: Config) {
    assert!(
        control
            .reload_runtime_config(config, Default::default())
            .await,
        "runtime reload should publish"
    );
}

async fn reload_current(control: &ControlPlane) {
    let config = control.published().load().config.as_ref().clone();
    reload_config(control, config).await;
}

async fn try_reload_current(control: &ControlPlane) -> bool {
    let config = control.published().load().config.as_ref().clone();
    control
        .reload_runtime_config(config, Default::default())
        .await
}

#[tokio::test]
async fn tier0_repeated_default_uses_the_last_declared_endpoint() {
    let first = spawn_udp_server([192, 0, 2, 1]).await;
    let last = spawn_udp_server([192, 0, 2, 2]).await;
    let declaration = |address| format!("dns {{ upstream {{ default: 'udp://{address}' }} }}\n");
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root.dae");
    std::fs::write(dir.path().join("child.dae"), declaration(last.address)).unwrap();
    for tail in [declaration(last.address), "include { child.dae }\n".into()] {
        std::fs::write(&root, declaration(first.address) + &tail).unwrap();
        let config = Config::from_file(root.to_str().unwrap()).unwrap();
        config.validate_detailed().unwrap();
        let service = DnsResolver::new(&config.dns).unwrap().service().clone();
        let reply = service
            .resolve(
                &build_dns_query("duplicate.invalid", 1),
                IngressProfile::Internal,
            )
            .await
            .unwrap();
        assert_eq!(
            honk_dns::wire::extract_ips_from_dns_response(&reply),
            [std::net::IpAddr::from([192, 0, 2, 2])]
        );
    }
    assert_eq!((first.calls(), last.calls()), (0, 2));
}

#[tokio::test]
async fn public_reload_surface_publishes_a_coherent_runtime() {
    let config = Config::default();
    let upstream = spawn_udp_server([192, 0, 2, 1]).await;
    let control = control_plane(config.clone(), resources(&config, upstream.address));
    let subscription_id = uuid::Uuid::new_v4();
    let mut replacement = Node {
        name: "published-runtime-node".into(),
        address: "127.0.0.1:1".into(),
        port: 1,
        subscription_id: Some(subscription_id),
        ..Node::default()
    };
    replacement.id = replacement.derive_id();

    control
        .merge_subscription_nodes(subscription_id, vec![replacement], Vec::new())
        .await;

    let active = control.published().load().config.clone();
    assert!(
        active.nodes.iter().any(|node| {
            node.name == "published-runtime-node" && node.subscription_id == Some(subscription_id)
        }),
        "public reload surface did not activate the replacement generation"
    );
    assert!(control.is_datapath_healthy());
}

#[tokio::test]
async fn public_runtime_reload_replaces_hosts_snapshot_and_rejects_invalid_file() {
    let file = NamedTempFile::new().expect("temporary hosts file");
    std::fs::write(file.path(), "full:reload-hosts.test 192.0.2.60\n")
        .expect("write initial hosts file");
    let config = Config::default();
    let upstream = spawn_udp_server([192, 0, 2, 1]).await;
    let control = control_plane(config.clone(), resources(&config, upstream.address));
    let service = control.dns_service();
    let query = build_dns_query("reload-hosts.test", 1);

    let mut candidate = control.published().load().config.as_ref().clone();
    candidate.dns.hosts = vec![file.path().to_string_lossy().into_owned()];
    reload_config(&control, candidate).await;
    let initial = service
        .resolve(&query, IngressProfile::Internal)
        .await
        .expect("initial hosts answer");
    assert_eq!(initial, a_response_with_ttl(&query, [192, 0, 2, 60], 60));

    std::fs::write(file.path(), "full:reload-hosts.test 192.0.2.61\n").expect("replace hosts file");
    reload_current(&control).await;
    let replaced = service
        .resolve(&query, IngressProfile::Internal)
        .await
        .expect("reloaded hosts answer");
    assert_eq!(replaced, a_response_with_ttl(&query, [192, 0, 2, 61], 60));

    std::fs::write(file.path(), "full:reload-hosts.test 192.0.2.300\n")
        .expect("corrupt hosts file");
    assert!(!try_reload_current(&control).await);
    let retained = service
        .resolve(&query, IngressProfile::Internal)
        .await
        .expect("retained hosts answer");
    assert_eq!(retained, replaced);
    assert_eq!(upstream.calls(), 0);
    assert!(control.is_datapath_healthy());
}

#[tokio::test]
async fn public_runtime_reload_preserves_policy_cache_then_changes_udp_and_tcp_transport() {
    let udp = spawn_udp_server([192, 0, 2, 20]).await;
    let tcp = spawn_tcp_server([192, 0, 2, 30]).await;
    let config = config_for_upstream(udp.address, DnsProtocol::Udp);
    let initial = spawn_udp_server([192, 0, 2, 10]).await;
    let control = control_plane(config.clone(), resources(&config, initial.address));
    let service = control.dns_service();
    let query = build_dns_query("reload.example", 1);

    let first = service
        .resolve(&query, IngressProfile::Internal)
        .await
        .expect("initial internal query");
    assert_eq!(first, a_response(&query, [192, 0, 2, 10]));

    reload_current(&control).await;
    let unchanged = service
        .resolve(&query, IngressProfile::Internal)
        .await
        .expect("unchanged-policy internal query");
    assert_eq!(unchanged, first);
    assert_eq!(udp.calls(), 0, "unchanged policy should reuse shared cache");

    let udp_response = service
        .resolve(
            &query,
            IngressProfile::Udp {
                advertised_size: 1232,
            },
        )
        .await
        .expect("UDP query");
    assert_eq!(udp_response, a_response(&query, [192, 0, 2, 10]));
    assert_eq!(
        initial.calls(),
        2,
        "ingress profiles must not share cache keys"
    );
    assert_eq!(
        udp.calls(),
        0,
        "unchanged reload retains the active transport"
    );

    let mut candidate = control.published().load().config.as_ref().clone();
    candidate.dns.cache.ttl = 301;
    reload_config(&control, candidate).await;
    let changed = service
        .resolve(&query, IngressProfile::Internal)
        .await
        .expect("changed-policy internal query");
    assert_eq!(changed, a_response_with_ttl(&query, [192, 0, 2, 20], 301));
    assert_eq!(udp.calls(), 1);

    let mut candidate = control.published().load().config.as_ref().clone();
    candidate.dns.cache.ttl = 302;
    candidate.dns.upstream[0].address = tcp.address.to_string();
    candidate.dns.upstream[0].protocol = DnsProtocol::Tcp;
    reload_config(&control, candidate).await;
    let tcp_query = build_dns_query("tcp.reload.example", 1);
    let tcp_response = service
        .resolve(&tcp_query, IngressProfile::Tcp)
        .await
        .expect("changed-policy TCP query");
    assert_eq!(
        tcp_response,
        a_response_with_ttl(&tcp_query, [192, 0, 2, 30], 302)
    );
    assert_eq!(tcp.calls(), 1);
    assert_eq!(initial.calls(), 2);
    assert!(control.is_datapath_healthy());
}

#[tokio::test]
async fn public_service_rejects_malformed_and_bypasses_cache_for_uncacheable_queries() {
    let config = Config::default();
    let upstream = spawn_udp_server([192, 0, 2, 40]).await;
    let service = dns::DnsService::standalone(resources(&config, upstream.address));
    assert!(
        service
            .resolve(&[0_u8; 5], IngressProfile::Api)
            .await
            .is_err()
    );
    assert_eq!(upstream.calls(), 0);

    let mut uncacheable = build_dns_query("uncacheable.example", 1);
    uncacheable[10..12].copy_from_slice(&1_u16.to_be_bytes());
    uncacheable.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 5, 0, 12, 0, 1, 0]);
    for _ in 0..2 {
        let reply = service
            .resolve(&uncacheable, IngressProfile::Api)
            .await
            .expect("uncacheable query still resolves");
        assert_eq!(
            honk_dns::wire::extract_ips_from_dns_response(&reply),
            [std::net::IpAddr::from([192, 0, 2, 40])]
        );
    }
    assert_eq!(upstream.calls(), 2);
}

#[tokio::test]
async fn flush_cancels_inflight_publication_without_cache_resurrection() {
    let config = Config::default();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let upstream =
        dns_surface_support::gated_udp([192, 0, 2, 50], entered.clone(), release.clone()).await;
    let service = dns::DnsService::standalone(resources(&config, upstream.address));
    let query = build_dns_query("flush.example", 1);
    let resolving = {
        let service = service.clone();
        let query = query.clone();
        tokio::spawn(async move { service.resolve(&query, IngressProfile::Internal).await })
    };
    entered.notified().await;

    assert!(!service.flush_cache().await.expect("in-memory flush"));
    release.notify_one();
    assert!(
        resolving.await.expect("resolution task").is_err(),
        "flush must cancel an operation from the previous publication epoch"
    );
    assert!(
        service.cache().snapshot(|_, _| true, 1).is_empty(),
        "cancelled response must not repopulate the cache"
    );
}
