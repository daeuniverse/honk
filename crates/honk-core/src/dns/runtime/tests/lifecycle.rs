use super::*;
use crate::dns::runtime::DnsPauseError;
use crate::dns::service::DnsService;
use crate::dns::upstream_pool::UpstreamPool;
use honk_config::dns::DnsUpstream;
use honk_config::types::DnsProtocol;
use honk_dns::query::IngressProfile;
use honk_dns::wire::build_dns_query;
use tokio::io::AsyncReadExt;

fn wire_runtime(
    generation: u64,
    address: std::net::SocketAddr,
    protocol: DnsProtocol,
) -> (Arc<DnsRuntime>, Arc<UpstreamPool>) {
    let mut config = Config::default();
    config.dns.routing.fallback = "default".to_owned();
    config.dns.upstream = vec![DnsUpstream {
        name: "default".to_owned(),
        address: address.to_string(),
        protocol,
        tls_server_name: None,
        outbound: None,
    }];
    let pool = Arc::new(UpstreamPool::new(&config.dns.upstream).unwrap());
    let forwarder = crate::dns::fixtures::bound(config.dns, pool.clone());
    let router = Arc::new(Router::new(&[], "direct").unwrap());
    (
        DnsRuntime::new(DnsRuntimeParts {
            generation: RuntimeGeneration::new(generation),
            resources: forwarder,
            routing_projection: Arc::new(RoutingProjectionSnapshot::new(generation, router)),
            outbound_runtime: None,
            transport: pool.clone(),
        }),
        pool,
    )
}

fn answer(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    response.extend_from_slice(&ip);
    response
}

#[tokio::test]
async fn pause_wins_over_query_completion_but_not_completed_reply() {
    for reply in [false, true] {
        let (current, _) = runtime(1, 0);
        let provider = DnsServiceProvider::new(current);
        let lease = provider.try_acquire().unwrap();
        let operation = async {
            provider.begin_pause();
        };
        let result = if reply {
            lease.run_reply(operation).await
        } else {
            lease.run(std::pin::pin!(operation)).await
        };
        assert_eq!(result.is_err(), !reply, "reply={reply}");
        drop(lease);
        provider.finish_pause().await.unwrap();
    }
}

#[tokio::test]
async fn pause_closes_wire_query_but_waits_for_its_lease() {
    let Some(bootstrap_peer) = crate::dns::fixtures::bootstrap_peer().await else {
        return;
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (entered, wire_entered) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let size = stream.read_u16().await.unwrap();
        let mut query = vec![0; usize::from(size)];
        stream.read_exact(&mut query).await.unwrap();
        entered.send(()).unwrap();
        assert_eq!(
            stream.read(&mut [0; 1]).await.unwrap(),
            0,
            "paused DNS socket closes at peer"
        );
    });
    let (old, _) = wire_runtime(1, address, DnsProtocol::Tcp);
    let cache = old.cache();
    let wire = build_dns_query("saved.example", 1);
    let saved = answer(&wire, [192, 0, 2, 1]);
    let key = old
        .resources()
        .pipeline
        .cache_key(
            &honk_dns::query::QueryContext::parse(&wire).unwrap(),
            old.resources()
                .pipeline
                .resolve_cache_id("default")
                .unwrap(),
            Default::default(),
        )
        .unwrap();
    crate::dns::fixtures::put(&cache, &key, saved.clone());
    let provider = Arc::new(DnsServiceProvider::new(Arc::clone(&old)));
    let service = DnsService::with_provider(Arc::clone(&provider));
    provider.enable_lifecycle();
    let lease = provider.try_acquire().unwrap();
    let release = Arc::new(Notify::new());
    let query_release = Arc::clone(&release);
    let (cancelled, cancellation) = tokio::sync::oneshot::channel();
    let query_service = service.clone();
    let query = tokio::spawn(async move {
        let result = query_service
            .resolve_client_outcome_with_runtime(
                &lease,
                &crate::observe::DnsTelemetry::new(
                    &build_dns_query("blocked.example", 1),
                    IngressProfile::Api,
                    false,
                ),
                honk_dns::query::DnsRequestMeta::EMPTY,
                None,
            )
            .await;
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&result.unwrap_err()),
            Some(honk_outbound::proxy::PacketRejection::Cancelled)
        );
        cancelled.send(()).unwrap();
        query_release.notified().await;
        drop(lease);
    });
    tokio::time::timeout(Duration::from_secs(2), wire_entered)
        .await
        .unwrap()
        .unwrap();
    provider.begin_pause();
    tokio::time::timeout(Duration::from_secs(2), cancellation)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), peer)
        .await
        .unwrap()
        .unwrap();
    let mut waiting = Box::pin(provider.finish_pause());
    assert!(
        futures::poll!(waiting.as_mut()).is_pending(),
        "socket closure is not lease completion"
    );
    drop(waiting);
    assert_eq!(old.lease_count(), 1);
    assert!(provider.try_acquire().is_err());
    assert!(service.resolve_name("paused.example").await.is_err());
    assert!(
        service
            .resolve_name_for_source("paused.example", "192.0.2.1:53".parse().unwrap())
            .await
            .is_err()
    );
    assert!(matches!(
        service
            .diagnostic(
                "paused.example",
                &[1],
                &crate::dns::service::name_resolution::diagnostic::DiagnosticOptions::default(),
                tokio::time::Instant::now() + Duration::from_secs(1)
            )
            .await,
        Err(crate::dns::service::name_resolution::diagnostic::DiagnosticError::Unavailable)
    ));
    assert_eq!(
        bootstrap_peer
            .try_recv_from(&mut [0; 512])
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    release.notify_one();
    query.await.unwrap();
    provider.finish_pause().await.unwrap();
    assert_eq!(old.lease_count(), 0);
    assert!(Arc::ptr_eq(&cache, &service.cache()));
    assert_eq!(
        service
            .cache()
            .lookup(&key, tokio::time::Instant::now())
            .unwrap()
            .0
            .template
            .bytes(),
        saved
    );
    service.flush_cache().await.unwrap();
    assert!(cache.snapshot(|_, _| true, 1).is_empty());
}

#[tokio::test]
async fn pause_cancels_bootstrap_fallback_under_the_original_query_lease() {
    let (current, _) = runtime(1, 0);
    let provider = Arc::new(DnsServiceProvider::new(Arc::clone(&current)));
    provider.enable_lifecycle();
    let service = DnsService::with_provider(Arc::clone(&provider));
    let Some(server) = crate::dns::fixtures::bootstrap_peer().await else {
        return;
    };
    let query = tokio::spawn(async move { service.resolve_name("fallback.example").await });
    let mut wire = [0; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut wire))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        honk_dns::wire::parse_dns_question(&wire[..n])
            .unwrap()
            .0
            .trim_end_matches('.'),
        "fallback.example"
    );
    assert_eq!(current.lease_count(), 1);
    provider.begin_pause();
    let error = query.await.unwrap().unwrap_err();
    assert_eq!(
        honk_outbound::proxy::packet_rejection(&error),
        Some(honk_outbound::proxy::PacketRejection::Cancelled)
    );
    provider.finish_pause().await.unwrap();
    assert_eq!(current.lease_count(), 0);
}

fn node_host_runtime(generation: u64) -> (tempfile::NamedTempFile, Arc<DnsRuntime>) {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        file.path(),
        "full:literal-alias.example literal.example\n\
         full:literal.example 192.0.2.80\n\
         full:bootstrap-alias.example bootstrap-target.example\n",
    )
    .unwrap();
    let mut dns = honk_config::parser::parse_dae_config(
        "dns {\n routing {\n  request {\n   subtag(MyAirport) -> providerdoh\n  }\n }\n}\n",
    )
    .unwrap()
    .dns;
    dns.hosts = vec![file.path().to_string_lossy().into_owned()];
    let forwarder = {
        let mut dns = honk_config::dns::DnsConfig::clone(&dns);
        dns.cache.max_size = 8;
        let mut r = crate::dns::fixtures::scripted(dns, Arc::new(UnusedPool));
        let tags: std::collections::HashMap<String, Vec<String>> =
            [("node.example".to_owned(), vec!["MyAirport".to_owned()])].into();
        let hosts = crate::dns::node_host::compile(
            tags.into_iter().map(|(h, t)| (h, Some(t))).collect(),
            &r.pipeline,
        );
        Arc::get_mut(&mut r).unwrap().node_hosts = hosts;
        r
    };
    let runtime = DnsRuntime::new(DnsRuntimeParts {
        generation: RuntimeGeneration::new(generation),
        resources: forwarder,
        routing_projection: Arc::new(RoutingProjectionSnapshot::new(
            generation,
            Arc::new(Router::new(&[], "direct").unwrap()),
        )),
        outbound_runtime: None,
        transport: Arc::new(ObservedTransport::default()),
    });
    (file, runtime)
}

#[tokio::test]
async fn paused_and_stopped_dns_refuse_literal_and_bootstrap_aliases() {
    if crate::test_support::run_exact_in_child(
        "HONK_ALIAS_ADMISSION_TEST_CHILD",
        "dns::runtime::tests::lifecycle::paused_and_stopped_dns_refuse_literal_and_bootstrap_aliases",
    ) {
        return;
    }
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    honk_outbound::bootstrap::set_global(BootstrapResolver::parse(&format!(
        "udp://{}",
        server.local_addr().unwrap()
    )));
    for stopped in [false, true] {
        let (_file, current) = node_host_runtime(1);
        let provider = Arc::new(DnsServiceProvider::new(Arc::clone(&current)));
        provider.enable_lifecycle();
        let service = DnsService::with_provider(Arc::clone(&provider));
        honk_outbound::bootstrap::set_node_host_resolver(Some(crate::dns::node_host::resolver(
            &service,
        )));
        if stopped {
            provider.shutdown().await;
        } else {
            provider.begin_pause();
        }
        for host in ["literal-alias.example", "bootstrap-alias.example"] {
            let error = service.resolve_node_host(host).await.unwrap_err();
            assert_eq!(
                honk_outbound::proxy::packet_rejection(&error),
                Some(honk_outbound::proxy::PacketRejection::Cancelled),
                "host={host}, stopped={stopped}: {error:#}"
            );
            let error = honk_outbound::bootstrap::resolve(host).await.unwrap_err();
            assert_eq!(
                honk_outbound::proxy::packet_rejection(&anyhow::Error::new(error)),
                Some(honk_outbound::proxy::PacketRejection::Cancelled)
            );
        }
        for unclaimed in [
            "literal.example",
            "bootstrap-target.example",
            "other.example",
        ] {
            assert!(
                service
                    .resolve_node_host(unclaimed)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        provider.finish_pause().await.unwrap();
        assert_eq!(current.lease_count(), 0);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(20), server.recv_from(&mut [0; 512]))
            .await
            .is_err(),
        "refused aliases must not start bootstrap or fall back to their original names"
    );
    honk_outbound::bootstrap::set_node_host_resolver(None);
    honk_outbound::bootstrap::set_global(None);
}

#[tokio::test]
async fn pinned_probe_fallback_ends_when_its_dns_lease_is_cancelled() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_file, current) = node_host_runtime(1);
    let provider = Arc::new(DnsServiceProvider::new(current.clone()));
    provider.enable_lifecycle();
    let service = DnsService::with_provider(provider.clone());
    let resolver = BootstrapResolver::parse(&server.local_addr().unwrap().to_string());
    let pinned = service.pin_name_resolution(resolver).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        let held = current
            .query_limit
            .try_acquire_many(current.query_limit.available_permits() as u32)
            .unwrap();
        let error = pinned
            .resolve_node_server("bootstrap-alias.example", false)
            .await
            .unwrap_err();
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&error),
            Some(honk_outbound::proxy::PacketRejection::Capacity)
        );
        assert_eq!(
            server.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(held);
        let query = tokio::spawn(async move {
            pinned
                .resolve_node_server("bootstrap-alias.example", false)
                .await
        });
        for _ in 0..2 {
            let mut wire = [0; 512];
            let (n, _) = server.recv_from(&mut wire).await.unwrap();
            let (name, _) = honk_dns::wire::parse_dns_question(&wire[..n]).unwrap();
            assert_eq!(name.trim_end_matches('.'), "bootstrap-target.example");
        }
        provider.begin_pause();
        let error = query.await.unwrap().unwrap_err();
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&error),
            Some(honk_outbound::proxy::PacketRejection::Cancelled)
        );
        provider.finish_pause().await.unwrap();
        assert_eq!(current.lease_count(), 0);
    })
    .await
    .expect("pause must cancel an unanswered captured bootstrap lookup");
}

#[tokio::test]
async fn hosts_alias_bootstrap_uses_target_and_pause_cancels_admitted_query() {
    if crate::test_support::run_exact_in_child(
        "HONK_ALIAS_BOOTSTRAP_TEST_CHILD",
        "dns::runtime::tests::lifecycle::hosts_alias_bootstrap_uses_target_and_pause_cancels_admitted_query",
    ) {
        return;
    }
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    honk_outbound::bootstrap::set_global(BootstrapResolver::parse(&format!(
        "udp://{}",
        server.local_addr().unwrap()
    )));
    let (entered, arrived) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let mut queries = Vec::new();
        let mut pending = Vec::new();
        for index in 0..4 {
            let mut wire = [0; 512];
            let (length, address) = server.recv_from(&mut wire).await.unwrap();
            let wire = &wire[..length];
            let query = honk_dns::query::QueryContext::parse(wire).unwrap();
            let qtype = query.qtype().unwrap().get();
            queries.push((query.qname().unwrap().to_domain_name().unwrap(), qtype));
            let response = if qtype == 1 {
                answer(wire, [192, 0, 2, 91])
            } else {
                honk_dns::response::make_empty_response(wire, &query)
            };
            if index < 2 {
                server.send_to(&response, address).await.unwrap();
            } else {
                pending.push((response, address));
            }
        }
        entered.send(queries).unwrap();
        released.await.unwrap();
        for (response, address) in pending {
            server.send_to(&response, address).await.unwrap();
        }
        assert_eq!(
            server.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "cancelled alias resolution must not issue a fallback query"
        );
    });
    let (_file, current) = node_host_runtime(1);
    let provider = Arc::new(DnsServiceProvider::new(Arc::clone(&current)));
    provider.enable_lifecycle();
    let service = DnsService::with_provider(Arc::clone(&provider));
    honk_outbound::bootstrap::set_node_host_resolver(Some(crate::dns::node_host::resolver(
        &service,
    )));
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(2),
            honk_outbound::bootstrap::resolve("bootstrap-alias.example"),
        )
        .await
        .unwrap()
        .unwrap(),
        [std::net::IpAddr::from([192, 0, 2, 91])]
    );
    let query = tokio::spawn(honk_outbound::bootstrap::resolve("bootstrap-alias.example"));
    let mut queries = tokio::time::timeout(Duration::from_secs(2), arrived)
        .await
        .unwrap()
        .unwrap();
    queries.sort_unstable();
    assert_eq!(
        queries,
        [1, 1, 28, 28].map(|qtype| ("bootstrap-target.example".to_owned(), qtype))
    );
    provider.begin_pause();
    release.send(()).unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), query)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(
        honk_outbound::proxy::packet_rejection(&anyhow::Error::new(error)),
        Some(honk_outbound::proxy::PacketRejection::Cancelled)
    );
    provider.finish_pause().await.unwrap();
    assert_eq!(current.lease_count(), 0);
    peer.await.unwrap();
    honk_outbound::bootstrap::set_node_host_resolver(None);
    honk_outbound::bootstrap::set_global(None);
}

#[tokio::test]
async fn paused_dns_fails_claimed_node_hosts_and_reload_releases_them() {
    let (_file, current) = node_host_runtime(1);
    let provider = Arc::new(DnsServiceProvider::new(current));
    provider.enable_lifecycle();
    let service = DnsService::with_provider(Arc::clone(&provider));
    let hook = crate::dns::node_host::resolver(&service);
    assert!(hook.lookup("node.example").is_some());

    // A paused runtime still decides the claim: only claimed hosts fail, and
    // they never reach bootstrap.
    provider.begin_pause();
    assert!(hook.lookup("node.example").is_some());
    let error = service.resolve_node_host("node.example").await.unwrap_err();
    assert!(
        honk_outbound::proxy::packet_rejection(&error).is_some(),
        "{error:#}"
    );
    assert!(hook.lookup("other.example").is_none());
    assert!(
        service
            .resolve_node_host("other.example")
            .await
            .unwrap()
            .is_none()
    );
    provider.finish_pause().await.unwrap();

    let (_replacement_file, current) = node_host_runtime(1);
    let provider = Arc::new(DnsServiceProvider::new(current));
    let service = DnsService::with_provider(Arc::clone(&provider));
    let hook = crate::dns::node_host::resolver(&service);
    provider.publish(runtime(2, 0).0);
    assert!(hook.lookup("node.example").is_none());
    assert!(
        service
            .resolve_node_host("node.example")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn pause_retains_evicted_lease_cleanup_and_deadline_failure_after_wait_cancellation() {
    let transport = Arc::new(BlockingTransport::default());
    let oldest = prefetch_runtime(Arc::clone(&transport));
    let provider = DnsServiceProvider::with_deadline(Arc::clone(&oldest), Duration::from_secs(1));
    let lease = provider.try_acquire().unwrap();
    oldest
        .resources()
        .prefetch(&["background.example".to_owned()]);
    transport.entered.notified().await;
    for generation in 2..=6 {
        provider.publish(runtime(generation, 0).0);
    }
    provider.begin_pause();
    let mut waiting = Box::pin(provider.finish_pause());
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    drop(waiting);
    tokio::time::advance(Duration::from_secs(2)).await;
    drop(lease);
    assert!(matches!(
        provider.finish_pause().await,
        Err(DnsPauseError::Deadline)
    ));
    assert_eq!(oldest.lease_count(), 0);
    assert_eq!(transport.query_drop_order.load(Ordering::Acquire), 1);
    assert_eq!(transport.close_order.load(Ordering::Acquire), 2);
    provider.shutdown().await;
}

#[tokio::test]
async fn cleanup_task_failure_does_not_acknowledge_pause() {
    struct FailedTransport;
    #[async_trait]
    impl RuntimeTransport for FailedTransport {
        async fn close(&self) {
            panic!("injected DNS transport cleanup failure");
        }
    }
    let (mut current, _) = runtime(1, 0);
    Arc::get_mut(&mut current).unwrap().parts.transport = Arc::new(FailedTransport);
    let provider = DnsServiceProvider::new(current);
    provider.begin_pause();
    assert!(matches!(
        provider.finish_pause().await,
        Err(DnsPauseError::TaskFailed)
    ));
    assert!(matches!(
        provider.finish_pause().await,
        Err(DnsPauseError::TaskFailed)
    ));
    assert!(provider.try_acquire().is_err());
}

#[tokio::test]
async fn pause_joins_started_blocking_lookup_work_after_waiter_cancellation() {
    let (current, _) = runtime(1, 0);
    let provider = DnsServiceProvider::new(Arc::clone(&current));
    provider.enable_lifecycle();
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let finished = Arc::clone(&completed);
    current
        .network_tasks()
        .spawn_blocking(move || {
            entered.send(()).unwrap();
            blocked.recv().unwrap();
            finished.store(true, Ordering::Release);
        })
        .expect("live DNS owner admits blocking lookup work");
    started.await.unwrap();
    provider.begin_pause();
    let mut waiting = Box::pin(provider.finish_pause());
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    drop(waiting);
    assert!(!completed.load(Ordering::Acquire));
    release.send(()).unwrap();
    provider.finish_pause().await.unwrap();
    assert!(completed.load(Ordering::Acquire));
    assert!(
        current
            .network_tasks()
            .spawn_blocking(|| {
                panic!("closed DNS owner must not start a new system lookup");
            })
            .is_none()
    );
}
