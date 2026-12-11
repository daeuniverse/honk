use super::*;

#[tokio::test]
async fn udp_client_limit_cannot_consume_the_combined_query_ceiling() {
    let controller = controller_with_limit(
        Arc::new(SlowUpstream {
            calls: AtomicUsize::new(0),
            delay: Duration::ZERO,
            response: Vec::new(),
        }),
        usize::MAX,
    );
    let udp: Vec<_> = (0..super::super::MAX_UDP_CLIENT_QUERIES)
        .map(|index| {
            if index % 2 == 0 {
                controller.try_admit_query(true)
            } else {
                controller.admit_query_in(true, false)
            }
            .unwrap()
        })
        .collect();
    assert!(controller.try_admit_query(true).is_err());
    assert!(controller.admit_query_in(true, false).is_err());
    let tcp: Vec<_> = (0..2048 - super::super::MAX_UDP_CLIENT_QUERIES)
        .map(|index| {
            if index % 2 == 0 {
                controller.try_admit_query(false)
            } else {
                controller.admit_query_in(false, false)
            }
            .unwrap()
        })
        .collect();
    assert!(controller.try_admit_query(false).is_err());
    assert!(controller.admit_query_in(false, false).is_err());
    drop((udp, tcp));
}

#[tokio::test]
async fn native_log_captures_transparent_udp_completion_with_full_source() {
    let query = query_with_txid("example.com", 0x1111);
    let (controller, _) = test_controller(a_response(&query, [192, 0, 2, 5]), Duration::ZERO);
    let api = Arc::new(crate::observe::DnsRecorder::new(
        "udp-log".into(),
        std::sync::Weak::new(),
        true,
    ));
    controller.dns_service().observer.attach(&api);
    let source: SocketAddr = "[2001:db8::12]:53000".parse().unwrap();
    let admission = controller.try_admit_query(true).unwrap();
    controller
        .handle_udp_dns_admitted(
            &admission,
            &query,
            (source, "[::1]:53".parse().unwrap()),
            (
                honk_dns::query::validate_exact_dns_query(&query).unwrap(),
                None,
            ),
            crate::control::send_udp_reply_from_orig_dst,
            &|| false,
        )
        .await;
    let log = api.view();
    assert_eq!(log.len(), 1);
    assert_eq!(
        log[log.len() - 1].source.unwrap().to_string(),
        source.to_string()
    );
    assert_eq!(
        honk_dns::wire::extract_ips_from_dns_response(&log[log.len() - 1].response)[0].to_string(),
        "192.0.2.5"
    );
}

#[tokio::test]
async fn bound_datagram_reports_only_full_writes_as_delivered() {
    let query = query_with_txid("example.com", 7);
    let (dns, _) = test_controller(a_response(&query, [192, 0, 2, 7]), Duration::ZERO);
    for (short, status) in [(true, "delivery_failed"), (false, "delivered")] {
        let (observer, rows) = dns_flow_observer();
        let admission = dns.try_admit_query(true).unwrap();
        let session = DnsDatagramSession {
            data: &query,
            validated: honk_dns::query::validate_exact_dns_query(&query).unwrap(),
            client: "127.0.0.1:53000".parse().unwrap(),
            metadata: DnsRequestMeta::new(Some(std::net::Ipv4Addr::LOCALHOST.into()), None)
                .with_origin(honk_dns::query::DnsRequestOrigin::Bind),
            started: std::time::Instant::now(),
            audit: None,
        };
        observer
            .scope(session.complete(&dns, &admission, &|| false, async |wire| {
                assert!(wire.ends_with(&[192, 0, 2, 7]));
                Ok(wire.len() - usize::from(short))
            }))
            .await;
        let rows = rows.lock();
        let root = rows
            .iter()
            .rev()
            .find(|row| row.parent_lookup_id.is_none())
            .unwrap();
        assert_eq!(root.status, status);
        assert_eq!(root.error, short.then_some("client_send_failed"));
    }
}

#[tokio::test]
async fn retired_datagram_cancellation_is_not_a_client_send_failure() {
    let query = query_with_txid("example.com", 7);
    let (dns, _) = test_controller(a_response(&query, [192, 0, 2, 7]), Duration::ZERO);
    let (observer, rows) = dns_flow_observer();
    let recorder = Arc::new(crate::observe::DnsRecorder::new(
        "retired".into(),
        Default::default(),
        true,
    ));
    dns.dns_service().observer.attach(&recorder);
    let admission = dns.try_admit_query(true).unwrap();
    let session = DnsDatagramSession {
        data: &query,
        validated: honk_dns::query::validate_exact_dns_query(&query).unwrap(),
        client: "127.0.0.1:53000".parse().unwrap(),
        metadata: DnsRequestMeta::new(Some(std::net::Ipv4Addr::LOCALHOST.into()), None)
            .with_origin(honk_dns::query::DnsRequestOrigin::Bind),
        started: std::time::Instant::now(),
        audit: None,
    };
    let provider = dns.runtime_provider();
    let retired = std::sync::atomic::AtomicBool::new(false);
    observer
        .scope(session.complete(
            &dns,
            &admission,
            &|| retired.load(Ordering::Relaxed),
            async |_| {
                retired.store(true, Ordering::Relaxed);
                provider.begin_pause();
                std::future::pending().await
            },
        ))
        .await;
    assert!(retired.load(Ordering::Relaxed));
    assert!(
        !rows
            .lock()
            .iter()
            .any(|row| row.error == Some("client_send_failed"))
    );
    assert!(recorder.view().is_empty());
    drop(admission);
    provider.finish_pause().await.unwrap();
}

#[cfg(feature = "dns-syslog")]
#[tokio::test]
async fn transparent_udp_completion_is_exported_to_dns_syslog() {
    let (audit, mut worker, mut receiver) = crate::audit::tests::receiver().await;
    let query = query_with_txid("example.com", 0x2222);
    let (controller, _) = test_controller(a_response(&query, [192, 0, 2, 6]), Duration::ZERO);
    let source: SocketAddr = "192.0.2.9:53001".parse().unwrap();
    let validated = honk_dns::query::validate_exact_dns_query(&query).unwrap();
    let pending = audit.begin(&query, validated.ingress(), source);
    let admission = controller.try_admit_query(true).unwrap();
    controller
        .handle_udp_dns_admitted(
            &admission,
            &query,
            (source, "127.0.0.1:53".parse().unwrap()),
            (validated, pending),
            crate::control::send_udp_reply_from_orig_dst,
            &|| false,
        )
        .await;
    let event = crate::audit::tests::receive(&mut receiver).await;
    assert_eq!(event["result"], "response");
    assert_eq!(event["client_ip"], "192.0.2.9");
    assert_eq!(event["client_port"], 53001);
    assert_eq!(event["transport"], "udp");
    assert_eq!(event["answers"][0]["data"], "192.0.2.6");
    worker.shutdown().await;
}

#[tokio::test]
async fn admitted_transparent_udp_routes_by_client_source() {
    struct SourceRouteUpstream {
        calls: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl WireFixture for SourceRouteUpstream {
        async fn answer(&self, name: &str, raw: &[u8]) -> anyhow::Result<Vec<u8>> {
            self.calls.lock().expect("calls").push(name.to_string());
            let (domain, _) = honk_dns::wire::parse_dns_question(raw).expect("question");
            Ok(response_with_txid(
                &domain,
                u16::from_be_bytes([raw[0], raw[1]]),
            ))
        }
    }

    let mut config = honk_config::dns::DnsConfig::default();
    config.routing.request.rules = vec![honk_config::dns::DnsRequestRule {
        conditions: vec![honk_config::dns::DnsCond::Sip {
            not: false,
            cidrs: vec!["192.0.2.0/24".into()],
        }],
        action: honk_config::dns::DnsRequestAction::Upstream("selected".into()),
    }];
    config.routing.request.fallback =
        honk_config::dns::DnsRequestAction::Upstream("fallback".into());
    let upstream = Arc::new(SourceRouteUpstream {
        calls: std::sync::Mutex::new(Vec::new()),
    });
    let controller = controller_with_dns_config(upstream.clone(), &config);
    let query = query_with_txid("source.example", 0x5151);
    let validated = honk_dns::query::validate_exact_dns_query(&query).expect("valid query");
    let original_dst = "127.0.0.1:53".parse().expect("destination");

    for client_addr in ["192.0.2.10:53000", "198.51.100.10:53000"] {
        let admission = controller
            .try_admit_query(true)
            .expect("admit transparent UDP query");
        controller
            .handle_udp_dns_admitted(
                &admission,
                &query,
                (client_addr.parse().expect("client"), original_dst),
                (validated, None),
                crate::control::send_udp_reply_from_orig_dst,
                &|| false,
            )
            .await;
    }

    assert_eq!(
        upstream.calls.lock().expect("calls").as_slice(),
        ["selected", "fallback"]
    );
}

#[tokio::test]
async fn truncated_upstream_response_is_not_cached_or_projected() {
    let query = query_with_txid("example.com", 0x5151);
    let mut truncated = a_response(&query, [192, 0, 2, 10]);
    truncated[2..4].copy_from_slice(&0x8380_u16.to_be_bytes());
    let upstream = Arc::new(SlowUpstream {
        calls: AtomicUsize::new(0),
        delay: Duration::ZERO,
        response: truncated,
    });
    let directory = tempfile::tempdir().expect("cache directory");
    let database = Arc::new(crate::state::cache::CacheDb::in_dir(directory.path()));
    let persister = crate::dns::persist::DnsCachePersister::spawn(Arc::clone(&database));
    let forwarder = {
        let dns = honk_config::dns::DnsConfig::clone(&honk_config::dns::DnsConfig::default());
        crate::dns::fixtures::scripted(dns, upstream.clone())
    };
    let (controller, _ebpf) = projection_controller(forwarder);
    let cache = controller.cache();
    cache.set_positive_publication(Some(Box::new(persister.clone())));
    let runtime = controller.runtime_provider().try_acquire().unwrap();
    let snapshot = Arc::clone(runtime.runtime().routing_projection());
    let learned_ip = "192.0.2.10".parse().expect("learned IP");
    controller.routing_projection.submit(
        Arc::clone(&snapshot),
        crate::dns::projection::ProjectionObservation::Positive {
            domain: "example.com",
            family: honk_outbound::alive::IpVersion::V4,
            ips: &[learned_ip],
            expires_at: tokio::time::Instant::now() + Duration::from_secs(30),
            source: Default::default(),
        },
    );
    let projected = controller.project_routes(&snapshot);
    assert_eq!(projected.len(), 1);

    let outcome = controller
        .dns_service()
        .resolve_client_outcome_with_runtime(
            &runtime,
            &crate::observe::DnsTelemetry::new(
                &query,
                IngressProfile::Udp {
                    advertised_size: 1232,
                },
                false,
            ),
            DnsRequestMeta::EMPTY,
            None,
        )
        .await
        .expect("truncated outcome");
    assert_eq!(
        outcome.projection,
        honk_dns::outcome::ProjectionPermission::Retain
    );
    assert_eq!(outcome.answer.fresh.revision, None);
    controller.try_submit_projection(
        runtime.runtime(),
        &|| false,
        &outcome,
        tokio::time::Instant::now(),
    );
    drop(runtime);

    assert!(cache.snapshot(|_, _| true, 1).is_empty());
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
    let projected_again = controller.project_routes(&snapshot);
    assert_eq!(projected_again.len(), 1);
    assert_eq!(projected_again[0].0, projected[0].0);
    assert_eq!(projected_again[0].1.bitmap, projected[0].1.bitmap);
    persister.shutdown().await.expect("persistence shutdown");
    assert!(database.load_dns().expect("persisted rows").is_empty());
    controller.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn alias_failures_preserve_routing_projection() {
    use honk_config::dns::{DnsConfig, DnsRequestAction, DnsResponseAction};

    let mut request_reject = DnsConfig::default();
    request_reject.routing.request.fallback = DnsRequestAction::Reject;
    let mut response_reject = DnsConfig::default();
    response_reject.routing.response.fallback = DnsResponseAction::Reject;
    let hosts = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(hosts.path(), "full:example.com target.example\n").unwrap();
    let v4 = std::net::IpAddr::from([192, 0, 2, 10]);
    let v6 = std::net::IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10]);

    for (case, rcode, mut config) in [
        ("BADVERS", 16u16, DnsConfig::default()),
        ("extended low NXDOMAIN", 19, DnsConfig::default()),
        ("request rejection", 0, request_reject),
        ("response rejection", 0, response_reject),
    ] {
        config.hosts = vec![hosts.path().to_string_lossy().into_owned()];
        let mut response = if rcode == 0 {
            a_response(
                &query_with_txid("target.example", 0x5151),
                [198, 51, 100, 20],
            )
        } else {
            response_with_txid("target.example", 0x5151)
        };
        response[3] = (response[3] & 0xf0) | (rcode as u8 & 0x0f);
        response[10..12].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0, 0, 41, 4, 208, (rcode >> 4) as u8, 0, 0, 0, 0, 0]);
        let forwarder = {
            let mut dns = honk_config::dns::DnsConfig::clone(&config);
            dns.cache.enabled = false;
            dns.cache.max_size = 8;
            crate::dns::fixtures::scripted(
                dns,
                Arc::new(SlowUpstream {
                    calls: AtomicUsize::new(0),
                    delay: Duration::ZERO,
                    response,
                }),
            )
        };
        let (controller, _) = projection_controller(forwarder);
        let runtime = controller.runtime_provider().current();
        let snapshot = Arc::clone(runtime.routing_projection());
        for (family, ip) in [
            (honk_outbound::alive::IpVersion::V4, v4),
            (honk_outbound::alive::IpVersion::V6, v6),
        ] {
            controller.routing_projection.submit(
                Arc::clone(&snapshot),
                crate::dns::projection::ProjectionObservation::Positive {
                    domain: "example.com",
                    family,
                    ips: &[ip],
                    expires_at: tokio::time::Instant::now() + Duration::from_secs(30),
                    source: crate::dns::projection::ProjectionSource::Fresh,
                },
            );
        }
        let mut query = query_with_txid("example.com", 0x5151);
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        let reply = controller
            .answer_query_for_test(
                &query,
                DnsRequestMeta::EMPTY,
                IngressProfile::Udp {
                    advertised_size: 1232,
                },
            )
            .await;
        assert_eq!(&reply[10..12], &1u16.to_be_bytes(), "{case}: OPT response");
        assert_eq!(
            (u16::from(reply[reply.len() - 6]) << 4) | u16::from(reply[3] & 0x0f),
            rcode,
            "{case}: response code"
        );
        let projected = controller
            .project_routes(&snapshot)
            .into_iter()
            .map(|(ip, _)| ip)
            .collect::<Vec<_>>();
        assert_eq!(projected, [v4, v6], "{case}: prior routing ownership");
        controller.shutdown(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn projection_follows_query_family_until_nxdomain() {
    struct QtypeUpstream;

    #[async_trait::async_trait]
    impl WireFixture for QtypeUpstream {
        async fn answer(&self, _name: &str, raw: &[u8]) -> anyhow::Result<Vec<u8>> {
            let (_, qtype) = honk_dns::wire::parse_dns_question(raw).expect("question");
            if qtype == 1 {
                return Ok(a_response(raw, [192, 0, 2, 10]));
            }
            let mut reply = raw.to_vec();
            reply[2] = 0x81;
            reply[3] = if qtype == 16 { 0x83 } else { 0x80 };
            Ok(reply)
        }
    }

    let forwarder = {
        let mut dns = honk_config::dns::DnsConfig::clone(&Default::default());
        dns.cache.max_size = 8;
        crate::dns::fixtures::scripted(dns, Arc::new(QtypeUpstream))
    };
    let (controller, _ebpf) = projection_controller(forwarder);
    let snapshot = Arc::clone(
        controller
            .runtime_provider()
            .try_acquire()
            .unwrap()
            .runtime()
            .routing_projection(),
    );
    let v4 = std::net::IpAddr::from([192, 0, 2, 10]);
    let v6 = std::net::IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10]);
    controller.routing_projection.submit(
        Arc::clone(&snapshot),
        crate::dns::projection::ProjectionObservation::Positive {
            domain: "example.com",
            family: honk_outbound::alive::IpVersion::V6,
            ips: &[v6],
            expires_at: tokio::time::Instant::now() + Duration::from_secs(30),
            source: Default::default(),
        },
    );
    // The A answer, HTTPS NODATA and AAAA NODATA a dual-stack browser sees,
    // then NXDOMAIN for an unrelated type.
    for (qtype, rcode, expected) in [
        (1, 0, &[v4, v6][..]),
        (65, 0, &[v4, v6]),
        (28, 0, &[v4]),
        (16, 3, &[]),
    ] {
        let reply = controller
            .answer_query_for_test(
                &honk_dns::wire::build_dns_query("example.com", qtype),
                DnsRequestMeta::EMPTY,
                IngressProfile::Internal,
            )
            .await;
        assert_eq!(reply[3] & 0x0f, rcode, "QTYPE {qtype} reply");
        let projected = controller
            .project_routes(&snapshot)
            .into_iter()
            .map(|(ip, _)| ip)
            .collect::<Vec<_>>();
        assert_eq!(projected, expected, "after QTYPE {qtype}");
    }
    controller.shutdown(Duration::from_secs(1)).await;
}

async fn assert_uncacheable_positive_projection(
    response: Vec<u8>,
    config: &honk_config::dns::DnsConfig,
    projection_ttl: u64,
) {
    let query = query_with_txid("example.com", 0x5151);
    let ip = [192, 0, 2, 77];
    let upstream = Arc::new(SlowUpstream {
        calls: AtomicUsize::new(0),
        delay: Duration::ZERO,
        response: response.clone(),
    });
    let forwarder = {
        let mut dns = honk_config::dns::DnsConfig::clone(config);
        dns.cache.ttl = 0;
        dns.cache.max_size = 16;
        crate::dns::fixtures::scripted(dns, upstream.clone())
    };
    let (controller, ebpf) = projection_controller(forwarder);
    for _ in 0..2 {
        let wire = controller
            .answer_query_for_test(&query, DnsRequestMeta::EMPTY, IngressProfile::Internal)
            .await;
        assert_eq!(
            wire, response,
            "projection must not rewrite the returned TTLs"
        );
    }
    assert_eq!(
        upstream.calls.load(Ordering::SeqCst),
        2,
        "must not cache the answer"
    );

    tokio::time::sleep(Duration::from_millis(10)).await;
    let entries = ebpf.read().await.projection_map_snapshot();
    assert_eq!(
        entries.len(),
        1,
        "accepted answer lost its DNS domain projection"
    );
    assert_eq!(
        entries[0].0,
        crate::ebpf::maps::lpm_key_bytes(&crate::ebpf::maps::ip_addr_to_lpm_key(ip.into()))
    );
    assert_eq!(entries[0].1.bitmap, [1, 0, 0, 0, 0, 0, 0, 0]);

    tokio::time::sleep(Duration::from_secs(projection_ttl - 1)).await;
    let retained = ebpf.read().await.projection_map_snapshot();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].0, entries[0].0);
    assert_eq!(retained[0].1.bitmap, entries[0].1.bitmap);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(ebpf.read().await.projection_map_snapshot().is_empty());
    controller.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn uncacheable_zero_ttl_answer_keeps_routing_projection() {
    let query = query_with_txid("example.com", 0x5151);
    let mut response = a_response(&query, [192, 0, 2, 77]);
    honk_dns::ttl::rewrite_answer_ttls(&mut response, 0);
    assert_uncacheable_positive_projection(response, &Default::default(), 60).await;
}

#[tokio::test(start_paused = true)]
async fn uncacheable_zero_ttl_additional_keeps_routing_projection() {
    let query = query_with_txid("example.com", 0x5151);
    let mut response = a_response(&query, [192, 0, 2, 77]);
    honk_dns::ttl::rewrite_answer_ttls(&mut response, 300);
    response[10..12].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 88]);
    assert_uncacheable_positive_projection(response, &Default::default(), 300).await;
}

#[tokio::test(start_paused = true)]
async fn uncacheable_fixed_zero_keeps_routing_projection() {
    let query = query_with_txid("example.com", 0x5151);
    let mut response = a_response(&query, [192, 0, 2, 77]);
    honk_dns::ttl::rewrite_answer_ttls(&mut response, 300);
    let mut config = honk_config::dns::DnsConfig::default();
    config.fixed_domain_ttl.insert("example.com".into(), 0);
    assert_uncacheable_positive_projection(response, &config, 300).await;
}

#[tokio::test]
async fn project_off_preserves_installed_owner() {
    let dns = honk_config::parser::parse_dae_config(
        "dns {\n routing { fallback: reply(192.0.2.88) -> project(off) }\n}",
    )
    .unwrap()
    .dns;
    let fw = crate::dns::DnsResources::for_config(&dns).unwrap();
    let (controller, _) = projection_controller(fw);
    let runtime = controller.runtime_provider().current();
    let snapshot = runtime.routing_projection();
    let old = std::net::IpAddr::from([192, 0, 2, 1]);
    controller.routing_projection.submit(
        snapshot.clone(),
        crate::dns::projection::ProjectionObservation::Positive {
            domain: "example.com",
            family: honk_outbound::alive::IpVersion::V4,
            ips: &[old],
            expires_at: tokio::time::Instant::now() + Duration::from_secs(60),
            source: Default::default(),
        },
    );
    let wire = controller
        .answer_query_for_test(
            &honk_dns::wire::build_dns_query("example.com", 1),
            DnsRequestMeta::EMPTY,
            IngressProfile::Tcp,
        )
        .await;
    assert_eq!(
        honk_dns::wire::extract_ips_from_dns_response(&wire),
        [std::net::IpAddr::from([192, 0, 2, 88])]
    );
    assert_eq!(
        controller
            .project_routes(snapshot)
            .into_iter()
            .map(|(ip, _)| ip)
            .collect::<Vec<_>>(),
        [old]
    );
    controller.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn verification_has_one_policy_root_and_no_client_projection() {
    use honk_config::dns::{DnsCond, DnsConfig, DnsRequestAction, DnsRequestRule, DnsStrategy};
    use honk_dns::response::{make_address_response, response_rcode};
    struct Peer(AtomicUsize);
    #[async_trait::async_trait]
    impl WireFixture for Peer {
        async fn answer(&self, name: &str, query: &[u8]) -> anyhow::Result<Vec<u8>> {
            assert_eq!(name, "default");
            let n = self.0.fetch_add(1, Ordering::Relaxed);
            let q = honk_dns::query::QueryContext::parse(query)?;
            Ok(make_address_response(
                query,
                &q,
                &[std::net::IpAddr::from([192, 0, 2, 77 + n as u8])],
                60,
            ))
        }
    }
    let mut config = DnsConfig {
        strategy: DnsStrategy::Ipv4Only,
        ..Default::default()
    };
    config.routing.request.rules = vec![DnsRequestRule {
        conditions: vec![DnsCond::Sip {
            not: false,
            cidrs: vec!["192.0.2.1/32".into()],
        }],
        action: DnsRequestAction::AsIs,
    }];
    config.routing.request.fallback = DnsRequestAction::Upstream("default".into());
    let peer = Arc::new(Peer(AtomicUsize::new(0)));
    let (controller, backend) =
        projection_controller(crate::dns::fixtures::scripted(config, peer.clone()));
    let native = crate::observe::test_support::observation(&Default::default());
    native.flows.set_recording(true);
    native.dns.set_recording(true);
    let service = &controller.dns_service;
    service.observer.attach(&native.dns);
    let source = "192.0.2.1:12000".parse().unwrap();
    let expected = std::net::IpAddr::from([192, 0, 2, 77]);
    let flow = native
        .flows
        .begin(
            crate::observe::vocab::Network::Udp,
            source,
            "192.0.2.77:443".parse().unwrap(),
        )
        .unwrap();
    let flow = Arc::new(flow);
    let observer = flow.observer(1, None, "domain_verification").unwrap();
    let (addresses, used) = observer
        .scope(service.verification_answers("example.com", source, expected))
        .await
        .unwrap();
    assert!(used);
    assert_eq!(addresses.ipv4, [expected]);
    let detail = native.flows.test_detail(flow.id());
    let steps = detail["trace"]["steps"].as_array().unwrap();
    let roots: Vec<_> = steps
        .iter()
        .filter(|s| s["stage"] == "dns" && s["data"]["parent_lookup_id"].is_null())
        .map(|s| &s["data"])
        .collect();
    assert_eq!(
        roots.len(),
        2,
        "one started and one terminal root: {roots:?}"
    );
    assert_eq!(roots[0]["status"], "started");
    assert_eq!(roots[1]["status"], "succeeded");
    assert_eq!(roots[0]["lookup_id"], roots[1]["lookup_id"]);
    {
        let rows = native.dns.view();
        assert_eq!(rows.len(), 1);
        assert_eq!(response_rcode(&rows[0].response), Ok(0));
    }
    assert!(backend.read().await.projection_map_snapshot().is_empty());
    let wire = query_with_txid("example.com", 0x4401);
    let answer = controller
        .answer_query_for_test(&wire, DnsRequestMeta::EMPTY, IngressProfile::Internal)
        .await;
    let client_answer = std::net::IpAddr::from([192, 0, 2, 78]);
    assert_eq!(
        honk_dns::wire::extract_ips_from_dns_response(&answer),
        [client_answer]
    );
    assert_eq!(peer.0.load(Ordering::Relaxed), 2);
    crate::dns::projection::flush_for_test(&controller.routing_projection(), &backend).await;
    let rows = backend.read().await.projection_map_snapshot();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].0,
        crate::ebpf::maps::lpm_key_bytes(&crate::ebpf::maps::ip_addr_to_lpm_key(client_answer))
    );
}
