use super::*;

#[cfg(all(feature = "embedded", packet_datapath, target_os = "linux"))]
#[tokio::test]
async fn embedded_aaaa_withdraws_only_the_ipv6_fact() {
    use crate::dns::runtime::{
        DnsRuntime, DnsRuntimeParts, RoutingProjectionSnapshot, RuntimeGeneration,
    };
    let query = honk_dns::wire::build_dns_query("example.com", 28);
    let v6: std::net::Ipv6Addr = "2001:db8::17".parse().unwrap();
    let v4: std::net::IpAddr = [192, 0, 2, 17].into();
    let mut answer = query.clone();
    answer[2..4].copy_from_slice(&[0x81, 0x80]);
    answer[7] = 1;
    answer.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
    answer.extend_from_slice(&v6.octets());
    let (controller, upstream) = test_controller(answer, Duration::ZERO);
    let router = host_dns_test_router();
    let snapshot = Arc::new(RoutingProjectionSnapshot::new(1, router.clone()));
    controller
        .runtime_provider()
        .publish(DnsRuntime::new(DnsRuntimeParts {
            generation: RuntimeGeneration::new(1),
            resources: controller.resources(),
            routing_projection: snapshot.clone(),
            outbound_runtime: None,
            transport: Arc::new(NoopRuntimeTransport),
        }));
    let projection = controller.routing_projection();
    projection
        .prepare_snapshot_publication()
        .commit(snapshot.clone(), None);
    let fact = |ip| {
        projection
            .packet_domain_bitmap(ip, &router, 1)
            .unwrap()
            .bitmap
    };
    let admission = controller.admit_query_in(false, true).unwrap();
    let ips = [v4];
    assert!(projection.try_submit(
        &|| false,
        &snapshot,
        crate::dns::projection::ProjectionObservation::Positive {
            domain: "example.com",
            family: honk_outbound::alive::IpVersion::V4,
            ips: &ips,
            expires_at: tokio::time::Instant::now() + Duration::from_secs(60),
            source: crate::dns::projection::ProjectionSource::Fresh,
        }
    ));
    let telemetry = crate::observe::DnsTelemetry::new(&query, IngressProfile::Tcp, false);
    let result = controller
        .answer_query(&admission, &telemetry, DnsRequestMeta::EMPTY, &|| false)
        .await
        .unwrap();
    assert!(result.wire().ends_with(&v6.octets()));
    assert!(fact(v6.into()).is_some());
    assert!(fact(v4).is_some());
    drop(admission);

    let before = upstream.calls.load(Ordering::Relaxed);
    controller
        .dns_service()
        .suppress_client_aaaa
        .store(true, Ordering::Relaxed);
    let admission = controller.admit_query_in(false, true).unwrap();
    let result = controller
        .answer_query(&admission, &telemetry, DnsRequestMeta::EMPTY, &|| false)
        .await
        .unwrap();
    assert_eq!(&result.wire()[6..8], &[0, 0]);
    assert!(fact(v6.into()).is_none());
    assert!(fact(v4).is_some());
    assert_eq!(upstream.calls.load(Ordering::Relaxed), before);
    drop(admission);
    controller.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn trusted_packet_and_listener_answers_share_the_tc_projection() {
    struct Answers;
    #[async_trait::async_trait]
    impl WireFixture for Answers {
        async fn answer(&self, _: &str, query: &[u8]) -> anyhow::Result<Vec<u8>> {
            let (name, _) = honk_dns::wire::parse_dns_question(query).expect("valid client query");
            Ok(a_response(
                query,
                if name == "example.com" {
                    [192, 0, 2, 2]
                } else {
                    [192, 0, 2, 1]
                },
            ))
        }
    }
    let forwarder = {
        let mut dns = honk_config::dns::DnsConfig::clone(&honk_config::dns::DnsConfig::default());
        dns.cache.enabled = false;
        dns.cache.max_size = 16;
        crate::dns::fixtures::scripted(dns, Arc::new(Answers))
    };
    let (controller, backend) = projection_controller(forwarder);
    let packet_query = query_with_txid("packet.example.com", 1);
    let admission = controller.admit_query_in(true, true).unwrap();
    let answer = tokio::time::timeout(
        Duration::from_secs(1),
        controller.answer_query(
            &admission,
            &crate::observe::DnsTelemetry::new(
                &packet_query,
                honk_dns::query::validate_exact_dns_query(&packet_query)
                    .unwrap()
                    .ingress(),
                false,
            ),
            honk_dns::query::DnsRequestMeta::new(None, None),
            &|| false,
        ),
    )
    .await
    .expect("packet DNS reply")
    .unwrap();
    assert!(answer.wire().ends_with(&[192, 0, 2, 1]));
    drop(admission);
    let host_query = query_with_txid("example.com", 2);
    let admission = controller.try_admit_query(true).unwrap();
    let answer = controller
        .answer_query(
            &admission,
            &crate::observe::DnsTelemetry::new(
                &host_query,
                honk_dns::query::validate_exact_dns_query(&host_query)
                    .unwrap()
                    .ingress(),
                false,
            ),
            honk_dns::query::DnsRequestMeta::new(None, None),
            &|| false,
        )
        .await
        .unwrap();
    assert!(answer.wire().ends_with(&[192, 0, 2, 2]));
    drop(admission);
    let host = crate::ebpf::maps::lpm_key_bytes(&crate::ebpf::maps::ip_addr_to_lpm_key(
        "192.0.2.2".parse().unwrap(),
    ));
    let packet = crate::ebpf::maps::lpm_key_bytes(&crate::ebpf::maps::ip_addr_to_lpm_key(
        "192.0.2.1".parse().unwrap(),
    ));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if backend
                .read()
                .await
                .projection_map_snapshot()
                .iter()
                .any(|(key, _)| *key == host)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("host-owned control query must reach the real projection worker");
    assert!(
        backend
            .read()
            .await
            .projection_map_snapshot()
            .iter()
            .any(|(key, _)| *key == packet)
    );
    controller.shutdown(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn auxiliary_rebind_fences_a_cached_query_waiting_for_publication() {
    use crate::control::netstack::auxiliary_scope;
    let ip = [192, 0, 2, 17];
    let wire = query_with_txid("example.com", 1);
    let (controller, _) = test_controller(a_response(&wire, ip), Duration::ZERO);
    let budget = honk_netstack::MemoryBudget::new(8 << 20);
    let (scope, owner) =
        auxiliary_scope(1500, honk_netstack::CongestionControl::Cubic, &budget).unwrap();
    let mut driver = owner.hand_off();
    driver.resume_auxiliary(1500, || true).unwrap();
    let work = scope.auxiliary_work().unwrap().unwrap();
    let retired = || !work.is_active();
    let peer = "192.0.2.1:41000".parse().unwrap();
    let dest = "192.0.2.53:53".parse().unwrap();
    let (mut client, mut stream) = tokio::io::duplex(512);
    crate::dns::transport::write_length_prefixed(&mut client, &wire)
        .await
        .unwrap();
    let snapshot = controller
        .runtime_provider()
        .current()
        .routing_projection()
        .clone();
    let fence = controller.prepare_projection_publication();
    {
        let mut serve = std::pin::pin!(controller.handle_packet_tcp_dns(
            &mut stream,
            peer,
            dest,
            true,
            &retired
        ));
        assert!(futures::poll!(&mut serve).is_pending());
        driver.begin_auxiliary_pause().unwrap();
        drop(fence);
        assert!(serve.await.unwrap_err().is::<PacketDnsScopeRetired>());
    }
    let (mut second, mut offline) = tokio::io::duplex(512);
    crate::dns::transport::write_length_prefixed(&mut second, &wire)
        .await
        .unwrap();
    assert!(
        controller
            .handle_packet_tcp_dns(&mut offline, peer, dest, true, &retired)
            .await
            .unwrap_err()
            .is::<PacketDnsScopeRetired>()
    );
    let mut unread = Vec::new();
    crate::dns::transport::read_length_prefixed_into(&mut offline, &mut unread, None)
        .await
        .unwrap();
    assert_eq!(unread, wire);
    drop(stream);
    let mut reply = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut client, &mut reply)
        .await
        .unwrap();
    assert!(reply.is_empty());
    drop(work);
    driver.drain_auxiliary().await.unwrap();
    assert!(controller.project_routes(&snapshot).is_empty());
    drop(driver);
    owner.shutdown().await;
    controller.shutdown(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
fn host_dns_test_router() -> Arc<Router> {
    Arc::new(
        Router::from_config(
            &honk_config::parser::parse_dae_config(
                "routing { domain(suffix: example.com) -> block\n fallback: direct }",
            )
            .unwrap()
            .routing,
        )
        .unwrap(),
    )
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires disposable XDP VM and real BPF maps"]
async fn kernel_gateway_auxiliary_drain_fences_queued_fills() {
    use crate::control::netstack::auxiliary_scope;
    use crate::dns::projection::ProjectionSource;
    use crate::dns::projection::{ProjectionObservation, RoutingProjectionSnapshot};
    use crate::xdp::gateway::dns::GatewayDnsBank;
    use honk_ebpf_common::xdp_gateway::{GatewayDnsKey, LocalAddressKey, gateway_dns_epoch_shard};
    use honk_outbound::alive::IpVersion;
    use std::net::IpAddr;
    use std::os::unix::fs::MetadataExt;

    // SAFETY: geteuid only reads the calling process's credentials.
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert!(
        std::fs::read_to_string("/proc/cmdline")
            .unwrap()
            .contains("virtme.")
    );
    let netns = std::fs::metadata("/proc/self/ns/net").unwrap().ino();
    assert_ne!(netns, std::fs::metadata("/proc/1/ns/net").unwrap().ino());
    assert_ne!(
        netns.to_string(),
        std::env::var("HONK_XDP_PARENT_NETNS").unwrap()
    );
    assert_eq!(netns, std::fs::metadata("/run/netns/dut").unwrap().ino());
    assert!(matches!(
        std::env::var("HONK_CI_VM_LANE").as_deref(),
        Ok("floor" | "recent")
    ));
    assert_eq!(
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap()
            .trim(),
        std::env::var("HONK_CI_EXPECTED_KERNEL").unwrap()
    );

    let (controller, _) = test_controller(Vec::new(), Duration::ZERO);
    let projection = &controller.routing_projection;
    let router = host_dns_test_router();
    let snapshot = Arc::new(RoutingProjectionSnapshot::new(1, Arc::clone(&router)));
    projection
        .prepare_snapshot_publication()
        .commit(Arc::clone(&snapshot), None);
    let budget = honk_netstack::MemoryBudget::new(32 << 20);
    let (a, owner_a) =
        auxiliary_scope(1500, honk_netstack::CongestionControl::Cubic, &budget).unwrap();
    let (b, owner_b) =
        auxiliary_scope(1500, honk_netstack::CongestionControl::Cubic, &budget).unwrap();
    let bank = GatewayDnsBank::new(&budget, [0; 32], projection.structure()).unwrap();
    assert!(projection.activate_gateway_dns(Some(Arc::clone(&bank)), 1, || true));
    let mut driver_a = owner_a.hand_off();
    let mut driver_b = owner_b.hand_off();
    driver_a.resume_auxiliary(1500, || true).unwrap();
    driver_b.resume_auxiliary(1500, || true).unwrap();
    let ips: Vec<_> = (1..=17).map(|i| IpAddr::from([192, 0, 2, i])).collect();
    assert!(projection.try_submit(
        &|| false,
        &snapshot,
        ProjectionObservation::Positive {
            domain: "example.com",
            family: IpVersion::V4,
            ips: &ips,
            expires_at: tokio::time::Instant::now() + Duration::from_secs(60),
            source: ProjectionSource::Fresh,
        }
    ));
    let row = |ip| {
        let canonical_dst = LocalAddressKey::from(ip).address;
        bank.maps()
            .lookup(&GatewayDnsKey {
                export_epoch: bank.maps().epoch(gateway_dns_epoch_shard(&canonical_dst)),
                canonical_dst,
            })
            .unwrap()
    };
    let tail = ips[16];
    let facts = || projection.packet_domain_bitmap(tail, &router, 1).unwrap();
    assert!(row(ips[0]).is_some());
    let work = a.auxiliary_work().unwrap().unwrap();
    let stale = facts();
    driver_a.begin_auxiliary_pause().unwrap();
    projection.hot_fill_packet_domain(stale, Some(work));
    driver_a.drain_auxiliary().await.unwrap();
    assert!(row(tail).is_none());
    assert!(row(ips[0]).is_some());
    projection.hot_fill_packet_domain(facts(), b.auxiliary_work().unwrap());
    tokio::time::timeout(Duration::from_secs(2), async {
        while row(tail).is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    driver_b.begin_auxiliary_pause().unwrap();
    driver_b.drain_auxiliary().await.unwrap();
    assert!(row(tail).is_some());
    drop((driver_a, driver_b));
    owner_a.shutdown().await;
    owner_b.shutdown().await;
    controller.shutdown(Duration::from_secs(1)).await;
}
