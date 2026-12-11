use super::*;
use honk_ebpf_common::{ConnState, RoutingHandoffEntry, RoutingResult};
use std::net::IpAddr;

fn detail(handle: &ControlPlaneHandle, network: &str) -> serde_json::Value {
    let store = &handle.native.as_ref().unwrap().flows;
    let page = store.test_page(
        crate::observe::flows::read::Filters::new(network.into(), "all".into(), None, false, 1),
        None,
    );
    store.test_detail(page["flows"][0]["id"].as_str().unwrap())
}

#[tokio::test]
async fn verification_udp_conn_mac_is_the_userspace_rule_and_flow_input() -> anyhow::Result<()> {
    use crate::control::udp_endpoint::{EndpointReservation, queue_now};
    let mac = [2, 0, 0, 0, 0, 17];
    let text = "02:00:00:00:00:11";
    let mut config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
    let fallback = config.routing.default_outbound.clone();
    config.routing = honk_config::parser::parse_dae_config(&format!(
        "routing {{\n mac({text}) -> block\n fallback: {fallback}\n}}"
    ))?
    .routing;
    config.global.dial_mode = "domain++".into();
    config.ensure_builtin_nodes();
    let hello = crate::control::quic::test_utils::build_client_hello(Some("mac.test"));
    let quic = crate::control::quic::test_utils::protect_initial_packet(
        b"dcid1234",
        b"",
        1,
        0,
        1,
        &crate::control::quic::test_utils::wrap_crypto_frame(0, &hello),
    );
    for (published, raw_mac, incarnation, sniff, src_port, dst_port) in [
        (false, mac, 17, false, 41000, 443),
        (true, mac, 17, true, 41001, 443),
        (false, [0; 6], 17, true, 41002, 443),
        (false, mac, 0, false, 41004, 443),
        (false, mac, 17, false, 53, 443),
        (true, mac, 17, false, 41003, 53),
    ] {
        let mut plane = support::udp_test_plane(config.clone(), UdpTestMode::Success);
        let native = crate::observe::test_support::attach(&mut plane).await;
        native.flows.set_recording(true);
        plane.udp_pool = Arc::new(
            crate::control::udp_endpoint::UdpEndpointPool::with_reply_socket_factory(
                1,
                Arc::new(support::UdpTestReplySocketFactory),
            ),
        );
        let handle = plane.spawn_handle();
        let slot = handle
            .active_routing_plan
            .read()
            .plan
            .group_index(&fallback)
            .unwrap();
        let src = SocketAddr::from(([192, 0, 2, 1], src_port));
        let dst = SocketAddr::from(([198, 51, 100, 17], dst_port));
        let key = build_tuples_key(dst.ip(), dst.port(), src.ip(), src.port(), 17);
        handle.ebpf.write().await.tc_mut()?.udp_conn_state_store(
            &key,
            &ConnState {
                incarnation,
                mac: raw_mac,
                meta: honk_ebpf_common::RoutingMeta {
                    raw: if published {
                        honk_ebpf_common::ROUTING_META_FLAG_PUBLISHED | u64::from(slot)
                    } else {
                        0
                    },
                },
                ..Default::default()
            },
        )?;
        let stateless = honk_ebpf_common::conn::is_stateless_udp_ports(src_port, dst_port);
        let capture = if stateless {
            None
        } else {
            Some(handle.udp_admission().await?)
        };
        let owner = match &capture {
            Some(admission) => admission.owner(&key)?,
            None => crate::ebpf::UdpFlowOwner::new(0, None)?,
        };
        assert_eq!(
            owner.incarnation(),
            (!stateless && incarnation != 0).then_some(incarnation)
        );
        let pool = &handle.udp_pool;
        let EndpointReservation::Initializing(lease) = pool.reserve_or_enqueue_at(
            honk_datapath::ScopeId::HOST,
            src,
            dst,
            if sniff { &quic } else { b"first" },
            None,
            owner,
            pool.initialization_epoch(),
            Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned()?,
            queue_now(),
            &handle.stats,
        ) else {
            panic!("initializer admission")
        };
        drop(capture);
        handle.serve_udp_connection(lease).await?;
        let detail = detail(&handle, "udp");
        let steps = detail["trace"]["steps"].as_array().unwrap();
        let route = steps
            .iter()
            .find(|s| s["stage"] == "route" && s["data"]["plane"] == "userspace")
            .unwrap();
        let proved = raw_mac != [0; 6] && incarnation != 0 && !stateless;
        assert_eq!(
            route["data"]["outbound"],
            if proved { "block" } else { &fallback },
            "MAC rule did not decide the flow"
        );
        assert_eq!(
            route["data"]["input"]["src_mac"].as_str(),
            proved.then_some(text)
        );
        assert_eq!(
            detail["input"]["src_mac"], route["data"]["input"]["src_mac"],
            "flow and route record different source MACs"
        );
        assert!(
            !steps
                .iter()
                .any(|s| s["stage"] == "input" && s["data"]["source"] == "kernel")
        );
        assert_eq!(
            steps
                .iter()
                .any(|s| s["stage"] == "input" && s["data"]["source"] == "sniffer"),
            sniff
        );
        assert!(
            detail["trace"]["missing"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("not_instrumented"))
        );
        assert!(pool.shutdown().await.joined);
    }
    Ok(())
}

#[tokio::test]
async fn verification_tcp_unavailable_counts_only_with_handoff_and_expires() -> anyhow::Result<()> {
    use honk_config::dns::{
        DnsCond, DnsConfig, DnsDomainMatcher, DnsRequestAction as A, DnsRequestRule, DnsStrategy,
    };
    use tokio::io::AsyncWriteExt;
    struct Exact;
    #[async_trait::async_trait]
    impl crate::dns::fixtures::WireFixture for Exact {
        async fn answer(&self, _: &str, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
            let q = honk_dns::query::QueryContext::parse(wire)?;
            Ok(honk_dns::response::make_address_response(
                wire,
                &q,
                &[IpAddr::from([127, 0, 0, 1])],
                60,
            ))
        }
    }
    let mut dns = DnsConfig {
        strategy: DnsStrategy::Ipv4Only,
        ..Default::default()
    };
    dns.routing.request.rules.push(DnsRequestRule {
        conditions: vec![DnsCond::Qname {
            not: false,
            matchers: vec![DnsDomainMatcher::Full("good.test".into())],
        }],
        action: A::Upstream("default".into()),
    });
    dns.routing.request.fallback = A::AsIs;
    let mut config = Config::default();
    config.global.dial_mode = "domain".into();
    config.routing.default_outbound = "block".into();
    config.ensure_builtin_nodes();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let dst = listener.local_addr()?;
    let mut backend = crate::ebpf::mock::MockEbpfBackend::new();
    let mut flows = Vec::new();
    let slot = OutboundIndex::ControlPlaneRouting as u8;
    for (has_handoff, label, name) in [(false, "unavailable", "bad.test"); 3].into_iter().chain([
        (true, "unavailable", "bad.test"),
        (true, "unavailable", "bad.test"),
        (true, "matched", "good.test"),
        (true, "unavailable", "bad.test"),
        (true, "unavailable", "bad.test"),
        (true, "unavailable", "bad.test"),
        (true, "not_required", "good.test"),
        (true, "matched", "good.test"),
    ]) {
        let mut client = TcpStream::connect(dst).await?;
        let (socket, src) = listener.accept().await?;
        let key = build_tuples_key(dst.ip(), dst.port(), src.ip(), src.port(), 6);
        backend.tcp_conn_state_store(
            &key,
            &ConnState {
                state: honk_ebpf_common::conn::TcpState::TcpStateActive as u8,
                incarnation: u64::from(src.port()),
                ..Default::default()
            },
        )?;
        if has_handoff {
            backend.routing_handoffs.lock().insert(
                bytes_of(&key).try_into().unwrap(),
                RoutingHandoffEntry {
                    result: RoutingResult {
                        outbound: slot,
                        ..Default::default()
                    },
                    incarnation: u64::from(src.port()),
                    ..Default::default()
                },
            );
        }
        client.write_all(&tls_client_hello(name)).await?;
        flows.push((client, socket, src, label));
    }
    let res = crate::dns::fixtures::scripted(dns, Arc::new(Exact));
    let router = Router::from_config(&config.routing)?;
    let mut plane = ControlPlane::new_with_dns(
        config,
        Box::new(backend),
        router,
        Arc::new(ProxyRegistry::default_resolver()?),
        res,
    )?;
    let obs = crate::observe::test_support::attach(&mut plane).await;
    obs.flows.set_recording(true);
    let handle = plane.spawn_handle();
    let retirement = support::TestRetirement::start(&handle);
    for (_client, socket, src, label) in flows {
        tokio::time::timeout(Duration::from_secs(2), handle.serve_connection(socket, src))
            .await??;
        let row = detail(&handle, "tcp");
        let steps = row["trace"]["steps"].as_array().unwrap();
        let dial = steps.iter().find(|s| s["stage"] == "dial_mode").unwrap();
        assert_eq!(dial["data"]["verification"], label, "{row}");
        if label == "not_required" {
            let now = std::time::Instant::now();
            assert!(
                handle
                    .tcp_sniff_neg_cache
                    .should_skip_sniff(&(dst, slot), now + Duration::from_secs(599))
            );
            assert!(
                !handle
                    .tcp_sniff_neg_cache
                    .should_skip_sniff(&(dst, slot), now + Duration::from_secs(601))
            );
        }
    }
    retirement.join(&handle).await?;
    Ok(())
}

#[tokio::test]
async fn verification_udp_debug_distinguishes_block_prepare_error_and_ready() -> anyhow::Result<()>
{
    for (name, mode, block, failed, connected) in [
        ("block", UdpTestMode::Success, 1, 0, 0),
        ("udp-test", UdpTestMode::DialError, 0, 1, 0),
        ("udp-test", UdpTestMode::Success, 0, 0, 1),
        ("udp-test", UdpTestMode::SendError, 0, 0, 0),
    ] {
        let handle = udp_test_handle(
            udp_test_config(name, vec![udp_test_node()], vec![]),
            mode,
            1,
        );
        let (log, _guard) = support::UdpDecisionLog::capture();
        let result = serve_test_udp(&handle).await;
        assert_eq!(result.is_err(), (block, failed, connected) == (0, 0, 0));
        let blocked = log.matching("UDP blocked:");
        let success = log.matching("UDP connection:");
        assert_eq!(blocked.len(), block);
        assert_eq!(success.len(), connected);
        assert_eq!(
            log.matching("All UDP transport preparations failed").len(),
            failed
        );
        assert!(log.matching("UDP first send not confirmed").is_empty());
        for row in blocked.iter().chain(&success) {
            assert_eq!(row["network"], "udp");
            assert_eq!(row["dscp"], "None");
            assert_eq!(row["domain_verification"], "not_required");
        }
        assert!(handle.udp_pool.shutdown().await.joined);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn verification_udp_debug_reports_auxiliary_pause_without_success_or_error()
-> anyhow::Result<()> {
    use crate::control::udp_endpoint::{
        DatagramPayload, EndpointReservation, ReplySocketFd, UdpReplySocketFactory, queue_now,
    };
    #[derive(Debug)]
    struct Replies;
    impl UdpReplySocketFactory for Replies {
        fn create(
            &self,
            scope: honk_datapath::ScopeId,
            dst: SocketAddr,
            work: Option<&crate::control::netstack::SourceWork>,
        ) -> std::io::Result<ReplySocketFd> {
            let work = work.unwrap();
            assert_eq!(work.owner().scope(), scope);
            work.owner()
                .datagram_sender_for(dst, work.clone())
                .map(ReplySocketFd::Packet)
        }
    }
    let root = honk_netstack::MemoryBudget::new(32 << 20);
    let (scope, owner) = crate::control::netstack::auxiliary_scope(1500, &root)?;
    let mut driver = owner.hand_off();
    driver.resume_auxiliary(1500, || true)?;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mode = UdpTestMode::GatedDnsResponse {
        entered: entered.clone(),
        release: release.clone(),
        sends: sends.clone(),
        hold_reply: false,
    };
    let mut config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
    config.global.dial_mode = "ip".into();
    let outbound = config.routing.default_outbound.clone();
    let handle = udp_test_handle_with_reply_factory(config, mode, 1, Arc::new(Replies));
    let pool = &handle.udp_pool;
    let client = addr("192.0.2.5:42000");
    let dst = addr("198.51.100.17:443");
    let work = scope.hold_udp_source(client)?;
    let EndpointReservation::Initializing(mut lease) = pool.reserve_payload_or_enqueue_at(
        scope.scope(),
        client,
        dst,
        DatagramPayload::Borrowed(b"first"),
        None,
        crate::ebpf::UdpFlowOwner::packet(),
        pool.initialization_epoch(),
        Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned()?,
        queue_now(),
        &handle.stats,
        Some(work),
    ) else {
        panic!("real auxiliary admission")
    };
    lease.packet_dscp = Some(17);
    let (log, _guard) = support::UdpDecisionLog::capture();
    let (result, paused) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(handle.serve_udp_connection(lease), async {
            entered.notified().await;
            driver.begin_auxiliary_pause()
        })
    })
    .await?;
    paused?;
    result?;
    let rows = log.matching("UDP first send not confirmed");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["reason"], "auxiliary_retired");
    assert!(log.matching("UDP connection:").is_empty());
    assert_eq!(sends.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert_eq!(handle.stats.snapshot()[&outbound].errors, 0);
    assert!(pool.shutdown().await.joined);
    Ok(())
}
