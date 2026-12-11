use super::*;

fn handoff(outbound: u8, must: u8) -> HandoffResult {
    HandoffResult::from(honk_ebpf_common::RoutingHandoffEntry {
        result: honk_ebpf_common::RoutingResult {
            outbound,
            must,
            ..Default::default()
        },
        ..Default::default()
    })
}

#[test]
fn direct_mark_preserves_rule_and_clears_override() {
    for mark in [None, Some(0), Some(0x1234), Some(u32::MAX)] {
        for (routed, replacement, final_outbound, expected) in [
            ("direct", None, "direct", mark),
            ("direct", Some("direct"), "direct", mark),
            ("proxy", Some("direct"), "direct", None),
            ("direct", Some("proxy"), "proxy", None),
            ("proxy", None, "proxy", None),
        ] {
            let mut decision = RoutingDecision {
                outbound: routed.to_owned(),
                must: false,
                mark,
                ..Default::default()
            };
            decision.apply_final_outbound(replacement.map(str::to_owned));
            assert_eq!(decision.outbound, final_outbound);
            assert_eq!(decision.mark, expected);
        }
    }
}

#[test]
fn canonical_route_marks_reach_the_legacy_socket_boundary_losslessly() {
    let input = build_connection_info(
        None,
        "198.51.100.1:443".parse().unwrap(),
        "192.0.2.1:53000".parse().unwrap(),
        "tcp",
        None,
    );
    for mark in [None, Some(0), Some(0x1234), Some(u32::MAX)] {
        let mut config = honk_config::routing::RoutingConfig::default();
        config.default_outbound = "direct".into();
        config.default_mark = mark;
        let router = crate::routing::Router::from_config(&config).unwrap();
        let mut decision = RoutingDecision::from_router(&router, &input, None, None);
        decision.apply_final_outbound(None);
        assert_eq!(decision.mark, mark);
        if mark == Some(0) {
            assert!(
                decision
                    .mark
                    .and_then(honk_outbound::proxy::DirectMark::new)
                    .is_none()
            );
        }
    }
}

#[test]
fn udp_domain_modes_select_routing_identity() {
    assert!(ControlPlaneHandle::should_route_with_sniffed_domain(
        DialMode::Domain,
        Some("www.youtube.com"),
        true,
    ));
    assert!(!ControlPlaneHandle::should_route_with_sniffed_domain(
        DialMode::Domain,
        Some("www.youtube.com"),
        false,
    ));
    assert!(!ControlPlaneHandle::should_route_with_sniffed_domain(
        DialMode::DomainPlus,
        Some("www.youtube.com"),
        true,
    ));
    assert!(ControlPlaneHandle::should_route_with_sniffed_domain(
        DialMode::DomainPlusPlus,
        Some("www.youtube.com"),
        false,
    ));
}

#[test]
fn udp_domain_modes_reroute_only_eligible_handoffs() {
    let group = handoff(OutboundIndex::UserBase as u8, 0);
    assert!(ControlPlaneHandle::should_reroute_sniffed_domain(
        DialMode::Domain,
        Some("www.youtube.com"),
        true,
        Some(&group),
    ));
    assert!(!ControlPlaneHandle::should_reroute_sniffed_domain(
        DialMode::Domain,
        Some("www.youtube.com"),
        false,
        Some(&group),
    ));
    assert!(!ControlPlaneHandle::should_reroute_sniffed_domain(
        DialMode::DomainPlus,
        Some("www.youtube.com"),
        true,
        Some(&group),
    ));
    assert!(ControlPlaneHandle::should_reroute_sniffed_domain(
        DialMode::DomainPlusPlus,
        Some("www.youtube.com"),
        false,
        Some(&group),
    ));
}

#[test]
fn udp_domain_reroute_preserves_reserved_and_final_decisions() {
    for outbound in [
        OutboundIndex::Direct as u8,
        OutboundIndex::Block as u8,
        OutboundIndex::MustRules as u8,
        OutboundIndex::ControlPlaneRouting as u8,
    ] {
        assert!(!ControlPlaneHandle::should_reroute_sniffed_domain(
            DialMode::DomainPlusPlus,
            Some("www.youtube.com"),
            false,
            Some(&handoff(outbound, 0)),
        ));
    }
    assert!(!ControlPlaneHandle::should_reroute_sniffed_domain(
        DialMode::DomainPlusPlus,
        Some("www.youtube.com"),
        false,
        Some(&handoff(OutboundIndex::UserBase as u8, 1)),
    ));
    assert!(!ControlPlaneHandle::should_reroute_sniffed_domain(
        DialMode::DomainPlusPlus,
        None,
        false,
        Some(&handoff(OutboundIndex::UserBase as u8, 0)),
    ));
}

#[tokio::test]
async fn handoff_process_fields_decode_and_fail_closed() {
    let mut ho = handoff(OutboundIndex::UserBase as u8, 0);
    assert_eq!(ho.process_name(), None, "zeroed pname means no process");
    assert_eq!(HandoffResult::process_path(ho.pid).await, None);

    ho.pname[..4].copy_from_slice(b"curl");
    assert_eq!(ho.process_name().as_deref(), Some("curl"));

    assert!(
        HandoffResult::process_path(std::process::id())
            .await
            .is_some()
    );
    // A dead/invalid pid just omits the path instead of erroring.
    assert_eq!(HandoffResult::process_path(u32::MAX).await, None);
}

#[test]
fn packet_process_facts_preserve_routing_before_and_after_sniff() {
    use honk_ebpf_common::host::{HOST_PROCESS_PRESENT, HostSourceFacts};
    let packet_process_name =
        |facts: &HostSourceFacts| crate::control::netstack::ProcessMeta::from_facts(facts).name();

    let config = honk_config::parser::parse_dae_config(
        "routing { pname(curl) -> direct\n fallback: block }",
    )
    .unwrap();
    let router = crate::routing::Router::from_config(&config.routing).unwrap();
    let mut facts = HostSourceFacts::default();
    facts.pname[..6].copy_from_slice(b" curl ");
    facts.skb_mark = 0x1234;
    let mut handoff = handoff(OutboundIndex::UserBase as u8, 0);
    handoff.pname = facts.pname;
    assert_eq!(packet_process_name(&facts), None);
    facts.flags |= HOST_PROCESS_PRESENT;
    assert_eq!(packet_process_name(&facts), handoff.process_name());
    for protocol in ["tcp", "udp"] {
        for domain in [None, Some("example.com".to_owned())] {
            let mut input = build_connection_info(
                domain,
                "198.51.100.1:443".parse().unwrap(),
                "192.0.2.1:53000".parse().unwrap(),
                protocol,
                None,
            );
            input.process_name = packet_process_name(&facts);
            input.dscp = Some(12);
            let decision = RoutingDecision::from_router(&router, &input, None, None);
            assert_eq!(decision.outbound, "direct");
            assert!(
                decision.mark.is_none(),
                "captured mark is not an output action"
            );
            assert!(input.mac.is_none());
        }
    }
    facts.pname.fill(b' ');
    assert_eq!(packet_process_name(&facts), None);
}

#[tokio::test]
async fn verification_privacy_and_family_priority_drive_wire_actions() -> anyhow::Result<()> {
    use honk_config::dns::{DnsCond, DnsConfig, DnsRequestAction as A, DnsRequestRule};
    use std::net::IpAddr;
    struct Peer(Option<IpAddr>, parking_lot::Mutex<Vec<(String, u16)>>);
    #[async_trait::async_trait]
    impl crate::dns::fixtures::WireFixture for Peer {
        async fn answer(&self, name: &str, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
            let q = honk_dns::query::QueryContext::parse(wire)?;
            let ty = q.qtype().unwrap().get();
            self.1.lock().push((name.to_string(), ty));
            let ip = if name == "authorized" {
                self.0
            } else {
                Some(if ty == 1 {
                    IpAddr::from([192, 0, 2, 4])
                } else {
                    "2001:db8::4".parse()?
                })
            };
            Ok(honk_dns::response::make_address_response(
                wire,
                &q,
                ip.as_slice(),
                60,
            ))
        }
    }
    let Some(bootstrap) = crate::dns::fixtures::bootstrap_peer().await else {
        return Ok(());
    };
    let config = Config::default();
    let mut handle = crate::control::tests::support::control_plane(config.clone()).spawn_handle();
    for (expected, allowed) in [
        ("::ffff:10.0.0.1", false),
        ("172.16.2.1", false),
        ("127.0.0.1", false),
        ("169.254.1.1", false),
        ("100.64.0.1", false),
        ("100.127.255.255", false),
        ("100.63.255.255", true),
        ("100.128.0.0", true),
        ("255.255.255.255", false),
        ("0.0.0.0", false),
        ("239.1.2.3", false),
        ("fc00::1", false),
        ("fe80::1", false),
        ("ff02::1", false),
        ("::", false),
        ("::1", false),
        ("::ffff:192.0.2.9", true),
        ("2001:db8::9", true),
    ] {
        let ip: IpAddr = expected.parse()?;
        let own = if ip.to_canonical().is_ipv4() { 1 } else { 28 };
        let other = 29 - own;
        for exact in [true, false] {
            let dns = DnsConfig {
                routing: honk_config::dns::DnsRouting {
                    request: honk_config::dns::DnsRequestRouting {
                        rules: vec![
                            DnsRequestRule {
                                conditions: vec![DnsCond::Qtype {
                                    not: false,
                                    types: vec![own],
                                }],
                                action: A::AsIs,
                            },
                            DnsRequestRule {
                                conditions: vec![DnsCond::Qtype {
                                    not: false,
                                    types: vec![other],
                                }],
                                action: A::Upstream("ordinary".into()),
                            },
                        ],
                        fallback: A::Upstream("authorized".into()),
                    },
                    ..Default::default()
                },
                ..Default::default()
            };
            let peer = Arc::new(Peer(exact.then(|| ip.to_canonical()), Default::default()));
            let resources = crate::dns::fixtures::scripted(dns, peer.clone());
            handle.dns_resolver = Arc::new(crate::dns::DnsResolver::with_service(
                crate::dns::DnsService::standalone(resources),
            ));
            let (name, verified, label) = handle
                .apply_domain_reality_check(
                    &config,
                    DialMode::Domain,
                    Some("split.test".into()),
                    ip,
                    "192.0.2.1:1234".parse()?,
                )
                .await;
            assert_eq!(
                label,
                if !allowed {
                    "unavailable"
                } else if exact {
                    "matched"
                } else {
                    "failed"
                },
                "{expected}"
            );
            assert_eq!(verified, allowed && exact);
            assert_eq!(name.is_some(), verified);
            let calls = peer.1.lock();
            assert_eq!(
                calls
                    .iter()
                    .filter(|(n, ty)| n == "authorized" && *ty == own)
                    .count(),
                usize::from(allowed),
                "unexpected verification dispatch for {expected}"
            );
            assert!(calls.contains(&("ordinary".into(), other)));
            assert_eq!(calls.len(), 1 + usize::from(allowed));
        }
    }
    assert_eq!(
        bootstrap.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    Ok(())
}
