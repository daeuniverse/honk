use super::*;
mod chain_membership;

#[cfg(target_os = "linux")]
#[test]
fn missing_gateway_reload_capability_fails_required_auxiliary() {
    let mut backend = crate::ebpf::mock::MockEbpfBackend::new();
    assert!(!backend.has_gateway_auxiliary());
    backend.has_gateway_auxiliary = true;
    let mut datapath = DatapathReloadTx {
        backend: &mut backend,
    };
    let fingerprint = [0; 32];
    let verdict = CommittedDatapath::Activate {
        publication: (1, fingerprint),
    };

    assert!(datapath.settle_committed_gateway(&verdict, false));
    let required = datapath.backend.has_gateway_auxiliary();
    assert!(required);
    assert!(!datapath.settle_committed_gateway(&verdict, required));
    assert!(!datapath.restore_rejected_auxiliary(fingerprint, 1));
}

fn subscription(id: u128, name: &str, ua: Option<&str>) -> honk_config::subscription::Subscription {
    honk_config::subscription::Subscription {
        id: uuid::Uuid::from_u128(id),
        name: name.into(),
        url: "http://same-url".into(),
        user_agent: ua.map(str::to_string),
        ..Default::default()
    }
}

fn with_header(
    mut sub: honk_config::subscription::Subscription,
    value: &str,
) -> honk_config::subscription::Subscription {
    sub.headers = vec![honk_config::subscription::SubscriptionHeader {
        key: "X-Token".into(),
        value: value.into(),
    }];
    sub
}

fn subscription_node(name: &str, subscription_id: u128) -> honk_config::node::Node {
    honk_config::node::Node {
        name: name.into(),
        subscription_id: Some(uuid::Uuid::from_u128(subscription_id)),
        ..Default::default()
    }
}

#[test]
fn rebase_matches_subscription_identity_beyond_url() {
    let current = Config {
        subscriptions: vec![
            subscription(1, "a", Some("ua-a")),
            subscription(2, "b", Some("ua-b")),
        ],
        nodes: vec![
            subscription_node("node-a", 1),
            subscription_node("node-b", 2),
        ],
        ..Default::default()
    };

    // Same file with the subscription order swapped; a fresh parse assigns
    // fresh IDs.
    let mut candidate = Config {
        subscriptions: vec![
            subscription(3, "b", Some("ua-b")),
            subscription(4, "a", Some("ua-a")),
        ],
        ..Default::default()
    };

    rebase_subscription_nodes(&current, &mut candidate);

    assert_eq!(candidate.subscriptions[0].id, uuid::Uuid::from_u128(2));
    assert_eq!(candidate.subscriptions[1].id, uuid::Uuid::from_u128(1));
    let mut node_names: Vec<&str> = candidate
        .nodes
        .iter()
        .map(|node| node.name.as_str())
        .collect();
    node_names.sort_unstable();
    assert_eq!(node_names, ["node-a", "node-b"]);
    for node in &candidate.nodes {
        let expected = if node.name == "node-a" { 1 } else { 2 };
        assert_eq!(node.subscription_id, Some(uuid::Uuid::from_u128(expected)));
    }
}

#[test]
fn rebase_treats_changed_headers_as_a_new_subscription() {
    let current = Config {
        subscriptions: vec![with_header(subscription(1, "a", None), "old")],
        nodes: vec![subscription_node("node-a", 1)],
        ..Default::default()
    };
    let mut candidate = Config {
        subscriptions: vec![with_header(subscription(2, "a", None), "new")],
        ..Default::default()
    };

    rebase_subscription_nodes(&current, &mut candidate);

    assert_eq!(candidate.subscriptions[0].id, uuid::Uuid::from_u128(2));
    assert!(candidate.nodes.is_empty());
}

#[tokio::test]
async fn supplied_geo_bytes_drive_reload_and_rejection_retains_live_metadata() {
    use crate::configuration::SourceUpdate;

    use crate::routing::{GeoRequirements, GeoSourceSet, geo::GeoAssetSnapshot};

    let mut cp = crate::control::tests::support::control_plane(Config::default());
    cp.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", ""),
    )));
    cp.start_datapath_flags_coordinator().unwrap();
    cp.initialize_datapath_flags(false, false).await.unwrap();
    let mut config = honk_config::parser::parse_dae_config(
        "routing {\n domain(geosite:lab) -> block\n fallback: direct\n }\n\
         dns { routing { request {\n qname(geosite:lab) -> reject\n fallback: asis\n } } }",
    )
    .unwrap();
    config.ensure_builtin_nodes();
    let requirements = GeoRequirements::for_traffic(&config.routing.rules)
        .union(&crate::routing::GeoRequirements::for_dns(&config.dns));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("geosite.dat");
    let old = b"\x0a\x13\x0a\x03lab\x12\x0c\x08\x02\x12\x08old.test";
    let new = b"\x0a\x13\x0a\x03lab\x12\x0c\x08\x02\x12\x08new.test";
    let update = |bytes: &[u8]| {
        SourceUpdate::new(
            Vec::new(),
            Vec::new(),
            Some(
                GeoSourceSet::from_assets(
                    &requirements,
                    vec![(
                        GeoAssetSnapshot {
                            kind: "geosite",
                            path: Some(path.clone()),
                            sha256: crate::configuration::digest(bytes),
                            size_bytes: bytes.len() as u64,
                            modified_at: None,
                        },
                        Arc::from(bytes),
                    )],
                )
                .unwrap(),
            ),
        )
    };
    let initial = update(old);
    let replacement = update(new);
    std::fs::write(&path, b"changed after capture").unwrap();
    let mut authorizations = crate::subscription::SubscriptionAuthorizations::new(&[]).unwrap();
    let drain = DrainTracker::new();
    let applied = cp
        .apply_sighup_config(
            config.clone(),
            Vec::new(),
            &drain,
            &mut authorizations,
            Some(&initial),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(applied, ReloadOutcome::Committed { .. }));
    let generation = applied.generation().unwrap();
    assert_eq!(
        crate::dns::fixtures::policy_answer(
            &cp.dns_controller.resources().pipeline,
            "old.test",
            1,
            &[],
            None
        )
        .unwrap()
        .0,
        honk_dns::outcome::OutcomeStatus::Rejected,
    );
    assert_eq!(
        cp.apply_sighup_config(
            config.clone(),
            Vec::new(),
            &drain,
            &mut authorizations,
            Some(&initial),
            None,
        )
        .await
        .unwrap(),
        ReloadOutcome::Noop { generation },
    );
    assert!(matches!(
        cp.apply_sighup_config(
            config.clone(),
            Vec::new(),
            &drain,
            &mut authorizations,
            Some(&replacement),
            None,
        )
        .await
        .unwrap(),
        ReloadOutcome::Committed { .. },
    ));
    let live_assets = cp.published.load().router.geo().as_ref().to_vec();
    assert_eq!(live_assets[0].sha256, crate::configuration::digest(new));
    let service = crate::dns::DnsService::with_provider(cp.dns_controller.runtime_provider());
    assert_eq!(service.resources().geo.as_ref(), live_assets);
    let dns_router = service.resources().pipeline.clone();
    assert_eq!(
        crate::dns::fixtures::policy_answer(&dns_router, "new.test", 1, &[], None)
            .unwrap()
            .0,
        honk_dns::outcome::OutcomeStatus::Rejected
    );
    assert_eq!(
        crate::dns::fixtures::policy_answer(&dns_router, "old.test", 1, &[], None)
            .unwrap()
            .1
            .as_deref(),
        Some("asis")
    );

    config.global.tproxy_port += 1;
    assert_eq!(
        cp.apply_sighup_config(
            config,
            Vec::new(),
            &drain,
            &mut authorizations,
            Some(&initial),
            None,
        )
        .await
        .unwrap(),
        ReloadOutcome::Rejected,
    );
    assert_eq!(cp.published.load().router.geo().as_ref(), live_assets);
    assert_eq!(service.resources().geo.as_ref(), live_assets);
    let provider = cp.dns_controller.runtime_provider();
    provider.begin_pause();
    provider.finish_pause().await.unwrap();
    assert_eq!(service.resources().geo.as_ref(), live_assets);
}

#[tokio::test]
async fn shared_geoip_matchers_follow_reload_ownership() {
    use crate::configuration::SourceUpdate;

    use crate::routing::{
        BinaryLpmTrie, CompiledPredicate, GeoRequirements, GeoSourceSet, geo::GeoAssetSnapshot,
    };

    let mut cp = crate::control::tests::support::control_plane(Config::default());
    cp.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", ""),
    )));
    cp.start_datapath_flags_coordinator().unwrap();
    cp.initialize_datapath_flags(false, false).await.unwrap();
    let mut config = honk_config::parser::parse_dae_config(
        "routing {\n dip(geoip:lab) -> block\n fallback: direct\n }\n\
         dns { routing { response {\n ip(geoip:lab) -> reject\n fallback: accept\n } } }",
    )
    .unwrap();
    config.ensure_builtin_nodes();
    let requirements = GeoRequirements::for_traffic(&config.routing.rules)
        .union(&crate::routing::GeoRequirements::for_dns(&config.dns));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("geoip.dat");
    // `lab` holds 198.51.100.0/24, then 203.0.113.0/24.
    let old = b"\x0a\x0f\x0a\x03lab\x12\x08\x0a\x04\xc6\x33\x64\x00\x10\x18";
    let new = b"\x0a\x0f\x0a\x03lab\x12\x08\x0a\x04\xcb\x00\x71\x00\x10\x18";
    let update = |bytes: &[u8]| {
        SourceUpdate::new(
            Vec::new(),
            Vec::new(),
            Some(
                GeoSourceSet::from_assets(
                    &requirements,
                    vec![(
                        GeoAssetSnapshot {
                            kind: "geoip",
                            path: Some(path.clone()),
                            sha256: crate::configuration::digest(bytes),
                            size_bytes: bytes.len() as u64,
                            modified_at: None,
                        },
                        Arc::from(bytes),
                    )],
                )
                .unwrap(),
            ),
        )
    };
    let (initial, replacement) = (update(old), update(new));
    let mut authorizations = crate::subscription::SubscriptionAuthorizations::new(&[]).unwrap();
    let drain = DrainTracker::new();
    let mut apply = async |config: &Config, update: &SourceUpdate| {
        cp.apply_sighup_config(
            config.clone(),
            Vec::new(),
            &drain,
            &mut authorizations,
            Some(update),
            None,
        )
        .await
        .unwrap()
    };
    let live = async |cp: &ControlPlane| {
        let router = cp.published.load().router.clone();
        let dns = cp.dns_controller.resources().pipeline.clone();
        let routed = router.compiled_routes()[0].conditions[0].predicate.clone();
        let CompiledPredicate::DestinationIp(routed) = routed else {
            panic!("expected a destination IP condition");
        };
        // Each matcher owns one trie, so trie identity is matcher identity.
        let routed = Arc::clone(routed.trie());
        let answered = Arc::clone(dns.answer_ip_tries()[0]);
        (router, dns, routed, answered)
    };
    let blocks = |router: &Router, ip: &str| {
        router.route(&crate::routing::ConnectionInfo {
            domain: None,
            dst_ip: ip.parse().unwrap(),
            dst_port: 443,
            src_ip: "192.0.2.1".parse().unwrap(),
            src_port: 12345,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
        }) == "block"
    };
    let rejects = |dns: &honk_dns::ir::CompiledPipeline, ip: &str| {
        crate::dns::fixtures::policy_answer(dns, "lab.test", 1, &[ip.parse().unwrap()], None)
            .unwrap()
            .0
            == honk_dns::outcome::OutcomeStatus::Rejected
    };
    let shared = |a: &Arc<BinaryLpmTrie>, b: &Arc<BinaryLpmTrie>| Arc::ptr_eq(a, b);

    assert!(matches!(
        apply(&config, &initial).await,
        ReloadOutcome::Committed { .. }
    ));
    let (old_router, old_dns, old_routed, answered) = live(&cp).await;
    assert!(shared(&old_routed, &answered));

    // Same path, changed bytes: the new build shares its own matcher while
    // readers of the old generation keep deciding with the old one.
    assert!(matches!(
        apply(&config, &replacement).await,
        ReloadOutcome::Committed { .. }
    ));
    let (router, dns, routed, answered) = live(&cp).await;
    assert!(shared(&routed, &answered));
    assert!(!shared(&routed, &old_routed));
    assert!(blocks(&router, "203.0.113.1") && !blocks(&router, "198.51.100.1"));
    assert!(rejects(&dns, "203.0.113.1") && !rejects(&dns, "198.51.100.1"));
    assert!(blocks(&old_router, "198.51.100.1") && !blocks(&old_router, "203.0.113.1"));
    assert!(rejects(&old_dns, "198.51.100.1") && !rejects(&old_dns, "203.0.113.1"));
    drop((old_router, old_dns));

    // A DNS build failure after the traffic router was rebuilt keeps both
    // live routers and their shared matcher.
    let mut failing = config.clone();
    failing.routing.rules.push(failing.routing.rules[0].clone());
    failing
        .dns
        .routing
        .response
        .rules
        .push(honk_config::dns::DnsResponseRule {
            conditions: vec![honk_config::dns::DnsCond::Sip {
                not: false,
                cidrs: vec!["192.0.2.0/24".into()],
            }],
            action: honk_config::dns::DnsResponseAction::Reject,
        });
    assert_eq!(apply(&failing, &replacement).await, ReloadOutcome::Rejected);
    let (_, _, live_routed, live_answered) = live(&cp).await;
    assert!(shared(&live_routed, &routed) && shared(&live_answered, &routed));

    // Only DNS rebuilds: its unchanged network list keeps the reused traffic
    // router's matcher instead of building a second copy.
    let mut dns_only = config.clone();
    dns_only
        .dns
        .routing
        .response
        .rules
        .push(dns_only.dns.routing.response.rules[0].clone());
    assert!(matches!(
        apply(&dns_only, &replacement).await,
        ReloadOutcome::Committed { .. }
    ));
    let (router, dns, live_routed, live_answered) = live(&cp).await;
    assert!(shared(&live_routed, &routed));
    assert!(shared(&live_answered, &routed));
    assert!(blocks(&router, "203.0.113.1") && rejects(&dns, "203.0.113.1"));
    assert!(!rejects(&dns, "198.51.100.1"));
}

#[tokio::test]
async fn shared_geosite_matchers_follow_reload_ownership() {
    use crate::configuration::SourceUpdate;

    use crate::routing::{GeoRequirements, GeoSourceSet, GeositeMatcher, geo::GeoAssetSnapshot};

    let mut cp = crate::control::tests::support::control_plane(Config::default());
    cp.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", ""),
    )));
    cp.start_datapath_flags_coordinator().unwrap();
    cp.initialize_datapath_flags(false, false).await.unwrap();
    let mut config = honk_config::parser::parse_dae_config(
        "routing {\n domain(geosite:lab) -> block\n fallback: direct\n }\n\
         dns { routing { response {\n qname(geosite:lab) -> reject\n fallback: accept\n } } }",
    )
    .unwrap();
    config.ensure_builtin_nodes();
    let requirements = GeoRequirements::for_traffic(&config.routing.rules)
        .union(&crate::routing::GeoRequirements::for_dns(&config.dns));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("geosite.dat");
    // `lab` holds the domain `old.test`, then `new.test`.
    let old = b"\x0a\x13\x0a\x03lab\x12\x0c\x08\x02\x12\x08old.test";
    let new = b"\x0a\x13\x0a\x03lab\x12\x0c\x08\x02\x12\x08new.test";
    let update = |bytes: &[u8]| {
        SourceUpdate::new(
            Vec::new(),
            Vec::new(),
            Some(
                GeoSourceSet::from_assets(
                    &requirements,
                    vec![(
                        GeoAssetSnapshot {
                            kind: "geosite",
                            path: Some(path.clone()),
                            sha256: crate::configuration::digest(bytes),
                            size_bytes: bytes.len() as u64,
                            modified_at: None,
                        },
                        Arc::from(bytes),
                    )],
                )
                .unwrap(),
            ),
        )
    };
    let (initial, replacement) = (update(old), update(new));
    let mut authorizations = crate::subscription::SubscriptionAuthorizations::new(&[]).unwrap();
    let drain = DrainTracker::new();
    let mut apply = async |config: &Config, update: &SourceUpdate| {
        cp.apply_sighup_config(
            config.clone(),
            Vec::new(),
            &drain,
            &mut authorizations,
            Some(update),
            None,
        )
        .await
        .unwrap()
    };
    let live = async |cp: &ControlPlane| {
        let router = cp.published.load().router.clone();
        let dns = cp.dns_controller.resources().pipeline.clone();
        let routed = Arc::clone(router.geosite_matchers()[0]);
        let answered = Arc::clone(dns.geosite_matchers()[0]);
        (router, dns, routed, answered)
    };
    let blocks = |router: &Router, domain: &str| {
        router.route(&crate::routing::ConnectionInfo {
            domain: Some(domain.into()),
            dst_ip: "192.0.2.2".parse().unwrap(),
            dst_port: 443,
            src_ip: "192.0.2.1".parse().unwrap(),
            src_port: 12345,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
        }) == "block"
    };
    let rejects = |dns: &honk_dns::ir::CompiledPipeline, domain: &str| {
        crate::dns::fixtures::policy_answer(dns, domain, 1, &[], None)
            .unwrap()
            .0
            == honk_dns::outcome::OutcomeStatus::Rejected
    };
    let shared = |a: &Arc<GeositeMatcher>, b: &Arc<GeositeMatcher>| Arc::ptr_eq(a, b);

    assert!(matches!(
        apply(&config, &initial).await,
        ReloadOutcome::Committed { .. }
    ));
    let (old_router, old_dns, old_routed, answered) = live(&cp).await;
    assert!(shared(&old_routed, &answered));

    // Same path, changed bytes: the new build shares its own matcher while
    // readers of the old generation keep deciding with the old one.
    assert!(matches!(
        apply(&config, &replacement).await,
        ReloadOutcome::Committed { .. }
    ));
    let (router, dns, routed, answered) = live(&cp).await;
    assert!(shared(&routed, &answered));
    assert!(!shared(&routed, &old_routed));
    assert!(blocks(&router, "new.test") && !blocks(&router, "old.test"));
    assert!(rejects(&dns, "new.test") && !rejects(&dns, "old.test"));
    assert!(blocks(&old_router, "old.test") && !blocks(&old_router, "new.test"));
    assert!(rejects(&old_dns, "old.test") && !rejects(&old_dns, "new.test"));
    drop((old_router, old_dns));

    // A DNS build failure after the traffic router was rebuilt keeps both
    // live routers and their shared matcher.
    let mut failing = config.clone();
    failing.routing.rules.push(failing.routing.rules[0].clone());
    failing
        .dns
        .routing
        .response
        .rules
        .push(honk_config::dns::DnsResponseRule {
            conditions: vec![honk_config::dns::DnsCond::Sip {
                not: false,
                cidrs: vec!["192.0.2.0/24".into()],
            }],
            action: honk_config::dns::DnsResponseAction::Reject,
        });
    assert_eq!(apply(&failing, &replacement).await, ReloadOutcome::Rejected);
    let (_, _, live_routed, live_answered) = live(&cp).await;
    assert!(shared(&live_routed, &routed) && shared(&live_answered, &routed));

    // Only DNS rebuilds: the reused traffic router does not seed the build,
    // so this generation decides correctly without cross-router sharing.
    let mut dns_only = config.clone();
    dns_only
        .dns
        .routing
        .response
        .rules
        .push(dns_only.dns.routing.response.rules[0].clone());
    assert!(matches!(
        apply(&dns_only, &replacement).await,
        ReloadOutcome::Committed { .. }
    ));
    let (router, dns, live_routed, live_answered) = live(&cp).await;
    assert!(shared(&live_routed, &routed));
    assert!(!shared(&live_answered, &routed));
    assert!(blocks(&router, "new.test") && rejects(&dns, "new.test"));
    assert!(!rejects(&dns, "old.test"));
}

#[test]
fn dns_geo_requirements_include_node_responses_and_branch_accept() {
    use crate::routing::GeoRequirements;
    let dns=honk_config::parser::parse_dae_config("dns {\n upstream {\n a: 'udp://192.0.2.1:53' -> direct\n b: 'udp://192.0.2.2:53' -> direct\n }\n node_host {\n qname(geosite:nodes) -> a\n }\n resolver {\n mixed: parallel(a, b, accept: resp_ip(geoip: acceptnet))\n checked: a\n -> response {\n resp_ip(geoip: replynet) -> b\n fallback: accept\n }\n }\n routing {\n qname(geosite:clients) -> mixed\n fallback: checked\n }\n}\n").unwrap().dns;
    let needed = GeoRequirements::for_dns(&dns);
    let mut want = GeoRequirements::default();
    for c in ["clients", "nodes"] {
        want.add_geosite(c);
    }
    for c in ["acceptnet", "replynet"] {
        want.add_geoip(c);
    }
    assert_eq!(needed, want);
}

#[tokio::test]
async fn native_activation_preserves_mode_and_rebinds_only_the_selected_identity() {
    use crate::control::client::NativeModeTarget;
    use crate::mode::{ModeState, ModeTarget, Selection};
    use honk_ebpf_common::{
        DATAPATH_FLAG_OFFLOAD_ALL as ALL, DATAPATH_FLAG_OFFLOAD_RULE_DIRECT as RULE, OutboundIndex,
    };
    let mut cp = crate::control::reload_tests::test_cp().await;
    let native = crate::observe::test_support::attach(&mut cp).await;
    let flags = cp.datapath_flags.get().unwrap();
    *cp.mode_state.as_ref().unwrap().write() = ModeState::native();
    let drain = DrainTracker::new();
    let mut config = (*cp.published.load().config).clone();
    let reload = async |config: Config| {
        cp.apply_runtime_config(config, Default::default(), &drain)
            .await
    };
    let bits = async || {
        cp.ebpf
            .read()
            .await
            .datapath_flags_write_log()
            .last()
            .copied()
            .unwrap()
            & (ALL | RULE)
    };
    config.ensure_builtin_nodes();
    let node = crate::control::tests::support::canonical_socks5("edge", "127.0.0.1", 19876, None);
    config.nodes.push(node.clone());
    for name in ["first", "second"] {
        config.groups.push(honk_config::group::Group {
            name: name.into(),
            nodes: vec![node.id],
            ..Default::default()
        });
    }
    let direct = flags
        .set_native_mode("direct", None, &config, &Default::default())
        .await
        .unwrap();
    assert!(matches!(
        reload(config.clone()).await,
        ReloadOutcome::Committed { .. }
    ));
    assert_eq!(flags.snapshot(), direct, "changed activation lost Direct");
    assert_eq!(bits().await, ALL);
    assert!(matches!(
        reload(config.clone()).await,
        ReloadOutcome::Noop { .. }
    ));
    assert_eq!(flags.snapshot(), direct, "no-op activation lost Direct");
    assert_eq!(bits().await, ALL);
    let groups = native.catalog.snapshot();
    let id = groups.groups["second"].clone();
    let pinned = flags
        .set_native_mode(
            "global",
            Some(&NativeModeTarget::Group { id: id.clone() }),
            &config,
            &groups.groups,
        )
        .await
        .unwrap();
    config.groups.swap(0, 1);
    cp.ebpf
        .write()
        .await
        .inject_routing_fault(crate::ebpf::RoutingPushPhase::Root, 1)
        .unwrap();
    assert_eq!(reload(config.clone()).await, ReloadOutcome::Rejected);
    assert_eq!(flags.snapshot(), pinned);
    assert_eq!(bits().await, 0);
    assert!(reload(config.clone()).await.accepted());
    assert_eq!(flags.snapshot(), pinned);
    assert_eq!(native.catalog.snapshot().groups["second"], id);
    assert_eq!(
        cp.active_routing_plan
            .read()
            .plan
            .group_name(OutboundIndex::UserBase as u8),
        Some("second")
    );
    assert_eq!(bits().await, 0);
    flags
        .set_native_mode(
            "global",
            Some(&NativeModeTarget::Node {
                id: node.id.to_string(),
            }),
            &config,
            &native.catalog.snapshot().groups,
        )
        .await
        .unwrap();
    config
        .nodes
        .iter_mut()
        .find(|n| n.id == node.id)
        .unwrap()
        .name = "renamed".into();
    assert!(reload(config.clone()).await.accepted());
    let renamed = flags.snapshot();
    assert!(renamed.is_global());
    assert!(
        matches!(&renamed.selection,Selection::Target(Some(ModeTarget::Node{id,name})) if *id==node.id && name=="renamed")
    );
    assert!(matches!(
        reload(config.clone()).await,
        ReloadOutcome::Noop { .. }
    ));
    assert_eq!(flags.snapshot(), renamed);
    config.groups.clear();
    config.nodes.retain(|n| n.id != node.id);
    config
        .nodes
        .push(crate::control::tests::support::canonical_socks5(
            "renamed",
            "127.0.0.1",
            19877,
            None,
        ));
    assert!(reload(config).await.accepted());
    let fallback = flags.snapshot();
    assert!(fallback.is_rule() && fallback.revision() > renamed.revision());
    assert_eq!(fallback.selection, Selection::Target(None));
    assert_eq!(bits().await, RULE);
}
