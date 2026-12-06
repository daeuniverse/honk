use super::*;

#[test]
fn native_mode_rule_and_direct_do_not_blackhole_without_catalog_and_global_direct_is_builtin() {
    let mut cfg = Config::default();
    cfg.ensure_builtin_nodes();
    let rule = crate::mode::ModeState::native();
    let mut direct = crate::mode::ModeState::native();
    direct.mode = "Direct".into();
    let mut global_direct = crate::mode::ModeState::native();
    global_direct.mode = "Global".into();
    global_direct.selection = crate::mode::Selection::Target(Some(crate::mode::ModeTarget::Node {
        id: honk_config::config::DIRECT_NODE_ID,
        name: "direct".into(),
    }));
    let catalog = crate::observe::catalog::Catalog::from(&cfg).snapshot();

    let r = mode_decision(Some(&rule), &cfg, None, "Proxy".into(), false);
    assert_eq!(r.name, "Proxy");
    assert!(matches!(r.constraint, OutboundConstraint::Any));

    let d = mode_decision(Some(&direct), &cfg, None, "Proxy".into(), false);
    assert_eq!(d.name, "direct");
    assert_eq!(
        d.builtin_outbound(),
        Some(honk_ebpf_common::OutboundIndex::Direct)
    );

    let gd = mode_decision(
        Some(&global_direct),
        &cfg,
        Some(&catalog),
        "Proxy".into(),
        false,
    );
    assert_eq!(gd.name, "direct");
    assert!(matches!(gd.constraint, OutboundConstraint::Any));
    assert_eq!(
        gd.builtin_outbound(),
        Some(honk_ebpf_common::OutboundIndex::Direct)
    );
}

#[tokio::test]
async fn packet_direct_mark_clears_on_named_direct_override_and_rule_direct_skip_config_lock() {
    use crate::control::tests::support::{canonical_socks5, control_plane};
    use crate::mode::{ModeState, ModeTarget, Selection};
    use crate::observe::{Observation, test_support::attach};
    use honk_ebpf_common::OutboundIndex;

    let scope = honk_datapath::ScopeId::allocate().unwrap();
    let client: SocketAddr = "192.0.2.10:45000".parse().unwrap();
    let destination: SocketAddr = "198.51.100.10:443".parse().unwrap();

    async fn marked_plane(
        configure: impl FnOnce(&mut Config),
    ) -> (
        ControlPlane,
        Arc<Observation>,
        Arc<parking_lot::RwLock<ModeState>>,
    ) {
        let mut cfg = Config::default();
        cfg.ensure_builtin_nodes();
        cfg.routing.default_outbound = "direct".into();
        cfg.routing.default_mark = Some(0x20);
        cfg.routing.default_must = false;
        configure(&mut cfg);
        let routing = cfg.routing.clone();
        let mut plane = control_plane(cfg);
        *plane.router.write().await = crate::routing::Router::from_config(&routing).unwrap();
        let obs = attach(&mut plane).await;
        let mode_state = Arc::new(parking_lot::RwLock::new(ModeState::native()));
        plane.set_mode_state(Arc::clone(&mode_state));
        (plane, obs, mode_state)
    }

    let check_packet_mark = async |handle: &ControlPlaneHandle,
                                   expected_builtin: Option<OutboundIndex>,
                                   expected_mark: Option<u32>| {
        for protocol in ["tcp", "udp"] {
            let mut snapshot = handle
                .prepare_packet_routing_snapshot(
                    scope,
                    client,
                    destination,
                    protocol,
                    0,
                    None,
                    None,
                    (false, None),
                )
                .await
                .unwrap();
            assert_eq!(snapshot.decision.mark, Some(0x20));
            assert_eq!(snapshot.mode.builtin_outbound(), expected_builtin);
            snapshot.decision.apply_mode_decision(&snapshot.mode);
            assert_eq!(snapshot.decision.outbound, "direct");
            assert_eq!(snapshot.decision.mark, expected_mark);
        }
    };

    let sub_node = canonical_socks5(
        "direct",
        "127.0.0.1",
        1080,
        Some(uuid::Uuid::from_u128(0x50b)),
    );
    let sub_node_id = sub_node.id;
    let (plane, _obs, mode_state) = marked_plane(|cfg| cfg.nodes.push(sub_node)).await;
    let handle = plane.spawn_handle();

    for (target, expected_builtin, expected_mark) in [
        (
            ModeTarget::Node {
                id: sub_node_id,
                name: "direct".into(),
            },
            None,
            None,
        ),
        (
            ModeTarget::Node {
                id: honk_config::config::DIRECT_NODE_ID,
                name: "direct".into(),
            },
            Some(OutboundIndex::Direct),
            Some(0x20),
        ),
    ] {
        {
            let mut state = mode_state.write();
            state.mode = "Global".into();
            state.selection = Selection::Target(Some(target));
        }
        check_packet_mark(&handle, expected_builtin, expected_mark).await;
    }

    let _reload_writer = plane.config.write().await;
    for (mode_name, initial_outbound, expected_outbound, expected_mark) in [
        ("Rule", "direct", "direct", Some(0x20)),
        ("Direct", "proxy", "direct", None),
    ] {
        mode_state.write().mode = mode_name.into();
        let mut route = RoutingDecision {
            outbound: initial_outbound.into(),
            mark: (initial_outbound == "direct").then_some(0x20),
            ..Default::default()
        };
        let decision = {
            let mut fut =
                std::pin::pin!(handle.apply_mode_override(&mut route, OutboundConstraint::Any));
            match futures::poll!(&mut fut) {
                std::task::Poll::Ready(decision) => decision,
                std::task::Poll::Pending => {
                    panic!("{mode_name} mode_override blocked on config lock")
                }
            }
        };
        assert_eq!(decision.name, expected_outbound);
        assert_eq!(route.outbound, expected_outbound);
        assert_eq!(route.mark, expected_mark);
    }
    drop(_reload_writer);

    let leaf = canonical_socks5("leaf", "127.0.0.1", 1081, None);
    let leaf_id = leaf.id;
    let (group_plane, group_obs, group_mode) = marked_plane(|cfg| {
        cfg.nodes.push(leaf);
        cfg.groups.push(honk_config::group::Group {
            name: "direct".into(),
            nodes: vec![leaf_id],
            ..Default::default()
        });
    })
    .await;
    {
        let mut state = group_mode.write();
        state.mode = "Global".into();
        state.selection = Selection::Target(Some(ModeTarget::Group {
            id: group_obs.catalog.snapshot().groups["direct"].clone(),
            name: "direct".into(),
        }));
    }
    check_packet_mark(&group_plane.spawn_handle(), None, None).await;
}
