pub(crate) mod reload_harness;

use crate::control::{
    reload_tests::{source_update, test_cp},
    tests::support::{canonical_socks5, control_plane},
    *,
};

#[tokio::test]
async fn group_patch_revision_rejects_same_named_provider_replacement_before_activation() {
    let provider = honk_config::subscription::Subscription {
        name: "provider".into(),
        url: "https://example.invalid/nodes".into(),
        ..Default::default()
    };
    let first = canonical_socks5("peer", "127.0.0.1", 1080, Some(provider.id));
    let replacement = canonical_socks5("peer", "127.0.0.1", 1081, Some(provider.id));
    let mut config = Config::default();
    config.ensure_builtin_nodes();
    config.nodes.push(first.clone());
    config.subscriptions.push(provider.clone());
    config.groups.push(Group {
        name: "selected".into(),
        nodes: vec![first.id],
        filters: vec!["name(peer)".into()],
        ..Default::default()
    });
    let mut cp = control_plane(config.clone());
    cp.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", ""),
    )));
    cp.start_datapath_flags_coordinator().unwrap();
    cp.initialize_datapath_flags(false, false).await.unwrap();
    let native = Arc::new(crate::native_api::observation::NativeObservation::new(
        &config,
    ));
    cp.native = Some(Arc::clone(&native.core));
    cp.native_owner = Some(Arc::clone(&native) as _);
    native.attach_for_test();
    cp.configuration = Some(Arc::clone(&native.configuration.sources));
    let sources =
        source_update("group { selected { filter: name(peer) } }\nrouting { fallback: direct }\n");
    native
        .configuration
        .sources
        .accept(native.configuration.sources.prepare_accept(&sources), 0);
    native.configuration.sources.generation_committed(
        &crate::observe::catalog::config_revision(
            &config,
            &honk_outbound::group::GroupManager::effective_groups(&config.groups),
        ),
        0,
    );
    let expected = native.configuration.sources.revision().unwrap();
    let mut candidate = config.clone();
    candidate.groups[0].default = Some(first.name.clone());
    let mut authorizations =
        crate::subscription::SubscriptionAuthorizations::new(&config.subscriptions).unwrap();
    let revision = authorizations.revision(provider.id).unwrap();
    assert!(
        cp.merge_authorized_subscription_nodes_with_drain(
            provider.id,
            revision,
            &authorizations,
            vec![replacement.clone()],
            Vec::new(),
            &DrainTracker::new()
        )
        .await
        .unwrap()
        .accepted()
    );
    let before = native.configuration.snapshot().unwrap();
    assert_ne!(before["revision"], expected);
    let (result, applied) = tokio::sync::oneshot::channel();
    assert!(
        cp.dispatch_control_command(
            ControlCommand::ReloadConfig {
                request_id: 1,
                config: Box::new(candidate),
                diagnostics: Vec::new(),
                sources: Some(Arc::new(source_update(
                    "group { selected { filter: name(peer)\n default: peer } }\n"
                ))),
                expected_group_revision: Some(expected),
                result,
            },
            &DrainTracker::new(),
            &mut authorizations
        )
        .await
    );
    assert_eq!(applied.await.unwrap().outcome, ReloadOutcome::Rejected);
    assert_eq!(native.configuration.snapshot().unwrap(), before);
    let current = cp.published.load().config.clone();
    assert_eq!(current.groups[0].default, None);
    assert!(current.nodes.iter().any(|node| node.id == replacement.id));
    assert!(!current.nodes.iter().any(|node| node.id == first.id));
}

#[tokio::test]
async fn accepted_sources_follow_noop_rejection_and_derived_updates() {
    let mut cp = test_cp().await;
    let config = cp.published.load().config.as_ref().clone();
    let native = Arc::new(crate::native_api::observation::NativeObservation::new(
        &config,
    ));
    cp.native = Some(Arc::clone(&native.core));
    cp.native_owner = Some(Arc::clone(&native) as _);
    native.attach_for_test();
    cp.configuration = Some(Arc::clone(&native.configuration.sources));
    let mut authorizations = crate::subscription::SubscriptionAuthorizations::new(&[]).unwrap();
    let initial = source_update("routing { fallback: direct }\n");
    let first = cp
        .apply_sighup_config(
            config.clone(),
            Vec::new(),
            &DrainTracker::new(),
            &mut authorizations,
            Some(&initial),
            None,
        )
        .await
        .unwrap();
    let generation = first.generation().unwrap();
    let before = native.configuration.snapshot().unwrap();
    let changed = source_update("# updated comment\nrouting { fallback: direct }\n");

    assert_eq!(
        cp.apply_sighup_config(
            config.clone(),
            Vec::new(),
            &DrainTracker::new(),
            &mut authorizations,
            Some(&changed),
            None,
        )
        .await
        .unwrap(),
        ReloadOutcome::Noop { generation },
    );
    let accepted = native.configuration.snapshot().unwrap();
    let hash = crate::configuration::digest(changed.sources[0].content.as_bytes());
    assert_eq!(accepted["sources"][0]["content_sha256"], hash);
    assert_ne!(
        accepted["sources"][0]["content_sha256"],
        before["sources"][0]["content_sha256"]
    );
    assert_ne!(accepted["revision"], before["revision"]);
    assert_eq!(accepted["generation_id"], before["generation_id"]);

    let mut restart_required = config.clone();
    restart_required.global.tproxy_port += 1;
    assert_eq!(
        cp.apply_sighup_config(
            restart_required,
            Vec::new(),
            &DrainTracker::new(),
            &mut authorizations,
            Some(&initial),
            None,
        )
        .await
        .unwrap(),
        ReloadOutcome::Rejected,
    );
    assert_eq!(native.configuration.snapshot().unwrap(), accepted);

    let provider = uuid::Uuid::new_v4();
    cp.merge_subscription_nodes(
        provider,
        vec![canonical_socks5(
            "source-preserving",
            "127.0.0.1",
            1080,
            Some(provider),
        )],
        Vec::new(),
    )
    .await;
    let derived = native.configuration.snapshot().unwrap();
    assert_eq!(derived["sources"], accepted["sources"]);
    assert!(
        cp.dns_controller
            .runtime_provider()
            .current_generation()
            .get()
            > generation
    );
    let mut network_config = cp.published.load().config.as_ref().clone();
    network_config.dns.resolved_client_subnet = Some("192.0.2.0/24".parse().unwrap());
    let _reload = cp.reload_lock.lock().await;
    let outcome = cp
        .apply_resolved_runtime_config_locked(
            &_reload,
            (network_config, Arc::default()),
            &DrainTracker::new(),
            crate::config_diagnostics::DiagnosticUpdate::Preserve,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(outcome, ReloadOutcome::Committed { .. }));
    assert_eq!(
        native.configuration.snapshot().unwrap()["sources"],
        accepted["sources"]
    );
    drop(_reload);

    let programmatic = cp.published.load().config.as_ref().clone();
    assert!(
        cp.reload_runtime_config(programmatic, Default::default())
            .await
    );
    assert!(native.configuration.snapshot().is_none());
}

#[tokio::test]
async fn first_subscription_publication_invalidates_source_revision() {
    let mut cp = test_cp().await;
    let mut config = cp.published.load().config.as_ref().clone();
    config.groups.push(honk_config::group::Group {
        name: "observed".into(),
        ..Default::default()
    });
    assert!(cp.reload_runtime_config(config, Default::default()).await);
    let mut config = cp.published.load().config.as_ref().clone();
    let native = Arc::new(crate::native_api::observation::NativeObservation::new(
        &config,
    ));
    cp.native = Some(Arc::clone(&native.core));
    cp.native_owner = Some(Arc::clone(&native) as _);
    native.attach_for_test();
    cp.configuration = Some(Arc::clone(&native.configuration.sources));
    let mut subscriptions =
        crate::subscription::SubscriptionSupervisor::prepare(&mut config, None, Vec::new())
            .await
            .unwrap();
    subscriptions.start(cp.command_sender());
    let initial = source_update("routing { fallback: direct }\n");
    let owner = native
        .configuration
        .start(
            crate::native_api::store::SourceStore::File(initial.sources[0].path.clone().into()),
            Some(initial),
            honk_config::paths::data_dir().to_path_buf(),
            cp.published(),
            cp.log_files(),
            cp.startup_downgrades(),
            cp.command_sender(),
            subscriptions.handle(),
        )
        .await;
    let before = native.configuration.snapshot().unwrap();
    let provider = uuid::Uuid::new_v4();
    let node = canonical_socks5("first-derived-member", "127.0.0.1", 1080, Some(provider));
    let node_id = node.id;
    cp.merge_subscription_nodes(provider, vec![node], Vec::new())
        .await;
    assert!(
        cp.published
            .load()
            .config
            .groups
            .iter()
            .any(|group| group.name == "observed" && group.nodes.contains(&node_id))
    );
    let after = native.configuration.snapshot().unwrap();
    assert_eq!(after["sources"], before["sources"]);
    assert_ne!(after["revision"], before["revision"]);
    assert_ne!(after["generation_id"], before["generation_id"]);
    owner.shutdown().await;
    subscriptions.shutdown().await.unwrap();
}
