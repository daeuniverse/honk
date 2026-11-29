use super::*;
use honk_config::types::NodeProtocol;
mod chain_runtime;
mod dial_admission;
mod route_runtime;
mod vless_runtime;
mod xhttp_runtime;

fn node(name: &str, protocol: NodeProtocol) -> Node {
    let host = format!("{name}.example");
    let mut outbound = honk_config::node::OutboundConfig::from_protocol(protocol);
    let credential = "00000000-0000-4000-8000-000000000001".to_string();
    match &mut outbound {
        honk_config::node::OutboundConfig::Vmess(config) => config.uuid = Some(credential.clone()),
        honk_config::node::OutboundConfig::Vless(config) => config.uuid = Some(credential.clone()),
        honk_config::node::OutboundConfig::Tuic(config) => config.uuid = Some(credential.clone()),
        honk_config::node::OutboundConfig::Juicity(config) => config.uuid = Some(credential),
        _ => {}
    }
    let mut node = Node {
        name: name.to_string(),
        address: format!("{host}:443"),
        host,
        port: 443,
        outbound,
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

fn vless_node(name: &str, multiplex: honk_config::node::VlessMultiplex) -> Node {
    let mut node = node(name, NodeProtocol::VLess);
    node.vless_mut().unwrap().multiplex = multiplex;
    node.id = node.derive_id();
    node
}
fn canonical_node(name: &str) -> Node {
    let mut node = Node {
        name: name.to_string(),
        address: "1.2.3.4:443".to_string(),
        host: "1.2.3.4".to_string(),
        port: 443,
        outbound: honk_config::node::OutboundConfig::AnyTls(Default::default()),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}
fn assert_admission(error: RuntimeRegistryError, code: &'static str, index: usize) {
    let index = index + 1;
    let RuntimeRegistryError::Admission(error) = error else {
        panic!("expected canonical registry admission error");
    };
    assert_eq!(error.diagnostic.code, code);
    assert_eq!(
        error.diagnostic.setting.to_string(),
        format!("nodes[{index}]")
    );
    assert_eq!(
        error.diagnostic.value,
        honk_config::diagnostic::SafeValue::Ordinal(index)
    );
}

#[test]
fn registry_admission_rejects_invalid_collections() {
    let mut stale = canonical_node("stale-endpoint");
    stale.address = "5.6.7.8:8443".to_string();
    stale.host = "5.6.7.8".to_string();
    stale.port = 8443;
    assert_admission(
        OutboundRuntimeRegistry::build(&[stale]).unwrap_err(),
        "noncanonical-node-id",
        0,
    );

    let first = canonical_node("endpoint-a");
    let mut second = first.clone();
    second.name = "endpoint-b".to_string();
    second.id = uuid::Uuid::new_v4();
    assert_admission(
        OutboundRuntimeRegistry::build_reusing(&[first, second], 1, None).unwrap_err(),
        "noncanonical-node-id",
        1,
    );

    let mut intrinsic = canonical_node("invalid-endpoint");
    intrinsic.port = 0;
    assert_admission(
        OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
            &[intrinsic],
            1,
            1,
            1,
            false,
            None,
        )
        .unwrap_err(),
        "invalid-config-value",
        0,
    );

    let mut nil = canonical_node("nil-id");
    nil.id = uuid::Uuid::nil();
    assert_admission(
        OutboundRuntimeRegistry::build_reusing(&[nil], 1, None).unwrap_err(),
        "nil-node-id",
        0,
    );

    let duplicate = canonical_node("same-name");
    assert_admission(
        OutboundRuntimeRegistry::build(&[duplicate.clone(), duplicate]).unwrap_err(),
        "duplicate-node-id",
        1,
    );

    let direct = honk_config::config::Config::builtin_direct_node();
    let block = honk_config::config::Config::builtin_block_node();
    assert!(OutboundRuntimeRegistry::build(&[direct.clone(), block]).is_ok());
    let mut incorrect = direct;
    incorrect.address = "127.0.0.1:1".to_string();
    incorrect.host = "127.0.0.1".to_string();
    incorrect.port = 1;
    assert_admission(
        OutboundRuntimeRegistry::build(&[incorrect]).unwrap_err(),
        "invalid-config-value",
        0,
    );
}

#[test]
fn registry_admission_rechecks_dns_fork_source_state() {
    let node = canonical_node("dns-fork");
    let mut registry = OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap();
    let runtime = registry.nodes.get_mut(&node.id).unwrap();
    let runtime = Arc::get_mut(runtime).unwrap();
    let embedded = Arc::get_mut(&mut runtime.node).unwrap();
    embedded.address = "5.6.7.8:8443".to_string();
    embedded.host = "5.6.7.8".to_string();
    embedded.port = 8443;

    assert_admission(
        registry.fork_for_dns().unwrap_err(),
        "noncanonical-node-id",
        0,
    );
}

#[derive(Default)]
struct FakeQuicClient {
    force_closed: AtomicBool,
    warm_released: AtomicBool,
}

#[async_trait::async_trait]
impl QuicRuntimeClient for FakeQuicClient {
    fn into_erased(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }

    async fn force_close(&self) {
        self.force_closed.store(true, Ordering::Release);
    }

    async fn release_warm(&self) {
        self.warm_released.store(true, Ordering::Release);
    }
}

#[test]
fn anytls_connector_is_lazy_shared_and_generation_local() {
    let node = node("anytls", NodeProtocol::AnyTLS);
    let first = OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap();
    let first_runtime = first.get(&node.id).unwrap();
    assert!(!first_runtime.tls_connector_loaded());
    let first_connector = first_runtime.anytls_tls_connector().unwrap();
    assert!(first_runtime.tls_connector_loaded());
    let same_connector = first.get(&node.id).unwrap().anytls_tls_connector().unwrap();
    assert!(Arc::ptr_eq(&first_connector, &same_connector));

    let reloaded = OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap();
    let reloaded_connector = reloaded
        .get(&node.id)
        .unwrap()
        .anytls_tls_connector()
        .unwrap();
    assert!(!Arc::ptr_eq(&first_connector, &reloaded_connector));
}

#[tokio::test]
async fn retirement_releases_cached_non_flow_state() {
    let anytls = node("anytls-retired", NodeProtocol::AnyTLS);
    let tuic = node("tuic-retired", NodeProtocol::Tuic);
    let registry = OutboundRuntimeRegistry::build(&[anytls.clone(), tuic.clone()]).unwrap();
    let anytls_runtime = registry.get(&anytls.id).unwrap();
    anytls_runtime.anytls_tls_connector().unwrap();
    let ProtocolRuntime::AnyTls(anytls_state) = &anytls_runtime.runtime else {
        panic!("AnyTLS runtime expected");
    };
    let tuic_runtime = registry.get(&tuic.id).unwrap();
    let ProtocolRuntime::Quic(quic) = &tuic_runtime.runtime else {
        panic!("TUIC runtime expected");
    };
    let client = Arc::new(FakeQuicClient::default());
    quic.client({
        let client = Arc::clone(&client);
        || async move { Ok(client) }
    })
    .await
    .unwrap();

    registry.retire_reusable_state().await;

    assert!(anytls_state.pool.is_retired());
    assert!(!anytls_runtime.tls_connector_loaded());
    assert!(anytls_runtime.anytls_tls_connector().is_err());
    assert!(client.warm_released.load(Ordering::Acquire));
    assert_eq!(quic.client_count(), Some(0));
    assert!(!client.force_closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn warm_retention_releases_only_after_last_owner() {
    for node in [
        node("anytls-retained", NodeProtocol::AnyTLS),
        vless_node(
            "vless-retained",
            honk_config::node::VlessMultiplex::H2 { padding: false },
        ),
    ] {
        let registry = OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap();
        let runtime = registry.get(&node.id).unwrap();

        runtime.retain_warm(WarmRetention::Selector).await.commit();
        runtime.retain_warm(WarmRetention::Udp).await.commit();
        let retained = || match &runtime.runtime {
            ProtocolRuntime::AnyTls(anytls) => anytls.pool.is_warm_retained(),
            ProtocolRuntime::Vless(vless) => {
                vless.pool_is_warm_retained(honk_config::node::VlessUdpPath::H2)
            }
            _ => panic!("session protocol must own a pool"),
        };
        assert!(retained());

        runtime.release_warm(WarmRetention::Selector).await;
        assert!(retained());

        runtime.release_warm(WarmRetention::Udp).await;
        assert!(!retained());
    }
}

#[tokio::test]
async fn warm_resources_report_session_state_only() {
    let anytls = node("anytls", NodeProtocol::AnyTLS);
    let trojan = node("trojan", NodeProtocol::Trojan);
    let tuic = node("tuic", NodeProtocol::Tuic);
    let registry =
        OutboundRuntimeRegistry::build(&[anytls.clone(), trojan.clone(), tuic.clone()]).unwrap();

    let anytls_runtime = registry.get(&anytls.id).unwrap();
    let tuic_runtime = registry.get(&tuic.id).unwrap();
    assert!(!anytls_runtime.is_warm_or_stateless_for(crate::proxy::WarmRequirement::Session));
    assert!(!tuic_runtime.is_warm_or_stateless_for(crate::proxy::WarmRequirement::Session));
    assert!(
        registry
            .get(&trojan.id)
            .unwrap()
            .is_warm_or_stateless_for(crate::proxy::WarmRequirement::Session),
        "session-less protocols have nothing to retain either way"
    );

    let ProtocolRuntime::Quic(quic) = &tuic_runtime.runtime else {
        panic!("tuic runtime expected");
    };
    quic.client(|| async { Ok(Arc::new(FakeQuicClient::default())) })
        .await
        .unwrap();
    assert!(tuic_runtime.is_warm_or_stateless_for(crate::proxy::WarmRequirement::Session));
}

#[tokio::test]
async fn dns_fork_owns_sessions_but_preserves_dial_limits() {
    let node = node("dns", NodeProtocol::AnyTLS);
    let (main, _) = OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
        std::slice::from_ref(&node),
        1,
        2,
        2,
        false,
        None,
    )
    .unwrap();
    let main = Arc::new(main);
    let dns = Arc::new(main.fork_for_dns().unwrap());

    main.begin_retirement();
    assert!(!dns.is_shutdown());

    let held = main.acquire_dial_permit().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(10), dns.acquire_dial_permit())
            .await
            .is_err()
    );
    drop(held);
    let dns_permit = tokio::time::timeout(Duration::from_millis(100), dns.acquire_dial_permit())
        .await
        .expect("released generation capacity must admit DNS");
    let (successor, _) =
        OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(&[], 2, 2, 2, false, Some(&main))
            .unwrap();
    let successor_permit = successor.acquire_dial_permit().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(10), successor.acquire_dial_permit())
            .await
            .is_err()
    );
    drop(dns_permit);
    tokio::time::timeout(Duration::from_millis(100), successor.acquire_dial_permit())
        .await
        .expect("released DNS capacity must admit the successor");
    drop(successor_permit);

    let dns_runtime = dns.get(&node.id).unwrap();
    let connector = dns_runtime.anytls_tls_connector().unwrap();
    let connector_lifetime = Arc::downgrade(&connector);
    drop(connector);
    main.shutdown().await;
    assert!(!dns.is_shutdown());
    assert!(connector_lifetime.upgrade().is_some());
    let dns_pool = dns_runtime.anytls_pool().unwrap();
    assert!(!dns_pool.is_retired());
    dns.shutdown().await;
    assert!(dns_pool.is_retired());
    assert!(connector_lifetime.upgrade().is_none());
    assert!(
        dns_runtime.anytls_tls_connector().is_err(),
        "a delayed dial cannot rebuild TLS state after terminal shutdown"
    );
}

#[test]
fn udp_capability_matrix() {
    let anytls = node("x", NodeProtocol::AnyTLS);
    assert!(crate::descriptor::carries_udp(
        crate::descriptor::UdpPath::Own(&anytls)
    ));
    let vmess = node("x", NodeProtocol::VMess);
    assert!(!crate::descriptor::carries_udp(
        crate::descriptor::UdpPath::Own(&vmess)
    ));
    let hy2 = node("x", NodeProtocol::Hysteria2);
    assert!(crate::descriptor::carries_udp(
        crate::descriptor::UdpPath::Own(&hy2)
    ));
}

#[test]
fn build_reusing_reuses_unchanged_nodes_and_reports_them() {
    let unchanged = vless_node(
        "vless",
        honk_config::node::VlessMultiplex::H2 { padding: false },
    );
    let mut changed = node("tuic", NodeProtocol::Tuic);
    let first = OutboundRuntimeRegistry::build(&[unchanged.clone(), changed.clone()]).unwrap();
    let first_unchanged = first.get(&unchanged.id).unwrap();
    let first_changed = first.get(&changed.id).unwrap();

    changed.tls_mut().unwrap().sni = Some("new.example.com".to_string());
    changed.id = changed.derive_id();
    let (second, reused) = OutboundRuntimeRegistry::build_reusing(
        &[unchanged.clone(), changed.clone()],
        64,
        Some(&first),
    )
    .unwrap();
    assert_eq!(reused, HashSet::from([unchanged.id]));
    assert!(Arc::ptr_eq(
        &first_unchanged,
        &second.get(&unchanged.id).unwrap()
    ));
    assert!(!Arc::ptr_eq(
        &first_changed,
        &second.get(&changed.id).unwrap()
    ));
}

#[tokio::test]
async fn reused_runtime_is_closed_by_the_new_owner_only_after_commit() {
    let unchanged = node("anytls", NodeProtocol::AnyTLS);
    let first = OutboundRuntimeRegistry::build(std::slice::from_ref(&unchanged)).unwrap();
    let (second, _) =
        OutboundRuntimeRegistry::build_reusing(std::slice::from_ref(&unchanged), 64, Some(&first))
            .unwrap();

    // A build alone transfers nothing: the old generation still closes
    // the runtime if the reload aborts before the commit point.
    first.shutdown().await;
    let ProtocolRuntime::AnyTls(anytls) = &second.get(&unchanged.id).unwrap().runtime else {
        panic!("anytls runtime expected");
    };
    assert!(
        anytls.pool.is_retired(),
        "aborted reload: old generation remains the owner"
    );

    // Committed transfer: the old generation skips the moved runtime;
    // the new generation closes it as its full owner.
    let first = OutboundRuntimeRegistry::build(std::slice::from_ref(&unchanged)).unwrap();
    let (second, reused) =
        OutboundRuntimeRegistry::build_reusing(std::slice::from_ref(&unchanged), 64, Some(&first))
            .unwrap();
    first.mark_moved_out(reused);
    first.retire_reusable_state().await;
    first.shutdown().await;
    let ProtocolRuntime::AnyTls(anytls) = &second.get(&unchanged.id).unwrap().runtime else {
        panic!("anytls runtime expected");
    };
    assert!(
        !anytls.pool.is_retired(),
        "committed reload: old generation leaves the moved runtime alone"
    );
    second.shutdown().await;
    assert!(
        anytls.pool.is_retired(),
        "the new generation owns the reused runtime's shutdown"
    );
}

#[test]
fn build_reusing_ignores_parse_timestamps() {
    let mut parsed = node("trojan", NodeProtocol::Trojan);
    parsed.tls_mut().unwrap().sni = Some("example.com".to_string());
    parsed.id = parsed.derive_id();
    let first = OutboundRuntimeRegistry::build(std::slice::from_ref(&parsed)).unwrap();
    let mut reparsed = parsed.clone();
    reparsed.created_at = chrono::Utc::now();
    reparsed.updated_at = chrono::Utc::now();
    let (second, _) =
        OutboundRuntimeRegistry::build_reusing(std::slice::from_ref(&reparsed), 64, Some(&first))
            .unwrap();
    assert!(Arc::ptr_eq(
        &first.get(&parsed.id).unwrap(),
        &second.get(&parsed.id).unwrap()
    ));
}

#[tokio::test]
async fn speculative_quic_publish_keeps_a_concurrent_incumbent() {
    let runtime = QuicRuntime::new(true, Arc::default());
    let incumbent: Arc<FakeQuicClient> = runtime
        .client(|| async { Ok(Arc::new(FakeQuicClient::default())) })
        .await
        .unwrap();
    let detached = Arc::new(FakeQuicClient::default());
    let detached_weak = Arc::downgrade(&detached);

    runtime.publish_client(detached).await.unwrap();

    assert!(detached_weak.upgrade().is_none());
    let selected: Arc<FakeQuicClient> = runtime
        .client(|| async { panic!("occupied slot must not rebuild") })
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&selected, &incumbent));
    assert!(!incumbent.warm_released.load(Ordering::Acquire));
}

#[tokio::test]
async fn cancelled_quic_publish_before_slot_lock_changes_nothing() {
    let runtime = Arc::new(QuicRuntime::new(true, Arc::default()));
    let state_guard = runtime.state.lock().await;
    let detached = Arc::new(FakeQuicClient::default());
    let detached_weak = Arc::downgrade(&detached);
    let publish = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        async move { runtime.publish_client(detached).await }
    });
    tokio::task::yield_now().await;

    publish.abort();
    let _ = publish.await;
    drop(state_guard);

    assert_eq!(runtime.client_count(), Some(0));
    assert!(detached_weak.upgrade().is_none());
}

#[tokio::test]
async fn cancelled_last_quic_release_still_clears_the_client_slot() {
    let node = node("tuic-release", NodeProtocol::Tuic);
    let registry = OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap();
    let runtime = registry.get(&node.id).unwrap();
    let profiles = runtime.quic_flow_control_profiles().unwrap();
    let client: Arc<FakeQuicClient> = runtime
        .quic_client(|| async { Ok(Arc::new(FakeQuicClient::default())) })
        .await
        .unwrap();
    runtime.retain_warm(WarmRetention::Selector).await.commit();
    let quic = match &runtime.runtime {
        ProtocolRuntime::Quic(quic) => quic,
        _ => panic!("TUIC node must own a QUIC runtime"),
    };
    let state_guard = quic.state.lock().await;
    let release = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        async move { runtime.release_warm(WarmRetention::Selector).await }
    });

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if runtime.warm_retention.try_lock().is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("detached cleanup must hold the retention lock while blocked");
    release.abort();
    let _ = release.await;
    drop(state_guard);

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if quic.client_count() == Some(0) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("detached cleanup must clear the QUIC client slot");
    assert!(client.warm_released.load(Ordering::Acquire));
    assert!(Arc::ptr_eq(
        &profiles,
        &runtime.quic_flow_control_profiles().unwrap()
    ));
}

#[tokio::test]
async fn quic_runtime_close_covers_client_and_rejects_new_builds() {
    let runtime = QuicRuntime::new(true, Arc::default());
    let client: Arc<FakeQuicClient> = runtime
        .client(|| async { Ok(Arc::new(FakeQuicClient::default())) })
        .await
        .unwrap();
    runtime.force_close().await;
    assert!(client.force_closed.load(Ordering::Acquire));
    assert!(
        runtime
            .client::<FakeQuicClient, _, _>(|| async { Ok(Arc::new(FakeQuicClient::default())) })
            .await
            .is_err(),
        "a closed QUIC runtime rejects new client builds"
    );
}

#[tokio::test]
async fn retirement_is_terminal_and_shutdown_remains_idempotent() {
    let anytls = node("anytls", NodeProtocol::AnyTLS);
    let registry = OutboundRuntimeRegistry::build(&[anytls]).unwrap();
    assert!(!registry.is_shutdown());
    registry.begin_retirement();
    assert!(registry.is_shutdown());
    registry.shutdown().await;
    registry.shutdown().await;
    assert!(
        registry.is_shutdown(),
        "retirement and force shutdown remain terminal and idempotent"
    );
}

#[cfg(feature = "owned-tasks")]
#[tokio::test]
async fn native_terminal_rebuild_is_fresh_and_keeps_process_admission() {
    use futures_util::FutureExt as _;

    let node = canonical_node("resume-fresh");
    let (first, _) = OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
        std::slice::from_ref(&node),
        1,
        1,
        1,
        true,
        None,
    )
    .unwrap();
    let old = first.get(&node.id).unwrap();
    let held_dial = first.acquire_dial_permit().await;
    let held_carrier = old.acquire_vless_carrier().unwrap();
    first.shutdown().await;
    let (resumed, reused) = OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
        std::slice::from_ref(&node),
        2,
        99,
        99,
        true,
        Some(&first),
    )
    .unwrap();
    assert!(reused.is_empty());
    let fresh = resumed.get(&node.id).unwrap();
    assert!(!Arc::ptr_eq(&old, &fresh));
    assert!(Arc::ptr_eq(
        &first.dial_ceiling_semaphore,
        &resumed.dial_ceiling_semaphore
    ));
    assert!(Arc::ptr_eq(
        &first.vless_carrier_semaphore,
        &resumed.vless_carrier_semaphore
    ));
    assert!(resumed.acquire_dial_permit().now_or_never().is_none());
    assert!(fresh.acquire_vless_carrier().is_err());
    drop((held_dial, held_carrier));
    assert!(resumed.acquire_dial_permit().now_or_never().is_some());
    assert!(fresh.acquire_vless_carrier().is_ok());
    let ProtocolRuntime::AnyTls(anytls) = &fresh.runtime else {
        panic!("AnyTLS expected")
    };
    assert!(!anytls.pool.is_retired());
    assert!(old.scope_tasks(async { Ok(()) }).await.is_err());
    let fork = resumed.fork_for_dns().unwrap();
    assert!(fork.owns_tasks());
    resumed.shutdown().await;
    assert!(
        fork.get(&node.id)
            .unwrap()
            .scope_tasks(async { Ok(()) })
            .await
            .is_ok()
    );
    fork.shutdown().await;
}

#[cfg(feature = "owned-tasks")]
#[tokio::test]
async fn native_generation_deposits_stop_without_closing_reused_node_tasks() {
    let node = canonical_node("moved-tasks");
    let (first, _) = OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
        std::slice::from_ref(&node),
        1,
        1,
        1,
        true,
        None,
    )
    .unwrap();
    let runtime = first.get(&node.id).unwrap();
    let capacity = Arc::new(tokio::sync::Semaphore::new(2));
    let deposit = Arc::clone(&capacity).acquire_owned().await.unwrap();
    first
        .spawn_background(async move {
            let _deposit = deposit;
            std::future::pending::<()>().await;
        })
        .unwrap();
    let driver = Arc::clone(&capacity).acquire_owned().await.unwrap();
    runtime
        .task_scope()
        .spawn(async move {
            let _driver = driver;
            std::future::pending::<()>().await;
        })
        .unwrap();
    let (next, reused) =
        OutboundRuntimeRegistry::build_reusing(std::slice::from_ref(&node), 1, Some(&first))
            .unwrap();
    first.mark_moved_out(reused);
    first.shutdown().await;
    assert_eq!(capacity.available_permits(), 1);
    assert!(first.spawn_background(async {}).is_none());
    next.shutdown().await;
    assert_eq!(capacity.available_permits(), 2);
}

#[tokio::test]
async fn generation_shutdown_joins_background_jobs_without_native_tracking() {
    let generation = OutboundRuntimeRegistry::build(&[]).unwrap();
    let capacity = Arc::new(tokio::sync::Semaphore::new(1));
    let permit = Arc::clone(&capacity).acquire_owned().await.unwrap();
    generation
        .spawn_background(async move {
            let _permit = permit;
            std::future::pending::<()>().await;
        })
        .unwrap();
    generation.begin_retirement();
    assert!(generation.spawn_background(async {}).is_none());
    generation.shutdown().await;
    assert_eq!(capacity.available_permits(), 1);
    assert!(!generation.tasks_failed());
}

#[cfg(feature = "owned-tasks")]
#[tokio::test]
async fn ephemeral_close_reports_reaped_panic_but_not_intentional_abort() {
    for panic in [true, false] {
        let mut guard = NodeRuntime::try_ephemeral_guarded(&canonical_node("cleanup")).unwrap();
        let runtime = guard.runtime();
        let owner = runtime.task_owner.as_ref().unwrap();
        let child = owner
            .spawn(async move {
                if panic {
                    panic!("private probe child failed");
                }
                std::future::pending::<()>().await;
            })
            .unwrap();
        if panic {
            while !child.is_finished() {
                tokio::task::yield_now().await;
            }
            owner.reap();
        }
        assert_eq!(
            guard.close().await,
            if panic {
                Err(RuntimeCleanupError)
            } else {
                Ok(())
            }
        );
        assert!(child.is_finished());
    }
}

#[cfg(feature = "owned-tasks")]
#[tokio::test]
async fn cancelled_ephemeral_close_retains_owner_until_joined() {
    use futures_util::FutureExt as _;

    let mut guard = NodeRuntime::try_ephemeral_guarded(&canonical_node("retained-close")).unwrap();
    let runtime = guard.runtime();
    let retained = Arc::downgrade(&runtime);
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let child = runtime
        .task_owner
        .as_ref()
        .unwrap()
        .spawn_blocking(move || {
            started.send(()).unwrap();
            let _ = released.recv();
        })
        .unwrap();
    ready.await.unwrap();
    drop(runtime);
    assert!(guard.close().now_or_never().is_none());
    assert!(
        retained.upgrade().is_some(),
        "cancelled close lost its runtime owner"
    );
    assert!(!child.is_finished());
    release.send(()).unwrap();
    guard.close().await.unwrap();
    assert!(child.is_finished());
    assert!(retained.upgrade().is_none());
}

#[test]
fn registry_build_validates_uri_parsed_quic_nodes() {
    use base64::Engine as _;

    static ECH_CONFIG_LIST: &[u8] = include_bytes!("../../tests/fixtures/echconfiglist");
    let temp = tempfile::tempdir().unwrap();
    let valid_ech = temp.path().join("valid.txt");
    std::fs::write(
        &valid_ech,
        base64::engine::general_purpose::STANDARD.encode(ECH_CONFIG_LIST),
    )
    .unwrap();
    let malformed_ech = temp.path().join("malformed.txt");
    std::fs::write(&malformed_ech, "AA==").unwrap();
    let missing_ech = temp.path().join("missing.txt");

    let check = |label: &str, base: Node, bad_pin: Node| {
        assert!(!bad_pin.tls().unwrap().enabled, "{label}");
        assert!(bad_pin.uses_tls(), "{label}");
        assert!(
            matches!(
                OutboundRuntimeRegistry::build(&[bad_pin]),
                Err(RuntimeRegistryError::Tls(None))
            ),
            "{label}: bad pin_sha256 must be rejected at registry build"
        );

        let mut missing = base.clone();
        assert!(!missing.tls().unwrap().enabled, "{label}");
        assert!(missing.uses_tls(), "{label}");
        missing.tls_mut().unwrap().ech_config_path =
            Some(missing_ech.to_string_lossy().into_owned());
        missing.id = missing.derive_id();
        match OutboundRuntimeRegistry::build(&[missing]) {
            Err(RuntimeRegistryError::Tls(Some(io_err))) => {
                assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound, "{label}");
            }
            other => panic!("{label}: expected Tls(NotFound), got {other:?}"),
        }

        let mut malformed = base.clone();
        malformed.tls_mut().unwrap().ech_config_path =
            Some(malformed_ech.to_string_lossy().into_owned());
        malformed.id = malformed.derive_id();
        assert!(
            matches!(
                OutboundRuntimeRegistry::build(&[malformed]),
                Err(RuntimeRegistryError::Tls(None))
            ),
            "{label}: malformed ech_config_path must be rejected at registry build"
        );

        let mut valid = base;
        valid.tls_mut().unwrap().ech_config_path = Some(valid_ech.to_string_lossy().into_owned());
        valid.id = valid.derive_id();
        assert!(
            OutboundRuntimeRegistry::build(&[valid]).is_ok(),
            "{label}: valid ech_config_path must be accepted"
        );
    };

    for (label, base_uri, bad_pin_uri) in [
        (
            "hysteria2",
            "hysteria2://pw@example.com:443#hy2",
            "hysteria2://pw@example.com:443?pinSHA256=not-a-pin#hy2-bad-pin",
        ),
        (
            "tuic",
            "tuic://00000000-0000-4000-8000-000000000001:pw@example.com:443#tuic",
            "tuic://00000000-0000-4000-8000-000000000001:pw@example.com:443?pinSHA256=not-a-pin#tuic-bad-pin",
        ),
        (
            "juicity",
            "juicity://00000000-0000-4000-8000-000000000001:pw@example.com:443#juicity",
            "juicity://00000000-0000-4000-8000-000000000001:pw@example.com:443?pinSHA256=not-a-pin#juicity-bad-pin",
        ),
    ] {
        check(
            label,
            Node::from_share_link(base_uri).unwrap(),
            Node::from_share_link(bad_pin_uri).unwrap(),
        );
    }

    let mut flat_anytls = node("flat-anytls", NodeProtocol::AnyTLS);
    flat_anytls.tls_mut().unwrap().enabled = false;
    flat_anytls.id = flat_anytls.derive_id();
    let mut flat_anytls_bad_pin = flat_anytls.clone();
    flat_anytls_bad_pin.tls_mut().unwrap().pin_sha256 = Some("not-a-pin".into());
    flat_anytls_bad_pin.id = flat_anytls_bad_pin.derive_id();
    check("flat-anytls", flat_anytls, flat_anytls_bad_pin);
}

#[test]
fn registry_build_treats_reality_tls_false_and_true_consistently() {
    let temp = tempfile::tempdir().unwrap();
    let missing_ech = temp.path().join("missing-ech.txt");

    for enabled in [false, true] {
        let mut node = node("reality-node", NodeProtocol::VLess);
        let tls = node.tls_mut().unwrap();
        tls.enabled = enabled;
        tls.reality_public_key = Some("ubLKoDOT4sSoWuztLwduKc9szHmp4lvmKbMk4-1O518".into());
        tls.pin_sha256 = Some("not-a-pin".into());
        tls.ech_config_path = Some(missing_ech.to_string_lossy().into_owned());
        node.id = node.derive_id();

        assert!(
            !node.uses_tls(),
            "REALITY node with tls.enabled={enabled} must not use ordinary TLS connector"
        );
        assert!(
            OutboundRuntimeRegistry::build(&[node]).is_ok(),
            "REALITY node with tls.enabled={enabled} must ignore ordinary TLS pins and ECH paths"
        );
    }
}

#[cfg(test)]
mod fallible_factory_tests {
    use super::*;

    #[test]
    fn try_ephemeral_rejects_nil_id_before_building() {
        let mut node = canonical_node("nil-ephemeral");
        node.id = uuid::Uuid::nil();
        assert_admission(
            NodeRuntime::try_ephemeral(&node).unwrap_err(),
            "nil-node-id",
            0,
        );
    }

    #[test]
    fn try_ephemeral_rejects_stale_id_before_cloning() {
        let mut node = canonical_node("stale-ephemeral");
        node.address = "5.6.7.8:8443".into();
        node.host = "5.6.7.8".into();
        node.port = 8443;
        assert_admission(
            NodeRuntime::try_ephemeral(&node).unwrap_err(),
            "noncanonical-node-id",
            0,
        );
    }

    #[test]
    fn try_ephemeral_rejects_intrinsic_invalidity_before_identity() {
        let mut node = canonical_node("invalid-ephemeral");
        node.port = 0;
        assert_admission(
            NodeRuntime::try_ephemeral(&node).unwrap_err(),
            "invalid-config-value",
            0,
        );
    }
}
