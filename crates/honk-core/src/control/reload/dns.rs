use super::*;
use crate::dns::{DnsResources, runtime::Prefixes, upstream_pool::UpstreamPool};

impl ControlPlane {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_dns(
        &self,
        config: &Config,
        active: &Config,
        current: &DnsResources,
        router: Arc<Router>,
        groups: Arc<GroupManager>,
        registry: Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
        sources: &crate::routing::GeoSourceSet,
        shared: &mut crate::routing::SharedMatchers,
        prefixes: Arc<Prefixes>,
    ) -> anyhow::Result<Arc<DnsResources>> {
        let pool = Arc::new(
            UpstreamPool::new_with_proxy_and_bootstrap(
                &config.dns.upstream,
                Some(self.proxy_registry.clone()),
                config.nodes.clone(),
                config.groups.clone(),
                honk_outbound::bootstrap::BootstrapResolver::parse(
                    &config.global.bootstrap_resolver,
                ),
                config.dns.strategy,
            )?
            .with_socket_budget(self.dns_socket_budget.clone())
            .with_timeouts(
                std::time::Duration::from_millis(config.global.dns_resolve_timeout_ms),
                std::time::Duration::from_millis(config.global.connect_timeout_ms),
            )
            .with_group_manager_snapshot(groups)
            .with_traffic_router_snapshot(router),
        );
        pool.set_runtime_generation(registry)?;
        DnsResources::build(
            config,
            pool,
            sources,
            shared,
            prefixes,
            Some((current, dns_routing_state_reusable(active, config))),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn build_dns_forwarder_propagates_missing_external_ech_config() {
        use honk_config::node::{Node, OutboundConfig};
        use honk_config::types::NodeProtocol;

        let temp = tempfile::tempdir().unwrap();
        let ech_path = temp.path().join("ech-config");
        std::fs::write(&ech_path, crate::test_support::VALID_ECH_CONFIG_B64).unwrap();

        let mut node = Node {
            name: "ech-node".into(),
            address: "127.0.0.1".into(),
            port: 443,
            outbound: OutboundConfig::from_protocol(NodeProtocol::AnyTLS),
            ..Default::default()
        };
        let anytls = node.anytls_mut().unwrap();
        anytls.password = Some("password".into());
        anytls.tls.enabled = true;
        anytls.tls.ech_config_path = Some(ech_path.to_string_lossy().into_owned());
        node.id = node.derive_id();

        let config = Config {
            nodes: vec![node],
            ..Default::default()
        };

        let dns_router = Arc::new(honk_config::dns::DnsConfig::clone(&config.dns));
        let initial_pool =
            Arc::new(crate::dns::upstream_pool::UpstreamPool::new(&config.dns.upstream).unwrap());
        let initial_forwarder = {
            let mut dns = (*(Arc::clone(&dns_router))).clone();
            dns.cache.max_size = 100;
            crate::dns::fixtures::bound(dns, initial_pool)
        };
        let traffic_router =
            Router::new(&config.routing.rules, &config.routing.default_outbound).unwrap();
        let control_plane = crate::control::ControlPlane::new_with_dns(
            config.clone(),
            Box::new(crate::ebpf::mock::MockEbpfBackend::new()),
            traffic_router.clone(),
            Arc::new(crate::proxy::ProxyRegistry::default_resolver().unwrap()),
            initial_forwarder,
        )
        .unwrap();

        let source_registry = Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap(),
        );
        let group_manager = Arc::new(GroupManager::new(&config.groups, &config.nodes));
        std::fs::remove_file(&ech_path).unwrap();
        let sources = crate::routing::GeoSourceSet::load(&Default::default());
        let result = control_plane.prepare_dns(
            &config,
            &config,
            &control_plane.dns_controller.resources(),
            Arc::new(traffic_router),
            group_manager,
            source_registry,
            &sources,
            &mut Default::default(),
            Arc::default(),
        );
        let error = result
            .err()
            .expect("missing ECH file must reject preparation");
        let source = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .expect("preparation must preserve the file I/O error");
        assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn rebuilt_dns_generation_keeps_the_startup_socket_partition() {
        use crate::dns::fixtures::TestExchange;
        use crate::dns::transport::DnsSocketBudget;
        use crate::dns::upstream_pool::UpstreamPool;
        use honk_dns::wire::build_dns_query;
        use std::time::Duration;

        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut wire = [0; 512];
            loop {
                let (length, peer) = server.recv_from(&mut wire).await.unwrap();
                wire[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
                server.send_to(&wire[..length], peer).await.unwrap();
            }
        });
        let mut config = Config::default();
        config.dns.upstream = vec![honk_config::dns::DnsUpstream {
            name: "default".into(),
            address: address.to_string(),
            protocol: honk_config::types::DnsProtocol::Udp,
            tls_server_name: None,
            outbound: None,
        }];
        let dns_router = Arc::new(honk_config::dns::DnsConfig::clone(&config.dns));
        let budget = DnsSocketBudget::new(1);
        let initial_pool = Arc::new(
            UpstreamPool::new(&config.dns.upstream)
                .unwrap()
                .with_socket_budget(budget.clone()),
        );
        let forwarder = {
            let mut dns = (*(Arc::clone(&dns_router))).clone();
            dns.cache.max_size = 16;
            crate::dns::fixtures::bound(dns, initial_pool.clone())
        };
        let router = Router::new(&config.routing.rules, &config.routing.default_outbound).unwrap();
        let control = ControlPlane::new_with_dns(
            config.clone(),
            Box::new(crate::ebpf::mock::MockEbpfBackend::new()),
            router.clone(),
            Arc::new(crate::proxy::ProxyRegistry::default_resolver().unwrap()),
            forwarder,
        )
        .unwrap();
        let query = build_dns_query("reload-budget.test", 1);
        initial_pool.query("default", &query).await.unwrap();
        assert_eq!(budget.available_sockets(), 0);
        let sources = crate::routing::GeoSourceSet::load(&Default::default());
        let resources = control
            .prepare_dns(
                &config,
                &config,
                &control.dns_controller.resources(),
                Arc::new(router),
                Arc::new(GroupManager::new(&config.groups, &config.nodes)),
                control.published().load().runtime_registry.clone(),
                &sources,
                &mut Default::default(),
                Arc::default(),
            )
            .unwrap();
        let rebuilt = &resources.pool;
        let mut blocked = Box::pin(rebuilt.query("default", &query));
        assert!(futures::poll!(blocked.as_mut()).is_pending());
        drop(blocked);
        assert_eq!(budget.available_sockets(), 0);
        initial_pool.close().await;
        tokio::time::timeout(Duration::from_secs(1), rebuilt.query("default", &query))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(budget.available_sockets(), 0);
        rebuilt.close().await;
        assert_eq!(budget.available_sockets(), 1);
        responder.abort();
        let _ = responder.await;
    }
}
