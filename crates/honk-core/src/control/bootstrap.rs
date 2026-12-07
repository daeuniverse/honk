use super::*;

impl ControlPlane {
    pub fn new(
        config: Config,
        ebpf: Box<dyn crate::ebpf::PolicyBackend>,
        router: Router,
        proxy_registry: std::sync::Arc<ProxyRegistry>,
        dns_resolver: DnsResolver,
        dns_forwarder: std::sync::Arc<crate::dns::forwarder::DnsForwarder>,
    ) -> anyhow::Result<Self> {
        drop(dns_resolver);
        let config = if config.nodes.iter().any(|node| node.chain_hops().is_some()) {
            config.assemble(honk_config::parser::resolve_programmatic_groups)?
        } else {
            config
        };
        let dns_router = dns_forwarder.routing_snapshot();
        let dns_upstream_pool = Arc::new(
            crate::dns::upstream_pool::UpstreamPool::new_with_proxy_and_bootstrap(
                &config.dns.upstream,
                dns_router,
                Some(Arc::clone(&proxy_registry)),
                config.nodes.clone(),
                config.groups.clone(),
                honk_outbound::bootstrap::BootstrapResolver::parse(
                    &config.global.bootstrap_resolver,
                ),
                config.dns.strategy,
            )?
            .with_socket_budget(dns_forwarder.socket_budget().clone())
            .with_client_subnet(config.dns.effective_client_subnet()?),
        );
        Self::new_with_upstream_pool(
            config,
            ebpf,
            router,
            proxy_registry,
            dns_forwarder,
            dns_upstream_pool,
        )
    }

    /// The supplied DNS pool and forwarder must use the assembled configuration.
    pub fn new_with_upstream_pool(
        config: Config,
        ebpf: Box<dyn crate::ebpf::PolicyBackend>,
        router: Router,
        proxy_registry: std::sync::Arc<ProxyRegistry>,
        dns_forwarder: std::sync::Arc<crate::dns::forwarder::DnsForwarder>,
        dns_upstream_pool: Arc<crate::dns::upstream_pool::UpstreamPool>,
    ) -> anyhow::Result<Self> {
        Self::new_with_upstream_pool_and_budget(
            config,
            ebpf,
            router,
            proxy_registry,
            dns_forwarder,
            dns_upstream_pool,
            ResourceBudget::for_nofile(MAX_EFFECTIVE_NOFILE),
            Arc::default(),
            PlaneHost::Daemon,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_upstream_pool_and_budget(
        config: Config,
        mut ebpf: Box<dyn crate::ebpf::PolicyBackend>,
        router: Router,
        proxy_registry: std::sync::Arc<ProxyRegistry>,
        dns_forwarder: std::sync::Arc<crate::dns::forwarder::DnsForwarder>,
        dns_upstream_pool: Arc<crate::dns::upstream_pool::UpstreamPool>,
        resource_budget: ResourceBudget,
        degradations: Arc<crate::degradations::Degradations>,
        host: PlaneHost,
    ) -> anyhow::Result<Self> {
        #[cfg(not(feature = "dns-syslog"))]
        crate::audit::validate_config(&config.global)?;
        config.validate_assembled()?;
        let dns_socket_budget = dns_upstream_pool.socket_budget().clone();
        anyhow::ensure!(
            dns_socket_budget.shares_admission(dns_forwarder.socket_budget()),
            "DNS forwarder and upstream pool must share socket admission"
        );
        anyhow::ensure!(
            dns_socket_budget.limit() <= resource_budget.dns_sockets,
            "DNS socket admission exceeds its descriptor partition"
        );
        if !host.embedded() {
            honk_outbound::util::init_dae_socket_mark(
                config.global.effective_so_mark(),
                config.required_socket_mark().is_some(),
            )?;
        }
        let (tx, rx) = mpsc::channel(256);
        let effective_log_file = crate::resolved_log_file_path(&config, None);

        let alive_set = Arc::new(
            crate::outbound::AliveDialerSet::new().with_so_mark(config.global.effective_so_mark()),
        );
        // Periodic direct health uses a stable bootstrap target; on-demand
        // URL tests still measure their requested URL.
        let direct_target = direct_check_addr(&config.global.bootstrap_resolver);
        alive_set.set_direct_check_addr(direct_target.clone());
        let mut reachable = build_outbound_id_map(&config);
        let (added, _) = alive_set.sync_registrations(health_registrations(&config, &reachable));
        info!(
            "Registered {}/{} nodes for health check ({} skipped: not in any group)",
            added,
            config.nodes.len(),
            config.nodes.len().saturating_sub(added),
        );
        // Fixed probe nodes are published below once GroupManager exists.
        alive_set.sync_idle_groups(&idle_group_registrations(&config));
        alive_set.sync_group_check_urls(&group_check_url_registrations(&config));
        let group_manager =
            GroupManager::with_alive_set(&config.groups, &config.nodes, Some(alive_set.clone()));
        extend_route_health_dependencies(&config, &group_manager, &mut reachable);
        let outbound_id_map = Arc::new(parking_lot::RwLock::new(reachable));
        {
            let map = outbound_id_map.clone();
            alive_set.set_outbound_resolver(Some(Arc::new(move |node_id: uuid::Uuid| {
                map.read().get(&node_id).copied()
            })));
        }
        group_manager.publish_selected_probe_nodes();
        let group_manager = Arc::new(group_manager);
        let dial_limit = resource_budget.clamp_dials(config.global.max_concurrent_dials);
        let (runtime_registry, _) =
            honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
                &config.nodes,
                dial_limit,
                resource_budget.transient_dials,
                resource_budget.vless_carriers,
                host.embedded() || config.experimental.native_api.enabled,
                None,
            )
            .map_err(|e| anyhow::anyhow!("invalid node set: {}", e))?;
        let runtime_registry = Arc::new(runtime_registry);
        group_manager.bind_transport_quality(&runtime_registry);
        runtime_registry.activate_background_dial_admission();
        info!(
            nofile = resource_budget.effective_nofile,
            fixed = resource_budget.fixed_reserve,
            tcp_flows = resource_budget.active_tcp_flows,
            tcp_max = resource_budget.active_tcp_flows.saturating_mul(2),
            tcp_pool = resource_budget.tcp_pool_entries,
            dials = dial_limit,
            dial_ceiling = resource_budget.transient_dials,
            vless_carriers = resource_budget.vless_carriers,
            udp_endpoints = resource_budget.udp_endpoints,
            udp_slow = resource_budget.udp_slow_path,
            dns_sockets = resource_budget.dns_sockets,
            dns_udp_queries = resource_budget.dns_udp_queries,
            "Control-plane descriptor budget"
        );
        dns_upstream_pool.set_runtime_generation(Arc::clone(&runtime_registry))?;

        let (dns_audit, dns_audit_worker) = crate::audit::DnsAuditWorker::start(&config.global)?;
        let pinned_router = Arc::new(router);
        dns_upstream_pool.set_group_manager_snapshot(Arc::clone(&group_manager));
        dns_upstream_pool.set_traffic_router_snapshot(Arc::clone(&pinned_router));
        let initial_routing_plan = Arc::new(Self::compile_routing_plan(&config, &pinned_router)?);
        ebpf.publish_routing_plan(&initial_routing_plan, &[])
            .map_err(|error| anyhow::anyhow!("publish initial routing policy: {error:#}"))?;
        group_manager.publish_route_health_with_udp(config.global.udp_check_dns.as_deref());
        let snapshot = initial_route_connectivity(&initial_routing_plan, &group_manager);
        publish_group_connectivity(ebpf.as_mut(), &snapshot)?;
        let initial_generation = ebpf.routing_policy_generation();
        let (ebpf_arc, tc_kernel) = TcKernelController::share(ebpf);
        let connection_tracker = host.tracker();
        #[cfg(target_os = "linux")]
        let polling = config
            .datapath
            .as_ref()
            .filter(|datapath| datapath.backend == honk_config::datapath::Backend::Xdp)
            .map(|_| crate::xdp::polling::PollingPublication::new(&config));
        let config = Arc::new(config);
        let initial_routing_plan = routing_matcher::ActiveRoutingPlan::new(
            initial_routing_plan,
            &group_manager,
            initial_generation,
        );
        let initial_runtime =
            crate::dns::runtime::DnsRuntime::new(crate::dns::runtime::DnsRuntimeParts {
                generation: crate::dns::runtime::RuntimeGeneration::new(0),
                forwarder: dns_forwarder.clone(),
                routing_projection: Arc::new(crate::dns::runtime::RoutingProjectionSnapshot::new(
                    0,
                    Arc::clone(&pinned_router),
                )),
                outbound_runtime: Some(Arc::clone(&runtime_registry)),
                transport: dns_upstream_pool,
            });
        let runtime_provider = Arc::new(crate::dns::runtime::DnsServiceProvider::new(
            initial_runtime,
        ));
        let mut dns_service = crate::dns::DnsService::with_provider(Arc::clone(&runtime_provider));
        dns_service.audit = dns_audit;
        let dns_resolver = Arc::new(DnsResolver::with_service(dns_service.clone()));

        let dns_controller = Arc::new(
            crate::control::dns_control::DnsController::new_with_service(
                dns_service,
                ebpf_arc.clone(),
                resource_budget.dns_udp_queries,
            ),
        );
        // Health-check name resolution shares honk's own DNS forwarder
        // (routing / cache / serve-stale, and always the *current* forwarder
        // across reloads) instead of the raw system resolver; bootstrap DNS
        // stays for node hostnames and startup. The same hook backs the
        // urltest (clash delay) measurements.
        let resolver: crate::outbound::ResolveHook = {
            let dns = Arc::downgrade(&dns_controller);
            Arc::new(move |host: String, port: u16| {
                let dns = dns.upgrade();
                Box::pin(async move {
                    let service = dns
                        .ok_or(honk_outbound::proxy::PacketRejection::Cancelled)?
                        .dns_service();
                    service.resolve_name(&host).await.map(|addresses| {
                        addresses
                            .ipv4
                            .into_iter()
                            .chain(addresses.ipv6)
                            .map(|ip| std::net::SocketAddr::new(ip, port))
                            .collect()
                    })
                })
            })
        };
        alive_set.set_resolver(Arc::clone(&resolver));
        honk_outbound::urltest::set_urltest_resolver(Arc::clone(&resolver));
        let quic_score_target = super::probers::quic_probe_url(&config).map(|url| {
            Arc::new(super::probers::QuicScoreProbeTarget::new(
                url,
                Some(resolver),
                Arc::clone(&degradations),
                super::probers::needs_quic_probe(&config),
            ))
        });
        let published = PublishedGenerationHandle::new(PublishedGeneration {
            generation: 0,
            config,
            router: pinned_router,
            group_manager: Arc::clone(&group_manager),
            runtime_registry,
            diagnostics: Arc::default(),
            catalog: None,
        });
        let weak = published.downgrade();
        alive_set.set_runtime_registry(Arc::new(move || {
            weak.upgrade().map(|g| Arc::clone(&g.runtime_registry))
        }));
        install_url_member_resolver(&alive_set, published.downgrade(), None);
        let control_plane = Self {
            dns_audit: dns_audit_worker,
            published,
            reload_lock: tokio::sync::Mutex::new(()),
            log_files: LogFiles {
                cli_override: None,
                effective: effective_log_file,
            },
            startup_downgrades: StartupDowngrades::default(),
            ebpf: ebpf_arc,
            tc_kernel,
            proxy_registry,
            dns_resolver,
            dns_controller,
            stats: Arc::new(StatsManager::with_tcp_flow_limit(
                resource_budget.active_tcp_flows,
            )),
            drain_tracker: Arc::new(DrainTracker::new()),
            udp_pool: Arc::new(UdpEndpointPool::with_capacity_limit(
                resource_budget.udp_endpoints,
            )),
            sniffer_pool: Arc::new(PacketSnifferPool::new()),
            tcp_sniff_neg_cache: Arc::new(crate::control::tcp_sniff::TcpSniffNegCache::new()),
            command_tx: tx,
            command_rx: Some(rx),
            network_refresh_retry: None,
            alive_set,
            connection_pool: Arc::new(ConnectionPool::with_capacity_limit(
                resource_budget.tcp_pool_entries,
            )),
            connection_tracker,
            uid_worker: None,
            #[cfg(all(feature = "embedded", packet_datapath))]
            embedded: None,
            tcp_flow_pins: Arc::new(TcpFlowPins::default()),
            retirement: Arc::new(retirement_worker::RetirementPort::default()),
            cache_db: None,
            mode_db: None,
            state_db: None,
            state_tick: cache::StateTick::default(),
            degradations,
            quic_score_target,
            outbound_id_map,
            resource_budget,
            dns_socket_budget,
            #[cfg(target_os = "linux")]
            process_polling: None,
            #[cfg(target_os = "linux")]
            polling,
            concurrency_limit: Arc::new(tokio::sync::Semaphore::new(
                resource_budget.active_tcp_flows,
            )),
            tcp_admission_target: Arc::new(std::sync::atomic::AtomicUsize::new(
                resource_budget.active_tcp_flows,
            )),
            udp_concurrency_limit: Arc::new(tokio::sync::Semaphore::new(
                resource_budget.udp_slow_path,
            )),
            health_task: None,
            udp_warm_task: tokio::sync::Mutex::new(None),
            udp_warm_ids: Arc::new(parking_lot::Mutex::new(std::collections::HashSet::new())),
            selector_warm_task: tokio::sync::Mutex::new(None),
            selector_warm_notify: Arc::new(tokio::sync::Notify::new()),
            selector_warm_ids: Arc::new(parking_lot::Mutex::new(std::collections::HashSet::new())),
            selector_bare_warm: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
            mode_state: None,
            datapath_flags: Arc::default(),
            #[cfg(feature = "legacy-tc")]
            pending_udp_verdicts: None,
            datapath_healthy: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            phase: None,
            configuration: None,
            native: None,
            native_owner: None,
            subscriptions: None,
            shutdown_requested: Arc::new(super::ShutdownIntent::default()),
            #[cfg(feature = "clash-api")]
            ui_download: Arc::new(tokio::sync::Mutex::new(None)),
            active_routing_plan: Arc::new(parking_lot::RwLock::new(initial_routing_plan)),
            #[cfg(feature = "reload-bench-counters")]
            reload_slow_path_entries: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            pre_dns_publication_hook: parking_lot::Mutex::new(None),
            #[cfg(test)]
            before_root: None,
            #[cfg(test)]
            routing_pause: None,
            #[cfg(all(test, feature = "clash-api"))]
            clash_publication_pause: parking_lot::Mutex::new(None),
            #[cfg(feature = "legacy-tc")]
            iface_watcher: None,
        };

        // interrupt_connections: when a group's selected node changes, close
        // its tracked connections so they re-dial through the new node.
        install_interrupt_callback(
            &group_manager,
            &control_plane.published.load().config.groups,
            &control_plane.connection_tracker,
            &control_plane.published,
            0,
            None,
        );
        install_selector_warm_callback(
            &group_manager,
            &control_plane.selector_warm_notify,
            &control_plane.alive_set,
        );
        // Node death may race an initializer before the listener/background
        // loops start, so this production lifecycle callback belongs to
        // ControlPlane construction rather than `run()` setup.
        control_plane.install_node_death_callback();

        Ok(control_plane)
    }

    /// Attach the process-start polling resource before handing ingress to its owner.
    #[cfg(target_os = "linux")]
    pub fn with_process_polling(mut self, binding: PollBudgetBinding) -> anyhow::Result<Self> {
        anyhow::ensure!(
            self.process_polling.is_none(),
            "process polling is already attached"
        );
        anyhow::ensure!(
            self.command_rx.is_some(),
            "process polling must attach before owner startup"
        );
        let polling = self
            .polling
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("process polling requires an explicit XDP consumer"))?;
        let policy = polling.snapshot().quota().map_err(anyhow::Error::msg)?;
        if let Err(reason) = binding.prepare_policy(policy)
            && reason == "process_budget_policy_mismatch"
        {
            anyhow::bail!(reason);
        }
        let error = binding.publish_policy(policy).err();
        polling.attachment_error(error);
        self.process_polling = Some(binding);
        Ok(self)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn polling_runtime(
        &self,
    ) -> Option<(
        Arc<crate::xdp::polling::PollingPublication>,
        Option<ProcessPollBudget>,
    )> {
        self.polling.as_ref().map(|polling| {
            (
                Arc::clone(polling),
                self.process_polling
                    .as_ref()
                    .map(PollBudgetBinding::participant_handle),
            )
        })
    }

    #[cfg(target_os = "linux")]
    pub(in crate::control) fn prepare_polling_config(
        &self,
        config: &Config,
    ) -> Result<(), &'static str> {
        if self.polling.is_none() {
            return Ok(());
        }
        let policy = crate::xdp::polling::quota_policy(config)?;
        if let Some(binding) = &self.process_polling
            && let Err(reason) = binding.prepare_policy(policy)
            && reason == "process_budget_policy_mismatch"
        {
            return Err(reason);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(in crate::control) fn publish_polling_config(&self, config: &Config) {
        let Some(polling) = &self.polling else { return };
        if !polling.differs(config) {
            return;
        }
        let error = match crate::xdp::polling::quota_policy(config) {
            Ok(policy) => self
                .process_polling
                .as_ref()
                .and_then(|binding| binding.publish_policy(policy).err()),
            Err(reason) => Some(reason),
        };
        polling.publish(config, error);
    }
    pub(crate) fn set_log_file_override(
        &mut self,
        log_file_override: Option<PathBuf>,
        effective_log_file: Option<PathBuf>,
    ) {
        self.log_files = LogFiles {
            cli_override: log_file_override,
            effective: effective_log_file,
        };
    }

    /// Reap node-bound UDP entries as soon as a real AliveDialerSet transition
    /// reports death. Installing this at construction covers blocked dials and
    /// driver-ready work before `run()` has created listener tasks.
    pub(super) fn install_node_death_callback(&self) {
        let pool = self.connection_pool.clone();
        let udp_pool = Arc::downgrade(&self.udp_pool);
        let published = self.published.downgrade();
        self.alive_set.set_death_callback(Some(Box::new(
            move |node_id: uuid::Uuid, _name: &str| {
                if let Some(udp_pool) = udp_pool.upgrade() {
                    udp_pool.remove_by_node(node_id);
                }
                if let Some(current) = published.upgrade() {
                    let node_addr = current
                        .config
                        .nodes
                        .iter()
                        .find(|n| n.id == node_id)
                        .map(|n| format!("{}:{}", n.host(), n.port));
                    pool.purge_node(
                        node_addr.as_deref(),
                        current.runtime_registry.generation(),
                        node_id,
                    );
                }
            },
        )));
        let routed_pool = Arc::downgrade(&self.udp_pool);
        self.alive_set.set_routed_udp_death_callback(Some(Box::new(
            move |node, domain, family, role| {
                if let Some(pool) = routed_pool.upgrade() {
                    pool.remove_by_routed_hop(node, domain, family, role);
                }
            },
        )));
    }
}

pub(super) fn install_url_member_resolver(
    alive_set: &crate::outbound::AliveDialerSet,
    published: WeakPublishedGeneration,
    native: Option<Arc<crate::observe::Observation>>,
) {
    alive_set.set_url_member_resolver(Some(Arc::new(move |group: &str| {
        let Some(current) = published.upgrade() else {
            return Vec::new();
        };
        let manager = &current.group_manager;
        if let Some(native) = &native {
            let identity = native.catalog.snapshot();
            let group_id = identity
                .groups
                .get(group)
                .and_then(|id| uuid::Uuid::parse_str(id).ok());
            return manager
                .delay_test_targets(group)
                .into_iter()
                .map(|(member, node)| {
                    let (tag, member_id) = match member {
                        honk_outbound::group::GroupMember::Node(member) => {
                            (member.name.clone(), Some(member.id))
                        }
                        honk_outbound::group::GroupMember::Group(member) => (
                            member.name.clone(),
                            identity
                                .groups
                                .get(&member.name)
                                .and_then(|id| uuid::Uuid::parse_str(id).ok()),
                        ),
                    };
                    honk_outbound::alive::UrlProbeMember {
                        tag,
                        leaf: node.id,
                        native: group_id.zip(member_id).map(|(group_id, member_id)| {
                            honk_outbound::alive::GroupProbeContext {
                                group_id,
                                member_id,
                            }
                        }),
                    }
                })
                .collect();
        }
        manager
            .delay_test_members(group)
            .into_iter()
            .map(|(tag, node)| honk_outbound::alive::UrlProbeMember {
                tag,
                leaf: node.id,
                native: None,
            })
            .collect()
    })));
}
