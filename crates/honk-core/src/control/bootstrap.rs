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
        // Custom-URL member resolution: a group's members are probed via
        // their current picks (delay_test_members = tag → representative
        // leaf), so sub-group members are measured through whatever leaf
        // they currently select, and the tag keeps the result. The cell
        // keeps working across reloads (the manager inside is swapped).
        let group_manager = group_manager.into_shared();
        {
            let group_manager = group_manager.clone();
            let probe_interval = Duration::from_secs(config.global.check_interval_secs);
            alive_set.set_raw_probe_observer(move |node_id, ipver| {
                let context = honk_outbound::group::ScoreSelectionContext::aggregate(
                    honk_outbound::group::SelectionNetwork::Tcp,
                    honk_outbound::alive::ProbeDomain::Tcp,
                    ipver,
                );
                let feedback = group_manager.read().feedback_for_node(node_id, context)?;
                Some(Box::new(
                    feedback
                        .with_probe_interval(probe_interval)
                        .with_source(honk_outbound::group::ScoreSource::HealthProbe)
                        .start(),
                ))
            });
        }
        // Per-node runtime registry (single owner of session-layer
        // resources, keyed by Node.id). Invalid node sets (nil/duplicate
        // UUIDs) are a fatal config error at startup.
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
        group_manager
            .read()
            .bind_transport_quality(&runtime_registry);
        runtime_registry.activate_background_dial_admission();
        let runtime_registry = runtime_registry.into_shared();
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
        let outbound_runtime = runtime_registry.read().clone();
        dns_upstream_pool.set_runtime_generation(Arc::clone(&outbound_runtime))?;
        install_url_member_resolver(
            &alive_set,
            group_manager.clone(),
            #[cfg(feature = "native-api")]
            None,
        );

        let (dns_audit, dns_audit_worker) = crate::audit::DnsAuditWorker::start(&config.global)?;
        let pinned_router = Arc::new(router.clone());
        let pinned_groups = group_manager.read().clone();
        dns_upstream_pool.set_group_manager_snapshot(Arc::clone(&pinned_groups));
        dns_upstream_pool.set_traffic_router_snapshot(Arc::clone(&pinned_router));
        let initial_routing_plan = Arc::new(Self::compile_routing_plan(&config, &router)?);
        ebpf.publish_routing_plan(&initial_routing_plan, &[])
            .map_err(|error| anyhow::anyhow!("publish initial routing policy: {error:#}"))?;
        pinned_groups.publish_route_health_with_udp(config.global.udp_check_dns.as_deref());
        let snapshot = initial_route_connectivity(&initial_routing_plan, &pinned_groups);
        publish_group_connectivity(ebpf.as_mut(), &snapshot)?;
        let initial_generation = ebpf.routing_policy_generation();
        let (ebpf_arc, tc_kernel) = TcKernelController::share(ebpf);
        let diagnostics = crate::config_diagnostics::ActiveDiagnostics::default();
        let connection_tracker = host.tracker();
        #[cfg(feature = "native-api")]
        connection_tracker.reset_rule_traffic(diagnostics.generation, router.route_count() + 1);
        let router_arc = Arc::new(RwLock::new(router));
        let interrupt_groups = config.groups.clone();
        #[cfg(target_os = "linux")]
        let polling = config
            .datapath
            .as_ref()
            .filter(|datapath| datapath.backend == honk_config::datapath::Backend::Xdp)
            .map(|_| crate::xdp::polling::PollingPublication::new(&config));
        let config = Arc::new(config);
        let initial_routing_plan = routing_matcher::ActiveRoutingPlan::new(
            initial_routing_plan,
            &pinned_groups,
            initial_generation,
            &config,
        );
        let config_arc = Arc::new(RwLock::new(config));
        let initial_runtime =
            crate::dns::runtime::DnsRuntime::new(crate::dns::runtime::DnsRuntimeParts {
                generation: crate::dns::runtime::RuntimeGeneration::new(0),
                forwarder: dns_forwarder.clone(),
                routing_projection: Arc::new(crate::dns::runtime::RoutingProjectionSnapshot::new(
                    0,
                    pinned_router,
                )),
                outbound_runtime: Some(outbound_runtime),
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
        {
            let service = dns_controller.dns_service();
            let make_hook = move |service: crate::dns::DnsService| {
                let hook: crate::outbound::ResolveHook =
                    Arc::new(move |host: String, port: u16| {
                        let service = service.clone();
                        Box::pin(async move {
                            service.resolve_name(&host).await.map(|addresses| {
                                addresses
                                    .ipv4
                                    .into_iter()
                                    .chain(addresses.ipv6)
                                    .map(|ip| std::net::SocketAddr::new(ip, port))
                                    .collect()
                            })
                        })
                    });
                hook
            };
            alive_set.set_resolver(make_hook(service.clone()));
            honk_outbound::urltest::set_urltest_resolver(make_hook(service));
        }

        let control_plane = Self {
            dns_audit: dns_audit_worker,
            config: config_arc,
            diagnostics: Arc::new(parking_lot::RwLock::new(diagnostics)),
            reload_lock: tokio::sync::Mutex::new(()),
            log_files: LogFiles {
                cli_override: None,
                effective: effective_log_file,
            },
            startup_downgrades: StartupDowngrades::default(),
            ebpf: ebpf_arc,
            tc_kernel,
            router: router_arc,
            proxy_registry,
            dns_resolver,
            dns_controller,
            group_manager,
            runtime_registry,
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
            quic_score_target: None,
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
            #[cfg(feature = "native-api")]
            phase: None,
            #[cfg(feature = "native-api")]
            configuration: None,
            native: None,
            #[cfg(feature = "native-api")]
            native_owner: None,
            #[cfg(feature = "native-api")]
            subscriptions: None,
            shutdown_requested: Arc::new(super::ShutdownIntent::default()),
            #[cfg(feature = "clash-api")]
            ui_download: Arc::new(tokio::sync::Mutex::new(None)),
            active_routing_plan: Arc::new(parking_lot::RwLock::new(initial_routing_plan)),
            #[cfg(feature = "reload-bench-counters")]
            reload_slow_path_entries: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            pre_dns_publication_hook: parking_lot::Mutex::new(None),
            #[cfg(all(test, feature = "clash-api"))]
            clash_publication_pause: parking_lot::Mutex::new(None),
            #[cfg(feature = "legacy-tc")]
            iface_watcher: None,
        };

        // interrupt_connections: when a group's selected node changes, close
        // its tracked connections so they re-dial through the new node.
        install_interrupt_callback(
            &control_plane.group_manager.read(),
            &interrupt_groups,
            &control_plane.connection_tracker,
            &control_plane.diagnostics,
            0,
            #[cfg(feature = "native-api")]
            None,
        );
        install_selector_warm_callback(
            &control_plane.group_manager.read(),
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
        let config_for_purge = self.config.clone();
        let runtime_registry = self.runtime_registry.clone();
        self.alive_set.set_death_callback(Some(Box::new(
            move |node_id: uuid::Uuid, _name: &str| {
                if let Some(udp_pool) = udp_pool.upgrade() {
                    udp_pool.remove_by_node(node_id);
                }
                let generation = runtime_registry.read().generation();
                let node_addr = config_for_purge.try_read().ok().and_then(|c| {
                    c.nodes
                        .iter()
                        .find(|n| n.id == node_id)
                        .map(|n| format!("{}:{}", n.host(), n.port))
                });
                pool.purge_node(node_addr.as_deref(), generation, node_id);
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

    /// Makes the engine record into `native`; runs before the engine serves traffic.
    #[cfg(feature = "native-api")]
    pub(crate) async fn attach_observation(
        &mut self,
        native: Arc<crate::observe::Observation>,
        owner: Arc<dyn crate::observe::Owner>,
    ) {
        self.alive_set.enable_health_history();
        install_url_member_resolver(
            &self.alive_set,
            self.group_manager.clone(),
            Some(Arc::clone(&native)),
        );
        let config = Arc::clone(&*self.config.read().await);
        let provider = self.dns_controller.runtime_provider();
        let dictionary = crate::observe::flows::kernel::KernelTraceDictionary::prepare(
            &native.instance_id,
            provider.current_generation().get(),
            &*self.router.read().await,
            &config,
            &self.active_routing_plan.read().plan,
        );
        if let Some(dictionary) = dictionary
            && let Ok(tc) = self.ebpf.write().await.tc_mut()
        {
            tc.bind_kernel_trace_dictionary(dictionary);
        }
        provider
            .current()
            .bind_flow_catalog(native.catalog.snapshot());
        provider.enable_lifecycle();
        self.dns_controller
            .dns_service()
            .attach_observer(Arc::downgrade(&native.dns));
        install_interrupt_callback(
            &self.group_manager.read(),
            &config.groups,
            &self.connection_tracker,
            &self.diagnostics,
            self.diagnostics.read().generation,
            Some(&native),
        );
        self.configuration = Some(Arc::clone(&native.sources));
        self.native = Some(native);
        self.native_owner = Some(owner);
    }
}

fn install_url_member_resolver(
    alive_set: &crate::outbound::AliveDialerSet,
    group_manager: SharedGroupManager,
    #[cfg(feature = "native-api")] native: Option<Arc<crate::observe::Observation>>,
) {
    alive_set.set_url_member_resolver(Some(Arc::new(move |group: &str| {
        let manager = group_manager.read();
        #[cfg(feature = "native-api")]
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
