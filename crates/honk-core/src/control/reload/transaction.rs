use super::connectivity::installed_group_connectivity;
use super::*;
use crate::config_diagnostics::DiagnosticUpdate;
use crate::dns::projection::{PreparedProjectionPublication, RoutingProjectionSnapshot};
use crate::ebpf::PolicyBackend;
#[cfg(target_os = "linux")]
use crate::ebpf::userspace::GatewayReload;
#[cfg(feature = "native-api")]
use crate::mode::DatapathFlagsPublication;
#[cfg(feature = "native-api")]
use crate::observe::flows::kernel::KernelTraceDictionary;
use honk_ebpf_common::DomainRouting;
use std::{collections::BTreeMap, net::IpAddr};

// After the first real flags write, cancellation must force the next reload through full
// publication. Only that writer may restore flags and reopen the previous or committed generation.
struct AuxiliaryReload<'a> {
    admission: Option<(&'a ControlPlane, &'a DrainTracker)>,
}

impl AuxiliaryReload<'_> {
    fn finish(mut self, outcome: ReloadOutcome) -> ReloadOutcome {
        self.admission = None;
        outcome
    }
}

impl Drop for AuxiliaryReload<'_> {
    fn drop(&mut self) {
        if let Some((plane, request)) = self.admission {
            // The publisher checks health and replaces its neutral TCX program under this
            // same gate. If shutdown has already started, no future bind can acquire it.
            #[cfg(target_os = "linux")]
            let _start = plane.shutdown_requested.lock_capture_start().ok();
            plane
                .datapath_healthy
                .store(false, std::sync::atomic::Ordering::Release);
            #[cfg(target_os = "linux")]
            plane.packet_routing_projection().close_gateway_dns();
            plane.drain_tracker.start_rejecting();
            request.start_rejecting();
        }
    }
}

#[cfg(test)]
pub(in crate::control) struct PreDnsPublicationHookGuard<'a> {
    hook: &'a parking_lot::Mutex<Option<PreDnsPublicationHook>>,
}

#[cfg(test)]
impl Drop for PreDnsPublicationHookGuard<'_> {
    fn drop(&mut self) {
        self.hook.lock().take();
    }
}

pub(crate) fn rebase_subscription_nodes(
    current: &Config,
    candidate: &mut Config,
) -> std::collections::HashSet<uuid::Uuid> {
    let mut static_nodes = Vec::with_capacity(candidate.nodes.len());
    let mut candidate_subscription_nodes =
        std::collections::HashMap::<uuid::Uuid, Vec<Node>>::new();
    for node in std::mem::take(&mut candidate.nodes) {
        if let Some(subscription_id) = node.subscription_id {
            candidate_subscription_nodes
                .entry(subscription_id)
                .or_default()
                .push(node);
        } else {
            static_nodes.push(node);
        }
    }
    let mut matched_previous = std::collections::HashSet::new();
    let mut retained_providers = std::collections::HashSet::new();

    for subscription in candidate.subscriptions.iter_mut().filter(|sub| sub.enabled) {
        let candidate_id = subscription.id;
        if let Some(previous) = current.subscriptions.iter().find(|previous| {
            crate::subscription::same_subscription_fetch_identity(previous, subscription)
                && !matched_previous.contains(&previous.id)
        }) {
            matched_previous.insert(previous.id);
            subscription.id = previous.id;
            let current_nodes = current
                .nodes
                .iter()
                .filter(|node| node.subscription_id == Some(previous.id));
            if current_nodes.clone().next().is_some() {
                retained_providers.insert(previous.id);
                static_nodes.extend(current_nodes.cloned());
                continue;
            }
        }

        if let Some(mut nodes) = candidate_subscription_nodes.remove(&candidate_id) {
            for node in &mut nodes {
                node.subscription_id = Some(subscription.id);
            }
            static_nodes.extend(nodes);
        }
    }

    candidate.nodes = static_nodes;
    retained_providers
}

impl ControlPlane {
    #[cfg(test)]
    pub(in crate::control) fn set_pre_dns_publication_hook(
        &self,
        hook: impl FnOnce(&Arc<GroupManager>) + Send + 'static,
    ) -> PreDnsPublicationHookGuard<'_> {
        *self.pre_dns_publication_hook.lock() = Some(Box::new(hook));
        PreDnsPublicationHookGuard {
            hook: &self.pre_dns_publication_hook,
        }
    }
    /// Atomically publish a rebuilt router, config, group manager, outbound
    /// runtime generation, DNS runtime, and exact eBPF routing plan. Build
    /// failures leave the current generation untouched; an eBPF publication
    /// failure retains the active plan without replay. SIGHUP,
    /// subscription merges, and public callers share this serialized path.
    pub(in crate::control) async fn apply_runtime_config(
        &self,
        mut new_config: Config,
        diagnostics: crate::config_diagnostics::DiagnosticBuckets,
        drain: &DrainTracker,
    ) -> ReloadOutcome {
        let _reload = self.reload_lock.lock().await;
        // The previous subnet only lets ECS log a change rather than every re-resolution.
        new_config.dns.resolved_client_subnet = self.config.read().await.dns.resolved_client_subnet;
        crate::dns::ecs::resolve_client_subnet(&mut new_config.dns).await;
        let update = DiagnosticUpdate::Replace(diagnostics);
        match self
            .apply_resolved_runtime_config_locked(
                new_config,
                drain,
                update,
                None,
                #[cfg(feature = "native-api")]
                None,
            )
            .await
        {
            Ok(applied) => applied,
            Err(error) => {
                crate::report_runtime_admission_error(&error);
                ReloadOutcome::Rejected
            }
        }
    }
    pub(in crate::control) async fn apply_sighup_config(
        &self,
        mut new_config: Config,
        diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
        drain: &DrainTracker,
        authorizations: &mut crate::subscription::SubscriptionAuthorizations,
        #[cfg(feature = "native-api")] sources: Option<&crate::configuration::SourceUpdate>,
        #[cfg(feature = "native-api")] expected_group_revision: Option<&str>,
    ) -> Result<ReloadOutcome, honk_config::error::DetailedConfigError> {
        let _reload = self.reload_lock.lock().await;
        #[cfg(feature = "native-api")]
        if let Some(expected) = expected_group_revision
            && self
                .configuration
                .as_ref()
                .and_then(|configuration| configuration.revision())
                .as_deref()
                != Some(expected)
        {
            return Ok(ReloadOutcome::Rejected);
        }
        let current_guard = self.config.read().await;
        let current = Arc::clone(&current_guard);
        let retained_providers = rebase_subscription_nodes(&current, &mut new_config);
        drop(current_guard);
        // The previous subnet only lets ECS log a change rather than every re-resolution.
        new_config.dns.resolved_client_subnet = current.dns.resolved_client_subnet;
        crate::dns::ecs::resolve_client_subnet(&mut new_config.dns).await;
        let declared = new_config
            .subscriptions
            .iter()
            .filter(|subscription| retained_providers.contains(&subscription.id))
            .filter_map(|subscription| {
                Some((subscription.id, subscription.source.as_ref()?.0.clone()))
            })
            .collect();
        self.apply_resolved_runtime_config_locked(
            new_config,
            drain,
            DiagnosticUpdate::Rebase {
                static_diagnostics: diagnostics,
                retained_provider_ids: retained_providers,
                declared,
            },
            Some(authorizations),
            #[cfg(feature = "native-api")]
            sources,
        )
        .await
    }

    /// Validate and publish an explicit runtime configuration through the serialized
    /// transaction used by SIGHUP and subscription refreshes.
    ///
    /// Operator-document restrictions apply here, not to provider nodes admitted by
    /// subscription merges. Direct callers cannot reconcile process-owned workers;
    /// use SIGHUP to add, remove, or change subscription worker specifications.
    ///
    /// The supplied diagnostics are the candidate's full provenance and replace
    /// the active provenance only when the candidate is committed.
    pub async fn reload_runtime_config(
        &self,
        new_config: Config,
        diagnostics: crate::config_diagnostics::DiagnosticBuckets,
    ) -> bool {
        // A candidate equal to the admitted active configuration has already
        // passed exactly these checks; re-deriving 512 node identities on an
        // identical SIGHUP is the cost the reload benchmark guards against.
        let unchanged = *self.config.read().await.as_ref() == new_config;
        if !unchanged && let Err(error) = new_config.validate_detailed() {
            crate::report_runtime_admission_error(&error);
            return false;
        }
        let drain = Arc::clone(&self.drain_tracker);
        self.apply_runtime_config(new_config, diagnostics, &drain)
            .await
            .accepted()
    }

    pub(in crate::control) async fn apply_resolved_runtime_config_locked(
        &self,
        mut new_config: Config,
        drain: &DrainTracker,
        diagnostic_update: DiagnosticUpdate,
        authorizations: Option<&mut crate::subscription::SubscriptionAuthorizations>,
        #[cfg(feature = "native-api")] sources: Option<&crate::configuration::SourceUpdate>,
    ) -> Result<ReloadOutcome, honk_config::error::DetailedConfigError> {
        #[cfg(feature = "native-api")]
        let native = self.native.clone();
        #[cfg(feature = "native-api")]
        let _reloading = native
            .as_deref()
            .map(crate::observe::Observation::begin_reload);
        #[cfg(feature = "native-api")]
        let replaces_sources = matches!(
            &diagnostic_update,
            DiagnosticUpdate::Replace(_) | DiagnosticUpdate::Rebase { .. }
        );
        if let DiagnosticUpdate::Replace(buckets) = &diagnostic_update
            && buckets.providers.len() > 1
        {
            let mut provider_ids =
                std::collections::HashSet::with_capacity(buckets.providers.len());
            if buckets
                .providers
                .iter()
                .any(|(id, _)| !provider_ids.insert(*id))
            {
                warn!("reload rejected: duplicate provider diagnostic buckets");
                return Ok(ReloadOutcome::Rejected);
            }
        }
        if let Err(error) =
            crate::subscription::validate_subscription_ids(&new_config.subscriptions)
        {
            warn!(%error, "reload rejected: invalid subscription ids");
            return Ok(ReloadOutcome::Rejected);
        }
        self.startup_downgrades.apply(&mut new_config);
        #[cfg(target_os = "linux")]
        if self
            .core_forward_users
            .load(std::sync::atomic::Ordering::Acquire)
            != 0
            && let Err(error) = super::super::core_forward::validate_config(&new_config)
        {
            warn!(%error, "reload rejected: active routed-only consumer");
            return Ok(ReloadOutcome::Rejected);
        }
        let current_router = self.router.read().await.clone();
        let current_config = self.config.read().await.clone();
        #[cfg(target_os = "linux")]
        let gateway_auxiliary = current_config.datapath.as_ref().is_some_and(|datapath| {
            datapath
                .interfaces
                .iter()
                .any(|interface| interface.role == honk_config::datapath::InterfaceRole::L3Lan)
        });
        #[cfg(all(not(target_os = "linux"), feature = "native-api"))]
        let gateway_auxiliary = false;
        #[cfg(target_os = "linux")]
        let gateway_dns_enabled = gateway_auxiliary
            || current_config
                .datapath
                .as_ref()
                .is_some_and(|datapath| datapath.effective_dns_projection());
        let same_datapath_setup = match (&current_config.datapath, &new_config.datapath) {
            (None, None) => true,
            (Some(current), Some(candidate)) => current.same_device_setup(candidate),
            (None, Some(candidate)) | (Some(candidate), None) => {
                candidate.backend == honk_config::datapath::Backend::Tc
            }
        };
        if !same_datapath_setup {
            warn!(
                "reload rejected: datapath backend, Direct profile and device setup require restart"
            );
            return Ok(ReloadOutcome::Rejected);
        }
        #[cfg(target_os = "linux")]
        if let Err(error) = crate::xdp::validate_config(&new_config) {
            warn!(%error, "reload rejected: unsupported XDP policy facts or execution profile");
            return Ok(ReloadOutcome::Rejected);
        }
        #[cfg(target_os = "linux")]
        if let Err(error) = crate::tun::validate_config(&new_config) {
            warn!(%error, "reload rejected: unsupported TUN policy facts or execution profile");
            return Ok(ReloadOutcome::Rejected);
        }
        #[cfg(not(target_os = "linux"))]
        if new_config
            .datapath
            .as_ref()
            .is_some_and(|datapath| datapath.backend == honk_config::datapath::Backend::Tun)
        {
            warn!("reload rejected: TUN requires Linux");
            return Ok(ReloadOutcome::Rejected);
        }
        let admitted_udp_check_dns = self.alive_set.admitted_udp_check_dns();
        let admitted_udp_check_dns = admitted_udp_check_dns.as_deref();
        let udp_recovery_unchanged =
            admitted_udp_check_dns == new_config.global.udp_check_dns.as_deref();
        #[cfg(feature = "native-api")]
        let prepared_sources = sources.and_then(|sources| {
            self.configuration
                .as_ref()
                .map(|configuration| configuration.prepare_accept(sources))
        });
        if authorizations.is_none()
            && !crate::subscription::same_subscription_worker_set(
                &current_config.subscriptions,
                &new_config.subscriptions,
            )
        {
            warn!("reload rejected: subscription worker changes require the control command path");
            return Ok(ReloadOutcome::Rejected);
        }
        // Equality covers the private chain binding as well as the public node ID.
        let (old_plan, manager_matches_config) = {
            let active = self.active_routing_plan.read();
            (
                Arc::clone(&active.plan),
                active.manager_matches(&current_config),
            )
        };
        if new_config != *current_config.as_ref()
            || !udp_recovery_unchanged
            || !manager_matches_config
        {
            match &diagnostic_update {
                DiagnosticUpdate::Rebase { .. } => {
                    new_config = new_config.assemble(honk_config::parser::resolve_group_filters)?;
                }
                DiagnosticUpdate::Replace(_)
                    if new_config
                        .nodes
                        .iter()
                        .any(|node| node.chain_hops().is_some()) =>
                {
                    new_config =
                        new_config.assemble(honk_config::parser::resolve_programmatic_groups)?;
                }
                DiagnosticUpdate::Replace(_)
                | DiagnosticUpdate::Preserve
                | DiagnosticUpdate::ReplaceProvider { .. } => {
                    new_config.validate_assembled()?;
                }
            }
        }
        #[cfg(target_os = "linux")]
        if let Err(reason) = self.prepare_polling_config(&new_config) {
            warn!(reason, "reload rejected: process polling policy mismatch");
            return Ok(ReloadOutcome::Rejected);
        }

        let config_unchanged = effective_config_unchanged(current_config.as_ref(), &mut new_config);
        let group_slots_reusable = old_plan.matches_group_slots(&new_config.groups);
        let prepare_manager = |config: &Config| {
            let score = self.group_manager.read().score_state();
            Arc::new(GroupManager::with_alive_set_and_score_state(
                &config.groups,
                &config.nodes,
                Some(Arc::clone(&self.alive_set)),
                score,
            ))
        };
        let mut prewritten_manager = None;
        let mut uncommitted_composition = false;
        if config_unchanged && group_slots_reusable && !manager_matches_config {
            // The public config handle may have been edited without rebuilding a manager.
            let manager = prepare_manager(&new_config);
            let capable = routing_matcher::ActiveRoutingPlan::composition(&old_plan, &manager);
            uncommitted_composition = self
                .active_routing_plan
                .read()
                .needs_udp_publication(&capable);
            prewritten_manager = Some(manager);
        }
        #[cfg(feature = "native-api")]
        let prepared_catalog = self
            .native
            .as_ref()
            .map(|native| native.catalog.prepare(&new_config));
        let current_dns_forwarder = self.dns_controller.forwarder();
        let current_dns_router = current_dns_forwarder.routing_snapshot();
        #[cfg(feature = "native-api")]
        let supplied_geo_sources = sources.and_then(|sources| sources.geo_sources.as_ref());
        if config_unchanged
            && udp_recovery_unchanged
            && group_slots_reusable
            && !uncommitted_composition
            && self.is_datapath_healthy()
        {
            let traffic_geo = current_router.geo_requirements();
            let forwarding_geo = crate::routing::GeoRequirements::for_forwarding(&new_config);
            let dns_geo = current_dns_router.geo_requirements_snapshot();
            #[cfg(feature = "native-api")]
            let probed_geo_sources;
            #[cfg(feature = "native-api")]
            let geo_probe = match supplied_geo_sources {
                Some(sources) => sources,
                None => {
                    probed_geo_sources =
                        crate::routing::GeoSourceSet::probe_union(&forwarding_geo, dns_geo);
                    &probed_geo_sources
                }
            };
            #[cfg(not(feature = "native-api"))]
            let probed_geo_sources =
                crate::routing::GeoSourceSet::probe_union(&forwarding_geo, dns_geo);
            #[cfg(not(feature = "native-api"))]
            let geo_probe = &probed_geo_sources;
            let traffic_geo_fingerprint = geo_probe.fingerprint_for(traffic_geo);
            let dns_geo_fingerprint = geo_probe.fingerprint_for(dns_geo);
            let hosts_fingerprint =
                match crate::dns::forwarder::HostsSourceSet::probe_fingerprint(&new_config.dns) {
                    Ok(fingerprint) => fingerprint,
                    Err(error) => {
                        warn!(%error, "Failed to fingerprint DNS hosts snapshot");
                        self.stop_reload_rejection_if_healthy(drain);
                        return Ok(ReloadOutcome::Rejected);
                    }
                };
            let mut config = self.config.write().await;
            if Arc::ptr_eq(&config, &current_config)
                && current_router.geo_fingerprint() == traffic_geo_fingerprint
                && current_dns_router.geo_fingerprint() == dns_geo_fingerprint
                && current_router.firewall_matches(&new_config, geo_probe)
                && current_dns_forwarder.policy_id().is_some_and(|policy| {
                    policy.matches_artifacts(&hosts_fingerprint, &dns_geo_fingerprint)
                })
                && !self.active_routing_plan.read().rebind_requires_commit()
            {
                #[cfg(feature = "native-api")]
                if let Some(prepared) = &prepared_sources
                    && self
                        .configuration
                        .as_ref()
                        .is_some_and(|configuration| !configuration.can_accept(prepared))
                {
                    return Ok(ReloadOutcome::Rejected);
                }
                let generation = self.diagnostics.read().generation;
                #[cfg(feature = "native-api")]
                let reset = self.datapath_flags.as_ref().filter(|_| replaces_sources);
                #[cfg(feature = "native-api")]
                let needs_datapath = reset.is_some() || gateway_auxiliary;
                #[cfg(all(not(feature = "native-api"), target_os = "linux"))]
                let needs_datapath = gateway_auxiliary;
                #[cfg(any(feature = "native-api", target_os = "linux"))]
                if needs_datapath {
                    #[cfg(feature = "native-api")]
                    let mut mode = match reset {
                        Some(flags) => Some(flags.publication().await),
                        None => None,
                    };
                    let mut backend = self.ebpf.write().await;
                    let mut datapath = DatapathReloadTx {
                        backend: backend.as_mut(),
                    };
                    let verified = datapath.verify_unchanged(
                        #[cfg(target_os = "linux")]
                        gateway_auxiliary.then(|| {
                            (self.active_routing_plan.read().plan.fingerprint, generation)
                        }),
                        #[cfg(feature = "native-api")]
                        mode.as_mut(),
                    );
                    if let Err(error) = verified {
                        warn!(%error, "unchanged reload failed gateway verification or mode reset");
                        #[cfg(target_os = "linux")]
                        if gateway_auxiliary {
                            datapath.degrade_gateway_dns();
                            self.datapath_healthy
                                .store(false, std::sync::atomic::Ordering::Release);
                            self.stop_reload_rejection_if_healthy(drain);
                        }
                        return Ok(ReloadOutcome::Rejected);
                    }
                }
                if !matches!(&diagnostic_update, DiagnosticUpdate::Preserve) {
                    self.diagnostics.write().buckets.apply(diagnostic_update);
                    #[cfg(feature = "native-api")]
                    if let Some(native) = &self.native {
                        native
                            .catalog
                            .install_prepared(prepared_catalog.expect("native candidate catalog"));
                    }
                }
                #[cfg(feature = "native-api")]
                if let Some(configuration) = &self.configuration {
                    if let Some(prepared) = prepared_sources {
                        configuration.accept(prepared, generation);
                    } else if replaces_sources {
                        configuration.invalidate();
                    }
                }
                #[cfg(feature = "native-api")]
                if let Some(owner) = &self.native_owner
                    && replaces_sources
                {
                    owner.activate(&new_config);
                }
                #[cfg(target_os = "linux")]
                self.publish_polling_config(&new_config);
                let sources_replaced =
                    declaring_sources_replaced(current_config.as_ref(), &new_config);
                if sources_replaced {
                    *config = Arc::new(new_config);
                }
                if sources_replaced || !manager_matches_config {
                    self.active_routing_plan
                        .write()
                        .note_manager_config(&config);
                }
                let group_manager = self.group_manager.read().clone();
                let cleared: Vec<_> = config
                    .groups
                    .iter()
                    // An unpinned group needs no write lock or update; this keeps the
                    // identical reload allocation-free.
                    .filter(|group| {
                        [
                            honk_outbound::group::SelectionNetwork::Tcp,
                            honk_outbound::group::SelectionNetwork::Udp,
                        ]
                        .into_iter()
                        .any(|network| group_manager.has_override(&group.name, network))
                    })
                    .filter_map(|group| {
                        group_manager
                            .clear_override(
                                &group.name,
                                honk_outbound::group::SelectorNetworks::Both,
                            )
                            .ok()
                    })
                    .collect();
                drop(config);
                for update in cleared {
                    update.run_callbacks_without_interrupt();
                }
                info!("Configuration unchanged — retaining active runtime generation");
                return Ok(ReloadOutcome::Noop { generation });
            }
        }
        let restart_required =
            if current_config.global.udp_check_dns.as_deref() == admitted_udp_check_dns {
                restart_required_fields(
                    &current_config,
                    &new_config,
                    &self.log_files,
                    &self.startup_downgrades,
                )
            } else {
                // A caller may prewrite Config before a manager-only rebind. The
                // effective ordinary probe target still belongs to the accepted runtime.
                super::policy::restart_required_fields_with_udp_dns(
                    &current_config,
                    &new_config,
                    &self.log_files,
                    &self.startup_downgrades,
                    admitted_udp_check_dns.unwrap_or_default(),
                )
            };
        if !restart_required.is_empty() {
            warn!(
                fields = ?restart_required.iter().map(|field| field.path).collect::<Vec<_>>(),
                "reload rejected: changed fields require process restart"
            );
            return Ok(ReloadOutcome::Rejected);
        }

        #[cfg(feature = "reload-bench-counters")]
        self.reload_slow_path_entries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let traffic_geo = crate::routing::GeoRequirements::for_traffic(&new_config.routing.rules);
        let forwarding_geo = crate::routing::GeoRequirements::for_forwarding(&new_config);
        let dns_geo = crate::dns::routing::DnsRouter::geo_requirements(&new_config.dns);
        #[cfg(feature = "native-api")]
        let loaded_geo_sources;
        #[cfg(feature = "native-api")]
        let geo_sources = match supplied_geo_sources {
            Some(sources) => sources,
            None => {
                loaded_geo_sources =
                    crate::routing::GeoSourceSet::load(&forwarding_geo.union(&dns_geo));
                &loaded_geo_sources
            }
        };
        #[cfg(not(feature = "native-api"))]
        let geo_requirements = forwarding_geo.union(&dns_geo);
        #[cfg(not(feature = "native-api"))]
        let geo_sources = &crate::routing::GeoSourceSet::load(&geo_requirements);
        let traffic_geo_fingerprint = geo_sources.fingerprint_for(&traffic_geo);
        let dns_geo_fingerprint = geo_sources.fingerprint_for(&dns_geo);
        let Some((hosts_sources, candidate_dns_policy)) =
            super::dns::load_hosts_and_policy(&new_config, &dns_geo_fingerprint)
        else {
            self.stop_reload_rejection_if_healthy(drain);
            return Ok(ReloadOutcome::Rejected);
        };
        let old_has_direct_marks = current_router.has_direct_marks();
        let reuse_routing_state = group_slots_reusable
            && routing_state_reusable(&current_config, &new_config)
            && current_router.geo_fingerprint() == traffic_geo_fingerprint;
        // Build the candidate completely before mutating live state. Network lists
        // the live traffic router already holds keep its matchers, even when only
        // the DNS router rebuilds.
        let mut shared = crate::routing::SharedMatchers::default();
        shared.offer(current_router.ip_matchers());
        let mut new_router = if reuse_routing_state {
            current_router.clone()
        } else {
            match Router::from_config_sharing(&new_config.routing, geo_sources, &mut shared) {
                Ok(router) => router,
                Err(error) => {
                    warn!(%error, "Failed to build new router");
                    self.stop_reload_rejection_if_healthy(drain);
                    return Ok(ReloadOutcome::Rejected);
                }
            }
        };
        if let Err(error) =
            new_router.bind_firewall(&new_config, Some(&current_router), geo_sources, &mut shared)
        {
            warn!(%error, "Failed to prepare forwarding firewall policy");
            self.stop_reload_rejection_if_healthy(drain);
            return Ok(ReloadOutcome::Rejected);
        }
        #[cfg(target_os = "linux")]
        if self
            .core_forward_mixed_users
            .load(std::sync::atomic::Ordering::Acquire)
            != 0
            && let Err(error) = super::super::core_forward::validate_mixed(&new_config, &new_router)
        {
            warn!(%error, "reload rejected: active mixed Core/Endpoint consumer");
            self.stop_reload_rejection_if_healthy(drain);
            return Ok(ReloadOutcome::Rejected);
        }
        let pinned_router = Arc::new(new_router.clone());
        let new_has_direct_marks = new_router.has_direct_marks();
        let old_group_manager = self.group_manager.read().clone();
        let new_group_manager = prewritten_manager.unwrap_or_else(|| prepare_manager(&new_config));
        new_group_manager.migrate_selector_choices_from(&old_group_manager);
        // Build the outbound generation before DNS so every new runtime
        // snapshot captures its own immutable node/session ownership.
        // Nodes whose config survived the reload unchanged reuse the
        // current generation's runtime (live sessions stay up); the
        // transfer is recorded on the old generation only at the commit
        // point below, so an aborted build leaves its ownership untouched.
        let dial_limit = self
            .resource_budget
            .clamp_dials(new_config.global.max_concurrent_dials);
        let (new_runtime_registry, reused_runtime_ids) =
            match honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
                &new_config.nodes,
                dial_limit,
                self.resource_budget.transient_dials,
                self.resource_budget.vless_carriers,
                new_config.experimental.native_api.enabled,
                Some(&self.runtime_registry.read()),
            ) {
                Ok((registry, reused)) => (Arc::new(registry), reused),
                Err(e) => {
                    warn!("Failed to build runtime registry (reload aborted): {}", e);
                    self.stop_reload_rejection_if_healthy(drain);
                    return Ok(ReloadOutcome::Rejected);
                }
            };
        new_group_manager.bind_transport_quality(&new_runtime_registry);
        let Some(dns_router) = super::dns::reuse_or_build_dns_router(
            &current_config,
            &new_config,
            current_dns_router,
            dns_geo_fingerprint,
            geo_sources,
            &mut shared,
        ) else {
            self.stop_reload_rejection_if_healthy(drain);
            return Ok(ReloadOutcome::Rejected);
        };
        let Some(hosts_snapshot) =
            super::dns::reuse_or_parse_hosts(hosts_sources, current_dns_forwarder.hosts_snapshot())
        else {
            self.stop_reload_rejection_if_healthy(drain);
            return Ok(ReloadOutcome::Rejected);
        };
        let (new_dns_forwarder, new_upstream_pool) = match self
            .build_dns_forwarder(
                &new_config,
                Arc::clone(&pinned_router),
                Arc::clone(&new_group_manager),
                Arc::clone(&new_runtime_registry),
                candidate_dns_policy,
                dns_router,
                hosts_snapshot,
            )
            .await
        {
            Ok(runtime) => runtime,
            Err(e) => {
                warn!("Failed to build DNS forwarder: {}", e);
                self.stop_reload_rejection_if_healthy(drain);
                return Ok(ReloadOutcome::Rejected);
            }
        };
        let mut new_outbound_id_map = build_outbound_id_map(&new_config);
        let health_targets = health_registrations(&new_config, &new_outbound_id_map);
        let idle_groups = idle_group_registrations(&new_config);
        let check_urls = group_check_url_registrations(&new_config);
        extend_route_health_dependencies(&new_config, &new_group_manager, &mut new_outbound_id_map);
        let bootstrap = new_config.global.bootstrap_resolver.clone();
        let direct_target = super::direct_check_addr(&bootstrap);
        let bootstrap_resolver = honk_outbound::bootstrap::BootstrapResolver::parse(&bootstrap);
        let new_plan = if reuse_routing_state {
            Arc::clone(&old_plan)
        } else {
            match Self::compile_routing_plan(&new_config, &new_router) {
                Ok(plan) => Arc::new(plan),
                Err(error) => {
                    warn!(%error, "Failed to compile routing publication");
                    self.stop_reload_rejection_if_healthy(drain);
                    return Ok(ReloadOutcome::Rejected);
                }
            }
        };
        let new_composition =
            routing_matcher::ActiveRoutingPlan::composition(&new_plan, &new_group_manager);
        let generation = crate::dns::runtime::RuntimeGeneration::new(
            self.dns_controller
                .runtime_provider()
                .current_generation()
                .get()
                .saturating_add(1),
        );
        #[cfg(feature = "native-api")]
        let prepared_dictionary = self.native.as_ref().and_then(|native| {
            crate::observe::flows::kernel::KernelTraceDictionary::prepare(
                &native.instance_id,
                generation.get(),
                &new_router,
                &new_config,
                &new_plan,
            )
        });
        let old_projection_snapshot = {
            let current = self.dns_controller.runtime_provider().current();
            Arc::clone(current.routing_projection())
        };
        let projection_snapshot = Arc::new(crate::dns::runtime::RoutingProjectionSnapshot::new(
            generation.get(),
            Arc::clone(&pinned_router),
        ));
        let new_runtime =
            crate::dns::runtime::DnsRuntime::new(crate::dns::runtime::DnsRuntimeParts {
                generation,
                forwarder: Arc::clone(&new_dns_forwarder),
                routing_projection: Arc::clone(&projection_snapshot),
                outbound_runtime: Some(Arc::clone(&new_runtime_registry)),
                transport: new_upstream_pool,
            });
        #[cfg(feature = "native-api")]
        if let Some(identity) = &prepared_catalog {
            new_runtime.bind_flow_catalog(Arc::clone(identity));
        }

        let route_count = new_router.route_count();
        let datapath_flags = if let Some(handle) = self.datapath_flags.clone() {
            handle
        } else {
            if current_config.global.nfqueue_enable || new_config.global.nfqueue_enable {
                error!("datapath flags writer is unavailable during NFQUEUE reload");
                return Ok(ReloadOutcome::Rejected);
            }
            let mode_state = self.mode_state.clone().unwrap_or_else(|| {
                Arc::new(parking_lot::RwLock::new(crate::mode::ModeState::new(
                    "Rule", "Proxy",
                )))
            });
            let handle =
                crate::mode::DatapathFlagsHandle::new(Arc::clone(&self.ebpf), mode_state, None);
            if let Err(error) = handle.initialize(false, false).await {
                error!(%error, "failed to initialize reload-scoped datapath flags writer");
                return Ok(ReloadOutcome::Rejected);
            }
            handle
        };
        #[cfg(test)]
        self.ebpf
            .write()
            .await
            .mark_datapath_flags_write_origin(crate::ebpf::DatapathFlagsWriteOrigin::FenceNfqueue);
        let fenced = datapath_flags.fence_nfqueue().await;
        let completion = AuxiliaryReload {
            #[cfg(target_os = "linux")]
            admission: gateway_auxiliary.then_some((self, drain)),
            #[cfg(not(target_os = "linux"))]
            admission: None,
        };
        if let Err(error) = fenced {
            error!(error = %format_args!("{error:#}"), "failed to fence NFQUEUE before reload");
            self.close_and_drain_pending_udp_admission().await;
            // Nothing was torn down yet: restore the old flags and keep
            // serving instead of rejecting new connections forever.
            self.restore_datapath_flags_after_rejected_reload(
                &datapath_flags,
                drain,
                #[cfg(target_os = "linux")]
                gateway_dns_enabled,
                #[cfg(target_os = "linux")]
                gateway_auxiliary,
            )
            .await;
            return Ok(completion.finish(ReloadOutcome::Rejected));
        }
        drain.start_rejecting();
        #[cfg(feature = "legacy-tc")]
        if let Some(pending) = self.pending_udp_verdicts.as_ref() {
            pending.cancel_all().await;
        }
        if !self.udp_pool.cancel_initializers_and_wait().await {
            warn!("UDP initializers did not drain before reload commit");
            self.restore_datapath_flags_after_rejected_reload(
                &datapath_flags,
                drain,
                #[cfg(target_os = "linux")]
                gateway_dns_enabled,
                #[cfg(target_os = "linux")]
                gateway_auxiliary,
            )
            .await;
            return Ok(completion.finish(ReloadOutcome::Rejected));
        }
        #[cfg(feature = "legacy-tc")]
        if let Some(pending) = self.pending_udp_verdicts.as_ref() {
            pending.wait_empty().await;
        }
        if !self.udp_pool.wait_for_retirements().await {
            warn!("UDP endpoint retirements did not drain before reload commit");
            self.restore_datapath_flags_after_rejected_reload(
                &datapath_flags,
                drain,
                #[cfg(target_os = "linux")]
                gateway_dns_enabled,
                #[cfg(target_os = "linux")]
                gateway_auxiliary,
            )
            .await;
            return Ok(completion.finish(ReloadOutcome::Rejected));
        }
        #[cfg(feature = "native-api")]
        let mut mode_reset_failed = false;
        let old_registry_result = {
            #[cfg(all(test, feature = "clash-api"))]
            let _after_unlock = self.clash_publication_pause.lock().take();
            let mut router_guard = self.router.write().await;
            let mut config_guard = self.config.write().await;
            #[cfg(feature = "native-api")]
            let mut mode_publication = if replaces_sources {
                Some(datapath_flags.publication().await)
            } else {
                None
            };
            let mut ebpf = self.ebpf.write().await;
            let projection_publication = self.dns_controller.prepare_projection_publication();
            let mut group_guard = self.group_manager.write();
            let mut outbound_guard = self.outbound_id_map.write();
            let mut plan_guard = self.active_routing_plan.write();
            let mut runtime_guard = self.runtime_registry.write();
            'publication: {
                #[cfg(feature = "native-api")]
                if let Some(prepared) = &prepared_sources
                    && self
                        .configuration
                        .as_ref()
                        .is_some_and(|configuration| !configuration.can_accept(prepared))
                {
                    break 'publication Err(());
                }
                let transition_group_count = plan_guard
                    .plan
                    .group_slots
                    .len()
                    .max(new_config.groups.len());
                let mut datapath = DatapathReloadTx {
                    backend: ebpf.as_mut(),
                };
                let published_projection = match datapath.publish_routing(
                    transition_group_count,
                    &new_plan,
                    &projection_publication,
                    [&old_projection_snapshot, &projection_snapshot],
                    || {
                        !self.is_datapath_healthy()
                            || plan_guard.needs_udp_publication(&new_composition)
                            || !old_plan.semantically_eq(&new_plan)
                    },
                    #[cfg(target_os = "linux")]
                    gateway_auxiliary,
                ) {
                    Ok(projection) => projection,
                    Err(RoutingPublicationRejection::ConnectivityRestoreFailed) => {
                        self.datapath_healthy
                            .store(false, std::sync::atomic::Ordering::Release);
                        self.drain_tracker.start_rejecting();
                        drain.start_rejecting();
                        break 'publication Err(());
                    }
                    Err(RoutingPublicationRejection::Rejected) => break 'publication Err(()),
                };
                #[cfg(feature = "native-api")]
                if let Some(mode) = &mut mode_publication
                    && let Err(error) = datapath.reset_mode(mode)
                {
                    error!(%error, "configuration committed but runtime mode reset failed");
                    mode_reset_failed = true;
                }

                // Fence DNS admission for authority changes, not the preceding map staging.
                let provider = self.dns_controller.runtime_provider();
                let publication = provider.prepare_publication(new_runtime);
                let old_registry =
                    std::mem::replace(&mut *runtime_guard, Arc::clone(&new_runtime_registry));
                new_runtime_registry.activate_background_dial_admission();
                // A node can retain its runtime while leaving all health-checked groups.
                // Publish its idle/probe state and registration under the same fence as
                // the runtime swap so newly registered idle nodes are suspended at once.
                let probe_wake = publish_group_probe_state(
                    &self.alive_set,
                    &new_group_manager,
                    &idle_groups,
                    &check_urls,
                );
                self.alive_set.sync_registrations_retaining_routes(
                    health_targets,
                    |id| reused_runtime_ids.contains(id),
                    |id| {
                        new_outbound_id_map.contains_key(id)
                            || new_group_manager.retains_udp_route_health_node(*id)
                    },
                );
                // Commit point for runtime reuse: only now, with the successor
                // published, does the old generation record the transfer and
                // skip those runtimes at drain/shutdown.
                old_registry.mark_moved_out(reused_runtime_ids);
                install_interrupt_callback(
                    &new_group_manager,
                    &new_config.groups,
                    &self.connection_tracker,
                    &self.diagnostics,
                    generation.get(),
                    #[cfg(feature = "native-api")]
                    self.native.as_ref(),
                );
                install_selector_warm_callback(
                    &new_group_manager,
                    &self.selector_warm_notify,
                    &self.alive_set,
                );
                if let Some(ref db) = self.cache_db {
                    let db_cb = Arc::clone(db);
                    new_group_manager.set_persist_callback(Some(Arc::new(
                        move |group, network, member| {
                            db_cb.save_network_selector(group, network, member);
                        },
                    )));
                }
                new_group_manager.publish_score_membership();
                new_group_manager
                    .publish_route_health_with_udp(new_config.global.udp_check_dns.as_deref());
                datapath.publish_final_connectivity(
                    &new_config,
                    &new_group_manager,
                    &self.alive_set,
                );
                #[cfg(test)]
                if let Some(hook) = {
                    let mut hook = self.pre_dns_publication_hook.lock();
                    hook.take()
                } {
                    hook(&new_group_manager);
                }
                publication.commit();
                *router_guard = new_router;
                #[cfg(feature = "native-api")]
                self.connection_tracker
                    .reset_rule_traffic(generation.get(), route_count + 1);
                crate::ebpf::record_pname_routing(
                    &router_guard,
                    datapath.backend,
                    &self.degradations,
                );
                *config_guard = Arc::new(new_config);
                #[cfg(target_os = "linux")]
                self.publish_polling_config(&config_guard);
                match &self.quic_score_target {
                    Some(target) => {
                        target.set_needed(crate::control::probers::needs_quic_probe(&config_guard))
                    }
                    None => crate::control::probers::report_quic_probe_restart(
                        &self.degradations,
                        &config_guard,
                    ),
                }
                {
                    let mut active_diagnostics = self.diagnostics.write();
                    #[cfg(feature = "native-api")]
                    let previous_generation = active_diagnostics.generation;
                    active_diagnostics.generation = generation.get();
                    #[cfg(feature = "native-api")]
                    if let Some(configuration) = &self.configuration {
                        if let Some(prepared) = prepared_sources {
                            configuration.accept(prepared, generation.get());
                        } else if replaces_sources {
                            configuration.invalidate();
                        }
                    }
                    active_diagnostics.buckets.apply(diagnostic_update);
                    #[cfg(feature = "native-api")]
                    if let Some(native) = &self.native {
                        self.alive_set.invalidate_group_health_observations();
                        if replaces_sources && let Some(owner) = &self.native_owner {
                            owner.activate(&config_guard);
                        }
                        native.committed(
                            prepared_catalog.expect("native candidate catalog"),
                            previous_generation,
                            generation.get(),
                        );
                    }
                }
                if let Some(authorizations) = authorizations {
                    authorizations
                        .publish(&current_config.subscriptions, &config_guard.subscriptions);
                }
                *group_guard = Arc::clone(&new_group_manager);
                *outbound_guard = new_outbound_id_map;
                plan_guard.publish(
                    published_projection.is_some().then_some(&new_plan),
                    &new_composition,
                    datapath.backend.routing_policy_generation(),
                    &config_guard,
                );
                datapath.commit_projection(
                    projection_publication,
                    projection_snapshot,
                    published_projection,
                    #[cfg(feature = "native-api")]
                    prepared_dictionary,
                    #[cfg(target_os = "linux")]
                    gateway_dns_enabled,
                );
                Ok((old_registry, probe_wake))
            }
        };
        let (old_registry, probe_wake) = match old_registry_result {
            Ok(committed) => committed,
            Err(()) => {
                self.restore_datapath_flags_after_rejected_reload(
                    &datapath_flags,
                    drain,
                    #[cfg(target_os = "linux")]
                    gateway_dns_enabled,
                    #[cfg(target_os = "linux")]
                    gateway_auxiliary,
                )
                .await;
                return Ok(completion.finish(ReloadOutcome::Rejected));
            }
        };
        probe_wake.wake();
        if !old_plan.semantically_eq(&new_plan) && (old_has_direct_marks || new_has_direct_marks) {
            // Direct sockets retain their policy mark for life, including raw DNS.
            self.udp_pool
                .remove_by_node(honk_config::config::DIRECT_NODE_ID);
        }

        honk_outbound::bootstrap::set_global(bootstrap_resolver);
        self.alive_set.set_direct_check_addr(direct_target);
        // No new generation-owned work may start on the old snapshot. Its
        // DNS runtime still owns it until old leases and transports retire;
        // only then do the pools enter graceful session drain.
        old_registry.begin_retirement();
        self.connection_pool
            .retire_generation(old_registry.generation());
        self.stop_udp_warm_coordinator().await;
        self.stop_selector_warm_coordinator().await;
        self.start_udp_warm_coordinator(Arc::clone(&new_runtime_registry))
            .await;
        self.start_selector_warm_coordinator(new_runtime_registry)
            .await;
        #[cfg(feature = "native-api")]
        if mode_reset_failed {
            self.settle_committed_datapath(
                CommittedDatapath::Degrade,
                #[cfg(target_os = "linux")]
                gateway_dns_enabled,
                #[cfg(target_os = "linux")]
                gateway_auxiliary,
            )
            .await;
            drain.start_rejecting();
            self.drain_tracker.start_rejecting();
            return Ok(completion.finish(ReloadOutcome::CommittedDegraded {
                generation: generation.get(),
            }));
        }
        self.open_pending_udp_admission();
        #[cfg(test)]
        self.ebpf
            .write()
            .await
            .mark_datapath_flags_write_origin(crate::ebpf::DatapathFlagsWriteOrigin::ReopenNfqueue);
        if let Err(error) = datapath_flags.reopen_nfqueue().await {
            error!(%error, "failed to reopen NFQUEUE after reload");
            self.close_and_drain_pending_udp_admission().await;
            self.settle_committed_datapath(
                CommittedDatapath::Degrade,
                #[cfg(target_os = "linux")]
                gateway_dns_enabled,
                #[cfg(target_os = "linux")]
                gateway_auxiliary,
            )
            .await;
            drain.start_rejecting();
            self.drain_tracker.start_rejecting();
            return Ok(completion.finish(ReloadOutcome::CommittedDegraded {
                generation: generation.get(),
            }));
        }
        info!("Configuration applied — {} routes active", route_count);
        #[cfg(feature = "legacy-tc")]
        if !reuse_routing_state {
            self.warn_lan_self_protection().await;
        }

        // A completed slow path has republished everything a latch could
        // have torn; re-arm.
        let ready = self
            .settle_committed_datapath(
                CommittedDatapath::Activate {
                    #[cfg(target_os = "linux")]
                    generation: generation.get(),
                    #[cfg(target_os = "linux")]
                    fingerprint: new_plan.fingerprint,
                },
                #[cfg(target_os = "linux")]
                gateway_dns_enabled,
                #[cfg(target_os = "linux")]
                gateway_auxiliary,
            )
            .await;
        self.stop_reload_rejection_if_healthy(drain);
        let outcome = if ready {
            ReloadOutcome::Committed {
                generation: generation.get(),
            }
        } else {
            self.close_and_drain_pending_udp_admission().await;
            ReloadOutcome::CommittedDegraded {
                generation: generation.get(),
            }
        };
        Ok(completion.finish(outcome))
    }

    async fn restore_datapath_flags_after_rejected_reload(
        &self,
        datapath_flags: &crate::mode::DatapathFlagsHandle,
        drain: &DrainTracker,
        #[cfg(target_os = "linux")] gateway_dns_enabled: bool,
        #[cfg(target_os = "linux")] gateway_auxiliary: bool,
    ) {
        if !self.is_datapath_healthy() {
            #[cfg(target_os = "linux")]
            self.close_degraded_gateway_dns(gateway_dns_enabled).await;
            drain.start_rejecting();
            self.drain_tracker.start_rejecting();
            return;
        }
        self.open_pending_udp_admission();
        #[cfg(test)]
        self.ebpf
            .write()
            .await
            .mark_datapath_flags_write_origin(crate::ebpf::DatapathFlagsWriteOrigin::ReopenNfqueue);
        if let Err(error) = datapath_flags.reopen_nfqueue().await {
            error!(%error, "failed to reopen NFQUEUE after rejected reload");
            #[cfg(target_os = "linux")]
            self.close_degraded_gateway_dns(gateway_dns_enabled).await;
            self.close_and_drain_pending_udp_admission().await;
            self.datapath_healthy
                .store(false, std::sync::atomic::Ordering::Release);
            drain.start_rejecting();
            self.drain_tracker.start_rejecting();
            return;
        }
        #[cfg(target_os = "linux")]
        if gateway_auxiliary {
            let mut ebpf = self.ebpf.write().await;
            let generation = self.diagnostics.read().generation;
            let fingerprint = self.active_routing_plan.read().plan.fingerprint;
            let mut datapath = DatapathReloadTx {
                backend: ebpf.as_mut(),
            };
            if !datapath.restore_rejected_auxiliary(fingerprint, generation) {
                self.datapath_healthy
                    .store(false, std::sync::atomic::Ordering::Release);
                drain.start_rejecting();
                self.drain_tracker.start_rejecting();
                drop(ebpf);
                self.close_and_drain_pending_udp_admission().await;
                return;
            }
        }
        drain.stop_rejecting();
    }

    async fn settle_committed_datapath(
        &self,
        verdict: CommittedDatapath,
        #[cfg(target_os = "linux")] gateway_dns_enabled: bool,
        #[cfg(target_os = "linux")] gateway_auxiliary: bool,
    ) -> bool {
        #[cfg(target_os = "linux")]
        let mut backend = if gateway_dns_enabled {
            Some(self.ebpf.write().await)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        if let Some(backend) = backend.as_mut() {
            let mut datapath = DatapathReloadTx {
                backend: backend.as_mut(),
            };
            if !datapath.settle_committed_gateway(&verdict, gateway_auxiliary) {
                self.datapath_healthy
                    .store(false, std::sync::atomic::Ordering::Release);
                return false;
            }
        }
        let ready = matches!(verdict, CommittedDatapath::Activate { .. });
        self.datapath_healthy
            .store(ready, std::sync::atomic::Ordering::Release);
        ready
    }

    #[cfg(target_os = "linux")]
    async fn close_degraded_gateway_dns(&self, enabled: bool) {
        if enabled {
            let mut backend = self.ebpf.write().await;
            DatapathReloadTx {
                backend: backend.as_mut(),
            }
            .degrade_gateway_dns();
        }
    }

    fn open_pending_udp_admission(&self) {
        #[cfg(feature = "legacy-tc")]
        if let Some(pending) = self.pending_udp_verdicts.as_ref() {
            pending.open_admission();
        }
    }

    async fn close_and_drain_pending_udp_admission(&self) {
        #[cfg(feature = "legacy-tc")]
        if let Some(pending) = self.pending_udp_verdicts.as_ref() {
            pending.cancel_all().await;
        }
        if !self.udp_pool.cancel_initializers_and_wait().await {
            warn!("UDP initializers did not drain during admission teardown");
        }
        #[cfg(feature = "legacy-tc")]
        if let Some(pending) = self.pending_udp_verdicts.as_ref() {
            pending.wait_empty().await;
        }
        if !self.udp_pool.wait_for_retirements().await {
            warn!("UDP endpoint retirements did not drain during admission teardown");
        }
    }

    /// End reload admission once the datapath is known healthy.
    fn stop_reload_rejection_if_healthy(&self, drain: &DrainTracker) {
        if self.is_datapath_healthy() {
            drain.stop_rejecting();
            self.drain_tracker.stop_rejecting();
        } else {
            drain.start_rejecting();
            self.drain_tracker.start_rejecting();
        }
    }
}

enum RoutingPublicationRejection {
    Rejected,
    ConnectivityRestoreFailed,
}

enum CommittedDatapath {
    Activate {
        #[cfg(target_os = "linux")]
        generation: u64,
        #[cfg(target_os = "linux")]
        fingerprint: [u8; 32],
    },
    Degrade,
}

/// The synchronous publication steps borrow the writer held by the caller.
struct DatapathReloadTx<'a> {
    backend: &'a mut dyn PolicyBackend,
}

impl DatapathReloadTx<'_> {
    fn publish_routing(
        &mut self,
        group_count: usize,
        plan: &routing_matcher::RoutingPushPlan,
        projection: &PreparedProjectionPublication<'_>,
        [old_snapshot, new_snapshot]: [&RoutingProjectionSnapshot; 2],
        requires_new_routing: impl FnOnce() -> bool,
        #[cfg(target_os = "linux")] gateway_auxiliary: bool,
    ) -> Result<Option<BTreeMap<IpAddr, DomainRouting>>, RoutingPublicationRejection> {
        // A manager-only rebind can change liveness without writing the slots.
        // Restore the installed values on rejection, even when names match.
        let old_connectivity = match installed_group_connectivity(self.backend, group_count) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                warn!(%error, "Failed to snapshot committed group connectivity");
                return Err(RoutingPublicationRejection::Rejected);
            }
        };
        let old_projection = projection.project(old_snapshot);
        let new_projection = projection.project(new_snapshot);
        let routing_publication_needed = requires_new_routing()
            || !old_projection
                .iter()
                .map(|(ip, bitmap)| (ip, &bitmap.bitmap))
                .eq(new_projection
                    .iter()
                    .map(|(ip, bitmap)| (ip, &bitmap.bitmap)));
        drop(old_projection);

        #[cfg(target_os = "linux")]
        if gateway_auxiliary && let Some(gateway) = self.backend.gateway_reload() {
            gateway.pause_gateway_auxiliary();
        }
        if let Err(error) = open_group_connectivity(self.backend, group_count) {
            let restore = publish_group_connectivity(self.backend, &old_connectivity);
            error!(%error, ?restore, "Failed to open group connectivity for reload transition");
            return Err(if restore.is_ok() {
                RoutingPublicationRejection::Rejected
            } else {
                RoutingPublicationRejection::ConnectivityRestoreFailed
            });
        }
        if !routing_publication_needed {
            return Ok(None);
        }

        let mut new_domain_routes = new_projection
            .iter()
            .map(|(ip, bitmap)| (crate::ebpf::maps::ip_addr_to_lpm_key(*ip), *bitmap))
            .collect::<Vec<_>>();
        new_domain_routes.sort_unstable_by_key(|(key, _)| crate::ebpf::maps::lpm_key_bytes(key));
        if let Err(error) = self.backend.publish_routing_plan(plan, &new_domain_routes) {
            return Err(
                match publish_group_connectivity(self.backend, &old_connectivity) {
                    Ok(()) => {
                        error!(%error, "Compiled routing publication failed; active generation retained");
                        RoutingPublicationRejection::Rejected
                    }
                    Err(restore_error) => {
                        error!(%error, %restore_error, "Routing publication rejected but health restoration failed");
                        RoutingPublicationRejection::ConnectivityRestoreFailed
                    }
                },
            );
        }
        Ok(Some(new_projection))
    }

    fn publish_final_connectivity(
        &mut self,
        config: &Config,
        manager: &GroupManager,
        alive_set: &AliveDialerSet,
    ) {
        let connectivity = group_connectivity_snapshot(config, manager, alive_set);
        if let Err(error) = publish_group_connectivity(self.backend, &connectivity) {
            warn!(
                %error,
                "Failed to publish exact group connectivity after reload; remaining slots stay fail-open"
            );
        }
    }

    fn commit_projection(
        &mut self,
        projection: PreparedProjectionPublication<'_>,
        snapshot: Arc<RoutingProjectionSnapshot>,
        published: Option<BTreeMap<IpAddr, DomainRouting>>,
        #[cfg(feature = "native-api")] dictionary: Option<KernelTraceDictionary>,
        #[cfg(target_os = "linux")] gateway_dns_enabled: bool,
    ) {
        #[cfg(feature = "native-api")]
        if published.is_some()
            && let Some(dictionary) = dictionary
        {
            self.backend.bind_kernel_trace_dictionary(dictionary);
        }
        #[cfg(target_os = "linux")]
        let generation = snapshot.generation();
        // The worker takes eBPF before its generation fence. Commit the snapshot
        // under both locks before staging DNS for the final flags verdict.
        projection.commit(snapshot, published);
        #[cfg(target_os = "linux")]
        if gateway_dns_enabled && let Some(gateway) = self.backend.gateway_reload() {
            gateway.stage_gateway_dns_reload(generation);
        }
    }

    #[cfg(any(target_os = "linux", feature = "native-api"))]
    fn verify_unchanged(
        &mut self,
        #[cfg(target_os = "linux")] auxiliary: Option<([u8; 32], u64)>,
        #[cfg(feature = "native-api")] mode: Option<&mut DatapathFlagsPublication<'_>>,
    ) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some((fingerprint, generation)) = auxiliary {
            self.require_gateway_auxiliary()?
                .verify_gateway_auxiliary(fingerprint, generation)?;
        }
        #[cfg(feature = "native-api")]
        if let Some(mode) = mode {
            self.reset_mode(mode)?;
        }
        Ok(())
    }

    #[cfg(feature = "native-api")]
    fn reset_mode(&mut self, mode: &mut DatapathFlagsPublication<'_>) -> anyhow::Result<()> {
        mode.reset_for_activation(self.backend)
    }

    #[cfg(target_os = "linux")]
    fn require_gateway_auxiliary(&mut self) -> anyhow::Result<&mut dyn GatewayReload> {
        self.backend
            .gateway_reload()
            .ok_or_else(|| anyhow::anyhow!("policy backend is not the userspace backend"))
    }

    #[cfg(target_os = "linux")]
    fn restore_rejected_auxiliary(&mut self, fingerprint: [u8; 32], generation: u64) -> bool {
        let restored = self.require_gateway_auxiliary().and_then(|gateway| {
            gateway.restore_gateway_auxiliary()?;
            gateway
                .verify_gateway_auxiliary(fingerprint, generation)
                .map_err(Into::into)
        });
        if let Err(error) = restored {
            error!(%error, "rejected gateway reload could not restore prior authority");
            self.degrade_gateway_dns();
            return false;
        }
        true
    }

    #[cfg(target_os = "linux")]
    fn settle_committed_gateway(
        &mut self,
        verdict: &CommittedDatapath,
        gateway_auxiliary: bool,
    ) -> bool {
        let result = match self.backend.gateway_reload() {
            Some(gateway) => match *verdict {
                CommittedDatapath::Activate {
                    generation,
                    fingerprint,
                } => gateway
                    .finish_gateway_dns_reload(generation, fingerprint)
                    .map_err(anyhow::Error::from)
                    .and_then(|published| {
                        anyhow::ensure!(
                            published || !gateway_auxiliary,
                            "gateway final verdict has no matching staged generation"
                        );
                        Ok(())
                    }),
                CommittedDatapath::Degrade => {
                    gateway.degrade_gateway_dns();
                    Ok(())
                }
            },
            None if gateway_auxiliary => Err(anyhow::anyhow!(
                "policy backend is not the userspace backend"
            )),
            None => Ok(()),
        };
        if let Err(error) = result {
            error!(%error, "committed gateway failed final verification");
            self.degrade_gateway_dns();
            return false;
        }
        true
    }

    #[cfg(target_os = "linux")]
    fn degrade_gateway_dns(&mut self) {
        if let Some(gateway) = self.backend.gateway_reload() {
            gateway.degrade_gateway_dns();
        }
    }
}

#[cfg(test)]
mod tests;
