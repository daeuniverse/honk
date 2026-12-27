use super::connectivity::{GroupConnectivity, installed_group_connectivity};
use super::*;
use crate::config_diagnostics::DiagnosticUpdate;
use crate::dns::projection::{PreparedProjectionPublication, RoutingProjectionSnapshot};
use crate::ebpf::PolicyBackend;
#[cfg(target_os = "linux")]
use crate::ebpf::userspace::GatewayReload;
use crate::mode::{DatapathFlagsHandle, DatapathFlagsPublication};
use crate::observe::flows::kernel::KernelTraceDictionary;
use honk_ebpf_common::DomainRouting;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
};

use crate::configuration::{PreparedAcceptance, SourceUpdate};
use crate::dns::runtime::{DnsRuntime, DnsRuntimeParts, RuntimeGeneration};
#[cfg(test)]
use crate::ebpf::DatapathFlagsWriteOrigin;
use crate::routing::{GeoRequirements, GeoSourceSet, SharedMatchers};
use crate::subscription::SubscriptionAuthorizations;
use honk_config::error::DetailedConfigError;
use honk_config::{config::DIRECT_NODE_ID, diagnostic::DiagnosticSources};
use honk_outbound::bootstrap::BootstrapResolver;
use honk_outbound::group::{
    SelectedProbeWake,
    SelectionNetwork::{Tcp, Udp},
    SelectorNetworks::Both,
};
use honk_outbound::runtime::OutboundRuntimeRegistry;
use std::sync::atomic::Ordering::Release;

// Local formatters see the parent span. API event visitors see only the stage.
pub(crate) fn warn_routing_reload(stage: &'static str, error: &dyn std::fmt::Display) {
    warn!(parent: &tracing::warn_span!("routing_reload", %error), stage, message = "Routing reload stage failed");
}

fn error_routing_reload(stage: &'static str, error: &dyn std::fmt::Display) {
    error!(parent: &tracing::error_span!("routing_reload", %error), stage, message = "Routing reload stage failed");
}

#[derive(Clone, Copy)]
struct GatewayFacts {
    auxiliary: bool,
    #[cfg(target_os = "linux")]
    dns: bool,
}

// After the first real flags write, cancellation must force the next reload through full
// publication. Only that writer may restore flags and reopen the previous or committed generation.
struct ReloadFenceGuard<'a> {
    plane: &'a ControlPlane,
    drain: &'a DrainTracker,
    flags: &'a DatapathFlagsHandle,
    armed: bool,
    #[cfg(target_os = "linux")]
    gateway: GatewayFacts,
}

impl ReloadFenceGuard<'_> {
    fn finish(mut self, outcome: ReloadOutcome) -> ReloadOutcome {
        self.armed = false;
        outcome
    }
}

impl Drop for ReloadFenceGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let (plane, request) = (self.plane, self.drain);
            // The publisher checks health and replaces its neutral TCX program under this
            // same gate. If shutdown has already started, no future bind can acquire it.
            #[cfg(packet_datapath)]
            let _start = plane.shutdown_requested.lock_capture_start().ok();
            plane.datapath_healthy.store(false, Release);
            #[cfg(target_os = "linux")]
            if self.gateway.dns {
                plane.packet_routing_projection().close_gateway_dns();
            }
            plane.reject_reload(request);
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
) -> HashSet<uuid::Uuid> {
    let mut static_nodes = Vec::with_capacity(candidate.nodes.len());
    let mut candidate_subscription_nodes = HashMap::<uuid::Uuid, Vec<Node>>::new();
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
    let mut matched_previous = HashSet::new();
    let mut retained_providers = HashSet::new();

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

struct Candidate<'a> {
    _serial: &'a tokio::sync::MutexGuard<'a, ()>,
    prefixes: Arc<crate::dns::runtime::Prefixes>,
    config: Config,
    diagnostics: DiagnosticUpdate,
    authorizations: Option<&'a mut SubscriptionAuthorizations>,
    sources: Option<&'a SourceUpdate>,
}

enum EarlyExit {
    Noop(ReloadOutcome),
    Rejected,
    Invalid(DetailedConfigError),
}

impl From<DetailedConfigError> for EarlyExit {
    fn from(error: DetailedConfigError) -> Self {
        Self::Invalid(error)
    }
}

struct Prepared<'a> {
    next: Arc<PublishedGeneration>,
    current: Arc<PublishedGeneration>,
    runtime: Arc<DnsRuntime>,
    cache: Arc<honk_dns::cache::DnsCacheService>,
    old_projection: Arc<RoutingProjectionSnapshot>,
    routing_changed: bool,
    marked_direct_changed: bool,
    plan: Arc<routing_matcher::RoutingPushPlan>,
    #[cfg(feature = "legacy-tc")]
    reuse_routing: bool,
    reused: HashSet<uuid::Uuid>,
    dictionary: Option<KernelTraceDictionary>,
    sources: Option<PreparedAcceptance>,
    replaces_sources: bool,
    authorizations: Option<&'a mut SubscriptionAuthorizations>,
    gateway: GatewayFacts,
}

struct Fenced<'a> {
    admission: ReloadFenceGuard<'a>,
    work: Prepared<'a>,
}

struct Published<'a> {
    admission: ReloadFenceGuard<'a>,
    next: &'a PublishedGeneration,
    old: Arc<PublishedGeneration>,
    wake: SelectedProbeWake,
    marked_direct_changed: bool,
    #[cfg(feature = "legacy-tc")]
    reuse_routing: bool,
    verdict: CommittedDatapath,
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

    pub(in crate::control) async fn resolve_ecs<'a>(
        &'a self,
        serial: tokio::sync::MutexGuard<'a, ()>,
        candidate: &mut Config,
        discover: impl AsyncFnOnce(
            &mut honk_config::dns::DnsConfig,
        ) -> Arc<crate::dns::runtime::Prefixes>,
    ) -> Option<(
        tokio::sync::MutexGuard<'a, ()>,
        Arc<crate::dns::runtime::Prefixes>,
    )> {
        use honk_config::dns::DnsClientSubnet;
        let mode = candidate.dns.client_subnet_mode().ok()?;
        let targets = crate::dns::ecs_probe::targets(&candidate.dns);
        let snapshot = self.published.load();
        let old = self.dns_controller.resources().prefixes.clone();
        let mut serial = serial;
        let prefixes = if targets.is_subset(&crate::dns::ecs_probe::targets(&snapshot.config.dns)) {
            if old.keys().all(|t| targets.contains(t)) {
                old
            } else {
                Arc::new(
                    old.iter()
                        .filter(|(t, _)| targets.contains(*t))
                        .map(|(t, n)| (*t, *n))
                        .collect(),
                )
            }
        } else {
            drop(serial);
            let mut found = discover(&mut candidate.dns).await;
            serial = self.reload_lock.lock().await;
            if !Arc::ptr_eq(&snapshot, &self.published.load())
                || targets != crate::dns::ecs_probe::targets(&candidate.dns)
            {
                return None;
            }
            for (t, n) in old.iter() {
                if targets.contains(t) && !found.contains_key(t) {
                    Arc::make_mut(&mut found).insert(*t, *n);
                }
            }
            found
        };
        candidate.dns.resolved_client_subnet = match mode {
            Some(DnsClientSubnet::Auto { target }) => prefixes.get(&target).copied(),
            Some(DnsClientSubnet::Preset(net)) => Some(net),
            None => None,
        };
        Some((serial, prefixes))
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
        let serial = self.reload_lock.lock().await;
        let Some((_reload, prefixes)) = self
            .resolve_ecs(
                serial,
                &mut new_config,
                crate::dns::ecs_probe::resolve_client_subnet,
            )
            .await
        else {
            return ReloadOutcome::Rejected;
        };
        let update = DiagnosticUpdate::Replace(diagnostics);
        match self
            .apply_resolved_runtime_config_locked(
                &_reload,
                (new_config, prefixes),
                drain,
                update,
                None,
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
        sources: Option<&crate::configuration::SourceUpdate>,
        expected_group_revision: Option<&str>,
    ) -> Result<ReloadOutcome, DetailedConfigError> {
        let serial = self.reload_lock.lock().await;
        let revision_current = || {
            expected_group_revision.is_none_or(|expected| {
                self.configuration
                    .as_ref()
                    .and_then(|configuration| configuration.revision())
                    .as_deref()
                    == Some(expected)
            })
        };
        if !revision_current() {
            return Ok(ReloadOutcome::Rejected);
        }
        let current = self.published.load();
        let retained_providers = rebase_subscription_nodes(&current.config, &mut new_config);
        let Some((_reload, prefixes)) = self
            .resolve_ecs(
                serial,
                &mut new_config,
                crate::dns::ecs_probe::resolve_client_subnet,
            )
            .await
        else {
            return Ok(ReloadOutcome::Rejected);
        };
        if !revision_current() {
            return Ok(ReloadOutcome::Rejected);
        }
        let declared = new_config
            .subscriptions
            .iter()
            .filter(|s| retained_providers.contains(&s.id))
            .filter_map(|s| Some((s.id, s.source.as_ref()?.0.clone())))
            .collect();
        self.apply_resolved_runtime_config_locked(
            &_reload,
            (new_config, prefixes),
            drain,
            DiagnosticUpdate::Rebase {
                static_diagnostics: diagnostics,
                retained_provider_ids: retained_providers,
                declared,
            },
            Some(authorizations),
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
        let unchanged = *self.published.load().config.as_ref() == new_config;
        if !unchanged && let Err(error) = new_config.validate_detailed() {
            crate::report_runtime_admission_error(&error);
            return false;
        }
        self.apply_runtime_config(new_config, diagnostics, &self.drain_tracker)
            .await
            .accepted()
    }

    pub(in crate::control) async fn apply_resolved_runtime_config_locked(
        &self,
        serial: &tokio::sync::MutexGuard<'_, ()>,
        (new_config, prefixes): (Config, Arc<crate::dns::runtime::Prefixes>),
        drain: &DrainTracker,
        diagnostic_update: DiagnosticUpdate,
        authorizations: Option<&mut SubscriptionAuthorizations>,
        sources: Option<&SourceUpdate>,
    ) -> Result<ReloadOutcome, DetailedConfigError> {
        let _reloading = self
            .native
            .as_deref()
            .map(crate::observe::Observation::begin_reload);
        let candidate = Candidate {
            _serial: serial,
            prefixes,
            config: new_config,
            diagnostics: diagnostic_update,
            authorizations,
            sources,
        };
        let prepared = match candidate.prepare(self, drain).await {
            Ok(prepared) => prepared,
            Err(EarlyExit::Invalid(error)) => return Err(error),
            Err(EarlyExit::Noop(outcome)) => return Ok(outcome),
            Err(EarlyExit::Rejected) => return Ok(ReloadOutcome::Rejected),
        };
        let next = Arc::clone(&prepared.next);
        let mut outbound = build_outbound_id_map(&next.config);
        let targets = health_registrations(&next.config, &outbound);
        extend_route_health_dependencies(&next.config, &next.group_manager, &mut outbound);
        let idle = idle_group_registrations(&next.config);
        let urls = group_check_url_registrations(&next.config);
        let composition =
            routing_matcher::ActiveRoutingPlan::composition(&prepared.plan, &next.group_manager);
        let scoped_flags;
        let datapath_flags = if let Some(handle) = self.datapath_flags.get() {
            handle
        } else {
            if prepared.current.config.global.nfqueue_enable || next.config.global.nfqueue_enable {
                error!("datapath flags writer is unavailable during NFQUEUE reload");
                return Ok(ReloadOutcome::Rejected);
            }
            let mode_state = self.mode_state.clone().unwrap_or_else(|| {
                Arc::new(parking_lot::RwLock::new(crate::mode::ModeState::new(
                    "Rule", "Proxy",
                )))
            });
            scoped_flags = DatapathFlagsHandle::new(Arc::clone(&self.ebpf), mode_state, None);
            if let Err(error) = scoped_flags.initialize(false, false).await {
                error!(%error, "failed to initialize reload-scoped datapath flags writer");
                return Ok(ReloadOutcome::Rejected);
            }
            &scoped_flags
        };
        let fenced = match prepared.fence(self, drain, datapath_flags).await {
            Ok(fenced) => fenced,
            Err(outcome) => return Ok(outcome),
        };
        let publication = {
            #[cfg(all(test, feature = "clash-api"))]
            let _after_unlock = self.clash_publication_pause.lock().take();
            #[cfg(test)]
            let _before_root = match &self.before_root {
                Some(gate) => Some(gate.write().await),
                None => None,
            };
            let mut mode_guard = datapath_flags.publication().await;
            let mut backend = self.ebpf.write().await;
            fenced.publish(
                &next,
                &mut mode_guard,
                backend.as_mut(),
                &composition,
                |reused| {
                    let wake = publish_group_probe_state(
                        &self.alive_set,
                        &next.group_manager,
                        &idle,
                        &urls,
                    );
                    self.alive_set.sync_registrations_retaining_routes(
                        targets,
                        |id| reused.contains(id),
                        |id| {
                            outbound.contains_key(id)
                                || next.group_manager.retains_udp_route_health_node(*id)
                        },
                    );
                    (wake, outbound)
                },
            )
        };
        Ok(match publication {
            Ok(published) => published.finish().await,
            Err(rollback) => rollback.await,
        })
    }
}

impl<'a> Candidate<'a> {
    async fn prepare(
        self,
        plane: &ControlPlane,
        drain: &DrainTracker,
    ) -> Result<Prepared<'a>, EarlyExit> {
        let Self {
            mut config,
            prefixes,
            diagnostics,
            authorizations,
            sources,
            ..
        } = self;
        let reject_build = || {
            plane.stop_reload_rejection_if_healthy(drain);
            EarlyExit::Rejected
        };
        let replaces_sources = matches!(
            &diagnostics,
            DiagnosticUpdate::Replace(_) | DiagnosticUpdate::Rebase { .. }
        );
        if let DiagnosticUpdate::Replace(buckets) = &diagnostics
            && buckets.providers.len() > 1
        {
            let mut provider_ids = HashSet::with_capacity(buckets.providers.len());
            if buckets
                .providers
                .iter()
                .any(|(id, _)| !provider_ids.insert(*id))
            {
                warn!("reload rejected: duplicate provider diagnostic buckets");
                return Err(EarlyExit::Rejected);
            }
        }
        if let Err(error) = crate::subscription::validate_subscription_ids(&config.subscriptions) {
            warn!(%error, "reload rejected: invalid subscription ids");
            return Err(EarlyExit::Rejected);
        }
        plane.startup_downgrades.apply(&mut config);
        let current = plane.published.load();
        let router = &current.router;
        let active = &current.config;
        let auxiliary = plane.ebpf.read().await.has_gateway_auxiliary();
        let gateway = GatewayFacts {
            auxiliary,
            #[cfg(target_os = "linux")]
            dns: auxiliary
                || active
                    .datapath
                    .as_ref()
                    .and_then(|dp| dp.xdp())
                    .is_some_and(|x| x.effective_dns_projection()),
        };
        if !active.same_device_setup(&config) {
            warn!("reload rejected: datapath backend and device setup require restart");
            return Err(EarlyExit::Rejected);
        }
        let profile = crate::DatapathProfile::for_capture(plane.reversible_capture());
        if let Err(cause) = profile.validate(&config, || DiagnosticSources::new(None).root()) {
            use crate::DatapathProfileError::*;
            match cause {
                #[cfg(target_os = "linux")]
                Xdp(error) => warn_routing_reload("xdp_policy", &error),
                #[cfg(target_os = "linux")]
                Tun(error) => warn_routing_reload("tun_policy", &error),
                #[cfg(all(feature = "embedded", packet_datapath))]
                Embedded(error) => warn_routing_reload("embedded_tun_policy", &error),
                #[cfg(not(target_os = "linux"))]
                TunRequiresLinux => warn!(
                    stage = "tun_requires_linux",
                    message = "Routing reload stage failed"
                ),
            }
            return Err(EarlyExit::Rejected);
        }
        let admitted = plane.alive_set.admitted_udp_check_dns();
        let admitted_udp_check_dns = admitted.as_deref();
        let udp_recovery_unchanged =
            admitted_udp_check_dns == config.global.udp_check_dns.as_deref();
        let acceptance = plane
            .configuration
            .as_ref()
            .zip(sources)
            .map(|(owner, update)| owner.prepare_accept(update));
        if authorizations.is_none()
            && !crate::subscription::same_subscription_worker_set(
                &active.subscriptions,
                &config.subscriptions,
            )
        {
            warn!("reload rejected: subscription worker changes require the control command path");
            return Err(EarlyExit::Rejected);
        }
        // Equality covers the private chain binding as well as the public node ID.
        let old_plan = Arc::clone(&plane.active_routing_plan.read().plan);
        if config != *active.as_ref() || !udp_recovery_unchanged {
            match &diagnostics {
                DiagnosticUpdate::Rebase { .. } => {
                    config = config.assemble(honk_config::parser::resolve_group_filters)?;
                }
                DiagnosticUpdate::Replace(_)
                    if config.nodes.iter().any(|node| node.chain_hops().is_some()) =>
                {
                    config = config.assemble(honk_config::parser::resolve_programmatic_groups)?;
                }
                DiagnosticUpdate::Replace(_)
                | DiagnosticUpdate::Preserve
                | DiagnosticUpdate::ReplaceProvider { .. } => config.validate_assembled()?,
            }
        }
        #[cfg(target_os = "linux")]
        if let Err(reason) = plane.prepare_polling_config(&config) {
            warn!(reason, "reload rejected: process polling policy mismatch");
            return Err(EarlyExit::Rejected);
        }

        let config_unchanged = effective_config_unchanged(active.as_ref(), &mut config);
        let group_slots_reusable = old_plan.matches_group_slots(&config.groups);
        let prepared_catalog = plane
            .native
            .as_ref()
            .map(|native| native.catalog.prepare(&config));
        let resources = plane.dns_controller.resources();
        let supplied_geo = sources.and_then(|sources| sources.geo_sources.as_ref());
        if config_unchanged
            && udp_recovery_unchanged
            && group_slots_reusable
            && plane.is_datapath_healthy()
        {
            let traffic_geo = &router.geo().requirements;
            let dns_geo = &resources.geo.requirements;
            let probed = std::cell::OnceCell::new();
            let geo_probe = supplied_geo.unwrap_or_else(|| {
                probed.get_or_init(|| GeoSourceSet::probe_union(traffic_geo, dns_geo))
            });
            let traffic_fingerprint = geo_probe.fingerprint_for(traffic_geo);
            let dns_fingerprint = geo_probe.fingerprint_for(dns_geo);
            let hosts_fingerprint =
                match crate::dns::hosts::HostsSourceSet::probe_fingerprint(&config.dns) {
                    Ok(fingerprint) => fingerprint,
                    Err(error) => {
                        warn!(%error, "Failed to fingerprint DNS hosts snapshot");
                        return Err(reject_build());
                    }
                };
            if Arc::ptr_eq(&plane.published.load().config, active)
                && router.geo().fingerprint == traffic_fingerprint
                && resources.geo.fingerprint == dns_fingerprint
                && resources.hosts_digest == hosts_fingerprint
                && *resources.prefixes == *prefixes
                && !plane.active_routing_plan.read().rebind_requires_commit()
            {
                if !plane.can_accept_reload(acceptance.as_ref()) {
                    return Err(EarlyExit::Rejected);
                }
                let generation = current.generation;
                let mut mode = match plane.datapath_flags.get().filter(|_| replaces_sources) {
                    Some(flags) => Some(flags.publication().await),
                    None => None,
                };
                let sources_replaced = declaring_sources_replaced(active.as_ref(), &config);
                let diagnostics = current.updated_diagnostics(diagnostics);
                let catalog_changed = prepared_catalog.as_ref().is_some_and(|new| {
                    current
                        .catalog
                        .as_ref()
                        .is_none_or(|old| !Arc::ptr_eq(old, new))
                });
                let changes = sources_replaced
                    || catalog_changed
                    || !Arc::ptr_eq(&diagnostics, &current.diagnostics);
                let mut backend = if changes || replaces_sources || gateway.auxiliary {
                    Some(plane.ebpf.write().await)
                } else {
                    None
                };
                // Verify before changing flags, then publish without a cancellation
                // window between the mode write and the accepted source snapshot.
                let mut mode_changed = false;
                if let Some(backend) = backend.as_mut() {
                    let mut datapath = DatapathReloadTx {
                        backend: backend.as_mut(),
                    };
                    let verified = datapath.verify_unchanged(
                        gateway.auxiliary.then(|| {
                            (
                                plane.active_routing_plan.read().plan.fingerprint,
                                generation,
                            )
                        }),
                        mode.as_mut(),
                        &config,
                        prepared_catalog.as_deref(),
                    );
                    match verified {
                        Ok(changed) => mode_changed = changed,
                        Err(error) => {
                            warn_routing_reload("verify_unchanged", &error);
                            #[cfg(target_os = "linux")]
                            if gateway.auxiliary {
                                datapath.degrade_gateway_dns();
                                plane.datapath_healthy.store(false, Release);
                                plane.stop_reload_rejection_if_healthy(drain);
                            }
                            return Err(EarlyExit::Rejected);
                        }
                    }
                }
                if catalog_changed
                    && let (Some(native), Some(catalog)) = (&plane.native, &prepared_catalog)
                {
                    native.catalog.install_prepared(Arc::clone(catalog));
                }
                plane.publish_reload_sources(acceptance, replaces_sources, generation);
                if let Some(owner) = &plane.native_owner
                    && replaces_sources
                {
                    owner.activate(&config);
                }
                #[cfg(target_os = "linux")]
                plane.publish_polling_config(&config);
                if changes {
                    plane.published.publish(PublishedGeneration {
                        config: if sources_replaced {
                            Arc::new(config)
                        } else {
                            Arc::clone(active)
                        },
                        diagnostics,
                        catalog: prepared_catalog,
                        ..(*current).clone()
                    });
                }
                if mode_changed && let Some(native) = &plane.native {
                    native.events.runtime_updated();
                }
                drop(backend);
                drop(mode);
                let group_manager = &current.group_manager;
                let cleared: Vec<_> = active
                    .groups
                    .iter()
                    .map(|group| group.name.as_str())
                    .filter(|name| {
                        [Tcp, Udp]
                            .into_iter()
                            .any(|network| group_manager.has_override(name, network))
                    })
                    .filter_map(|name| group_manager.clear_override(name, Both).ok())
                    .collect();
                for update in cleared {
                    update.run_callbacks_without_interrupt();
                }
                info!("Configuration unchanged — retaining active runtime generation");
                return Err(EarlyExit::Noop(ReloadOutcome::Noop { generation }));
            }
        }
        // A manager-only rebind can prewrite Config without changing the admitted probe target.
        let (logs, downgrades) = (&plane.log_files, &plane.startup_downgrades);
        let restart_required = if active.global.udp_check_dns.as_deref() == admitted_udp_check_dns {
            restart_required_fields(active, &config, logs, downgrades)
        } else {
            super::policy::restart_required_fields_with_udp_dns(
                active,
                &config,
                logs,
                downgrades,
                admitted_udp_check_dns.unwrap_or_default(),
            )
        };
        if !restart_required.is_empty() {
            warn!(
                fields = ?restart_required.iter().map(|field| field.path).collect::<Vec<_>>(),
                "reload rejected: changed fields require process restart"
            );
            return Err(EarlyExit::Rejected);
        }

        #[cfg(feature = "reload-bench-counters")]
        plane
            .reload_slow_path_entries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let traffic_geo = GeoRequirements::for_traffic(&config.routing.rules);
        let dns_geo = GeoRequirements::for_dns(&config.dns);
        let loaded = std::cell::OnceCell::new();
        let geo_sources = supplied_geo.unwrap_or_else(|| {
            loaded.get_or_init(|| GeoSourceSet::load(&traffic_geo.union(&dns_geo)))
        });
        let traffic_fingerprint = geo_sources.fingerprint_for(&traffic_geo);
        let reuse_routing_state = group_slots_reusable
            && routing_state_reusable(active, &config)
            && router.geo().fingerprint == traffic_fingerprint;
        // Unchanged traffic matchers can also serve the rebuilt DNS router.
        let mut shared = SharedMatchers::default();
        shared.offer(router.ip_matchers());
        let next_router = if reuse_routing_state {
            router.clone()
        } else {
            Arc::new(
                Router::from_config_sharing(&config.routing, geo_sources, &mut shared, profile)
                    .map_err(|error| {
                        warn_routing_reload("build_router", &error);
                        reject_build()
                    })?,
            )
        };

        let groups = Arc::new(GroupManager::with_alive_set_and_score_state(
            &config.groups,
            &config.nodes,
            Some(plane.alive_set.clone()),
            current.group_manager.score_state(),
        ));
        groups.migrate_selector_choices_from(&current.group_manager);
        // Reuse is provisional until publication transfers the old registry's ownership.
        let dial_limit = plane
            .resource_budget
            .clamp_dials(config.global.max_concurrent_dials);
        let (registry, reused) = match OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
            &config.nodes,
            dial_limit,
            plane.resource_budget.transient_dials,
            plane.resource_budget.vless_carriers,
            config.experimental.native_api.enabled || plane.reversible_capture(),
            Some(&current.runtime_registry),
        ) {
            Ok((registry, reused)) => (Arc::new(registry), reused),
            Err(e) => {
                warn!(
                    "Failed to build runtime registry (reload aborted): {:#}",
                    anyhow::Error::new(e)
                );
                return Err(reject_build());
            }
        };
        groups.bind_transport_quality(&registry, Some(plane.stats.transport_quality_work()));
        let next_dns = plane
            .prepare_dns(
                &config,
                active,
                &resources,
                Arc::clone(&next_router),
                Arc::clone(&groups),
                Arc::clone(&registry),
                geo_sources,
                &mut shared,
                prefixes,
            )
            .map_err(|error| {
                warn!(%error,"Failed to prepare DNS generation");
                reject_build()
            })?;

        let plan = if reuse_routing_state {
            Arc::clone(&old_plan)
        } else {
            Arc::new(
                ControlPlane::compile_routing_plan(&config, &next_router).map_err(|error| {
                    warn_routing_reload("compile_plan", &error);
                    reject_build()
                })?,
            )
        };

        let provider = plane.dns_controller.runtime_provider();
        let generation =
            RuntimeGeneration::new(provider.current_generation().get().saturating_add(1));
        let dictionary = plane.native.as_ref().and_then(|native| {
            KernelTraceDictionary::prepare(
                native.instance_id(),
                generation.get(),
                &next_router,
                &config,
                &plan,
            )
        });

        let projection_snapshot = Arc::new(RoutingProjectionSnapshot::new(
            generation.get(),
            Arc::clone(&next_router),
        ));
        let cache = next_dns.cache.clone();
        let new_upstream_pool = next_dns.pool.clone();
        let runtime = DnsRuntime::with_bootstrap(
            DnsRuntimeParts {
                generation,
                resources: next_dns,
                routing_projection: projection_snapshot,
                outbound_runtime: Some(Arc::clone(&registry)),
                transport: new_upstream_pool,
            },
            BootstrapResolver::parse(&config.global.bootstrap_resolver),
        );
        if let Some(identity) = &prepared_catalog {
            runtime.bind_flow_catalog(Arc::clone(identity));
        }

        let routing_changed = !Arc::ptr_eq(&old_plan, &plan) && !old_plan.semantically_eq(&plan);
        let marked_direct_changed =
            routing_changed && (router.has_direct_marks() || next_router.has_direct_marks());
        let next = Arc::new(PublishedGeneration {
            generation: generation.get(),
            config: Arc::new(config),
            router: next_router,
            group_manager: groups,
            runtime_registry: registry,
            diagnostics: current.updated_diagnostics(diagnostics),
            catalog: prepared_catalog,
        });
        Ok(Prepared {
            next,
            current,
            cache,
            runtime,
            routing_changed,
            marked_direct_changed,
            old_projection: Arc::clone(provider.current().routing_projection()),
            plan,
            #[cfg(feature = "legacy-tc")]
            reuse_routing: reuse_routing_state,
            reused,
            dictionary,
            sources: acceptance,
            replaces_sources,
            authorizations,
            gateway,
        })
    }
}
impl<'a> Prepared<'a> {
    async fn fence<'f>(
        self,
        plane: &'f ControlPlane,
        drain: &'f DrainTracker,
        flags: &'f DatapathFlagsHandle,
    ) -> Result<Fenced<'f>, ReloadOutcome>
    where
        'a: 'f,
    {
        #[cfg(test)]
        plane
            .ebpf
            .write()
            .await
            .mark_datapath_flags_write_origin(DatapathFlagsWriteOrigin::FenceNfqueue);
        let admission = ReloadFenceGuard {
            plane,
            drain,
            flags,
            armed: true,
            #[cfg(target_os = "linux")]
            gateway: self.gateway,
        };
        if let Err(error) = flags.fence_nfqueue().await {
            error!(error = %format_args!("{error:#}"), "failed to fence NFQUEUE before reload");
            plane.close_and_drain_pending_udp_admission().await;
            return Err(admission.reject().await);
        }
        drain.start_rejecting();
        #[cfg(feature = "legacy-tc")]
        if let Some(pending) = plane.pending_udp_verdicts.as_ref() {
            pending.cancel_all().await;
        }
        if !plane.udp_pool.cancel_initializers_and_wait().await {
            warn!("UDP initializers did not drain before reload commit");
            return Err(admission.reject().await);
        }
        #[cfg(feature = "legacy-tc")]
        if let Some(pending) = plane.pending_udp_verdicts.as_ref() {
            pending.wait_empty().await;
        }
        if !plane.udp_pool.wait_for_retirements().await {
            warn!("UDP endpoint retirements did not drain before reload commit");
            return Err(admission.reject().await);
        }
        Ok(Fenced {
            admission,
            work: self,
        })
    }
}

impl<'a> Fenced<'a> {
    fn publish<H>(
        self,
        next: &'a PublishedGeneration,
        mode: &mut DatapathFlagsPublication<'_>,
        backend: &mut dyn PolicyBackend,
        composition: &[bool; routing_matcher::USER_SLOTS],
        install_health: H,
    ) -> Result<Published<'a>, impl Future<Output = ReloadOutcome> + use<'a, H>>
    where
        H: FnOnce(&HashSet<uuid::Uuid>) -> (SelectedProbeWake, OutboundHealthIndex),
    {
        let p = &self.work;
        let plane = self.admission.plane;
        let projection = plane.dns_controller.prepare_projection_publication();
        let mut outbound = plane.outbound_id_map.write();
        let mut plan = plane.active_routing_plan.write();
        if !plane.can_accept_reload(p.sources.as_ref()) {
            return Err(self.rollback(None));
        }
        let mut datapath = DatapathReloadTx { backend };
        let snapshot = Arc::clone(p.runtime.routing_projection());
        let published = match datapath.publish_routing(
            plan.plan.group_slots.len().max(next.config.groups.len()),
            &p.plan,
            &projection,
            [&p.old_projection, &snapshot],
            || {
                !plane.is_datapath_healthy()
                    || plan.needs_udp_publication(composition)
                    || p.routing_changed
            },
            p.gateway,
        ) {
            Ok(published) => published,
            Err(installed) => return Err(self.rollback(Some((datapath.backend, installed)))),
        };
        let Fenced { admission, work: p } = self;
        let generation = next.generation;
        let verdict = if p.replaces_sources
            && let Err(error) =
                mode.rebind_for_activation(datapath.backend, &next.config, next.catalog.as_deref())
        {
            error_routing_reload("publish_mode", &error);
            CommittedDatapath::Degrade
        } else {
            CommittedDatapath::Activate {
                #[cfg(target_os = "linux")]
                publication: (generation, p.plan.fingerprint),
            }
        };
        let provider = plane.dns_controller.runtime_provider();
        let bootstrap = p.runtime.bootstrap;
        let policy = Some(p.runtime.resources().pipeline.policy);
        let publication = provider.prepare_publication(p.runtime);
        next.runtime_registry.activate_background_dial_admission();
        // Installing the new check targets resumes capture, so invalidate first.
        if plane.native.is_some() {
            plane.alive_set.invalidate_group_health_observations();
        }
        let (wake, index) = install_health(&p.reused);
        p.current.runtime_registry.mark_moved_out(p.reused);

        install_interrupt_callback(
            &next.group_manager,
            &plane.connection_tracker,
            &plane.published,
            generation,
        );
        install_selector_warm_callback(
            &next.group_manager,
            &plane.selector_warm_notify,
            &plane.alive_set,
        );
        if let Some(db) = &plane.cache_db {
            let db_cb = Arc::clone(db);
            next.group_manager.set_persist_callback(Some(Arc::new(
                move |group, network, member| {
                    db_cb.save_network_selector(group, network, member);
                },
            )));
        }
        next.group_manager.publish_score_membership();
        next.group_manager
            .publish_route_health_with_udp(next.config.global.udp_check_dns.as_deref());
        datapath.publish_final_connectivity(&next.config, &next.group_manager, &plane.alive_set);
        p.cache.publish_policy(policy);
        honk_outbound::bootstrap::set_global(bootstrap);
        #[cfg(test)]
        let hook = plane.pre_dns_publication_hook.lock().take();
        #[cfg(test)]
        if let Some(hook) = hook {
            hook(&next.group_manager);
        }
        if plane.native.is_some() {
            plane
                .connection_tracker
                .reset_rule_traffic(generation, next.router.route_count() + 1);
        }
        crate::ebpf::record_pname_routing(&next.router, datapath.backend, &plane.degradations);
        #[cfg(target_os = "linux")]
        plane.publish_polling_config(&next.config);
        if let Some(target) = &plane.quic_score_target {
            target.set_needed(crate::control::probers::needs_quic_probe(&next.config));
        }
        plane.publish_reload_sources(p.sources, p.replaces_sources, generation);
        if let Some(native) = &plane.native {
            if p.replaces_sources
                && let Some(owner) = &plane.native_owner
            {
                owner.activate(&next.config);
            }
            native.committed(
                Arc::clone(next.catalog.as_ref().expect("native candidate catalog")),
                p.current.generation,
                generation,
            );
        }
        if let Some(authorizations) = p.authorizations {
            authorizations.publish(&p.current.config.subscriptions, &next.config.subscriptions);
        }
        *outbound = index;
        plan.publish(
            published.is_some().then_some(&p.plan),
            composition,
            datapath.backend.routing_policy_generation(),
        );
        plane.published.publish(p.next);
        publication.commit();
        datapath.commit_projection(projection, snapshot, published, p.dictionary, p.gateway);
        Ok(Published {
            admission,
            next,
            marked_direct_changed: p.marked_direct_changed,
            old: p.current,
            wake,
            #[cfg(feature = "legacy-tc")]
            reuse_routing: p.reuse_routing,
            verdict,
        })
    }
}

impl Published<'_> {
    async fn finish(self) -> ReloadOutcome {
        let admission = self.admission;
        let next = self.next;
        let verdict = self.verdict;
        let plane = admission.plane;
        let generation = next.generation;
        self.wake.wake();
        if self.marked_direct_changed {
            plane.udp_pool.remove_by_node(DIRECT_NODE_ID);
        }
        let bootstrap = &next.config.global.bootstrap_resolver;
        plane
            .alive_set
            .set_direct_check_addr(super::direct_check_addr(bootstrap));
        self.old.runtime_registry.begin_retirement();
        plane
            .connection_pool
            .retire_generation(self.old.runtime_registry.generation());
        plane.stop_udp_warm_coordinator().await;
        plane.stop_selector_warm_coordinator().await;
        if plane.autonomous_plane {
            // Daemon preconnect is startup-only; a policy edit must not consume a business dial.
            if plane.reversible_capture() {
                plane.start_preconnect().await;
            }
            plane
                .start_udp_warm_coordinator(Arc::clone(&next.runtime_registry))
                .await;
            plane
                .start_selector_warm_coordinator(Arc::clone(&next.runtime_registry))
                .await;
        }
        let verdict = if matches!(verdict, CommittedDatapath::Degrade) {
            verdict
        } else if let Err(error) = admission.reopen().await {
            error!(%error, "failed to reopen NFQUEUE after reload");
            plane.close_and_drain_pending_udp_admission().await;
            CommittedDatapath::Degrade
        } else {
            info!(
                "Configuration applied — {} routes active",
                next.router.route_count()
            );
            #[cfg(feature = "legacy-tc")]
            if !self.reuse_routing {
                plane.warn_lan_self_protection().await;
            }
            verdict
        };
        let activating = matches!(verdict, CommittedDatapath::Activate { .. });
        let ready = admission.settle(verdict).await;
        if activating {
            plane.stop_reload_rejection_if_healthy(admission.drain);
            if !ready {
                plane.close_and_drain_pending_udp_admission().await;
            }
        } else {
            plane.reject_reload(admission.drain);
        }
        admission.finish(if ready {
            ReloadOutcome::Committed { generation }
        } else {
            ReloadOutcome::CommittedDegraded { generation }
        })
    }
}

impl<'a> Fenced<'a> {
    // Undo staged map writes before releasing the writer; only the flags recovery may suspend.
    fn rollback(
        self,
        installed: Option<(&mut dyn PolicyBackend, Vec<GroupConnectivity>)>,
    ) -> impl Future<Output = ReloadOutcome> + use<'a> {
        let Self { admission, work } = self;
        if let Some((backend, slots)) = installed
            && let Err(error) = publish_group_connectivity(backend, &slots)
        {
            error_routing_reload("restore_connectivity", &error);
            admission.plane.datapath_healthy.store(false, Release);
            admission.plane.reject_reload(admission.drain);
        }
        async move {
            let rejected = admission.reject().await;
            drop(work);
            rejected
        }
    }
}

impl ReloadFenceGuard<'_> {
    async fn reopen(&self) -> anyhow::Result<()> {
        self.plane.open_pending_udp_admission();
        #[cfg(test)]
        self.plane
            .ebpf
            .write()
            .await
            .mark_datapath_flags_write_origin(DatapathFlagsWriteOrigin::ReopenNfqueue);
        self.flags.reopen_nfqueue().await
    }

    async fn reject(self) -> ReloadOutcome {
        let plane = self.plane;
        if !plane.is_datapath_healthy() {
            #[cfg(target_os = "linux")]
            self.close_degraded_gateway_dns().await;
            plane.reject_reload(self.drain);
            return self.finish(ReloadOutcome::Rejected);
        }
        if let Err(error) = self.reopen().await {
            error!(%error, "failed to reopen NFQUEUE after rejected reload");
            #[cfg(target_os = "linux")]
            self.close_degraded_gateway_dns().await;
            plane.close_and_drain_pending_udp_admission().await;
            plane.datapath_healthy.store(false, Release);
            plane.reject_reload(self.drain);
            return self.finish(ReloadOutcome::Rejected);
        }
        #[cfg(target_os = "linux")]
        if self.gateway.auxiliary {
            let mut ebpf = plane.ebpf.write().await;
            let generation = plane.published.load().generation;
            let fingerprint = plane.active_routing_plan.read().plan.fingerprint;
            let mut datapath = DatapathReloadTx {
                backend: ebpf.as_mut(),
            };
            if !datapath.restore_rejected_auxiliary(fingerprint, generation) {
                plane.datapath_healthy.store(false, Release);
                plane.reject_reload(self.drain);
                drop(ebpf);
                plane.close_and_drain_pending_udp_admission().await;
                return self.finish(ReloadOutcome::Rejected);
            }
        }
        self.drain.stop_rejecting();
        self.finish(ReloadOutcome::Rejected)
    }
}

impl ControlPlane {
    fn can_accept_reload(&self, prepared: Option<&PreparedAcceptance>) -> bool {
        self.configuration
            .as_ref()
            .zip(prepared)
            .is_none_or(|(owner, prepared)| owner.can_accept(prepared))
    }

    fn publish_reload_sources(
        &self,
        prepared: Option<PreparedAcceptance>,
        replaces: bool,
        generation: u64,
    ) {
        if let Some(owner) = &self.configuration {
            if let Some(prepared) = prepared {
                owner.accept(prepared, generation);
            } else if replaces {
                owner.invalidate();
            }
        }
    }
}

impl ReloadFenceGuard<'_> {
    async fn settle(&self, verdict: CommittedDatapath) -> bool {
        #[cfg(target_os = "linux")]
        let mut backend = if self.gateway.dns {
            Some(self.plane.ebpf.write().await)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        if let Some(backend) = backend.as_mut() {
            let mut datapath = DatapathReloadTx {
                backend: backend.as_mut(),
            };
            if !datapath.settle_committed_gateway(&verdict, self.gateway.auxiliary) {
                self.plane.datapath_healthy.store(false, Release);
                return false;
            }
        }
        let ready = matches!(verdict, CommittedDatapath::Activate { .. });
        self.plane.datapath_healthy.store(ready, Release);
        ready
    }

    #[cfg(target_os = "linux")]
    async fn close_degraded_gateway_dns(&self) {
        if self.gateway.dns {
            let mut backend = self.plane.ebpf.write().await;
            DatapathReloadTx {
                backend: backend.as_mut(),
            }
            .degrade_gateway_dns();
        }
    }
}

impl ControlPlane {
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

    fn reject_reload(&self, drain: &DrainTracker) {
        self.drain_tracker.start_rejecting();
        drain.start_rejecting();
    }
    /// End reload admission once the datapath is known healthy.
    fn stop_reload_rejection_if_healthy(&self, drain: &DrainTracker) {
        if self.is_datapath_healthy() {
            drain.stop_rejecting();
            self.drain_tracker.stop_rejecting();
        } else {
            self.reject_reload(drain);
        }
    }
}

enum CommittedDatapath {
    Activate {
        #[cfg(target_os = "linux")]
        publication: (u64, [u8; 32]),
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
        _gateway: GatewayFacts,
    ) -> Result<Option<BTreeMap<IpAddr, DomainRouting>>, Vec<GroupConnectivity>> {
        // A manager-only rebind can change liveness without writing the slots.
        // Restore the installed values on rejection, even when names match.
        let old_connectivity = match installed_group_connectivity(self.backend, group_count) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                warn_routing_reload("snapshot_connectivity", &error);
                return Err(Vec::new());
            }
        };
        let projections = if self.backend.projects_tc_domain_map() {
            let Some(pair) = projection
                .project_kernel(old_snapshot)
                .zip(projection.project_kernel(new_snapshot))
            else {
                error!(
                    stage = "domain_bitmap_width",
                    message = "Routing reload stage failed"
                );
                return Err(Vec::new());
            };
            Some(pair)
        } else {
            None
        };
        let routing_publication_needed =
            requires_new_routing() || projections.as_ref().is_some_and(|(old, new)| old != new);
        #[cfg(target_os = "linux")]
        if _gateway.auxiliary
            && let Some(gateway) = self.backend.gateway_reload()
        {
            gateway.pause_gateway_auxiliary();
        }
        if let Err(error) = open_group_connectivity(self.backend, group_count) {
            error_routing_reload("open_connectivity", &error);
            return Err(old_connectivity);
        }
        if !routing_publication_needed {
            return Ok(None);
        }

        let (new_projection, new_domain_routes) =
            projections.map_or_else(Default::default, |(_, new)| {
                let mut routes: Vec<_> = new
                    .iter()
                    .map(|(ip, bitmap)| (crate::ebpf::maps::ip_addr_to_lpm_key(*ip), *bitmap))
                    .collect();
                routes.sort_unstable_by_key(|(key, _)| crate::ebpf::maps::lpm_key_bytes(key));
                (new, routes)
            });
        if let Err(error) = self.backend.publish_routing_plan(plan, &new_domain_routes) {
            error_routing_reload(
                "publish_plan",
                &format_args!("{error}; active generation retained"),
            );
            return Err(old_connectivity);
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
            warn_routing_reload(
                "publish_connectivity",
                &format_args!("{error}; remaining slots stay fail-open"),
            );
        }
    }

    fn commit_projection(
        &mut self,
        projection: PreparedProjectionPublication<'_>,
        snapshot: Arc<RoutingProjectionSnapshot>,
        published: Option<BTreeMap<IpAddr, DomainRouting>>,
        dictionary: Option<KernelTraceDictionary>,
        _gateway: GatewayFacts,
    ) {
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
        if _gateway.dns
            && let Some(gateway) = self.backend.gateway_reload()
        {
            gateway.stage_gateway_dns_reload(generation);
        }
    }

    fn verify_unchanged(
        &mut self,
        _auxiliary: Option<([u8; 32], u64)>,
        mode: Option<&mut DatapathFlagsPublication<'_>>,
        config: &Config,
        catalog: Option<&crate::observe::catalog::CatalogIdentity>,
    ) -> anyhow::Result<bool> {
        #[cfg(target_os = "linux")]
        if let Some((fingerprint, generation)) = _auxiliary {
            self.require_gateway_auxiliary()?
                .verify_gateway_auxiliary(fingerprint, generation)?;
        }
        mode.map_or(Ok(false), |mode| {
            mode.rebind_for_activation(self.backend, config, catalog)
        })
    }
}

#[cfg(target_os = "linux")]
impl DatapathReloadTx<'_> {
    fn require_gateway_auxiliary(&mut self) -> anyhow::Result<&mut dyn GatewayReload> {
        self.backend
            .gateway_reload()
            .ok_or_else(|| anyhow::anyhow!("policy backend is not the userspace backend"))
    }

    fn restore_rejected_auxiliary(&mut self, fingerprint: [u8; 32], generation: u64) -> bool {
        let restored = self.require_gateway_auxiliary().and_then(|gateway| {
            gateway.restore_gateway_auxiliary()?;
            gateway
                .verify_gateway_auxiliary(fingerprint, generation)
                .map_err(Into::into)
        });
        if let Err(error) = restored {
            error_routing_reload("restore_gateway", &error);
            self.degrade_gateway_dns();
            return false;
        }
        true
    }

    fn settle_committed_gateway(
        &mut self,
        verdict: &CommittedDatapath,
        gateway_auxiliary: bool,
    ) -> bool {
        let result = match self.backend.gateway_reload() {
            Some(gateway) => match *verdict {
                CommittedDatapath::Activate {
                    publication: (generation, fingerprint),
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
            error_routing_reload("verify_gateway", &error);
            self.degrade_gateway_dns();
            return false;
        }
        true
    }

    fn degrade_gateway_dns(&mut self) {
        if let Some(gateway) = self.backend.gateway_reload() {
            gateway.degrade_gateway_dns();
        }
    }
}

#[cfg(test)]
mod tests;
