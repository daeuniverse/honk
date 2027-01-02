//! Control plane: TPROXY accept loop, routing, proxy dial, relay, graceful shutdown.

mod bootstrap;
mod published;
pub use published::{PublishedGeneration, PublishedGenerationHandle, WeakPublishedGeneration};
mod cache;
pub(crate) mod client;
mod connection;
#[cfg(all(test, feature = "rprx"))]
pub(crate) use connection::relay_kernel_fixture;
#[cfg(packet_datapath)]
pub(crate) mod direct_io;
pub mod dns_control;
pub(crate) mod dns_listener;
pub mod drain;
#[cfg(all(feature = "embedded", packet_datapath))]
pub(crate) mod embedded;
pub mod janitor;
pub mod netstack;
#[cfg(feature = "legacy-tc")]
pub(crate) mod nfqueue;
#[cfg(feature = "legacy-tc")]
mod nfqueue_runtime;
pub mod packet_endpoint;
#[cfg(all(test, feature = "legacy-tc"))]
use nfqueue_runtime::{
    NFQUEUE_INGEST_BYTE_BUDGET, NFQUEUE_INGEST_QUEUE_LEN, NfqueueActorQueue, NfqueueRuntimeFatal,
    NfqueueTokenRetryBackoff,
};
#[cfg(feature = "legacy-tc")]
use nfqueue_runtime::{NfqueueRuntime, NfqueueRuntimeEvent, wait_nfqueue_event};
mod lifecycle;
mod management;
#[cfg(all(test, feature = "native-api"))]
pub(crate) mod native_tests;
pub mod packet_sniffer;
#[cfg(target_os = "linux")]
pub(crate) mod poll_budget;
mod preconnect;
mod probers;
pub mod quic;
mod race;
pub(crate) mod reload;
#[cfg(test)]
pub(crate) mod reload_tests;
pub(crate) mod resource_budget;
#[cfg(target_os = "linux")]
pub use poll_budget::{PollBudgetBinding, PollBudgetPublisher, ProcessPollBudget};
mod runtime;
mod shutdown;
mod task_registry;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
use udp_ingress::{
    UdpLoopState, UdpSlowPathWork, begin_udp_slow_path, dispatch_udp_slow_path,
    reserve_udp_slow_path, try_admit_udp_slow_path, udp_fast_path,
};
mod retirement_worker;
mod tc_kernel;
use tc_kernel::TcKernelController;
pub mod routing_matcher;
mod sockets;
pub mod tcp_sniff;
mod udp_dial;
pub mod udp_endpoint;
mod udp_ingress;
mod uid;
use crate::connection_tracker::ConnectionTracker;
use crate::control::packet_sniffer::PacketSnifferPool;
use crate::control::udp_endpoint::{EndpointReservation, UdpEndpointPool, UdpInitLease};
use crate::dns::DnsResolver;
#[cfg(test)]
use crate::ebpf::{EbpfBackend, PolicyBackend};
use crate::group::GroupManager;
use crate::pool::ConnectionPool;
use crate::proxy::ProxyRegistry;
use crate::relay;
use crate::routing::{ConnectionInfo, Router};
use crate::sniffing;
use crate::stats::StatsManager;
use bytes::Bytes;
use drain::DrainTracker;
#[cfg(feature = "legacy-tc")]
use futures::FutureExt;
use honk_config::node::{Group, GroupPolicy};
use honk_config::{
    Config,
    node::Node,
    types::{DialMode, NodeProtocol},
};
use honk_dns::query::{ValidatedDnsQuery, validate_exact_dns_query};
use honk_ebpf_common::*;
use honk_outbound::alive::{AliveDialerSet, IpVersion, ProbeDomain};
use janitor::BpfJanitor;
use socket2::{Domain, Socket, Type};
use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::Mutex;
use std::time::Duration;
#[cfg(feature = "legacy-tc")]
use std::time::Instant;
use tokio::io::Interest;
#[cfg(test)]
use tokio::net::TcpListener;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{RwLock, mpsc};
use tracing::{debug, error, info, trace, warn};
pub use uid::UidResolver;
#[cfg(all(feature = "embedded", packet_datapath))]
pub(crate) use uid::app::AppRouting;
#[cfg(all(feature = "embedded", packet_datapath))]
pub use uid::app::{AppAction, AppRoutingMode, AppRoutingPolicy};

mod commands;

#[cfg(target_os = "linux")]
pub(crate) use self::{sockets::probe_socket_marks, task_registry::TASK_BOOKKEEPING};
pub use client::ControlClient;
pub(crate) use commands::{ControlCommand, ReloadOutcome, ReloadReply};
use connection::*;
use probers::*;
use reload::*;
pub(crate) use reload::{LogFiles, StartupDowngrades};
pub(crate) use resource_budget::{MAX_EFFECTIVE_NOFILE, ResourceBudget};
use sockets::*;

struct TcpLifetime {
    _drain: ConnectionGuard,
    active: Option<crate::stats::TcpFlowGuard>,
}

pub(in crate::control) struct TcpAdmissionGuard {
    _slot: Option<tokio::sync::OwnedSemaphorePermit>,
    lifetime: Option<TcpLifetime>,
}

impl TcpAdmissionGuard {
    fn new(slot: tokio::sync::OwnedSemaphorePermit, plane: &ControlPlane) -> Self {
        Self {
            _slot: Some(slot),
            lifetime: Some(TcpLifetime {
                _drain: ConnectionGuard::new(Arc::clone(&plane.drain_tracker)),
                active: Some(plane.stats.track_tcp_flow()),
            }),
        }
    }

    #[cfg(packet_datapath)]
    fn release_descriptor(&mut self) {
        if let Some(lifetime) = &mut self.lifetime {
            lifetime.active.take();
            self._slot.take();
        }
    }
}

// NetworkChanged is a level notification. Account for each scheduled resend
// before publishing it: overlapping interface changes still fund one reset each.
struct NetworkRetry {
    task: tokio::task::JoinHandle<()>,
    pending: Arc<std::sync::atomic::AtomicU8>,
}
impl NetworkRetry {
    fn abort(&self) {
        self.task.abort();
    }
    fn consume(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        self.pending
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
            .is_ok()
    }
}
impl Future for NetworkRetry {
    type Output = Result<(), tokio::task::JoinError>;
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.task).poll(cx)
    }
}
fn spawn_network_refresh_retry(tx: mpsc::Sender<ControlCommand>) -> NetworkRetry {
    let pending = Arc::new(std::sync::atomic::AtomicU8::new(0));
    let credits = pending.clone();
    let task = tokio::spawn(async move {
        for delay_secs in [5, 15, 60] {
            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
            let Ok(permit) = tx.reserve().await else {
                return;
            };
            credits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            permit.send(ControlCommand::NetworkChanged);
        }
        warn!("network-triggered ECS refresh retries exhausted");
    });
    NetworkRetry { task, pending }
}

#[cfg(test)]
type PreDnsPublicationHook = Box<dyn FnOnce(&Arc<GroupManager>) + Send>;

#[cfg(all(test, feature = "clash-api"))]
struct ClashPublicationPause {
    unlocked: Arc<tokio::sync::Notify>,
    resume: std::sync::mpsc::Receiver<()>,
}

#[cfg(all(test, feature = "clash-api"))]
impl Drop for ClashPublicationPause {
    fn drop(&mut self) {
        self.unlocked.notify_one();
        assert_ne!(
            self.resume.recv_timeout(std::time::Duration::from_secs(15)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "Clash delay did not release publication"
        );
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum EnginePhase {
    #[default]
    Starting,
    #[cfg(all(feature = "embedded", packet_datapath))]
    Standby,
    Running,
    Draining,
    Failed,
}

impl EnginePhase {
    pub(crate) fn serves_management(self) -> bool {
        match self {
            Self::Running => true,
            #[cfg(all(feature = "embedded", packet_datapath))]
            Self::Standby => true,
            _ => false,
        }
    }
    pub(crate) fn mode_write_status(
        self,
        shutdown: &ShutdownIntent,
        healthy: bool,
    ) -> Result<(), client::ControlError> {
        if !self.serves_management() || shutdown.requested() {
            return Err(client::ControlError::Conflict);
        }
        if !healthy {
            return Err(client::ControlError::Unavailable);
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct ShutdownIntent {
    requested: std::sync::atomic::AtomicBool,
    // Orders XDP relay binding and capture admission against shutdown.
    #[cfg(packet_datapath)]
    capture_start: parking_lot::Mutex<()>,
    changed: tokio::sync::Notify,
}

impl ShutdownIntent {
    pub(crate) fn requested(&self) -> bool {
        self.requested.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn request(&self) {
        {
            #[cfg(packet_datapath)]
            let _start = self.capture_start.lock();
            self.requested
                .store(true, std::sync::atomic::Ordering::Release);
        }
        self.changed.notify_waiters();
    }

    pub(crate) async fn wait(&self) {
        let notified = self.changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.requested() {
            notified.await;
        }
    }
}
#[cfg(packet_datapath)]
impl ShutdownIntent {
    pub(crate) fn lock_capture_start(&self) -> std::io::Result<parking_lot::MutexGuard<'_, ()>> {
        let start = self.capture_start.lock();
        if self.requested() {
            return Err(std::io::Error::other(
                "shutdown requested before XDP activation",
            ));
        }
        Ok(start)
    }

    pub(crate) fn open_capture(
        &self,
        admission: &std::sync::atomic::AtomicBool,
    ) -> anyhow::Result<()> {
        let _start = self.lock_capture_start()?;
        admission.store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }
}

pub(crate) enum PlaneHost {
    Daemon,
    #[cfg(all(feature = "embedded", packet_datapath))]
    Embedded(Arc<ConnectionTracker>),
}

impl PlaneHost {
    pub(crate) fn embedded(&self) -> bool {
        !matches!(self, Self::Daemon)
    }
    fn tracker(self) -> Arc<ConnectionTracker> {
        match self {
            Self::Daemon => Arc::new(ConnectionTracker::new()),
            #[cfg(all(feature = "embedded", packet_datapath))]
            Self::Embedded(tracker) => tracker,
        }
    }
}

/// The main control plane.
pub struct ControlPlane {
    dns_audit: Option<crate::audit::DnsAuditWorker>,
    published: PublishedGenerationHandle,
    /// Reuse decisions must observe the generation they eventually replace.
    reload_lock: tokio::sync::Mutex<()>,
    pub(crate) log_files: LogFiles,
    startup_downgrades: StartupDowngrades,
    ebpf: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>>,
    tc_kernel: Option<Arc<TcKernelController>>,
    proxy_registry: Arc<ProxyRegistry>,
    dns_resolver: Arc<DnsResolver>,
    dns_controller: Arc<crate::control::dns_control::DnsController>,
    stats: Arc<StatsManager>,
    drain_tracker: Arc<DrainTracker>,
    udp_pool: Arc<UdpEndpointPool>,
    sniffer_pool: Arc<PacketSnifferPool>,
    tcp_sniff_neg_cache: Arc<crate::control::tcp_sniff::TcpSniffNegCache>,
    command_tx: mpsc::Sender<ControlCommand>,
    command_rx: Option<mpsc::Receiver<ControlCommand>>,
    /// Backoff retry for rejected interface-dependent runtime refreshes: the
    /// iface watcher consumes each change once, so a transient rejection
    /// would otherwise leave ECS on stale network-derived state.
    network_refresh_retry: Option<NetworkRetry>,
    alive_set: Arc<crate::outbound::AliveDialerSet>,
    autonomous_plane: bool,
    connection_pool: Arc<ConnectionPool>,
    connection_tracker: Arc<ConnectionTracker>,
    uid_worker: Option<uid::Worker>,
    #[cfg(all(feature = "embedded", packet_datapath))]
    embedded: Option<embedded::Session>,
    tcp_flow_pins: Arc<TcpFlowPins>,
    retirement: Arc<retirement_worker::RetirementPort>,
    /// Persistent cache (selector choices, delay samples); opened by `run()`
    /// via `init_cache_db` unless `experimental.cache_file.enabled` is false.
    cache_db: Option<Arc<crate::state::cache::CacheDb>>,
    /// `cache_db` when `experimental.cache_file` also keeps the Clash mode.
    mode_db: Option<Arc<crate::state::cache::CacheDb>>,
    /// The state database handed to `init_cache_db`.
    pub(crate) state_db: Option<Arc<crate::state::StateDb>>,
    state_tick: cache::StateTick,
    /// Features running reduced; shared with startup and the native API.
    pub(crate) degradations: Arc<crate::degradations::Degradations>,
    /// Built by `configure_health_loop`; a reload updates whether it is needed.
    quic_score_target: Option<Arc<probers::QuicScoreProbeTarget>>,
    /// First group slot for raw health callbacks, extended with routed dependencies.
    outbound_id_map: Arc<parking_lot::RwLock<OutboundHealthIndex>>,
    resource_budget: ResourceBudget,
    dns_socket_budget: crate::dns::transport::DnsSocketBudget,
    #[cfg(target_os = "linux")]
    process_polling: Option<PollBudgetBinding>,
    #[cfg(target_os = "linux")]
    polling: Option<Arc<crate::xdp::polling::PollingPublication>>,
    concurrency_limit: Arc<tokio::sync::Semaphore>,
    tcp_admission_target: Arc<std::sync::atomic::AtomicUsize>,
    /// Cold non-DNS UDP initialization budget. Ready endpoints bypass it.
    udp_concurrency_limit: Arc<tokio::sync::Semaphore>,
    health_task: Option<tokio::task::JoinHandle<()>>,
    /// Generation-owned UDP warm coordinator, joined before transport retirement.
    udp_warm_task: tokio::sync::Mutex<Option<reload::WarmTask>>,
    /// UDP warm NodeIds survive task replacement so a reload can release
    /// retention that disappeared from the replacement plan.
    udp_warm_ids: Arc<parking_lot::Mutex<std::collections::HashSet<uuid::Uuid>>>,
    /// Generation-owned task that pins every Selector's configured leaf.
    selector_warm_task: tokio::sync::Mutex<Option<reload::WarmTask>>,
    /// Choice changes wake reconciliation immediately; a short periodic pass
    /// repairs sessions lost independently of group changes.
    selector_warm_notify: Arc<tokio::sync::Notify>,
    /// Desired selector NodeIds survive task replacement across reloads so
    /// reused runtimes can release choices that disappeared.
    selector_warm_ids: Arc<parking_lot::Mutex<std::collections::HashSet<uuid::Uuid>>>,
    /// Bare-TCP pins are userspace-pool resources rather than NodeRuntime
    /// state, so their addresses are tracked separately for exact cleanup.
    selector_bare_warm: Arc<parking_lot::Mutex<std::collections::HashMap<uuid::Uuid, String>>>,
    /// Startup mode snapshot shared by routing decisions and serialized flags updates.
    mode_state: Option<crate::mode::SharedModeState>,
    /// Sole writer for mode state and DATAPATH_FLAGS_MAP publication.
    pub(crate) datapath_flags: Arc<std::sync::OnceLock<crate::mode::DatapathFlagsHandle>>,
    #[cfg(feature = "legacy-tc")]
    pending_udp_verdicts: Option<Arc<nfqueue::PendingUdpVerdicts>>,
    datapath_healthy: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) phase: Option<tokio::sync::watch::Sender<EnginePhase>>,
    configuration: Option<Arc<crate::configuration::AcceptedSources>>,
    native: Option<Arc<crate::observe::Observation>>,
    native_owner: Option<Arc<dyn crate::observe::Owner>>,
    subscriptions: Option<crate::subscription::SubscriptionSupervisorHandle>,
    shutdown_requested: Arc<ShutdownIntent>,
    #[cfg(feature = "clash-api")]
    ui_download: Arc<tokio::sync::Mutex<Option<crate::clash_api::ui::UiDownloadTask>>>,
    active_routing_plan: routing_matcher::SharedRoutingPlan,
    #[cfg(feature = "reload-bench-counters")]
    reload_slow_path_entries: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    pre_dns_publication_hook: parking_lot::Mutex<Option<PreDnsPublicationHook>>,
    #[cfg(test)]
    pub(crate) before_root: Option<Arc<tokio::sync::RwLock<()>>>,
    #[cfg(test)]
    pub(crate) routing_pause: Option<Arc<tokio::sync::RwLock<()>>>,
    #[cfg(all(test, feature = "clash-api"))]
    clash_publication_pause: parking_lot::Mutex<Option<ClashPublicationPause>>,
    /// Interface watcher, stopped and joined before `detach_hooks` during
    /// shutdown so it cannot re-attach hooks mid-drain.
    #[cfg(feature = "legacy-tc")]
    iface_watcher: Option<crate::ebpf::real::IfaceWatcher>,
}

pub(in crate::control) use retirement_worker::spawn_retirement_worker;

impl ControlPlane {
    pub(crate) fn publish_phase(&self, phase: EnginePhase) {
        if let Some(native) = &self.native
            && phase == EnginePhase::Running
        {
            native.started(self.published.load().generation);
        }
        if let Some(sender) = &self.phase {
            sender.send_replace(phase);
        }
        if let Some(native) = &self.native {
            native.events.runtime_updated();
        }
    }

    pub(crate) fn datapath_health_handle(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.datapath_healthy)
    }

    /// Install the startup mode snapshot before the flags writer starts.
    pub fn set_mode_state(&mut self, mode_state: crate::mode::SharedModeState) {
        assert!(
            self.datapath_flags.get().is_none(),
            "mode state cannot be replaced after datapath flags startup"
        );
        self.mode_state = Some(mode_state);
    }

    fn start_flags_inner(&mut self) -> anyhow::Result<crate::mode::DatapathFlagsHandle> {
        let mode_state = self
            .mode_state
            .clone()
            .ok_or_else(|| anyhow::anyhow!("mode state is not initialized"))?;
        let handle = crate::mode::DatapathFlagsHandle::new(
            Arc::clone(&self.ebpf),
            mode_state,
            self.mode_db.clone(),
        );
        self.datapath_flags
            .set(handle.clone())
            .map_err(|_| anyhow::anyhow!("datapath flags writer already started"))?;
        Ok(handle)
    }

    /// Install the serialized flags writer after cache-backed mode restoration.
    pub fn start_datapath_flags_coordinator(&mut self) -> anyhow::Result<()> {
        self.start_flags_inner().map(drop)
    }

    /// Install or reuse the flags owner before sharing it with an embedded API or endpoint.
    pub fn ensure_datapath_flags_coordinator(
        &mut self,
    ) -> anyhow::Result<crate::mode::DatapathFlagsHandle> {
        if let Some(handle) = self.datapath_flags.get() {
            return Ok(handle.clone());
        }
        if self.mode_state.is_none() {
            let mode = if self.native.is_some() {
                crate::mode::ModeState::native()
            } else {
                crate::mode::ModeState::new("Rule", "Proxy")
            };
            self.set_mode_state(Arc::new(parking_lot::RwLock::new(mode)));
        }
        self.start_flags_inner()
    }

    pub fn datapath_flags_handle(&self) -> Option<crate::mode::DatapathFlagsHandle> {
        self.datapath_flags.get().cloned()
    }

    async fn initialize_datapath_flags(
        &self,
        nfqueue_enabled: bool,
        nfqueue_ready: bool,
    ) -> anyhow::Result<()> {
        self.datapath_flags
            .get()
            .ok_or_else(|| anyhow::anyhow!("datapath flags writer is not running"))?
            .initialize(nfqueue_enabled, nfqueue_ready)
            .await
    }

    #[cfg(test)]
    pub(crate) fn pause_routing_for_test(&mut self) -> Arc<tokio::sync::RwLock<()>> {
        self.routing_pause
            .get_or_insert_with(Default::default)
            .clone()
    }

    pub fn published(&self) -> PublishedGenerationHandle {
        self.published.clone()
    }

    fn reversible_capture(&self) -> bool {
        #[cfg(all(feature = "embedded", packet_datapath))]
        {
            self.embedded.is_some()
        }
        #[cfg(not(all(feature = "embedded", packet_datapath)))]
        {
            false
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn capture_budget(&self, backend: &'static str) -> Arc<honk_quota::MemoryBudget> {
        let limit = self.resource_budget.capture_memory;
        tracing::info!(
            backend,
            capture_memory = limit,
            memory_source = self.resource_budget.memory_source,
            stack_half_bytes = limit / 2,
            udp_live_cap_bytes = limit / 4,
            udp_endpoint_ceiling = self.packet_udp_capacity(limit, limit),
            "Capture memory budget"
        );
        honk_quota::MemoryBudget::new(limit)
    }

    pub(crate) fn packet_udp_capacity(&self, limit_bytes: usize, remaining_bytes: usize) -> usize {
        let map_budget = (limit_bytes / 16).min(remaining_bytes / 4);
        udp_endpoint::budget::PoolMemory::capacity_for_budget(map_budget)
            .min(self.resource_budget.udp_endpoints)
    }

    pub(crate) fn startup_downgrades(&self) -> StartupDowngrades {
        self.startup_downgrades.clone()
    }

    pub(crate) async fn install_startup_diagnostics(
        &self,
        buckets: crate::config_diagnostics::DiagnosticBuckets,
    ) {
        let _reload = self.reload_lock.lock().await;
        let current = self.published.load();
        self.published.publish(PublishedGeneration {
            diagnostics: Arc::new(buckets),
            ..(*current).clone()
        });
    }

    #[cfg(feature = "reload-bench-counters")]
    pub fn reload_slow_path_entries(&self) -> u64 {
        self.reload_slow_path_entries
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The sole policy publication cell; TC consumers borrow its explicit capability view.
    pub fn policy_backend_handle(&self) -> Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>> {
        self.ebpf.clone()
    }

    /// Hand the interface watcher to the control plane so shutdown can stop
    /// it before detaching hooks.
    #[cfg(feature = "legacy-tc")]
    pub fn set_iface_watcher(&mut self, watcher: Option<crate::ebpf::real::IfaceWatcher>) {
        self.iface_watcher = watcher;
    }

    pub fn stats_handle(&self) -> Arc<StatsManager> {
        self.stats.clone()
    }

    /// Shared connection pool (bare TCP + ready streams) for the clash
    /// API's pool metrics.
    pub fn connection_pool(&self) -> Arc<ConnectionPool> {
        self.connection_pool.clone()
    }

    pub fn alive_set(&self) -> Arc<crate::outbound::AliveDialerSet> {
        self.alive_set.clone()
    }

    pub fn connection_tracker(&self) -> Arc<ConnectionTracker> {
        self.connection_tracker.clone()
    }

    /// Installs a blocking UID resolver for subsequently created connection handlers.
    /// Replacing or clearing it joins the old thread. A thread creation failure leaves attribution disabled.
    pub fn set_uid_resolver(&mut self, resolver: Option<UidResolver>) {
        self.uid_worker.take();
        self.uid_worker = resolver.and_then(|resolver| {
            match uid::Worker::start(
                resolver,
                Arc::clone(&self.connection_tracker),
                #[cfg(all(feature = "embedded", packet_datapath))]
                self.embedded.as_ref().map(|session| session.hooks.clone()),
            ) {
                Ok(worker) => Some(worker),
                Err(error) => {
                    warn!(%error, "connection UID attribution is unavailable");
                    None
                }
            }
        });
    }

    pub fn proxy_registry(&self) -> Arc<ProxyRegistry> {
        self.proxy_registry.clone()
    }

    pub fn dns_service(&self) -> crate::dns::DnsService {
        self.dns_controller.dns_service()
    }

    #[cfg(packet_datapath)]
    pub(crate) fn packet_routing_projection(
        &self,
    ) -> Arc<crate::dns::projection::RoutingProjection> {
        self.dns_controller.routing_projection()
    }

    pub(crate) fn command_sender(&self) -> mpsc::Sender<ControlCommand> {
        self.command_tx.clone()
    }

    pub(crate) async fn close_unstarted_commands(&mut self) -> bool {
        let Some(mut rx) = self.command_rx.take() else {
            return false;
        };
        rx.close();
        while rx.recv().await.is_some() {}
        true
    }

    pub fn control_client(&self) -> ControlClient {
        ControlClient::new(self.command_sender())
    }

    #[cfg(feature = "clash-api")]
    pub fn ui_download_handle(
        &self,
    ) -> Arc<tokio::sync::Mutex<Option<crate::clash_api::ui::UiDownloadTask>>> {
        Arc::clone(&self.ui_download)
    }

    pub(crate) fn attach_subscriptions(
        &mut self,
        subscriptions: crate::subscription::SubscriptionSupervisorHandle,
    ) {
        self.subscriptions = Some(subscriptions);
    }

    pub(crate) fn shutdown_intent(&self) -> Arc<ShutdownIntent> {
        Arc::clone(&self.shutdown_requested)
    }

    pub fn is_datapath_healthy(&self) -> bool {
        self.datapath_healthy
            .load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(feature = "reload-bench-counters")]
    #[doc(hidden)]
    pub fn reload_benchmark_dns_generation(&self) -> u64 {
        self.dns_controller
            .runtime_provider()
            .current_generation()
            .get()
    }
}

impl ControlPlane {
    pub(crate) fn active_routing_plan_handle(&self) -> routing_matcher::SharedRoutingPlan {
        Arc::clone(&self.active_routing_plan)
    }

    pub(crate) fn compile_routing_plan(
        config: &Config,
        router: &Router,
    ) -> anyhow::Result<routing_matcher::RoutingPushPlan> {
        let mut outbound_name_to_id = std::collections::HashMap::new();
        outbound_name_to_id.insert("direct".into(), OutboundIndex::Direct as u8);
        outbound_name_to_id.insert("block".into(), OutboundIndex::Block as u8);
        anyhow::ensure!(
            config.groups.len()
                <= (OutboundIndex::MustRules as usize - OutboundIndex::UserBase as usize),
            "too many routing groups for the outbound index namespace"
        );
        for (i, group) in config.groups.iter().enumerate() {
            let id = OutboundIndex::UserBase as u8 + i as u8;
            outbound_name_to_id.insert(group.name.clone(), id);
        }

        let dial_mode = config
            .global
            .dial_mode
            .parse::<DialMode>()
            .map_err(|_| anyhow::anyhow!("invalid global.dial_mode"))?;
        let mut plan =
            routing_matcher::RoutingPushPlan::compile(router, &outbound_name_to_id, dial_mode)?;
        plan.group_slots = config
            .groups
            .iter()
            .enumerate()
            .map(|(index, group)| {
                let name = outbound_name_to_id
                    .remove_entry(group.name.as_str())
                    .map_or_else(|| group.name.clone(), |(name, _)| name);
                (OutboundIndex::UserBase as u8 + index as u8, name)
            })
            .collect();
        plan.enable_trace(
            config.experimental.native_api.enabled && config.experimental.native_api.record_flows,
        );
        // Witnesses of a policy without a dictionary could not be decoded.
        if plan.trace_enabled()
            && !crate::observe::flows::kernel::KernelTraceDictionary::fits(router, config, &plan)
        {
            tracing::warn!(
                "routing policy too large for its kernel trace dictionary; kernel route tracing is off"
            );
            plan.enable_trace(false);
        }
        Ok(plan)
    }
}

/// direct probe target: the configured `bootstrap_resolver` (scheme
/// stripped), falling back to the built-in default when unset/invalid.
/// The bootstrap resolver is a plain directly-reachable DNS server, which
/// is exactly what a direct-egress health probe should measure.
pub(crate) fn direct_check_addr(bootstrap_resolver: &str) -> String {
    let s = bootstrap_resolver.trim();
    let s = s.split_once("://").map(|(_, rest)| rest).unwrap_or(s);
    if s.parse::<std::net::SocketAddr>().is_ok() {
        s.to_string()
    } else {
        crate::outbound::DEFAULT_DIRECT_CHECK_ADDR.to_string()
    }
}

#[cfg(test)]
use preconnect::preconnect_candidates;
