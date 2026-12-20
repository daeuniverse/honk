//! Outbound dialer management — alive detection and recovery state.

pub mod collection;
mod health;
pub mod latencies;
mod observations;
mod probe;
pub(crate) mod route_health;
mod runner;
mod store;
mod urltest;

#[cfg(test)]
mod tests;

pub use observations::{
    GroupHealthObservation, GroupProbeContext, HealthAverages, HealthMeasurement,
    HealthObservation, HealthPurpose, HealthState, HealthTransport, HealthWarmth, ProbeMeasurement,
    ProbeTicket, UrlProbeMember,
};
use parking_lot::{Mutex, RwLock};
pub use probe::{RawProbeFactory, RawProbeGuard, RawProbeOutcome, RouteHttpProber};
pub use route_health::{
    RouteHealthRevision, RouteHealthStamp, RouteProbeTicket, UdpBareReply, UdpHealthNotifications,
    UdpHopRole, UdpRouteAdmission,
};
pub use runner::{HealthCheckError, HealthProbePermit, ProbeCancellation};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
pub use store::{HealthSignal, HealthStore};
use store::{NodeStates, UrlProbeState, fresh_states};
pub use urltest::{IdleActivitySlot, IdleGroupKind, IdleGroupRegistration};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeDomain {
    Tcp = 0,
    DnsUdp = 1,
    DataUdp = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpVersion {
    V4 = 0,
    V6 = 1,
}

impl ProbeDomain {
    pub const fn count() -> usize {
        3
    }
}
impl IpVersion {
    pub const fn count() -> usize {
        2
    }
}

pub const ALIVE_STATES_PER_NODE: usize = ProbeDomain::count() * IpVersion::count();

const MAX_PROBE_BACKOFF_FAILURES: u32 = 10;
/// Consecutive probe successes required to revive a dead node (prevents transient SYN flaps).
const RECOVERY_SUCCESSES_NEEDED: u32 = 2;
/// Startup grace window during which non-forced failures do not count toward node death.
pub(crate) const GRACE_PERIOD: Duration = Duration::from_secs(60);
const EMERGENCY_PROBE_COOLDOWN: Duration = Duration::from_secs(2);

#[inline]
pub fn alive_index(domain: ProbeDomain, ipver: IpVersion) -> usize {
    domain as usize * IpVersion::count() + ipver as usize
}

/// Result of one HTTP health probe. Only a complete warm exchange is healthy
/// and contributes latency; setup and target-exchange failures stay distinct
/// for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpProbeResult {
    WarmSuccess(Duration),
    SetupFailure(String),
    ExchangeFailure(String),
    LocalRefusal(crate::fault::LocalRefusal),
    Cancelled,
}

#[derive(Clone, Debug)]
pub struct HttpProbeOutcome {
    pub result: HttpProbeResult,
    pub observation: Option<HealthObservation>,
}

impl From<HttpProbeResult> for HttpProbeOutcome {
    fn from(result: HttpProbeResult) -> Self {
        Self {
            result,
            observation: None,
        }
    }
}

/// HTTP health check prober; implementations own timeouts and cancel-join.
pub trait HttpProber: Send + Sync {
    fn probe_http(
        &self,
        node_id: Uuid,
        addr: SocketAddr,
        url: &str,
        timeout: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>>;
}

pub type HttpProberRef = Arc<dyn HttpProber>;

/// Outcome of one node UDP health probe: independent DNS and data-path signals.
#[derive(Debug)]
pub struct UdpProbeOutcome {
    pub dns: Option<anyhow::Result<Duration>>,
    pub data_path: Option<anyhow::Result<Duration>>,
    /// Qualified DNS and data measurements captured before legacy family fanout.
    pub observations: [Option<HealthObservation>; 2],
}

/// Explicit UDP probe domains requested for a single UDP probe invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpProbeDomains {
    pub dns: bool,
    pub data: bool,
}

impl UdpProbeDomains {
    pub const BOTH: Self = Self {
        dns: true,
        data: true,
    };
    pub const DNS_ONLY: Self = Self {
        dns: true,
        data: false,
    };
    pub const DATA_ONLY: Self = Self {
        dns: false,
        data: true,
    };
}

/// UDP health check prober; implementations own timeouts and cancel-join.
pub trait UdpProber: Send + Sync {
    fn probe_udp(
        &self,
        node_id: Uuid,
        domains: UdpProbeDomains,
        timeout: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = UdpProbeOutcome> + Send + 'static>>;
}
pub type UdpProberRef = Arc<dyn UdpProber>;

/// Probe death threshold: 3 failures (ranking demotion covers the fast path).
const fn probe_failure_threshold(_domain: ProbeDomain) -> u32 {
    3
}

const fn traffic_failure_threshold(domain: ProbeDomain) -> u32 {
    match domain {
        ProbeDomain::Tcp => 10,
        ProbeDomain::DnsUdp => 3,
        ProbeDomain::DataUdp => 50,
    }
}

type EbpfAliveCallback = dyn Fn(Uuid, u8, u32, u32, bool) + Send + Sync;

/// Fired once per alive→dead flip so `honk-core` can purge pooled connections/endpoints.
type DeathCallback = dyn Fn(Uuid, &str) + Send + Sync;
type RoutedUdpConnectivityCallback = dyn Fn(Uuid, ProbeDomain, IpVersion) + Send + Sync;
type RoutedUdpDeathCallback = dyn Fn(Uuid, ProbeDomain, IpVersion, UdpHopRole) + Send + Sync;

pub type UrlMemberResolver = Arc<dyn Fn(&str) -> Vec<UrlProbeMember> + Send + Sync>;
pub const DEFAULT_GROUP_IDLE_TIMEOUT: Duration = Duration::from_secs(1800);
/// Resolves a NodeId to its eBPF outbound index (`None` if not in any group).
pub type OutboundIdResolver = Arc<dyn Fn(Uuid) -> Option<u8> + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredNode {
    pub name: String,
    /// Configured raw TCP endpoint. Virtual chains have no endpoint of their own.
    pub raw_probe_address: Option<String>,
}

#[derive(Default)]
struct Registrations {
    nodes: HashMap<Uuid, Arc<RegisteredNode>>,
    manual_delays: std::collections::BTreeMap<Uuid, ManualDelay>,
}

struct ManualDelay {
    owner: std::sync::Weak<crate::runtime::NodeRuntime>,
    ticket: Arc<()>,
    sample: Option<ProbeMeasurement>,
    /// A legacy sample this slot superseded when the wall clock stepped back.
    superseded_legacy: Option<(Duration, std::time::SystemTime)>,
}

/// Health-check target resolver `(host, port) -> Result<addrs>`.
pub type ResolveHook = Arc<
    dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<SocketAddr>>> + Send>>
        + Send
        + Sync,
>;

pub struct AliveDialerSet {
    pub(crate) score_schedule: RwLock<crate::group::score::wave::Schedule>,
    pub(crate) score_wake: tokio::sync::Notify,
    check_method: RwLock<Arc<str>>,
    store: HealthStore,
    registered: RwLock<Registrations>,
    route_http_prober: RwLock<Option<Arc<dyn RouteHttpProber>>>,
    connectivity_callback: RwLock<Option<Arc<health::ConnectivityCallback>>>,
    /// DIRECT accepts delay evidence without periodic registration; removals invalidate tickets.
    direct_removals: AtomicU64,
    ebpf_callback: RwLock<Option<Arc<EbpfAliveCallback>>>,
    death_callback: RwLock<Option<Arc<DeathCallback>>>,
    routed_udp_death_callback: RwLock<Option<Arc<RoutedUdpDeathCallback>>>,
    routed_udp_connectivity_callback: RwLock<Option<Arc<RoutedUdpConnectivityCallback>>>,
    base_cooldown: Duration,
    max_cooldown: Duration,
    /// Bounded node-deduplicated emergency probe queue; value records custom-URL coalescing.
    trigger_tx: tokio::sync::mpsc::Sender<Uuid>,
    trigger_rx: Mutex<Option<tokio::sync::mpsc::Receiver<Uuid>>>,
    trigger_pending: Mutex<HashMap<Uuid, bool>>,
    health_control: Mutex<runner::HealthControl>,
    health_mode: tokio::sync::watch::Sender<runner::HealthMode>,
    auto_probe_enabled: tokio::sync::watch::Sender<bool>,
    auto_resolver_tasks: Mutex<Option<Arc<crate::runtime::TaskOwner>>>,
    health_changed: Arc<tokio::sync::Notify>,
    external_probes: Mutex<tokio::task::JoinSet<()>>,
    health_resolver_tasks: Mutex<Option<Arc<crate::runtime::TaskOwner>>>,
    so_mark: Option<u32>,
    last_emergency_tcp: Mutex<HashMap<Uuid, Instant>>,
    last_emergency_udp: Mutex<HashMap<Uuid, Instant>>,
    http_prober: RwLock<Option<HttpProberRef>>,
    check_url: RwLock<String>,
    direct_check_addr: RwLock<String>,
    check_url_ips: RwLock<Vec<SocketAddr>>,
    udp_prober: RwLock<Option<UdpProberRef>>,
    raw_probe_observer: RwLock<Option<RawProbeFactory>>,
    node_registered_at: RwLock<HashMap<Uuid, Instant>>,
    outbound_resolver: RwLock<Option<OutboundIdResolver>>,
    resolver: RwLock<Option<ResolveHook>>,
    started_at: Instant,
    #[cfg(target_os = "linux")]
    started_at_coarse_ns: u64,
    idle_groups: RwLock<urltest::IdleGroups>,
    /// Manual / fixed-final nodes that keep periodic probing while their groups are idle.
    selected_nodes: RwLock<HashSet<Uuid>>,
    pinned_url_members: RwLock<HashMap<String, HashSet<String>>>,
    pending_url_group_wakes: Mutex<HashSet<String>>,
    url_group_wake_notify: tokio::sync::Notify,
    group_check_urls: RwLock<HashMap<String, String>>,
    url_member_resolver: RwLock<Option<UrlMemberResolver>>,
    url_check_ips: RwLock<HashMap<String, Vec<SocketAddr>>>,
    probe_limit: usize,
    probe_semaphore: Arc<tokio::sync::Semaphore>,
    runtime_registry: std::sync::OnceLock<PublishedRuntime>,
}

type PublishedRuntime =
    Arc<dyn Fn() -> Option<Arc<crate::runtime::OutboundRuntimeRegistry>> + Send + Sync>;

pub const DEFAULT_DIRECT_CHECK_ADDR: &str = "223.5.5.5:53";

/// Exponential probe backoff: `base * 2^min(failures, 8)`, capped at `max`.
fn probe_backoff(base: Duration, max: Duration, consecutive_failures: u32) -> Duration {
    base.saturating_mul(2u32.pow(consecutive_failures.min(8)))
        .min(max)
}

impl AliveDialerSet {
    pub fn new() -> Self {
        Self::with_probe_concurrency(crate::urltest::URLTEST_MAX_CONCURRENT)
    }

    pub(crate) fn with_probe_concurrency(concurrency: usize) -> Self {
        let io_limit = concurrency.max(1);
        const TRIGGER_QUEUE_CAPACITY: usize = 256;
        let (tx, rx) = tokio::sync::mpsc::channel(TRIGGER_QUEUE_CAPACITY);
        let (health_mode, _) = tokio::sync::watch::channel(runner::HealthMode::Running);
        Self {
            score_schedule: Default::default(),
            score_wake: Default::default(),
            check_method: RwLock::new(Arc::from("HEAD")),
            store: HealthStore::new(),
            registered: RwLock::default(),
            route_http_prober: RwLock::default(),
            connectivity_callback: RwLock::default(),
            direct_removals: AtomicU64::new(0),
            ebpf_callback: RwLock::new(None),
            death_callback: RwLock::new(None),
            routed_udp_death_callback: RwLock::default(),
            routed_udp_connectivity_callback: RwLock::default(),
            resolver: RwLock::new(None),
            base_cooldown: Duration::from_secs(5),
            max_cooldown: Duration::from_secs(300),
            trigger_tx: tx,
            trigger_rx: Mutex::new(Some(rx)),
            trigger_pending: Mutex::new(HashMap::new()),
            health_control: Mutex::new(runner::HealthControl::default()),
            health_mode,
            auto_probe_enabled: tokio::sync::watch::channel(true).0,
            auto_resolver_tasks: Mutex::default(),
            health_changed: Arc::new(tokio::sync::Notify::new()),
            external_probes: Mutex::new(tokio::task::JoinSet::new()),
            health_resolver_tasks: Mutex::new(None),
            so_mark: None,
            last_emergency_tcp: Mutex::new(HashMap::new()),
            last_emergency_udp: Mutex::new(HashMap::new()),
            http_prober: RwLock::new(None),
            check_url: RwLock::new(String::new()),
            direct_check_addr: RwLock::new(DEFAULT_DIRECT_CHECK_ADDR.to_string()),
            check_url_ips: RwLock::new(Vec::new()),
            udp_prober: RwLock::new(None),
            raw_probe_observer: RwLock::new(None),
            node_registered_at: RwLock::new(HashMap::new()),
            outbound_resolver: RwLock::new(None),
            started_at: Instant::now(),
            #[cfg(target_os = "linux")]
            started_at_coarse_ns: urltest::monotonic_coarse_ns(),
            idle_groups: RwLock::default(),
            selected_nodes: RwLock::new(HashSet::new()),
            pinned_url_members: RwLock::new(HashMap::new()),
            pending_url_group_wakes: Mutex::new(HashSet::new()),
            url_group_wake_notify: tokio::sync::Notify::new(),
            group_check_urls: RwLock::new(HashMap::new()),
            url_member_resolver: RwLock::new(None),
            url_check_ips: RwLock::new(HashMap::new()),
            // Manual URL tests share the I/O gate; keep automatic sweeps at ten.
            probe_limit: io_limit.min(10),
            probe_semaphore: Arc::new(tokio::sync::Semaphore::new(io_limit)),
            runtime_registry: Default::default(),
        }
    }

    pub fn with_so_mark(mut self, mark: u32) -> Self {
        self.so_mark = Some(mark);
        self
    }

    /// Number of currently registered nodes with at least one dead `(domain, family)` slot.
    #[cfg(test)]
    pub(super) fn dead_node_count(&self) -> usize {
        let registered = self.registered.read();
        let states = self.store.states.read();
        registered
            .nodes
            .keys()
            .filter(|id| {
                states
                    .get(*id)
                    .is_some_and(|node| node.protocols.iter().any(|p| !p.alive))
            })
            .count()
    }

    pub(crate) fn health_changed_notify(&self) -> std::sync::Weak<tokio::sync::Notify> {
        Arc::downgrade(&self.health_changed)
    }

    pub(super) fn has_recovery_work(&self) -> bool {
        let has_dead_node = {
            let registered = self.registered.read();
            let states = self.store.states.read();
            registered.nodes.keys().any(|id| {
                states
                    .get(id)
                    .is_some_and(|node| node.protocols.iter().any(|p| !p.alive))
            })
        };
        has_dead_node
            || self.store.route_health.read().has_failed_routes()
            || self
                .store
                .url_states
                .read()
                .values()
                .any(|state| !state.alive)
            || self.score_schedule.read().has_udp_recovery_pending()
    }

    pub fn set_direct_check_addr(&self, addr: String) {
        *self.direct_check_addr.write() = addr;
    }

    /// Bind raw TCP health probes to the control plane's live runtime registry
    /// so `probe_node_tcp` obeys generation and process dial permits.
    #[cfg(test)]
    pub(crate) fn bind_test_registry(&self, registry: &crate::runtime::SharedRuntimeRegistry) {
        let weak = Arc::downgrade(registry);
        self.set_runtime_registry(Arc::new(move || Some(Arc::clone(&weak.upgrade()?.read()))));
    }

    pub fn set_runtime_registry(&self, registry: PublishedRuntime) {
        assert!(
            self.runtime_registry.set(registry).is_ok(),
            "runtime registry bound twice"
        );
    }

    /// Configure HTTP-based health checks from config (Go: TcpCheckOption).
    ///
    /// A parked sweep keeps only literal fallback IPs until its first refresh.
    pub async fn set_http_probe(
        &self,
        prober: HttpProberRef,
        check_url: String,
        check_method: String,
    ) {
        *self.check_method.write() = Arc::from(check_method.as_str());
        *self.http_prober.write() = Some(prober);

        let Ok(target) = honk_config::check::decode_health_http_target(&check_url) else {
            tracing::warn!("Invalid health check URL; falling back to TCP probe");
            *self.check_url.write() = String::new();
            self.check_url_ips.write().clear();
            return;
        };
        let (hostname, port) = (target.host(), target.port());
        *self.check_url.write() = check_url.clone();

        // Resolve the check URL hostname once at startup; dae-format literal
        // fallback IPs (comma-separated) are merged in so probes still have
        // targets even when DNS resolution fails.
        let enabled = *self.auto_probe_enabled.borrow();
        let addrs = if enabled {
            self.resolve_host(hostname, port).await.unwrap_or_default()
        } else {
            Vec::new()
        };
        if enabled && addrs.is_empty() {
            tracing::warn!("Failed to resolve health check URL '{}'", hostname);
        }
        let ips = Self::merge_check_addrs(addrs, &check_url, port);
        tracing::debug!(
            "Health check DNS resolved '{}' → {} IPs",
            hostname,
            ips.len()
        );
        *self.check_url_ips.write() = ips;
        tracing::info!(
            "HTTP health check enabled (url={}, method={})",
            check_url,
            check_method
        );
    }

    pub fn set_udp_probe(&self, prober: UdpProberRef) {
        *self.udp_prober.write() = Some(prober);
    }

    pub fn set_raw_probe_observer<F>(&self, factory: F)
    where
        F: Fn(Uuid, IpVersion) -> Option<Box<dyn RawProbeGuard>> + Send + Sync + 'static,
    {
        *self.raw_probe_observer.write() = Some(Arc::new(factory));
    }

    pub fn set_resolver(&self, hook: ResolveHook) {
        *self.resolver.write() = Some(hook);
    }
    /// Resolve `host` via the installed hook. Typed local refusal is returned;
    /// ordinary empty or failed hook results retain marked bootstrap/system fallback.
    pub async fn resolve_host(&self, host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
        let permit = self.acquire_health_probe()?;
        let cancel = permit.cancellation();
        self.resolve_host_in(host, port, &cancel).await
    }

    pub(super) async fn resolve_host_in(
        &self,
        host: &str,
        port: u16,
        cancel: &ProbeCancellation,
    ) -> anyhow::Result<Vec<SocketAddr>> {
        if cancel.is_cancelled() {
            return Err(HealthCheckError::Stopped.into());
        }
        // Boxed: unboxed, this future is large enough in debug builds to overflow
        // the worker stack when the check URL resolves through a proxied upstream.
        let operation = Box::pin(self.resolve_host_inner(host, port));
        cancel
            .run(cancel.scope_resolution(operation))
            .await
            .ok_or(HealthCheckError::Stopped)?
    }

    async fn resolve_host_inner(&self, host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
        let hook = self.resolver.read().clone();
        crate::bootstrap::resolve_probe_target(host, port, hook).await
    }

    pub async fn refresh_check_ips(&self) {
        let Ok(permit) = self.acquire_health_probe() else {
            return;
        };
        self.refresh_check_ips_in(&permit.cancellation()).await;
    }

    pub(super) async fn refresh_check_ips_in(&self, cancel: &ProbeCancellation) {
        let check_url = self.check_url.read().clone();
        if let Ok(target) = honk_config::check::decode_health_http_target(&check_url) {
            let port = target.port();
            let ips = match self.resolve_host_in(target.host(), port, cancel).await {
                Ok(addrs) => Self::merge_check_addrs(addrs, &check_url, port),
                Err(_) => {
                    *self.check_url_ips.write() =
                        Self::merge_check_addrs(Vec::new(), &check_url, port);
                    return;
                }
            };
            if !ips.is_empty() {
                *self.check_url_ips.write() = ips;
            }
        }
    }

    pub fn set_ebpf_callback(&self, cb: Box<EbpfAliveCallback>) {
        *self.ebpf_callback.write() = Some(cb.into());
    }

    pub fn set_death_callback(&self, cb: Option<Box<DeathCallback>>) {
        *self.death_callback.write() = cb.map(Arc::from);
    }

    pub fn set_routed_udp_death_callback(&self, cb: Option<Box<RoutedUdpDeathCallback>>) {
        *self.routed_udp_death_callback.write() = cb.map(Arc::from);
    }

    pub fn set_routed_udp_connectivity_callback(
        &self,
        callback: impl Fn(Uuid, ProbeDomain, IpVersion) + Send + Sync + 'static,
    ) {
        *self.routed_udp_connectivity_callback.write() = Some(Arc::new(callback));
    }

    pub fn set_outbound_resolver(&self, resolver: Option<OutboundIdResolver>) {
        *self.outbound_resolver.write() = resolver;
    }
    pub fn take_trigger_rx(&self) -> Option<tokio::sync::mpsc::Receiver<Uuid>> {
        self.trigger_rx.lock().take()
    }

    pub fn store(&self) -> &HealthStore {
        &self.store
    }

    pub fn register_node(&self, node_id: Uuid, name: String, raw_probe_address: Option<String>) {
        let mut registered = self.registered.write();
        self.register_node_locked(&mut registered, node_id, name, raw_probe_address);
    }

    fn register_node_locked(
        &self,
        registered: &mut Registrations,
        node_id: Uuid,
        name: String,
        raw_probe_address: Option<String>,
    ) {
        registered.manual_delays.remove(&node_id);
        registered.nodes.insert(
            node_id,
            Arc::new(RegisteredNode {
                name,
                raw_probe_address,
            }),
        );
        self.node_registered_at
            .write()
            .insert(node_id, Instant::now());
        let mut states = self.store.states.write();
        states.entry(node_id).or_insert_with(fresh_states);
    }

    /// Temporary registration lookup for group-exit selection and traffic reporting.
    pub fn is_registered(&self, node_id: Uuid) -> bool {
        self.registered.read().nodes.contains_key(&node_id)
    }

    /// Install the accepted health targets, preserving the exact registration
    /// and grace period of each unchanged node. Returns `(added, removed)`.
    pub fn sync_registrations(
        &self,
        targets: HashMap<Uuid, (&str, Option<&str>)>,
    ) -> (usize, usize) {
        self.sync_registrations_retaining_delays(targets, |_| true)
    }

    /// Publish registrations and invalidate manual delays whose ordinary leaf was replaced.
    /// `retain` uses the caller's immutable publication data under the registration lock.
    pub fn sync_registrations_retaining_delays(
        &self,
        targets: HashMap<Uuid, (&str, Option<&str>)>,
        retain: impl FnMut(&Uuid) -> bool,
    ) -> (usize, usize) {
        self.sync_registrations_inner(targets, retain, |id| {
            self.store.states.write().remove(&id);
        })
    }

    /// Stage proven routed hop failures while dropping old probe registrations.
    /// The accepted manager revalidates their ordered paths at route publication.
    pub fn sync_registrations_retaining_routes(
        &self,
        targets: HashMap<Uuid, (&str, Option<&str>)>,
        retain: impl FnMut(&Uuid) -> bool,
        mut routed: impl FnMut(&Uuid) -> bool,
    ) -> (usize, usize) {
        let mut route_health = self.store.route_health.write();
        route_health.retire_owner();
        let changes = self.sync_registrations_inner(targets, retain, |id| {
            self.clear_registered_route_health(&mut route_health, id, routed(&id));
        });
        self.prune_unrouted_uuids(routed);
        changes
    }

    fn sync_registrations_inner(
        &self,
        targets: HashMap<Uuid, (&str, Option<&str>)>,
        mut retain: impl FnMut(&Uuid) -> bool,
        mut remove_state: impl FnMut(Uuid),
    ) -> (usize, usize) {
        let mut registered = self.registered.write();
        registered.manual_delays.retain(|id, _| retain(id));
        let before = registered.nodes.len();
        if registered.nodes.keys().any(|id| !targets.contains_key(id)) {
            if let Some(observations) = self.store.health_observations.write().as_mut() {
                // DIRECT can have samples even if it was never registered.
                observations.remove_nodes(|id| {
                    registered.nodes.contains_key(id) && !targets.contains_key(id)
                });
            }
            registered.nodes.retain(|id, _| {
                if targets.contains_key(id) {
                    return true;
                }
                remove_state(*id);
                self.clear_legacy_node_state(*id);
                false
            });
        }
        let removed = before - registered.nodes.len();
        let mut added = 0;
        for (id, (name, raw_address)) in targets {
            if registered.nodes.get(&id).is_some_and(|node| {
                node.name == name && node.raw_probe_address.as_deref() == raw_address
            }) {
                continue;
            }
            self.register_node_locked(
                &mut registered,
                id,
                name.to_owned(),
                raw_address.map(str::to_owned),
            );
            added += 1;
        }
        (added, removed)
    }

    /// Snapshot of current health-check registrations.
    pub fn registered_nodes(&self) -> HashMap<Uuid, RegisteredNode> {
        self.registered
            .read()
            .nodes
            .iter()
            .map(|(id, node)| (*id, node.as_ref().clone()))
            .collect()
    }

    /// Registered display name for logs; falls back to
    /// the ID itself for nodes driven without registration (tests).
    pub fn node_name(&self, node_id: Uuid) -> String {
        self.registered
            .read()
            .nodes
            .get(&node_id)
            .map(|r| r.name.clone())
            .unwrap_or_else(|| node_id.to_string())
    }

    pub fn remove_node(&self, node_id: Uuid) {
        let mut registered = self.registered.write();
        registered.manual_delays.remove(&node_id);
        registered.nodes.remove(&node_id);
        if let Some(observations) = self.store.health_observations.write().as_mut() {
            observations.remove_node(node_id);
        }
        self.store.states.write().remove(&node_id);
        self.clear_legacy_node_state(node_id);
    }

    fn clear_legacy_node_state(&self, node_id: Uuid) {
        if node_id == honk_config::config::DIRECT_NODE_ID {
            self.direct_removals.fetch_add(1, Ordering::Relaxed);
        }
        self.store.collections.write().remove(&node_id);
        self.node_registered_at.write().remove(&node_id);
        self.idle_groups.write().remove_node(node_id);
        self.selected_nodes.write().remove(&node_id);
        self.last_emergency_tcp.lock().remove(&node_id);
        self.last_emergency_udp.lock().remove(&node_id);
        self.trigger_pending.lock().remove(&node_id);
    }

    /// A link/address/route change invalidates probe backoff that may have
    /// been accumulated while the host had no usable uplink. Keep nodes
    /// fail-closed until a fresh probe succeeds, but let that verified
    /// success satisfy the recovery hysteresis immediately.
    pub fn notify_network_change(&self) {
        let node_ids: Vec<Uuid> = self.registered.read().nodes.keys().copied().collect();
        let now = Instant::now();
        {
            let mut states = self.store.states.write();
            for node_id in &node_ids {
                let Some(protocol_states) = states.get_mut(node_id) else {
                    continue;
                };
                for state in &mut protocol_states.protocols {
                    state.cooldown_until = now;
                    if !state.alive {
                        state.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
                    }
                }
            }
        }
        let mut dead_urls = HashSet::new();
        {
            let mut url_states = self.store.url_states.write();
            for ((_, url), state) in url_states.iter_mut() {
                state.cooldown_until = now;
                if !state.alive {
                    state.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
                    dead_urls.insert(url.clone());
                }
            }
        }
        for node_id in node_ids {
            if !self.is_probe_suspended(node_id)
                || self.needs_idle_recovery(node_id, ProbeDomain::Tcp)
            {
                self.trigger_probe_node_only(node_id);
            }
        }
        for (group, url) in self.group_check_urls() {
            if !self.is_group_idle(&group)
                || !self.pinned_url_members_for(&group).is_empty()
                || dead_urls.contains(&url)
            {
                self.enqueue_url_group_wake(&group);
            }
        }
    }

    pub(super) fn enqueue_url_group_wake(&self, group: &str) {
        let _control = self.health_control.lock();
        if *self.health_mode.borrow() != runner::HealthMode::Running {
            return;
        }
        if self.pending_url_group_wakes.lock().insert(group.to_owned()) {
            self.url_group_wake_notify.notify_one();
        }
    }

    pub(super) fn take_pending_url_group_wake(&self) -> Option<String> {
        let mut pending = self.pending_url_group_wakes.lock();
        let group = pending.iter().next()?.clone();
        pending.remove(&group);
        Some(group)
    }

    pub fn trigger_probe(&self, node_id: Uuid) {
        self.enqueue_trigger_probe(node_id, true);
    }

    pub(super) fn trigger_probe_node_only(&self, node_id: Uuid) {
        self.enqueue_trigger_probe(node_id, false);
    }

    fn enqueue_trigger_probe(&self, node_id: Uuid, probe_custom_urls: bool) {
        let _control = self.health_control.lock();
        if *self.health_mode.borrow() != runner::HealthMode::Running {
            return;
        }
        let mut pending = self.trigger_pending.lock();
        if let Some(existing) = pending.get_mut(&node_id) {
            *existing |= probe_custom_urls;
            return;
        }
        pending.insert(node_id, probe_custom_urls);
        if self.trigger_tx.try_send(node_id).is_err() {
            // Queue saturation drops this request (a later traffic failure or
            // periodic sweep retries it), and releases its dedup reservation.
            pending.remove(&node_id);
        }
    }

    pub(super) fn take_trigger_custom_urls(&self, node_id: Uuid) -> bool {
        self.trigger_pending
            .lock()
            .get_mut(&node_id)
            .map(|flag| std::mem::replace(flag, false))
            .unwrap_or(false)
    }

    pub(crate) fn finish_trigger_probe(&self, node_id: Uuid) {
        self.trigger_pending.lock().remove(&node_id);
    }

    pub fn should_probe(&self, node_id: Uuid, domain: ProbeDomain, ipver: IpVersion) -> bool {
        // Deep-backoff nodes keep probing on `max_cooldown` so 2-success revival stays reachable.
        Instant::now()
            >= self
                .store
                .read_state(node_id, alive_index(domain, ipver))
                .cooldown_until
    }

    /// Extract the comma-separated literal fallback IPs from a dae-format
    /// check URL (`http://host,ip4,ip6`) as socket addresses on the URL's
    /// port. Go: the non-URL entries of `TcpCheckOptionRaw.Raw`.
    fn parse_check_literals(check_url: &str, port: u16) -> Vec<SocketAddr> {
        check_url
            .split(',')
            .skip(1)
            .filter_map(|seg| {
                let ip = seg.trim().parse::<std::net::IpAddr>().ok();
                if ip.is_none() && !seg.trim().is_empty() {
                    tracing::debug!(
                        "ignoring unparseable check URL fallback segment '{}'",
                        seg.trim()
                    );
                }
                ip.map(|ip| SocketAddr::new(ip, port))
            })
            .collect()
    }

    /// Merge resolved and literal check-target addresses, deduplicated.
    fn merge_check_addrs(resolved: Vec<SocketAddr>, check_url: &str, port: u16) -> Vec<SocketAddr> {
        // Operator-declared literal fallbacks are the trusted anchors and
        // are tried first: resolved answers can be DNS-poisoned, and the
        // per-family probe window (first 3) would otherwise fill with
        // poisoned entries and starve the good literals out entirely.
        let mut ips = Self::parse_check_literals(check_url, port);
        for a in resolved {
            if !ips.contains(&a) {
                ips.push(a);
            }
        }
        ips
    }
}

impl Default for AliveDialerSet {
    fn default() -> Self {
        Self::new()
    }
}
