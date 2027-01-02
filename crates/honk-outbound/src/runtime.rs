//! Per-node runtime ownership: the ControlPlane owns every outbound's
//! session-layer resources through immutable runtime generations.
//!
//! `OutboundRuntimeRegistry` maps `Node.id` (UUID) to a `NodeRuntime` —
//! immutable node config, its UDP capability, and generation-owned protocol
//! state.
//! The registry lives on the ControlPlane (never on the GroupManager — a leaf
//! node may belong to many groups, and group rebuilds must not destroy
//! live sessions). ProxyRegistry stays stateless handlers.
//!
//! AnyTLS, VLESS H2MUX, and VLESS Mux.Cool own node-local session pools here;
//! QUIC protocols own their per-node client (and shared connection) here.

mod admission;
pub mod flow_observation;
mod pooled;
mod route;
mod tasks;
mod wireguard;
pub use route::{MAX_ROUTE_RUNTIMES, RouteRuntime};
pub use tasks::TaskOwner;
pub use tasks::TaskScope;
pub(crate) use tasks::{SharedTask, scope_owner, spawn_joinable, spawn_owned};
pub use wireguard::WireGuardRuntime;
#[cfg(feature = "rprx")]
mod vless;
#[cfg(not(feature = "rprx"))]
mod vless {
    #[derive(Clone, Debug)]
    pub(super) struct Carriers;

    pub(super) fn carriers(_: usize) -> Carriers {
        Carriers
    }
    pub(super) fn standalone() -> Carriers {
        Carriers
    }
    pub(super) fn build(_: &honk_config::node::Node) -> super::ProtocolRuntime {
        super::ProtocolRuntime::None
    }

    pub(super) fn permit(
        _: &Carriers,
        _: &honk_config::node::Node,
    ) -> anyhow::Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        Ok(None)
    }
}

pub use admission::PinnedServers;
pub(crate) use admission::pinned_server_address;
pub(crate) use admission::{
    CapturedDialAdmission, admit_physical_dial, admit_replacement_dial, capture_dial_admission,
    capture_dial_scope, start_scoped_dial, try_capture_dial_admission,
    yield_if_physical_dial_fenced,
};
pub use admission::{DialPermit, DialScope, fence_new_physical_dials};

/// Whether this poll is draining ready results rather than starting new dials.
pub fn is_physical_dial_fenced() -> bool {
    admission::is_physical_dial_fenced()
}

#[cfg(feature = "rprx")]
pub use vless::VlessRuntime;

use crate::proxy::wireguard::TunnelRegistry;
use honk_config::node::Node;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
pub const REAP_INTERVAL: Duration = Duration::from_secs(60);

static NEXT_RUNTIME_GENERATION: AtomicU64 = AtomicU64::new(1);
/// The generation-scoped session runtime a protocol owns, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationRuntime {
    None,
    AnyTls,
    Vless,
    Quic,
    WireGuard,
}

impl GenerationRuntime {
    pub(crate) fn build(
        self,
        node: &Node,
        metrics_enabled: bool,
        quality: Arc<crate::transport_quality::TransportQuality>,
        wireguard: &Arc<TunnelRegistry>,
    ) -> ProtocolRuntime {
        match self {
            Self::None => ProtocolRuntime::None,
            Self::AnyTls => ProtocolRuntime::AnyTls(AnyTlsRuntime::new()),
            Self::Vless => vless::build(node),
            Self::Quic => ProtocolRuntime::Quic(QuicRuntime::new(metrics_enabled, quality)),
            Self::WireGuard => {
                ProtocolRuntime::WireGuard(WireGuardRuntime::new(Arc::clone(wireguard)))
            }
        }
    }
}

/// The session-layer runtime for one node. Multiplexed protocols own
/// `SessionPool`s; QUIC protocols own connection/auth state here instead of
/// in handlers so a reload cannot send an old flow to a replacement generation.
#[derive(Debug)]
pub enum ProtocolRuntime {
    None,
    /// One node-local AnyTLS session pool.
    AnyTls(AnyTlsRuntime),
    /// Node-local VLESS path pools and source-association key.
    #[cfg(feature = "rprx")]
    Vless(VlessRuntime),
    /// Type-erased TUIC, Juicity, or Hysteria2 client slot. Policy warm
    /// ownership may release the cached client before generation retirement.
    Quic(QuicRuntime),
    /// Slot caching the process-shared WireGuard tunnel for this node.
    WireGuard(WireGuardRuntime),
    /// Entry-first hop runtimes admitted together with this chain.
    Chain(RouteRuntime),
}

/// A protocol client stored in [`QuicRuntime`]. Implemented by the
/// TUIC/Juicity/Hysteria2 per-server clients so a terminating generation
/// can force-close the shared connection without knowing the concrete type.
#[async_trait::async_trait]
pub trait QuicRuntimeClient: Send + Sync + 'static {
    fn into_erased(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync>;
    /// Activate persistent-carrier telemetry without reporting business outcomes.
    async fn enable_metrics(&self, _quality: Arc<crate::transport_quality::TransportQuality>) {}
    /// Close the cached connection and the latest dial's endpoint, awaiting any in-flight
    /// dial so its late-arriving connection is closed too.
    async fn force_close(&self);
    /// Drop only reusable warm ownership. Existing flows keep their own
    /// connection/state clones and future dials may rebuild the client.
    async fn release_warm(&self);
}

/// Generation-owned storage for one protocol-specific QUIC client.
///
/// Each node has one immutable protocol, so a runtime needs one type-erased
/// slot rather than a type-indexed map. The mutex deliberately covers
/// construction and promotion: first traffic, warm-up, and a finalized
/// speculative transport must converge on one reusable client.
pub struct QuicRuntime {
    #[cfg(feature = "socket-protect")]
    setup: tokio::sync::Semaphore,
    state: tokio::sync::Mutex<QuicRuntimeState>,
    flow_control_profiles: Arc<crate::quic::AdaptiveFlowProfiles>,
    pub(crate) prefix: Option<Arc<crate::proxy::PacketPrefix>>,
    transport_quality: Arc<crate::transport_quality::TransportQuality>,
}

#[derive(Default)]
struct QuicRuntimeState {
    client: Option<Arc<dyn QuicRuntimeClient>>,
    closed: bool,
    metrics_enabled: bool,
}

impl std::fmt::Debug for QuicRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicRuntime").finish_non_exhaustive()
    }
}
impl QuicRuntime {
    pub(crate) fn new(
        metrics_enabled: bool,
        transport_quality: Arc<crate::transport_quality::TransportQuality>,
    ) -> Self {
        Self {
            flow_control_profiles: Arc::new(crate::quic::AdaptiveFlowProfiles::default()),
            prefix: None,
            #[cfg(feature = "socket-protect")]
            setup: tokio::sync::Semaphore::new(1),
            state: tokio::sync::Mutex::new(QuicRuntimeState {
                metrics_enabled,
                ..Default::default()
            }),
            transport_quality,
        }
    }

    pub(crate) fn flow_control_profiles(&self) -> Arc<crate::quic::AdaptiveFlowProfiles> {
        Arc::clone(&self.flow_control_profiles)
    }

    pub async fn client<T, F, Fut>(&self, build: F) -> anyhow::Result<Arc<T>>
    where
        T: QuicRuntimeClient,
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<Arc<T>>>,
    {
        #[cfg(feature = "socket-protect")]
        let _setup = self
            .setup
            .acquire()
            .await
            .expect("setup admission never closes");
        let state = self.state.lock().await;
        #[cfg(not(feature = "socket-protect"))]
        let mut state = state;
        if state.closed {
            anyhow::bail!("QUIC runtime is closed");
        }
        if let Some(client) = state.client.as_ref() {
            return Arc::clone(client)
                .into_erased()
                .downcast::<T>()
                .map_err(|_| anyhow::anyhow!("QUIC client slot type mismatch"));
        }
        #[cfg(feature = "socket-protect")]
        drop(state);
        let client = build().await?;
        #[cfg(feature = "socket-protect")]
        let mut state = self.state.lock().await;
        if state.metrics_enabled {
            client
                .enable_metrics(Arc::clone(&self.transport_quality))
                .await;
        }
        state.client = Some(Arc::clone(&client) as Arc<dyn QuicRuntimeClient>);
        Ok(client)
    }

    /// Publish a detached speculative client after its transport wins. If
    /// ordinary traffic filled the slot meanwhile, retain that incumbent:
    /// the winning transport already owns its connection/state clones. There
    /// is no await after slot mutation, so cancellation cannot publish a
    /// client without completing the commit.
    pub(crate) async fn publish_client<T>(
        &self,
        client: Arc<T>,
        on_publish: fn(&T),
    ) -> anyhow::Result<()>
    where
        T: QuicRuntimeClient,
    {
        #[cfg(feature = "socket-protect")]
        let _setup = self
            .setup
            .acquire()
            .await
            .expect("setup admission never closes");
        let mut state = self.state.lock().await;
        if state.closed {
            anyhow::bail!("QUIC runtime is closed");
        }
        if let Some(incumbent) = state.client.as_ref() {
            Arc::clone(incumbent)
                .into_erased()
                .downcast::<T>()
                .map_err(|_| anyhow::anyhow!("QUIC client slot type mismatch"))?;
        }
        if state.metrics_enabled {
            client
                .enable_metrics(Arc::clone(&self.transport_quality))
                .await;
        }
        // The slot lock keeps reconnects from observing a still-detached winner.
        if state.client.is_none() {
            on_publish(&client);
            state.client = Some(client as Arc<dyn QuicRuntimeClient>);
        }
        Ok(())
    }

    /// Force-close the cached client and reject future client builds.
    /// Awaits the construction/promotion critical section, so a client
    /// completed just before close cannot leak into a terminal generation.
    pub(crate) async fn force_close(&self) {
        #[cfg(feature = "socket-protect")]
        let _setup = self
            .setup
            .acquire()
            .await
            .expect("setup admission never closes");
        let client = {
            let mut state = self.state.lock().await;
            state.closed = true;
            state.client.take()
        };
        if let Some(client) = client {
            client.force_close().await;
        }
    }

    /// Drop reusable ownership without making this runtime terminal.
    /// Established flows retain their own connection clones. The slot lock
    /// stays held through the client release so a terminal close cannot
    /// observe the slot empty while that release is still in flight.
    async fn release_warm(&self) {
        #[cfg(feature = "socket-protect")]
        let _setup = self
            .setup
            .acquire()
            .await
            .expect("setup admission never closes");
        let mut state = self.state.lock().await;
        if let Some(client) = state.client.as_ref() {
            client.release_warm().await;
        }
        state.client = None;
    }

    /// Occupancy (zero or one), or `None` while a slot operation is in flight.
    /// Gauges treat contention as unknown rather than pruning attribution.
    pub(crate) fn client_count(&self) -> Option<usize> {
        #[cfg(feature = "socket-protect")]
        let _setup = self.setup.try_acquire().ok()?;
        self.state
            .try_lock()
            .map(|state| usize::from(state.client.is_some()))
            .ok()
    }
}

/// Lazily built, generation-local TLS state. Contexts are shared per shape in
/// `tls`, so holding the connector costs a few KiB and needs no idle reaping.
#[derive(Debug, Default)]
struct TlsConnectorSlot {
    state: parking_lot::Mutex<TlsConnectorSlotState>,
}

#[derive(Debug, Default)]
struct TlsConnectorSlotState {
    cached: Option<Arc<crate::tls::TlsConnector>>,
    closed: bool,
}

impl TlsConnectorSlot {
    fn get_or_build(&self, node: &Node) -> anyhow::Result<Arc<crate::tls::TlsConnector>> {
        let mut state = self.state.lock();
        anyhow::ensure!(!state.closed, "TLS runtime is closed");
        if let Some(connector) = &state.cached {
            return Ok(Arc::clone(connector));
        }
        let connector = Arc::new(crate::tls::build_connector(node)?);
        state.cached = Some(Arc::clone(&connector));
        Ok(connector)
    }

    // Pool shutdown signals detached factories; it does not join them.
    fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        state.cached = None;
    }

    #[cfg(test)]
    fn is_loaded(&self) -> bool {
        self.state.lock().cached.is_some()
    }
}

/// AnyTLS session runtime: the pool stays generation-owned, while the TLS
/// connector is materialized on the first dial.
#[derive(Debug)]
pub struct AnyTlsRuntime {
    pub(crate) pool: Arc<crate::proxy::anytls::AnyTlsPool>,
    tls: TlsConnectorSlot,
}

impl AnyTlsRuntime {
    fn new() -> Self {
        Self {
            pool: Arc::new(crate::proxy::anytls::AnyTlsPool::new()),
            tls: TlsConnectorSlot::default(),
        }
    }
}

/// Live warm-state gauge of one runtime: retained AnyTLS/VLESS/XHTTP sessions
/// and one occupied QUIC client slot (`None` = count unknown under lock
/// contention, to be treated as warm rather than cold).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarmCounts {
    pub sessions: usize,
    pub clients: Option<usize>,
}

impl Default for WarmCounts {
    fn default() -> Self {
        Self {
            sessions: 0,
            clients: Some(0),
        }
    }
}

/// Independent policy-warm owners of reusable node state. The final policy
/// release drops future reuse without cutting active flow-owned clones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarmRetention {
    Selector,
    Udp,
}

impl WarmRetention {
    fn bit(self) -> u8 {
        match self {
            Self::Selector => 1,
            Self::Udp => 1 << 1,
        }
    }
}

#[derive(Debug, Default)]
struct NodeTransport {
    quality: Arc<crate::transport_quality::TransportQuality>,
    closed: Arc<AtomicBool>,
}

#[cfg(feature = "rprx")]
tokio::task_local! {
    static RUNTIME_CLOSED: Arc<AtomicBool>;
}

/// Immutable configuration and reusable protocol state for one node.
#[derive(Debug)]
pub struct NodeRuntime {
    /// Immutable node config for this generation.
    pub node: Arc<Node>,
    /// Intrinsic packet support of this node or its bound hop sequence.
    pub udp_capable: bool,
    pub runtime: ProtocolRuntime,
    /// Transport-owned physical H2 sessions, independent of protocol UDP/mux state.
    pub(crate) xhttp: Option<Arc<crate::proxy::transport::xhttp::XhttpRuntime>>,
    transport_quality: NodeTransport,
    /// One-shot runtime outside any generation (see [`Self::ephemeral`]).
    /// Session protocols skip their standby janitor for these: there is no
    /// long-lived owner to keep warm state for, only [`Self::close`] to
    /// release it deterministically.
    ephemeral: bool,
    task_owner: Option<Arc<tasks::TaskOwner>>,
    /// Serializes warm establishment and release while tracking independent
    /// selector/UDP owners across runtime reuse on reload.
    warm_retention: Arc<tokio::sync::Mutex<u8>>,

    vless_carriers: vless::Carriers,
}

impl NodeRuntime {
    /// The physical transport retains this credit through its own I/O teardown.
    pub(crate) fn acquire_carrier_permit(
        &self,
    ) -> anyhow::Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        vless::permit(&self.vless_carriers, &self.node)
    }

    pub(crate) fn matches_config(&self, node: &Node) -> bool {
        self.node.semantic_eq(node)
    }

    fn build_xhttp(node: &Node) -> Option<Arc<crate::proxy::transport::xhttp::XhttpRuntime>> {
        if !crate::proxy::ProxyRegistry::builtin_protocol_available(node.protocol()) {
            return None;
        }
        crate::proxy::transport::xhttp::XhttpRuntime::new(node)
    }

    fn build(
        node: &Node,
        ephemeral: bool,
        task_owner: Option<Arc<tasks::TaskOwner>>,
        wireguard: Arc<TunnelRegistry>,
        vless_carriers: vless::Carriers,
        hops: Option<RouteRuntime>,
    ) -> Arc<Self> {
        let transport = NodeTransport::default();
        let build = || {
            Arc::new(Self {
                node: Arc::new(node.clone()),
                udp_capable: match &hops {
                    Some(path) => path.udp_capable(),
                    None => crate::descriptor::carries_udp(crate::descriptor::UdpPath::Own(node)),
                },
                runtime: match hops {
                    Some(path) => ProtocolRuntime::Chain(path),
                    None => crate::descriptor::descriptor(node.protocol())
                        .generation_runtime
                        .build(node, !ephemeral, transport.quality.clone(), &wireguard),
                },
                xhttp: Self::build_xhttp(node),
                ephemeral,
                transport_quality: transport,
                task_owner: task_owner.clone(),
                warm_retention: Arc::new(tokio::sync::Mutex::new(0)),

                vless_carriers,
            })
        };
        tasks::sync_scope_owner(task_owner.as_ref().map(Arc::downgrade), build)
    }

    fn quic_over(&self, prefix: crate::proxy::PacketPrefix, owner: Arc<TaskOwner>) -> Arc<Self> {
        let transport = NodeTransport::default();
        let mut quic = QuicRuntime::new(!self.ephemeral, transport.quality.clone());
        quic.prefix = Some(Arc::new(prefix));
        Arc::new(Self {
            node: self.node.clone(),
            udp_capable: self.udp_capable,
            runtime: ProtocolRuntime::Quic(quic),
            xhttp: None,
            transport_quality: transport,
            ephemeral: self.ephemeral,
            task_owner: Some(owner),
            warm_retention: Default::default(),
            vless_carriers: self.vless_carriers.clone(),
        })
    }

    fn build_ephemeral_with(
        node: &Node,
        wireguard: Arc<TunnelRegistry>,
        vless_carriers: vless::Carriers,
    ) -> Arc<Self> {
        Self::build(
            node,
            true,
            Some(Arc::new(tasks::TaskOwner::default())),
            wireguard,
            vless_carriers,
            None,
        )
    }

    /// A runtime outside any plane shares tunnels through the process-wide standalone registry.
    fn build_ephemeral(node: &Node) -> Arc<Self> {
        Self::build_ephemeral_with(node, TunnelRegistry::standalone(), vless::standalone())
    }

    /// Validate a node before any one-shot runtime state is cloned or built.
    pub(crate) fn validate_for_ephemeral(node: &Node) -> Result<(), RuntimeRegistryError> {
        let nodes = std::slice::from_ref(node);
        honk_config::node::validate_node_collection(nodes)
            .map_err(|error| RuntimeRegistryError::admission(nodes, error))
    }

    pub(crate) fn validate_for_probe(&self) -> Result<(), RuntimeRegistryError> {
        let ProtocolRuntime::Chain(chain) = &self.runtime else {
            return Self::validate_for_ephemeral(&self.node);
        };
        let node = &self.node;
        let names = node
            .chain_hops()
            .ok_or(RuntimeRegistryError::ChainBinding)?;
        let ids = node
            .resolved_chain_hops()
            .ok_or(RuntimeRegistryError::ChainBinding)?;
        if node.validate().is_err()
            || node.id != node.derive_id()
            || !names.iter().zip(ids).eq(chain
                .hops()
                .iter()
                .map(|hop| (&hop.node.name, &hop.node.id)))
        {
            return Err(RuntimeRegistryError::ChainBinding);
        }
        Ok(())
    }

    /// Admit a canonical node and build a generation-free one-shot runtime.
    ///
    /// Rejects nil IDs, intrinsic errors and stale IDs before allocating sessions.
    /// The caller must [`Self::close`] session-owning runtimes when done; prefer
    /// [`Self::try_ephemeral_guarded`] for cleanup on cancellation or drop.
    pub fn try_ephemeral(node: &Node) -> Result<Arc<Self>, RuntimeRegistryError> {
        Self::validate_for_ephemeral(node)?;
        Ok(Self::build_ephemeral(node))
    }

    /// [`Self::try_ephemeral`] with an ownership guard that closes on drop.
    pub fn try_ephemeral_guarded(
        node: &Node,
    ) -> Result<EphemeralRuntimeGuard, RuntimeRegistryError> {
        Self::validate_for_ephemeral(node)?;
        Ok(Self::ephemeral_guarded_after_admission(node))
    }

    pub(crate) fn ephemeral_guarded_after_admission(node: &Node) -> EphemeralRuntimeGuard {
        EphemeralRuntimeGuard {
            runtime: Some(Self::build_ephemeral(node)),
        }
    }

    pub(crate) fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    /// Scope protocol jobs to this runtime, never to a caller's probe owner.
    /// Callers retain and drain their own dialing future before final shutdown.
    pub fn scope_tasks<T, F>(&self, future: F) -> impl Future<Output = anyhow::Result<T>>
    where
        F: Future<Output = anyhow::Result<T>>,
    {
        match &self.task_owner {
            Some(owner) => futures_util::future::Either::Left(owner.scope(future)),
            None => {
                let future = tasks::scope_owner(None, future);
                #[cfg(feature = "rprx")]
                let future = RUNTIME_CLOSED.scope(self.transport_quality.closed.clone(), future);
                futures_util::future::Either::Right(future)
            }
        }
    }

    // A shared source can supply its node directly. A tunneled exit runs
    // under the hop's scope instead. Neither needs to own background tasks.
    #[cfg(feature = "rprx")]
    pub(crate) fn guard_preparation<T, F: FnOnce() -> T>(
        runtime: Option<&Arc<Self>>,
        commit: F,
    ) -> impl FnOnce() -> Option<T> + use<T, F> {
        let owner =
            tasks::capture_owner().or_else(|| runtime?.task_owner.as_ref().map(Arc::downgrade));
        let closed = runtime
            .map(|r| r.transport_quality.closed.clone())
            .or_else(|| RUNTIME_CLOSED.try_with(Arc::clone).ok());
        move || {
            let flag = closed.as_deref();
            let live = || flag.is_none_or(|c| !c.load(Ordering::Acquire));
            if !live() {
                return None;
            }
            let result = match owner {
                Some(owner) => owner.upgrade()?.run_sync(commit)?,
                None => commit(),
            };
            live().then_some(result)
        }
    }

    pub(crate) fn task_scope(&self) -> TaskScope {
        if let Some(owner) = &self.task_owner {
            return owner.task_scope();
        }
        TaskScope::default()
    }

    /// A proxy chain's hop runtimes, entry first; empty for other nodes.
    pub(crate) fn chain_hops(&self) -> &[Arc<NodeRuntime>] {
        match &self.runtime {
            ProtocolRuntime::Chain(chain) => chain.hops(),
            _ => &[],
        }
    }

    pub(crate) fn chain_path(&self) -> anyhow::Result<&RouteRuntime> {
        match &self.runtime {
            ProtocolRuntime::Chain(path) => Ok(path),
            _ => anyhow::bail!("no chain binding"),
        }
    }

    /// Configuration of the physical entry, without exposing its live runtime.
    pub fn chain_entry_node(&self) -> Option<&Node> {
        self.chain_hops().first().map(|entry| entry.node.as_ref())
    }

    /// Advisory evidence belongs to this runtime, not merely its reusable node ID.
    pub fn transport_quality(&self) -> Arc<crate::transport_quality::TransportQuality> {
        Arc::clone(&self.transport_quality.quality)
    }

    /// Whether an owned protocol task panicked, including already reaped tasks.
    pub fn tasks_failed(&self) -> bool {
        self.task_owner
            .as_ref()
            .is_some_and(|owner| owner.has_failed())
    }

    pub(crate) fn anytls_pool(&self) -> anyhow::Result<Arc<crate::proxy::anytls::AnyTlsPool>> {
        let ProtocolRuntime::AnyTls(runtime) = &self.runtime else {
            anyhow::bail!("node '{}' has no AnyTLS runtime", self.node.name);
        };
        Ok(Arc::clone(&runtime.pool))
    }

    pub(crate) async fn quic_client<T, F, Fut>(&self, build: F) -> anyhow::Result<Arc<T>>
    where
        T: QuicRuntimeClient,
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<Arc<T>>>,
    {
        self.scope_tasks(self.quic()?.client(build)).await
    }

    pub(crate) fn quic(&self) -> anyhow::Result<&QuicRuntime> {
        let ProtocolRuntime::Quic(runtime) = &self.runtime else {
            anyhow::bail!("node '{}' has no QUIC runtime", self.node.name);
        };
        Ok(runtime)
    }
    pub(crate) fn wireguard(&self) -> anyhow::Result<&WireGuardRuntime> {
        let ProtocolRuntime::WireGuard(runtime) = &self.runtime else {
            anyhow::bail!("node '{}' has no WireGuard runtime", self.node.name);
        };
        Ok(runtime)
    }

    pub(crate) fn anytls_tls_connector(&self) -> anyhow::Result<Arc<crate::tls::TlsConnector>> {
        let ProtocolRuntime::AnyTls(runtime) = &self.runtime else {
            anyhow::bail!("node '{}' has no AnyTLS runtime", self.node.name);
        };
        runtime.tls.get_or_build(&self.node)
    }

    /// Whether one-shot work for `requirement` should reuse this generation.
    /// Stateless paths are always safe; pooled paths qualify only when their
    /// selected pool already has a reusable session/client.
    pub fn is_warm_or_stateless_for(&self, requirement: crate::proxy::WarmRequirement) -> bool {
        self.pools_are_warm_for(requirement)
            && match &self.runtime {
                ProtocolRuntime::Quic(runtime) => {
                    runtime.client_count().is_none_or(|count| count != 0)
                }
                _ => true,
            }
    }

    /// Live reusable state: AnyTLS/VLESS sessions or one occupied QUIC client slot.
    /// `clients` is `None` while occupancy is unknown; callers preserve warm attribution.
    pub fn warm_counts(&self) -> WarmCounts {
        WarmCounts {
            sessions: self.pooled_session_count(),
            clients: match &self.runtime {
                ProtocolRuntime::Quic(runtime) => runtime.client_count(),
                ProtocolRuntime::WireGuard(runtime) => Some(runtime.client_count()),
                _ => Some(0),
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn tls_connector_loaded(&self) -> bool {
        match &self.runtime {
            ProtocolRuntime::AnyTls(runtime) => runtime.tls.is_loaded(),
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("outbound runtime cleanup failed")]
pub struct RuntimeCleanupError;

/// Ownership guard for an ephemeral [`NodeRuntime`]: Drop initiates the
/// close, so a probe future dropped mid-flight (timeout, task abort) still
/// releases the session-layer resources. Use [`Self::close`] on the normal
/// path to also await the teardown.
#[derive(Debug)]
pub struct EphemeralRuntimeGuard {
    runtime: Option<Arc<NodeRuntime>>,
}

impl EphemeralRuntimeGuard {
    /// The guarded runtime for dialing. Valid until [`Self::close`].
    pub fn runtime(&self) -> Arc<NodeRuntime> {
        Arc::clone(
            self.runtime
                .as_ref()
                .expect("EphemeralRuntimeGuard outlives its uses"),
        )
    }

    /// Initiate the close without awaiting it: idempotent and Drop-safe.
    /// This signals background work but does not join it; native supervisors
    /// retain the runtime and await [`NodeRuntime::close`] before releasing work.
    pub fn request_close(&mut self) {
        let Some(runtime) = self.runtime.take() else {
            return;
        };
        runtime.request_close();
        if matches!(
            &runtime.runtime,
            ProtocolRuntime::Quic(_) | ProtocolRuntime::Chain(_)
        ) && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move { runtime.close().await });
        }
    }

    /// Close and join all owned work. Cancelling this waiter retains ownership
    /// in the guard so another waiter can finish the same teardown. Once a call
    /// completes, later calls return `Ok(())`; an error only reports that an
    /// owned task failed, after teardown has finished.
    pub async fn close(&mut self) -> Result<(), RuntimeCleanupError> {
        let Some(runtime) = self.runtime.as_ref() else {
            return Ok(());
        };
        runtime.close().await;
        let result = if runtime.tasks_failed() {
            Err(RuntimeCleanupError)
        } else {
            Ok(())
        };
        self.runtime.take();
        result
    }

    #[cfg(test)]
    pub(crate) fn with_xhttp(
        node: &Node,
        xhttp: Arc<crate::proxy::transport::xhttp::XhttpRuntime>,
    ) -> Self {
        let mut runtime = NodeRuntime::try_ephemeral(node).unwrap();
        Arc::get_mut(&mut runtime)
            .expect("a fresh ephemeral runtime is unshared")
            .xhttp = Some(xhttp);
        Self {
            runtime: Some(runtime),
        }
    }
}

impl Drop for EphemeralRuntimeGuard {
    fn drop(&mut self) {
        self.request_close();
    }
}

/// Uncached private physical hops of a diagnostic group-exit route.
#[derive(Debug)]
pub struct EphemeralRouteGuard(Option<RouteRuntime>);

impl EphemeralRouteGuard {
    pub fn runtime(&self) -> &RouteRuntime {
        self.0.as_ref().expect("route guard is open")
    }

    pub async fn close(&mut self) -> Result<(), RuntimeCleanupError> {
        let Some(route) = &self.0 else { return Ok(()) };
        // Stop every protocol before joining their common task owner.
        for hop in route.hops() {
            hop.request_close();
        }
        route.close_private().await;
        let mut result = Ok(());
        for hop in route.hops() {
            hop.close().await;
            if hop.tasks_failed() {
                result = Err(RuntimeCleanupError);
            }
        }
        self.0.take();
        result
    }
}

impl Drop for EphemeralRouteGuard {
    fn drop(&mut self) {
        if let Some(route) = self.0.take() {
            for hop in route.hops() {
                hop.request_close();
            }
            route.retire_private();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    route.close_private().await;
                    for hop in route.hops() {
                        hop.close().await;
                    }
                });
            }
        }
    }
}

/// Registry build/validation errors. A failure here aborts the reload
/// (the current generation stays live).
#[derive(Debug, thiserror::Error)]
pub enum RuntimeRegistryError {
    #[error("node '{node}' rejected at registry admission")]
    Admission {
        node: String,
        #[source]
        error: honk_config::error::DetailedConfigError,
    },
    #[error("node '{node}' failed TLS preflight")]
    Tls {
        node: String,
        #[source]
        error: crate::tls::TlsPreflightError,
    },
    #[error("proxy chain does not match the admitted runtime binding")]
    ChainBinding,
}

impl RuntimeRegistryError {
    /// Name the node a collection diagnostic points at; the diagnostic itself
    /// carries only the setting path and a fixed message, never the value.
    fn admission(nodes: &[Node], error: honk_config::error::DetailedConfigError) -> Self {
        let node = error
            .diagnostic
            .entry_index
            .and_then(|ordinal| nodes.get(ordinal.checked_sub(1)?))
            .map(|node| node.name.clone())
            .unwrap_or_default();
        Self::Admission { node, error }
    }
}

/// The single owner of per-node session runtimes for one config
/// generation. Rebuilt with the config; shutdown makes a generation
/// terminal before closing its owned pools so late work can never fall
/// through to a newer generation.
#[derive(Debug)]
pub struct OutboundRuntimeRegistry {
    generation: u64,
    nodes: HashMap<uuid::Uuid, Arc<NodeRuntime>>,
    terminal: AtomicBool,
    /// Runtimes a successor generation took over at the reload commit point.
    /// Recorded only after the successor is published, so an aborted reload
    /// leaves this generation's ownership untouched; drain/shutdown skip
    /// exactly these entries (the successor closes them as their full owner).
    moved_out: parking_lot::Mutex<HashSet<uuid::Uuid>>,
    /// Generation-local configured admission budget. DNS forks share the
    /// source generation's semaphore so one config generation cannot exceed
    /// its configured aggregate dial limit.
    dial_semaphore: Arc<tokio::sync::Semaphore>,
    dial_limit: usize,
    /// Process-wide descriptor gate shared by every overlapping generation.
    dial_ceiling_semaphore: Arc<tokio::sync::Semaphore>,
    dial_ceiling_limit: usize,
    own_node_tasks: bool,
    background_tasks: std::sync::LazyLock<Arc<tasks::TaskOwner>>,

    vless_carrier_semaphore: vless::Carriers,
    /// The plane's WireGuard tunnels, shared by its generations and DNS forks: two sessions with
    /// the same keys to the same peer would invalidate each other, but another plane's tunnels
    /// are none of this generation's business (see `shutdown_wireguard_tunnels`).
    wireguard: Arc<TunnelRegistry>,
    /// Runtimes of the routes this generation dialed, over its own hop
    /// runtimes. Every generation and DNS fork starts with none.
    routes: route::RouteRuntimes,
}

#[cfg(test)]
pub type SharedRuntimeRegistry = Arc<parking_lot::RwLock<Arc<OutboundRuntimeRegistry>>>;

impl OutboundRuntimeRegistry {
    /// Outer send drops belong to this plane, never to an individual WireGuard waiter.
    pub fn wireguard_socket_errors(&self) -> &crate::socket_error::SocketErrorObserver {
        &self.wireguard.socket_errors
    }

    /// Build and validate a registry from the generation's node set.
    pub fn build(nodes: &[Node]) -> Result<Self, RuntimeRegistryError> {
        Self::build_reusing(
            nodes,
            honk_config::config::GlobalConfig::default().max_concurrent_dials,
            None,
        )
        .map(|(registry, _)| registry)
    }

    pub(crate) fn admitted_chain_runtime(
        &self,
        node: &Node,
    ) -> Result<Arc<NodeRuntime>, RuntimeRegistryError> {
        self.admitted_chain_runtime_ref(node).cloned()
    }

    pub(crate) fn admitted_chain_runtime_ref(
        &self,
        node: &Node,
    ) -> Result<&Arc<NodeRuntime>, RuntimeRegistryError> {
        self.get_ref(&node.id)
            .filter(|runtime| {
                matches!(&runtime.runtime, ProtocolRuntime::Chain(_))
                    && runtime.node.resolved_chain_hops() == node.resolved_chain_hops()
                    && runtime.matches_config(node)
            })
            .ok_or(RuntimeRegistryError::ChainBinding)
    }

    /// Admit a private one-shot runtime using this generation's carrier budget.
    /// A chain owns fresh runtimes for only its admitted physical hops. The
    /// caller scopes dials to this registry and closes the returned guard.
    pub fn try_ephemeral_guarded(
        &self,
        node: &Node,
    ) -> Result<EphemeralRuntimeGuard, RuntimeRegistryError> {
        if node.chain_hops().is_some() {
            let admitted = self.admitted_chain_runtime(node)?;
            let owner = Arc::new(tasks::TaskOwner::default());
            let build = |node: &Node, hops| self.private_runtime(node, &owner, hops);
            let hops = admitted.chain_hops();
            let nodes = hops
                .iter()
                .map(|hop| (hop.node.id, build(&hop.node, None)))
                .collect();
            let path = RouteRuntime::build(
                admitted.node.resolved_chain_hops().unwrap(),
                &nodes,
                Arc::new(route::QuicPrefixes::with_owner(Arc::clone(&owner))),
                true,
            )
            .ok_or(RuntimeRegistryError::ChainBinding)?;
            return Ok(EphemeralRuntimeGuard {
                runtime: Some(build(&admitted.node, Some(path))),
            });
        }
        NodeRuntime::validate_for_ephemeral(node)?;
        Ok(self.ephemeral_guarded_after_admission(node))
    }

    fn private_runtime(
        &self,
        node: &Node,
        owner: &Arc<TaskOwner>,
        hops: Option<RouteRuntime>,
    ) -> Arc<NodeRuntime> {
        NodeRuntime::build(
            node,
            true,
            Some(Arc::clone(owner)),
            Arc::clone(&self.wireguard),
            self.vless_carrier_semaphore.clone(),
            hops,
        )
    }

    pub fn try_ephemeral_route_guarded(
        &self,
        route: &honk_config::route::Route,
    ) -> Result<EphemeralRouteGuard, RuntimeRegistryError> {
        let owner = Arc::new(TaskOwner::default());
        RouteRuntime::with_hops(
            route.hops(),
            |id| {
                self.get_ref(id)
                    .map(|hop| self.private_runtime(&hop.node, &owner, None))
            },
            Arc::new(route::QuicPrefixes::with_owner(Arc::clone(&owner))),
            true,
        )
        .map(|runtime| EphemeralRouteGuard(Some(runtime)))
        .ok_or(RuntimeRegistryError::ChainBinding)
    }

    pub(crate) fn ephemeral_guarded_after_admission(&self, node: &Node) -> EphemeralRuntimeGuard {
        EphemeralRuntimeGuard {
            runtime: Some(NodeRuntime::build_ephemeral_with(
                node,
                Arc::clone(&self.wireguard),
                self.vless_carrier_semaphore.clone(),
            )),
        }
    }

    /// Build with a generation-local dial limit. Descriptor-aware owners that
    /// overlap generations should use [`Self::build_reusing_with_dial_ceiling`].
    pub fn build_reusing(
        nodes: &[Node],
        max_concurrent_dials: usize,
        previous: Option<&Self>,
    ) -> Result<(Self, HashSet<uuid::Uuid>), RuntimeRegistryError> {
        let dial_ceiling_limit = previous.map_or(max_concurrent_dials.max(1), |previous| {
            previous.dial_ceiling_limit
        });

        let vless_carriers = previous.map_or_else(vless::standalone, |previous| {
            previous.vless_carrier_semaphore.clone()
        });
        Self::build_reusing_with_admission(
            nodes,
            max_concurrent_dials,
            previous.map_or_else(
                || Arc::new(tokio::sync::Semaphore::new(dial_ceiling_limit)),
                |previous| Arc::clone(&previous.dial_ceiling_semaphore),
            ),
            dial_ceiling_limit,
            vless_carriers,
            previous.map_or_else(TunnelRegistry::new, |previous| {
                Arc::clone(&previous.wireguard)
            }),
            previous.is_some_and(|runtime| runtime.own_node_tasks),
            previous,
        )
    }

    /// Build a DNS-owned runtime fork from this generation's immutable node
    /// configuration. The fork owns fresh protocol sessions and terminal
    /// lifecycle state, while sharing this generation's dial admission and
    /// startup dial/VLESS-carrier ceilings.
    pub fn fork_for_dns(&self) -> Result<Self, RuntimeRegistryError> {
        self.fresh_sessions()
    }

    fn fresh_sessions(&self) -> Result<Self, RuntimeRegistryError> {
        let nodes: Vec<Node> = self
            .nodes
            .values()
            .map(|runtime| runtime.node.as_ref().clone())
            .collect();
        let (mut fork, _) = Self::build_reusing_with_admission(
            &nodes,
            self.dial_limit,
            Arc::clone(&self.dial_ceiling_semaphore),
            self.dial_ceiling_limit,
            self.vless_carrier_semaphore.clone(),
            Arc::clone(&self.wireguard),
            self.own_node_tasks,
            None,
        )?;
        fork.dial_semaphore = Arc::clone(&self.dial_semaphore);
        Ok(fork)
    }

    /// The traffic owner serializes this publication with reload. DNS follows without advancing the epoch again.
    #[cfg(feature = "socket-protect")]
    pub async fn invalidate_network_state(
        &self,
        publish: impl FnOnce(Arc<Self>),
    ) -> anyhow::Result<()> {
        let fresh = Arc::new(self.fresh_sessions()?);
        anyhow::ensure!(
            !self.is_shutdown(),
            "outbound generation changed during network transition"
        );
        crate::util::advance_network_epoch();
        self.begin_retirement();
        publish(fresh);
        self.retire_network_sessions().await;
        Ok(())
    }

    #[cfg(feature = "socket-protect")]
    pub async fn invalidate_dns_sessions(
        shared: &parking_lot::RwLock<Arc<Self>>,
    ) -> anyhow::Result<()> {
        let previous = shared.read().clone();
        let fresh = Arc::new(previous.fresh_sessions()?);
        {
            let mut slot = shared.write();
            anyhow::ensure!(
                Arc::ptr_eq(&previous, &slot) && !previous.is_shutdown(),
                "outbound generation changed during network transition"
            );
            previous.begin_retirement();
            *slot = fresh;
        }
        previous.retire_network_sessions().await;
        Ok(())
    }

    #[cfg(feature = "socket-protect")]
    async fn retire_network_sessions(&self) {
        self.wireguard.invalidate_network_state().await;
        for runtime in self.nodes.values() {
            runtime.release_network_holds().await;
        }
        self.retire_reusable_state().await;
    }

    /// Build while sharing immutable process-wide dial and VLESS carrier ceilings
    /// with `previous`. A successor may change its generation-local configured
    /// dial limit, but old and new lifetime permits never exceed the startup gates.
    pub fn build_reusing_with_dial_ceiling(
        nodes: &[Node],
        max_concurrent_dials: usize,
        startup_dial_ceiling: usize,
        startup_vless_carrier_ceiling: usize,
        own_tasks: bool,
        previous: Option<&Self>,
    ) -> Result<(Self, HashSet<uuid::Uuid>), RuntimeRegistryError> {
        let (dial_ceiling_semaphore, dial_ceiling_limit) = match previous {
            Some(previous) => (
                Arc::clone(&previous.dial_ceiling_semaphore),
                previous.dial_ceiling_limit,
            ),
            None => {
                let limit = startup_dial_ceiling.max(1);
                (Arc::new(tokio::sync::Semaphore::new(limit)), limit)
            }
        };

        let vless_carrier_semaphore = previous.map_or_else(
            || vless::carriers(startup_vless_carrier_ceiling),
            |previous| previous.vless_carrier_semaphore.clone(),
        );
        let wireguard = previous.map_or_else(TunnelRegistry::new, |previous| {
            Arc::clone(&previous.wireguard)
        });
        Self::build_reusing_with_admission(
            nodes,
            max_concurrent_dials,
            dial_ceiling_semaphore,
            dial_ceiling_limit,
            vless_carrier_semaphore,
            wireguard,
            own_tasks,
            previous,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_reusing_with_admission(
        nodes: &[Node],
        max_concurrent_dials: usize,
        dial_ceiling_semaphore: Arc<tokio::sync::Semaphore>,
        dial_ceiling_limit: usize,
        vless_carrier_semaphore: vless::Carriers,
        wireguard: Arc<TunnelRegistry>,
        own_tasks: bool,
        previous: Option<&Self>,
    ) -> Result<(Self, HashSet<uuid::Uuid>), RuntimeRegistryError> {
        honk_config::node::validate_node_collection(nodes)
            .map_err(|error| RuntimeRegistryError::admission(nodes, error))?;
        let mut map = HashMap::with_capacity(nodes.len());
        let mut reused = HashSet::new();
        for node in nodes.iter().filter(|node| node.chain_hops().is_none()) {
            // Validate cheap, fail-closed TLS inputs before publishing the
            // generation. The heavyweight SSL_CTX/root store stays lazy.
            if node.uses_tls() {
                crate::tls::validate_connector_config(node).map_err(|error| {
                    RuntimeRegistryError::Tls {
                        node: node.name.clone(),
                        error,
                    }
                })?;
            }
            let reused_runtime = previous.and_then(|previous| {
                if previous.is_shutdown() || previous.own_node_tasks != own_tasks {
                    return None;
                }
                let runtime = previous.get(&node.id)?;
                if runtime.transport_quality.closed.load(Ordering::Acquire)
                    || runtime.task_owner.as_ref().is_some_and(|o| o.is_closed())
                {
                    return None;
                }
                runtime.matches_config(node).then_some(runtime)
            });
            let runtime = match reused_runtime {
                Some(runtime) => {
                    reused.insert(node.id);
                    runtime
                }
                None => NodeRuntime::build(
                    node,
                    false,
                    own_tasks.then(|| Arc::new(tasks::TaskOwner::production())),
                    Arc::clone(&wireguard),
                    vless_carrier_semaphore.clone(),
                    None,
                ),
            };
            map.insert(node.id, runtime);
        }
        // A chain holds its hops' runtimes from this pass, so it is rebuilt in
        // every generation and never keeps a predecessor's hops alive.
        let routes = route::RouteRuntimes::default();
        for node in nodes {
            let Some(ids) = node.resolved_chain_hops() else {
                continue;
            };
            let hops = RouteRuntime::build(ids, &map, routes.prefixes.clone(), true)
                .ok_or(RuntimeRegistryError::ChainBinding)?;
            let runtime = NodeRuntime::build(
                node,
                false,
                own_tasks.then(|| Arc::new(tasks::TaskOwner::production())),
                Arc::clone(&wireguard),
                vless_carrier_semaphore.clone(),
                Some(hops),
            );
            map.insert(node.id, runtime);
        }
        Ok((
            Self {
                generation: NEXT_RUNTIME_GENERATION.fetch_add(1, Ordering::Relaxed),
                nodes: map,
                terminal: AtomicBool::new(false),
                moved_out: parking_lot::Mutex::new(HashSet::new()),
                dial_semaphore: Arc::new(tokio::sync::Semaphore::new(
                    max_concurrent_dials.max(1).min(dial_ceiling_limit),
                )),
                dial_limit: max_concurrent_dials.max(1).min(dial_ceiling_limit),
                dial_ceiling_semaphore,
                dial_ceiling_limit,
                own_node_tasks: own_tasks,
                background_tasks: std::sync::LazyLock::new(|| {
                    Arc::new(tasks::TaskOwner::production())
                }),

                vless_carrier_semaphore,
                wireguard,
                routes,
            },
            reused,
        ))
    }

    /// Spawn generation-local deposits, never accepted flows or reused-node drivers.
    pub fn spawn_background<F>(&self, future: F) -> Option<tokio::task::AbortHandle>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.is_shutdown() {
            if let Some(owner) = std::sync::LazyLock::get(&self.background_tasks) {
                owner.sync_scope(|| drop(future));
            }
            return None;
        }
        let owner = std::sync::LazyLock::force(&self.background_tasks);
        if self.is_shutdown() {
            owner.abort();
        }
        owner.spawn(future)
    }

    #[cfg(test)]
    pub(crate) fn into_shared(self) -> SharedRuntimeRegistry {
        Arc::new(parking_lot::RwLock::new(Arc::new(self)))
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn get(&self, id: &uuid::Uuid) -> Option<Arc<NodeRuntime>> {
        self.get_ref(id).cloned()
    }

    pub fn get_ref(&self, id: &uuid::Uuid) -> Option<&Arc<NodeRuntime>> {
        self.nodes.get(id)
    }

    /// Chains rebuild their wrapper at every publication. Their physical owners
    /// survive only when every hop is the same runtime, in the same order.
    pub(crate) fn retains_dial_path(&self, previous: &Self, id: &uuid::Uuid) -> bool {
        let (Some(current), Some(captured)) = (self.nodes.get(id), previous.nodes.get(id)) else {
            return false;
        };
        if Arc::ptr_eq(current, captured) {
            return true;
        }
        let hops = current.chain_hops();
        let prior = captured.chain_hops();
        !hops.is_empty()
            && hops.len() == prior.len()
            && !hops[1..].iter().any(|hop| hop.node.datagram_ingress())
            && hops
                .iter()
                .zip(prior)
                .all(|(current, captured)| Arc::ptr_eq(current, captured))
    }

    /// Intrinsic packet support from the bound chain or standalone node.
    /// The proxy registry checks executable handlers at dial admission.
    pub fn udp_capable(&self, node: &Node) -> bool {
        match self.nodes.get(&node.id) {
            Some(runtime) => runtime.udp_capable,
            None => crate::descriptor::carries_udp(crate::descriptor::UdpPath::Own(node)),
        }
    }

    /// The runtime that dials `route` over this generation's hop runtimes,
    /// built on first use. `None` once the generation is shut down and when
    /// any hop is not in it, so a route never dials part of its hops.
    pub fn route_runtime(&self, route: &honk_config::route::Route) -> Option<Arc<RouteRuntime>> {
        if self.is_shutdown() {
            return None;
        }
        self.routes.get_or_build(route, &self.nodes)
    }

    /// Iterate every runtime of this generation (observability/gauges).
    pub fn values(&self) -> impl Iterator<Item = &Arc<NodeRuntime>> {
        self.nodes.values()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Reap finished tasks and idle VLESS/XHTTP carriers above explicit or runtime
    /// warm retention.
    pub fn reap_idle_resources(&self) -> usize {
        if let Some(owner) = std::sync::LazyLock::get(&self.background_tasks) {
            owner.reap();
        }
        self.routes.prefixes.reap();
        {
            for runtime in self.nodes.values() {
                if let Some(owner) = &runtime.task_owner {
                    owner.reap();
                }
            }
        }
        self.reap_session_pools()
    }

    /// Whether this generation has become terminal. Warm-up work must reject
    /// rather than consulting a replacement generation once this is true.
    pub fn is_shutdown(&self) -> bool {
        self.terminal.load(Ordering::Acquire)
    }

    /// Sticky task failure status for this generation's retained ownership.
    pub fn tasks_failed(&self) -> bool {
        let background = std::sync::LazyLock::get(&self.background_tasks)
            .is_some_and(|owner| owner.has_failed());
        {
            background || self.routes.tasks_failed() || {
                let moved_out = self.moved_out.lock();
                self.nodes
                    .iter()
                    .any(|(id, runtime)| !moved_out.contains(id) && runtime.tasks_failed())
            }
        }
    }

    /// Join speculative dials before an owner releases its physical socket policy.
    pub async fn stop_background_dials(&self) {
        if let Some(owner) = std::sync::LazyLock::get(&self.background_tasks) {
            owner.close().await;
        }
    }

    /// Make the generation unavailable to new generation-owned work without
    /// cutting streams that already own its sessions. The DNS runtime that
    /// captured this generation starts pool draining after its leases retire.
    pub fn begin_retirement(&self) {
        self.routes.retire(&self.terminal);
        if let Some(owner) = std::sync::LazyLock::get(&self.background_tasks) {
            owner.abort();
        }
    }

    /// Record runtimes a published successor generation has taken over.
    /// Called only at the reload commit point (after the successor registry
    /// replaces this one); this generation then leaves those runtimes alone
    /// at drain/shutdown — the successor owns and closes them.
    pub fn mark_moved_out(&self, ids: impl IntoIterator<Item = uuid::Uuid>) {
        self.moved_out.lock().extend(ids);
    }

    /// Reject new reusable work and release every non-flow resource after the
    /// generation's leases drain. Active streams and QUIC flows keep their
    /// own handles. Runtimes transferred to a successor are left untouched.
    pub async fn retire_reusable_state(&self) {
        self.begin_retirement();
        self.routes.prefixes.close(false).await;
        let moved_out: HashSet<uuid::Uuid> = self.moved_out.lock().clone();
        for (id, runtime) in &self.nodes {
            if moved_out.contains(id) {
                continue;
            }
            runtime.retire_pools();
            if let ProtocolRuntime::Quic(quic) = &runtime.runtime {
                quic.release_warm().await;
            }
        }
    }

    /// Close and join every WireGuard tunnel of this generation's control plane, which every
    /// generation chained from it and every DNS fork also shares. Terminal teardown only, after
    /// every runtime of the plane has been shut down; tunnels of another plane and the
    /// process-wide standalone registry are untouched. Returns how many live tunnels it closed.
    pub async fn shutdown_wireguard_tunnels(&self) -> usize {
        self.wireguard.shutdown().await
    }

    /// Force-close every owned runtime. Used only after process-level flow
    /// drain; unlike retirement this deliberately terminates all sessions.
    /// Idempotent, including after [`Self::begin_retirement`].
    pub async fn shutdown(&self) {
        self.begin_retirement();
        self.routes.prefixes.close(true).await;
        let moved_out: HashSet<uuid::Uuid> = self.moved_out.lock().clone();
        let owned = self.nodes.iter().filter(|(id, _)| !moved_out.contains(*id));
        for (_, runtime) in owned.clone() {
            runtime.request_close();
        }
        if let Some(owner) = std::sync::LazyLock::get(&self.background_tasks) {
            owner.close().await;
        }
        for (_, runtime) in owned {
            runtime.finish_close().await;
        }
    }
}

#[cfg(all(test, feature = "socket-protect"))]
#[tokio::test]
async fn quic_client_count_is_unknown_during_unlocked_setup() {
    let runtime = QuicRuntime::new(false, Arc::default());
    let (finish, waiting) = tokio::sync::oneshot::channel();
    let build = runtime.client(|| async {
        waiting.await?;
        Ok(Arc::new(tests::FakeQuicClient::default()))
    });
    tokio::pin!(build);
    assert!(futures_util::poll!(build.as_mut()).is_pending());
    assert!(runtime.state.try_lock().is_ok());
    assert_eq!(runtime.client_count(), None);
    finish.send(()).unwrap();
    build.await.unwrap();
    assert_eq!(runtime.client_count(), Some(1));
}

#[test]
fn runtime_rebuilds_for_changed_tls_verification_with_the_same_id() {
    let mut node = Node::from_share_link("trojan://p@edge.test:443#stable").unwrap();
    let first = OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap();
    node.tls_mut().unwrap().skip_cert_verify = true;
    assert_eq!(node.derive_id(), node.id);
    let (next, reused) =
        OutboundRuntimeRegistry::build_reusing(std::slice::from_ref(&node), 64, Some(&first))
            .unwrap();
    assert!(reused.is_empty());
    assert!(!Arc::ptr_eq(
        &first.get(&node.id).unwrap(),
        &next.get(&node.id).unwrap()
    ));
}

#[cfg(test)]
mod tests;
