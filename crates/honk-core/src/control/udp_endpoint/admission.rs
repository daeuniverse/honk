use super::*;
use crate::control::connection::observation::PacketRouteSlot;

/// At most 64 datagrams, including the initializer's first packet, may be
/// retained for one flow.
pub(super) const FLOW_QUEUE_CAPACITY: usize = 64;
/// All retained payload bytes across UDP flows are bounded exactly by permits.
pub(super) const GLOBAL_PAYLOAD_CAPACITY: usize = 8 * 1024 * 1024;

/// Pool identity: scope, optional original packet lineage, client and destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct EndpointKey {
    pub(super) scope: ScopeId,
    pub(super) packet_lineage: Option<NonZeroU64>,
    pub(super) client_ip: [u8; 16],
    pub(super) client_port: u16,
    pub(super) dst_ip: [u8; 16],
    pub(super) dst_port: u16,
}

impl EndpointKey {
    pub(super) fn new(
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        packet_lineage: Option<NonZeroU64>,
    ) -> Self {
        let mut cip = [0u8; 16];
        let mut dip = [0u8; 16];
        match client.ip() {
            std::net::IpAddr::V4(ip) => {
                cip[10] = 0xff;
                cip[11] = 0xff;
                cip[12..16].copy_from_slice(&ip.octets());
            }
            std::net::IpAddr::V6(ip) => cip.copy_from_slice(&ip.octets()),
        }
        match dst.ip() {
            std::net::IpAddr::V4(ip) => {
                dip[10] = 0xff;
                dip[11] = 0xff;
                dip[12..16].copy_from_slice(&ip.octets());
            }
            std::net::IpAddr::V6(ip) => dip.copy_from_slice(&ip.octets()),
        }
        Self {
            scope,
            packet_lineage,
            client_ip: cip,
            client_port: client.port(),
            dst_ip: dip,
            dst_port: dst.port(),
        }
    }

    /// Convert a stored 16-byte address back to `IpAddr`, unwrapping the
    /// v4-mapped form written by `new()`.
    fn ip_addr(bytes: &[u8; 16]) -> std::net::IpAddr {
        if bytes[0..10].iter().all(|&b| b == 0) && bytes[10] == 0xff && bytes[11] == 0xff {
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                bytes[12], bytes[13], bytes[14], bytes[15],
            ))
        } else {
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(*bytes))
        }
    }

    pub(super) fn client_ip(&self) -> std::net::IpAddr {
        Self::ip_addr(&self.client_ip)
    }

    pub(super) fn dst_ip(&self) -> std::net::IpAddr {
        Self::ip_addr(&self.dst_ip)
    }
}

/// One retained packet owns all permits that account for it. Socket ingress
/// acquires them before copying; owned ingress transfers its allocation only
/// after the same bounded admission succeeds.
pub(in crate::control) struct QueuedDatagram {
    pub(super) data: DatagramData,
    accounting: DatagramAccounting,
}

// Bytes has a spare discriminant. Only a verified, single bare packet needs a
// range and ingress identity; keep the prepaid queue cell the size of Bytes.
#[derive(Clone)]
pub(super) enum DatagramData {
    Payload(Bytes),
    #[cfg(all(feature = "embedded", packet_datapath))]
    Bare(Arc<BarePacket>),
}

const _: () = assert!(size_of::<DatagramData>() == size_of::<Bytes>());

#[cfg(all(feature = "embedded", packet_datapath))]
pub(super) struct BarePacket {
    pub original: Bytes,
    pub shutdown: Arc<crate::control::ShutdownIntent>,
    pub start: usize,
    pub network: honk_outbound::util::NetworkEpoch,
    pub scope: ScopeId,
    pub binding: u64,
}

impl std::ops::Deref for DatagramData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Payload(bytes) => bytes,
            #[cfg(all(feature = "embedded", packet_datapath))]
            Self::Bare(p) => &p.original[p.start..],
        }
    }
}

impl DatagramData {
    fn into_payload(self) -> Bytes {
        match self {
            Self::Payload(bytes) => bytes,
            #[cfg(all(feature = "embedded", packet_datapath))]
            Self::Bare(p) => p.original.slice(p.start..),
        }
    }
}

struct DatagramAccounting {
    _flow_permit: OwnedSemaphorePermit,
    global_payload_bytes: Arc<Semaphore>,
    payload_bytes: u32,
    enqueued_at: u32,
}

impl Drop for DatagramAccounting {
    fn drop(&mut self) {
        self.global_payload_bytes
            .add_permits(self.payload_bytes as usize);
    }
}

struct FundedPayload {
    bytes: Box<[u8]>,
    _memory: honk_quota::MemoryReservation,
}

impl AsRef<[u8]> for FundedPayload {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct FundedPacket {
    packet: honk_netstack::OwnedPacket,
    payload: std::ops::Range<usize>,
    _memory: honk_quota::MemoryReservation,
}

impl AsRef<[u8]> for FundedPacket {
    fn as_ref(&self) -> &[u8] {
        &self.packet[self.payload.clone()]
    }
}

#[cfg_attr(not(test), derive(Clone))]
pub(in crate::control) struct FundedDatagram {
    data: DatagramData,
    budget: Arc<honk_quota::MemoryBudget>,
}

#[cfg(test)]
thread_local! {static FUNDED_CLONES: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};}
#[cfg(test)]
impl Clone for FundedDatagram {
    fn clone(&self) -> Self {
        FUNDED_CLONES.set(FUNDED_CLONES.get() + 1);
        Self {
            data: self.data.clone(),
            budget: Arc::clone(&self.budget),
        }
    }
}
impl FundedDatagram {
    #[cfg(test)]
    pub(in crate::control) fn clone_count() -> usize {
        FUNDED_CLONES.get()
    }

    pub(in crate::control) fn copy_from(
        data: &[u8],
        budget: &Arc<honk_quota::MemoryBudget>,
    ) -> Option<Self> {
        let memory = budget.reserve(data.len().checked_add(size_of::<FundedPayload>() + 64)?)?;
        Some(Self {
            data: DatagramData::Payload(Bytes::from_owner(FundedPayload {
                bytes: data.into(),
                _memory: memory,
            })),
            budget: Arc::clone(budget),
        })
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(in crate::control) fn bare_original(
        &self,
    ) -> Option<(ScopeId, u64, honk_outbound::util::NetworkEpoch, &[u8])> {
        match &self.data {
            DatagramData::Bare(p) => Some((p.scope, p.binding, p.network, &p.original)),
            DatagramData::Payload(_) => None,
        }
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(in crate::control) fn copy_bare(
        shutdown: &Arc<crate::control::ShutdownIntent>,
        scope: &crate::control::netstack::PacketScope,
        packet: &[u8],
        payload: std::ops::Range<usize>,
        budget: &Arc<honk_quota::MemoryBudget>,
    ) -> Option<Self> {
        let bytes = packet.get(..payload.end)?;
        let memory = budget.reserve(bytes.len().checked_add(
            size_of::<FundedPayload>() + 64 + size_of::<BarePacket>() + 2 * size_of::<usize>(),
        )?)?;
        Some(Self {
            data: DatagramData::Bare(Arc::new(BarePacket {
                original: Bytes::from_owner(FundedPayload {
                    bytes: bytes.into(),
                    _memory: memory,
                }),
                start: payload.start,
                shutdown: shutdown.clone(),
                network: honk_outbound::util::current_network_epoch(),
                scope: scope.scope(),
                binding: scope.binding(),
            })),
            budget: Arc::clone(budget),
        })
    }

    pub(in crate::control) fn from_packet(
        packet: honk_netstack::OwnedPacket,
        payload: std::ops::Range<usize>,
        budget: &Arc<honk_quota::MemoryBudget>,
    ) -> Option<Self> {
        if !packet.charged_to(budget) || packet.get(payload.clone()).is_none() {
            return None;
        }
        let memory = budget.reserve(size_of::<FundedPacket>() + 64)?;
        Some(Self {
            data: DatagramData::Payload(Bytes::from_owner(FundedPacket {
                packet,
                payload,
                _memory: memory,
            })),
            budget: Arc::clone(budget),
        })
    }
}

impl std::ops::Deref for FundedDatagram {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.data
    }
}

impl QueuedDatagram {
    pub(in crate::control) fn payload(&self) -> &[u8] {
        &self.data
    }

    pub(super) fn expired_at(&self, now: u32, max_age: Duration) -> bool {
        // A producer can enqueue after the device samples its turn clock.
        (now.wrapping_sub(self.accounting.enqueued_at) as i32) >= duration_millis(max_age) as i32
    }

    #[cfg(test)]
    pub(super) fn age_for_test(&mut self, age: Duration) {
        self.accounting.enqueued_at = queue_now().wrapping_sub(duration_millis(age));
    }
}

fn duration_millis(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis()).unwrap_or(u32::MAX)
}

pub(in crate::control) fn queue_now() -> u32 {
    // ponytail: u32 milliseconds wrap every 49 days; queued packets live for seconds.
    (monotonic_nanos() / 1_000_000) as u32
}

#[cfg(any(feature = "legacy-tc", test))]
fn queue_timestamp(received_at: Instant) -> u32 {
    queue_now().wrapping_sub(duration_millis(received_at.elapsed()))
}

#[derive(Clone)]
pub(in crate::control) enum DatagramPayload<'a> {
    Borrowed(&'a [u8]),
    #[cfg(any(feature = "legacy-tc", test))]
    Owned(Bytes),
    Funded(FundedDatagram),
}

impl DatagramPayload<'_> {
    pub(in crate::control) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(data) => data,
            #[cfg(any(feature = "legacy-tc", test))]
            Self::Owned(data) => data,
            Self::Funded(data) => data,
        }
    }

    pub(in crate::control) fn fund(
        self,
        budget: &Arc<honk_quota::MemoryBudget>,
    ) -> Option<FundedDatagram> {
        match self {
            Self::Funded(data) => Arc::ptr_eq(budget, &data.budget).then_some(data),
            data => FundedDatagram::copy_from(data.as_slice(), budget),
        }
    }

    pub(in crate::control) fn into_bytes(self) -> Bytes {
        match self {
            Self::Borrowed(data) => Bytes::copy_from_slice(data),
            #[cfg(any(feature = "legacy-tc", test))]
            Self::Owned(data) => data,
            Self::Funded(data) => data.data.into_payload(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::control) enum RawDnsRoute<S = Arc<str>> {
    Group(S),
    Direct(u32),
    FallbackGroup(S),
    FallbackDirect(u32),
}

impl<S: AsRef<str>> RawDnsRoute<S> {
    pub(in crate::control) fn is_final(&self) -> bool {
        matches!(self, Self::Group(_) | Self::Direct(_))
    }

    pub(in crate::control) fn as_ref(&self) -> RawDnsRoute<&str> {
        match self {
            Self::Group(name) => RawDnsRoute::Group(name.as_ref()),
            Self::Direct(mark) => RawDnsRoute::Direct(*mark),
            Self::FallbackGroup(name) => RawDnsRoute::FallbackGroup(name.as_ref()),
            Self::FallbackDirect(mark) => RawDnsRoute::FallbackDirect(*mark),
        }
    }
}

impl RawDnsRoute<&str> {
    pub(in crate::control) fn into_owned(self) -> RawDnsRoute {
        match self {
            Self::Group(name) => RawDnsRoute::Group(Arc::from(name)),
            Self::Direct(mark) => RawDnsRoute::Direct(mark),
            Self::FallbackGroup(name) => RawDnsRoute::FallbackGroup(Arc::from(name)),
            Self::FallbackDirect(mark) => RawDnsRoute::FallbackDirect(mark),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacketAdmissionError {
    FlowQueueFull,
    GlobalPayloadFull,
}
pub(super) struct InitializingEndpoint {
    pub(super) owner: UdpFlowOwner,
    pub(super) packet_source: Option<SourceWork>,
    pub(super) generation: u64,
    pub(super) epoch: u64,
    pub(super) raw_dns_route: Option<RawDnsRoute>,
    pub(super) queue_tx: mpsc::Sender<QueuedDatagram>,
    pub(super) queue_rx: Mutex<Option<mpsc::Receiver<QueuedDatagram>>>,
    pub(super) flow_slots: Arc<Semaphore>,
    pub(super) endpoint_permit: Mutex<Option<OwnedSemaphorePermit>>,
    /// Finalized transport winner for this generation. Bound only after
    /// speculative preparation has drained, so a death callback can
    /// generation-safely retire the entry before `commit_ready` publishes Ready.
    selected_node: Mutex<Option<(uuid::Uuid, Option<Arc<UdpTrafficEvidence>>)>>,
    pub(super) cancelled: AtomicBool,
    pub(super) cancel_notify: Notify,
    pub(super) native_terminal: observation::InitializerTerminalSlot,
    pub(super) memory: Option<Arc<super::budget::EntryMemory>>,
}

impl InitializingEndpoint {
    pub(super) fn take_receiver(&self) -> Option<mpsc::Receiver<QueuedDatagram>> {
        self.queue_rx.lock().take()
    }

    pub(super) fn take_endpoint_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.endpoint_permit.lock().take()
    }

    fn bind_selected_node(&self, node_id: uuid::Uuid, evidence: Option<Arc<UdpTrafficEvidence>>) {
        *self.selected_node.lock() = Some((node_id, evidence));
    }

    pub(super) fn clear_selected_node(&self) {
        *self.selected_node.lock() = None;
    }

    pub(super) fn selected_node_is(&self, node_id: uuid::Uuid) -> bool {
        self.selected_node
            .lock()
            .as_ref()
            .is_some_and(|(id, _)| *id == node_id)
    }

    pub(super) fn evidence(&self) -> Option<Arc<UdpTrafficEvidence>> {
        self.selected_node.lock().as_ref()?.1.clone()
    }

    pub(super) fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.cancel_notify.notify_waiters();
        }
    }

    async fn cancelled(&self) {
        loop {
            let notified = self.cancel_notify.notified();
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

pub(super) struct ReadyEndpoint {
    pub(super) owner: UdpFlowOwner,
    pub(super) generation: u64,
    pub(super) raw_dns_route: Option<RawDnsRoute>,
    pub(super) endpoint: Arc<UdpEndpoint>,
    pub(super) queue_tx: mpsc::Sender<QueuedDatagram>,
    pub(super) flow_slots: Arc<Semaphore>,
    pub(super) _endpoint_permit: Option<OwnedSemaphorePermit>,
    pub(super) _connection_guard: Option<ActiveConnectionGuard>,
    pub(super) alive: AtomicBool,
    pub(super) memory: Option<Arc<super::budget::EntryMemory>>,
}

// Retiring is inline in every UDP table entry, not just entries with Host metadata.
#[cfg(all(test, target_os = "linux", target_pointer_width = "64"))]
const _: () = assert!(size_of::<EndpointEntry>() <= 208);

pub(super) enum EndpointEntry {
    Initializing(Arc<InitializingEndpoint>),
    Ready(Arc<ReadyEndpoint>),
    Retiring {
        generation: u64,
        owner: UdpFlowOwner,
        io: Option<Arc<RetirementIo>>,
        _packet_source: Option<SourceWork>,
        _memory: Option<Arc<super::budget::EntryMemory>>,
        native_terminal: observation::TerminalSlot,
    },
}

impl EndpointEntry {
    pub(super) fn generation(&self) -> u64 {
        match self {
            Self::Initializing(entry) => entry.generation,
            Self::Ready(entry) => entry.generation,
            Self::Retiring { generation, .. } => *generation,
        }
    }

    pub(super) fn owner(&self) -> UdpFlowOwner {
        match self {
            Self::Initializing(entry) => entry.owner,
            Self::Ready(entry) => entry.owner,
            Self::Retiring { owner, .. } => *owner,
        }
    }

    pub(super) fn matches_identity(&self, generation: u64, token: u32) -> bool {
        self.generation() == generation && self.owner().token == token
    }

    pub(super) fn retire(&self, fence_peer: bool) -> Option<uuid::Uuid> {
        match self {
            Self::Initializing(_) => None,
            Self::Ready(entry) => {
                entry.alive.store(false, Ordering::Release);
                entry.endpoint.kill(fence_peer);
                entry.endpoint.take_tracker_id()
            }
            Self::Retiring { .. } => None,
        }
    }
}

/// Result of the synchronous reservation performed by the UDP receive loop.
/// `Initializing` owns the first packet and the slow-path permit; all other
/// variants have released the permit before returning to the receive loop.
#[expect(
    clippy::large_enum_variant,
    reason = "the inline initializer lease avoids an allocation on each new flow"
)]
pub(in crate::control) enum EndpointReservation {
    Initializing(UdpInitLease),
    Enqueued,
    CapacityRejected,
    QueueFull,
    QueueClosed,
    #[cfg_attr(not(feature = "legacy-tc"), allow(dead_code))]
    IdentityMismatch,
}

#[cfg(any(feature = "legacy-tc", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::control) enum OwnedEnqueueError {
    IdentityMismatch,
    QueueFull,
    QueueClosed,
}

/// Owns an uncommitted Initializing incarnation. Dropping it transactionally
/// tombstones only this identity, closes followers, returns all permits, and
/// wakes reload waiters. It can never retire a newer entry for the key.
pub(in crate::control) struct UdpInitLease {
    pool: Arc<UdpEndpointPool>,
    pub(super) key: EndpointKey,
    generation: u64,
    owner: UdpFlowOwner,
    first: Option<QueuedDatagram>,
    _slow_permit: OwnedSemaphorePermit,
    cancellation: watch::Receiver<u64>,
    initializer: Arc<InitializingEndpoint>,
    _initializer_guard: UdpInitializerGuard,
    connection_guard: Option<ActiveConnectionGuard>,
    pub(in crate::control) packet_routing:
        Option<Box<crate::control::connection::routing::PacketRoutingSnapshot>>,
    pub(in crate::control) packet_dscp: Option<u8>,
    pub(in crate::control) packet_observation:
        Option<crate::control::connection::observation::ConnectionObservation>,
    committed: bool,
    packet_route: PacketRouteSlot,
    packet_trace_id: Option<u32>,
}

const _: () = assert!(size_of::<UdpInitLease>() <= 544);

#[cfg(all(feature = "embedded", packet_datapath))]
impl UdpInitLease {
    pub(in crate::control) fn bind_bare_direct(
        &self,
        endpoint: &mut UdpEndpoint,
        published: &crate::control::PublishedGenerationHandle,
        snapshot: &crate::control::connection::routing::PacketRoutingSnapshot,
        mode: Option<&crate::mode::SharedModeState>,
        network: honk_outbound::util::NetworkEpoch,
    ) {
        if self.pool.bare_idle.is_none() || endpoint.is_source() || endpoint.target_is_domain {
            return;
        }
        let Some(memory) = &self.initializer.memory else {
            return;
        };
        endpoint.bare_direct = Some(Box::new(BareDirect {
            published: published.clone(),
            policy: snapshot.published.weak_routing_identity(),
            mode: mode
                .zip(snapshot.mode_state.as_ref())
                .map(|(shared, pinned)| (shared.clone(), pinned.revision())),
            network,
            memory: Arc::downgrade(memory),
            pool: Arc::downgrade(&self.pool),
        }));
    }

    pub(in crate::control) fn bind_app(&self, app: crate::control::uid::app::AppFlow) -> bool {
        let Some(memory) = &self.initializer.memory else {
            return false;
        };
        app.decision
            .bind_udp(crate::connection_tracker::CloseAction::Udp {
                pool: Arc::downgrade(&self.pool),
                scope: self.scope(),
                client: self.client_addr(),
                destination: self.original_dst(),
                token: self.decision_token(),
                generation: self.generation,
                packet_lineage: self.key.packet_lineage,
            });
        memory.app.set(app).is_ok() && self.still_initializing()
    }

    pub(in crate::control) fn app(&self) -> Option<&Arc<crate::control::uid::app::Decision>> {
        Some(&self.initializer.memory.as_ref()?.app.get()?.decision)
    }
}

impl UdpInitLease {
    pub(in crate::control) fn packet_source(&self) -> Option<&SourceWork> {
        self.initializer.packet_source.as_ref()
    }

    pub(in crate::control) fn packet_lineage(&self) -> Option<NonZeroU64> {
        self.key.packet_lineage
    }

    pub(in crate::control) fn set_packet_trace_id(&mut self, trace_id: Option<u32>) {
        self.packet_trace_id =
            trace_id.filter(|id| *id != 0 && *id != honk_ebpf_common::ROUTE_TRACE_LOST);
    }

    pub(in crate::control) fn packet_trace_id(&self) -> Option<u32> {
        self.packet_trace_id
    }

    pub(in crate::control) fn set_packet_route(&mut self, capture: PacketRouteSlot) {
        self.packet_route = capture;
    }

    pub(in crate::control) fn take_packet_route(&mut self) -> PacketRouteSlot {
        std::mem::replace(&mut self.packet_route, PacketRouteSlot::ABSENT)
    }

    pub(in crate::control) fn set_native_flow(
        &self,
        flow: Option<Arc<crate::observe::flows::FlowGuard>>,
    ) -> Option<observation::SharedTerminal> {
        let flow = flow?;
        #[cfg(target_os = "linux")]
        let packet_budget = self.pool.memory_budget.as_ref().filter(|_| {
            self.pool.bare_idle.is_some()
                || self
                    .packet_source()
                    .is_some_and(|source| source.owner().is_local())
        });
        #[cfg(all(packet_datapath, not(target_os = "linux")))]
        let packet_budget = self.pool.memory_budget.as_ref();
        let terminal = self.initializer.native_terminal.get_or_init(
            &flow,
            &self.pool,
            #[cfg(packet_datapath)]
            packet_budget,
        )?;
        if !packet_binding_active(self.packet_source()) {
            terminal.outcome(UdpTerminal::IntentionalRetirement);
        }
        if let Some(mut entry) = self.pool.endpoints.get_mut(&self.key) {
            if let EndpointEntry::Retiring {
                generation,
                owner,
                native_terminal,
                ..
            } = entry.value_mut()
                && *generation == self.generation
                && *owner == self.owner
            {
                *native_terminal = observation::TerminalSlot::new(Some(Arc::clone(&terminal)));
            }
        } else {
            flow.mark_gap(honk_outbound::runtime::flow_observation::GapReason::RetirementOwnerLost);
        }
        Some(terminal)
    }

    pub(in crate::control) fn native_terminal(&self) -> Option<observation::SharedTerminal> {
        self.initializer.native_terminal.get().cloned()
    }

    pub(in crate::control) fn scope(&self) -> ScopeId {
        self.key.scope
    }

    pub(in crate::control) fn client_addr(&self) -> SocketAddr {
        SocketAddr::new(self.key.client_ip(), self.key.client_port)
    }

    pub(in crate::control) fn original_dst(&self) -> SocketAddr {
        SocketAddr::new(self.key.dst_ip(), self.key.dst_port)
    }

    pub(in crate::control) fn generation(&self) -> u64 {
        self.generation
    }

    pub(in crate::control) fn decision_token(&self) -> u32 {
        self.owner.token
    }

    pub(in crate::control) fn owner(&self) -> UdpFlowOwner {
        self.owner
    }

    pub(in crate::control) fn raw_dns_route(&self) -> Option<RawDnsRoute> {
        self.initializer.raw_dns_route.clone()
    }

    #[cfg(test)]
    pub(in crate::control) fn cancellation(&self) -> watch::Receiver<u64> {
        self.cancellation.clone()
    }

    #[cfg(feature = "legacy-tc")]
    pub(in crate::control) fn initialization_cancelled(&self) -> bool {
        !self.pool.initialization_epoch_is(self.initializer.epoch)
    }

    pub(in crate::control) fn wait_cancellation(
        &self,
    ) -> impl Future<Output = ()> + Send + 'static {
        let mut epoch = self.cancellation.clone();
        let initializer = Arc::clone(&self.initializer);
        async move {
            tokio::select! {
                _ = epoch.changed() => {}
                _ = initializer.cancelled() => {}
            }
        }
    }

    pub(in crate::control) fn set_connection_guard(&mut self, guard: ActiveConnectionGuard) {
        debug_assert!(self.connection_guard.is_none());
        self.connection_guard = Some(guard);
    }

    /// Bind the finalized transport winner (NodeId) to this Initializing
    /// generation after speculative preparation drains and before endpoint
    /// setup. Returns false when a newer generation or death/cancel path
    /// retired this entry.
    pub(in crate::control) fn bind_selected(
        &self,
        node_id: uuid::Uuid,
        evidence: Option<Arc<UdpTrafficEvidence>>,
    ) -> bool {
        let _binding_gate = self.pool.node_binding_gate.lock();
        let Some(entry) = self.pool.endpoints.get(&self.key) else {
            return false;
        };
        match entry.value() {
            EndpointEntry::Initializing(initializing)
                if initializing.generation == self.generation
                    && initializing.owner == self.owner =>
            {
                initializing.bind_selected_node(node_id, evidence);
                true
            }
            _ => false,
        }
    }

    /// Clear the finalized winner's binding if it becomes ineligible before
    /// endpoint setup. This generation will retire; no later candidate rebinds.
    pub(in crate::control) fn clear_selected_node(&self) {
        let Some(entry) = self.pool.endpoints.get(&self.key) else {
            return;
        };
        if let EndpointEntry::Initializing(initializing) = entry.value()
            && initializing.generation == self.generation
            && initializing.owner == self.owner
        {
            initializing.clear_selected_node();
        }
    }

    /// True while this lease still owns the map's Initializing entry. Used as
    /// the post-bind / post-dial eligibility check so a death that won the
    /// race cannot proceed to dial or application send.
    pub(in crate::control) fn still_initializing(&self) -> bool {
        let Some(entry) = self.pool.endpoints.get(&self.key) else {
            return false;
        };
        matches!(
            entry.value(),
            EndpointEntry::Initializing(initializing)
                if initializing.generation == self.generation
                    && initializing.owner == self.owner
        )
    }

    pub(in crate::control) fn take_queue_receiver(&self) -> Option<mpsc::Receiver<QueuedDatagram>> {
        let entry = self.pool.endpoints.get(&self.key)?;
        match entry.value() {
            EndpointEntry::Initializing(initializing)
                if initializing.generation == self.generation
                    && initializing.owner == self.owner =>
            {
                initializing.take_receiver()
            }
            _ => None,
        }
    }

    pub(in crate::control) fn first_payload(&self) -> Bytes {
        self.first
            .as_ref()
            .expect("uncommitted UDP lease must retain its first datagram")
            .data
            .clone()
            .into_payload()
    }

    pub(in crate::control) fn take_first(&mut self) -> Option<QueuedDatagram> {
        self.first.take()
    }

    /// Replace the occupied Initializing entry in place. This is deliberately
    /// not an insert-after-lookup: a cancelled/old initializer cannot publish
    /// over a newer incarnation.
    pub(in crate::control) fn commit_ready(&mut self, endpoint: Arc<UdpEndpoint>) -> bool {
        if endpoint.packet_source().map(SourceWork::identity)
            != self.packet_source().map(SourceWork::identity)
        {
            return false;
        }
        if let EndpointTransport::Source(source) = &endpoint.transport
            && source.scope() != self.key.scope
        {
            return false;
        }
        // Keep the map-entry → epoch-gate order shared with reservation. The
        // cancellation path takes only the epoch gate, so it cannot form a
        // map/gate cycle and neither guard crosses an await.
        let mut occupied = match self.pool.endpoints.entry(self.key) {
            dashmap::mapref::entry::Entry::Occupied(occupied) => occupied,
            dashmap::mapref::entry::Entry::Vacant(_) => return false,
        };
        let _epoch_gate = self.pool.initialization_epoch.lock();
        if self.pool.terminal.load(Ordering::Acquire) || self.initializer.epoch != *_epoch_gate {
            return false;
        }
        if !packet_binding_active(self.packet_source()) {
            // The peer's scope can close before its pool retirement reaches this entry.
            if let Some(terminal) = self.initializer.native_terminal.get() {
                terminal.outcome(UdpTerminal::IntentionalRetirement);
            }
            return false;
        }
        let initializing = match occupied.get() {
            EndpointEntry::Initializing(initializing)
                if initializing.generation == self.generation
                    && initializing.owner == self.owner =>
            {
                Arc::clone(initializing)
            }
            _ => return false,
        };
        let Some(endpoint_permit) = initializing.take_endpoint_permit() else {
            return false;
        };
        let endpoint_permit = if endpoint.is_source() {
            if !endpoint.commit_source_binding(endpoint_permit) {
                return false;
            }
            None
        } else {
            Some(endpoint_permit)
        };
        occupied.insert(EndpointEntry::Ready(Arc::new(ReadyEndpoint {
            generation: self.generation,
            owner: self.owner,
            endpoint,
            queue_tx: initializing.queue_tx.clone(),
            flow_slots: initializing.flow_slots.clone(),
            _endpoint_permit: endpoint_permit,
            _connection_guard: self.connection_guard.take(),
            alive: AtomicBool::new(true),
            raw_dns_route: initializing.raw_dns_route.clone(),
            memory: initializing.memory.clone(),
        })));
        // Publish the receive identity only after Ready is installed, still under the shard guard.
        if let EndpointEntry::Ready(ready) = occupied.get()
            && let EndpointTransport::Source(view) = &ready.endpoint.transport
        {
            view.publish();
        }
        self.committed = true;
        true
    }

    /// Retire a direct or blocked staged flow after its terminal conn_state is
    /// published. The exact tombstone prevents this tuple from being reused
    /// until the removal worker acknowledges the kernel handoff. A reload that
    /// cancelled initialization after the backend committed still hands off:
    /// the userspace retirement path cannot reclaim a finished kernel state.
    #[cfg(any(feature = "legacy-tc", test))]
    pub(in crate::control) fn commit_kernel_handoff(&mut self) -> bool {
        let mut occupied = match self.pool.endpoints.entry(self.key) {
            dashmap::mapref::entry::Entry::Occupied(occupied) => occupied,
            dashmap::mapref::entry::Entry::Vacant(_) => return false,
        };
        let _epoch_gate = self.pool.initialization_epoch.lock();
        if self.pool.terminal.load(Ordering::Acquire) {
            return false;
        }
        if !matches!(
            occupied.get(),
            EndpointEntry::Initializing(initializing)
                if initializing.generation == self.generation
                    && initializing.owner == self.owner
        ) {
            return false;
        }
        self.pool.active_retirements.fetch_add(1, Ordering::AcqRel);
        let entry = occupied.insert(EndpointEntry::Retiring {
            generation: self.generation,
            owner: self.owner,
            io: None,
            _packet_source: self.packet_source().cloned(),
            _memory: self.initializer.memory.clone(),
            native_terminal: observation::TerminalSlot::new(
                self.initializer.native_terminal.get().cloned(),
            ),
        });
        drop(occupied);
        let conn_id = entry.retire(false);
        drop(entry);
        drop(self.first.take());
        drop(self.connection_guard.take());
        self.pool.notify_removed(EndpointRemoval {
            scope: self.key.scope,
            packet_lineage: self.key.packet_lineage,
            client: SocketAddr::new(self.key.client_ip(), self.key.client_port),
            dst: SocketAddr::new(self.key.dst_ip(), self.key.dst_port),
            conn_id,
            reason: RemovalReason::KernelHandoff,
            owner: self.owner,
            generation: self.generation,
        });
        self.committed = true;
        true
    }
}

impl Drop for UdpInitLease {
    fn drop(&mut self) {
        if !self.committed {
            drop(self.first.take());
            drop(self.connection_guard.take());
            self.pool
                .retire_if_same(self.key, self.owner.token, self.generation);
        }
    }
}

struct UdpInitializerGuard {
    pool: Arc<UdpEndpointPool>,
}

#[cfg(test)]
#[derive(Debug)]
pub(super) struct ReservationPublicationHook {
    pub(super) published: Arc<std::sync::Barrier>,
    pub(super) resume: Arc<std::sync::Barrier>,
}
#[cfg(test)]
#[derive(Debug)]
pub(super) struct ReservationGateHook {
    pub(super) entered: Arc<std::sync::Barrier>,
    pub(super) resume: Arc<std::sync::Barrier>,
}

pub(in crate::control) struct BoundPacket<'a> {
    pool: &'a UdpEndpointPool,
    entry: Option<dashmap::mapref::one::Ref<'a, EndpointKey, EndpointEntry>>,
}

impl BoundPacket<'_> {
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(in crate::control) fn app(&self) -> Option<&Arc<crate::control::uid::app::Decision>> {
        let memory = match self.entry.as_deref()? {
            EndpointEntry::Initializing(init) => &init.memory,
            EndpointEntry::Ready(ready) => &ready.memory,
            EndpointEntry::Retiring { .. } => return None,
        };
        Some(&memory.as_ref()?.app.get()?.decision)
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(in crate::control) fn is_bare_direct(&self) -> bool {
        matches!(
            self.entry.as_deref(),
            Some(EndpointEntry::Ready(ready)) if ready.endpoint.bare_direct.is_some()
        )
    }

    pub(in crate::control) fn needs_initialization(&self) -> bool {
        matches!(
            self.entry.as_deref(),
            None | Some(EndpointEntry::Initializing(_))
        ) && !self.pool.terminal.load(Ordering::Acquire)
    }
    pub(in crate::control) fn enqueue<'a>(
        self,
        data: DatagramPayload<'a>,
        raw_dns_route: Option<RawDnsRoute<&str>>,
        enqueued_at: u32,
        stats: &StatsManager,
        initializing_epoch: Option<u64>,
        auxiliary: Option<&AuxiliaryWork>,
    ) -> Result<(EndpointReservation, bool), DatagramPayload<'a>> {
        if self.pool.terminal.load(Ordering::Acquire) {
            stats.record_udp_queue_closed();
            return Ok((EndpointReservation::QueueClosed, false));
        }
        let Some(entry) = self.entry else {
            return Err(data);
        };
        if auxiliary.is_some_and(|work| !work.is_active()) {
            stats.record_udp_queue_closed();
            return Ok((EndpointReservation::QueueClosed, false));
        }
        let ready = matches!(entry.value(), EndpointEntry::Ready(_));
        let (result, identity) = match entry.value() {
            EndpointEntry::Initializing(initializing) => {
                let Some(epoch) = initializing_epoch else {
                    return Err(data);
                };
                if initializing.raw_dns_route.as_ref().map(RawDnsRoute::as_ref) != raw_dns_route {
                    return Ok((EndpointReservation::IdentityMismatch, false));
                }
                let gate = self.pool.initialization_epoch.lock();
                if initializing.epoch != epoch || *gate != epoch {
                    stats.record_udp_queue_closed();
                    return Ok((EndpointReservation::QueueClosed, false));
                }
                drop(gate);
                (
                    self.pool
                        .enqueue_at(
                            &initializing.queue_tx,
                            &initializing.flow_slots,
                            data,
                            enqueued_at,
                            stats,
                            initializing.native_terminal.get(),
                        )
                        .unwrap_or(EndpointReservation::QueueClosed),
                    (initializing.owner.token, initializing.generation),
                )
            }
            EndpointEntry::Ready(ready)
                if ready.alive.load(Ordering::Acquire)
                    && !ready.endpoint.dead.load(Ordering::Acquire) =>
            {
                if ready.raw_dns_route.as_ref().map(RawDnsRoute::as_ref) != raw_dns_route {
                    return Ok((EndpointReservation::IdentityMismatch, false));
                }
                (
                    self.pool
                        .enqueue_at(
                            &ready.queue_tx,
                            &ready.flow_slots,
                            data,
                            enqueued_at,
                            stats,
                            ready.endpoint.native.terminal(),
                        )
                        .unwrap_or(EndpointReservation::QueueClosed),
                    (ready.owner.token, ready.generation),
                )
            }
            EndpointEntry::Ready(ready) => {
                stats.record_udp_queue_closed();
                (
                    EndpointReservation::QueueClosed,
                    (ready.owner.token, ready.generation),
                )
            }
            EndpointEntry::Retiring { .. } => {
                stats.record_udp_queue_closed();
                return Ok((EndpointReservation::QueueClosed, false));
            }
        };
        if matches!(result, EndpointReservation::QueueClosed) {
            let key = *entry.key();
            drop(entry);
            self.pool.retire_if_same(key, identity.0, identity.1);
        }
        Ok((result, ready))
    }
}

impl UdpEndpointPool {
    #[cfg(test)]
    fn pause_before_reservation_gate(&self) {
        let hook = self.reservation_gate_hook.lock().clone();
        if let Some(hook) = hook {
            hook.entered.wait();
            hook.resume.wait();
        }
    }

    #[cfg(test)]
    pub(super) fn set_reservation_gate_hook(&self, hook: Option<Arc<ReservationGateHook>>) {
        *self.reservation_gate_hook.lock() = hook;
    }
}

impl UdpInitializerGuard {
    fn new(pool: Arc<UdpEndpointPool>) -> Self {
        pool.active_initializers.fetch_add(1, Ordering::AcqRel);
        Self { pool }
    }
}

impl Drop for UdpInitializerGuard {
    fn drop(&mut self) {
        if self.pool.active_initializers.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.pool.initializers_empty.notify_waiters();
        }
    }
}

impl UdpEndpointPool {
    #[cfg(test)]
    pub(super) fn set_reservation_publication_hook(
        &self,
        hook: Option<Arc<ReservationPublicationHook>>,
    ) {
        *self.reservation_publication_hook.lock() = hook;
    }

    #[cfg(test)]
    pub(super) fn pause_after_reservation_publication(&self) {
        let hook = self.reservation_publication_hook.lock().clone();
        if let Some(hook) = hook {
            hook.published.wait();
            hook.resume.wait();
        }
    }

    fn packet_accounting(
        &self,
        len: usize,
        flow_slots: &Arc<Semaphore>,
        enqueued_at: u32,
    ) -> Result<DatagramAccounting, PacketAdmissionError> {
        let flow_permit = flow_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| PacketAdmissionError::FlowQueueFull)?;
        let payload_bytes =
            u32::try_from(len).map_err(|_| PacketAdmissionError::GlobalPayloadFull)?;
        let global_payload_bytes = Arc::clone(&self.global_payload_bytes);
        if payload_bytes != 0 {
            let permit = global_payload_bytes
                .try_acquire_many(payload_bytes)
                .map_err(|_| PacketAdmissionError::GlobalPayloadFull)?;
            permit.forget();
        }
        Ok(DatagramAccounting {
            _flow_permit: flow_permit,
            global_payload_bytes,
            payload_bytes,
            enqueued_at,
        })
    }

    fn make_packet(
        &self,
        data: DatagramPayload<'_>,
        accounting: DatagramAccounting,
    ) -> Option<QueuedDatagram> {
        let data = match &self.memory_budget {
            Some(budget) => data.fund(budget)?.data,
            None => DatagramData::Payload(data.into_bytes()),
        };
        Some(QueuedDatagram { data, accounting })
    }

    fn enqueue_at<'a>(
        &self,
        sender: &mpsc::Sender<QueuedDatagram>,
        flow_slots: &Arc<Semaphore>,
        data: DatagramPayload<'a>,
        enqueued_at: u32,
        stats: &StatsManager,
        native_terminal: Option<&observation::SharedTerminal>,
    ) -> Result<EndpointReservation, DatagramPayload<'a>> {
        use mpsc::error::TrySendError;

        let slot = if sender.is_closed() {
            Err(TrySendError::Closed(()))
        } else {
            sender.try_reserve()
        };
        let permit = match slot {
            Ok(permit) => Some(permit),
            Err(TrySendError::Closed(())) => {
                stats.record_udp_queue_closed();
                if let Some(terminal) = native_terminal {
                    terminal.packet_drop("queue_closed");
                }
                return Err(data);
            }
            Err(TrySendError::Full(())) => None,
        };
        // Concurrent reservations can fill the channel before they acquire their flow credits.
        // Keep the original flow-before-payload rejection even in that window.
        let accounting = self.packet_accounting(data.as_slice().len(), flow_slots, enqueued_at);
        match (permit, accounting) {
            (Some(slot), Ok(accounting)) => {
                // Root memory is independent of the global retained-payload limit.
                let Some(packet) = self.make_packet(data, accounting) else {
                    return Ok(EndpointReservation::CapacityRejected);
                };
                slot.send(packet);
                stats.record_udp_queue_accepted();
                return Ok(EndpointReservation::Enqueued);
            }
            (_, Err(PacketAdmissionError::GlobalPayloadFull)) => {
                stats.record_udp_global_payload_full()
            }
            (_, Err(PacketAdmissionError::FlowQueueFull)) | (None, Ok(_)) => {
                stats.record_udp_flow_queue_full()
            }
        }
        if let Some(terminal) = native_terminal {
            terminal.packet_drop("queue_capacity");
        }
        Ok(EndpointReservation::QueueFull)
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_new_at(
        self: &Arc<Self>,
        vacant: dashmap::mapref::entry::VacantEntry<'_, EndpointKey, EndpointEntry>,
        data: DatagramPayload<'_>,
        owner: UdpFlowOwner,
        raw_dns_route: Option<RawDnsRoute<&str>>,
        expected_epoch: u64,
        slow_permit: OwnedSemaphorePermit,
        enqueued_at: u32,
        stats: &StatsManager,
        packet_source: Option<SourceWork>,
    ) -> EndpointReservation {
        if (raw_dns_route.is_some()
            || owner.is_stateless(vacant.key().client_port, vacant.key().dst_port))
            && owner.incarnation.is_some()
        {
            return EndpointReservation::IdentityMismatch;
        }
        let reservation_epoch = expected_epoch;
        #[cfg(test)]
        self.pause_before_reservation_gate();
        let epoch_gate = self.initialization_epoch.lock();
        if self.terminal.load(Ordering::Acquire) || reservation_epoch != *epoch_gate {
            stats.record_udp_queue_closed();
            return EndpointReservation::QueueClosed;
        }
        let cancellation = self.cancel_epoch.subscribe();
        let initializer_guard = UdpInitializerGuard::new(Arc::clone(self));
        drop(epoch_gate);
        let name_bytes = raw_dns_route.as_ref().map_or(0, |route| match route {
            RawDnsRoute::Group(name) | RawDnsRoute::FallbackGroup(name) => name.len(),
            RawDnsRoute::Direct(_) | RawDnsRoute::FallbackDirect(_) => 0,
        });
        let admission = self
            .endpoint_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))
            .and_then(|slot| {
                self.reserve_entry_memory(name_bytes)
                    .map(|memory| (slot, memory))
            });
        let (endpoint_permit, memory) = match admission {
            Ok(pair) => pair,
            Err(error) => {
                drop(vacant);
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
                ) && data.as_slice().len() <= self.global_payload_bytes.available_permits()
                {
                    self.evict_idle(reservation_epoch, name_bytes);
                }
                stats.record_udp_capacity_rejection();
                return EndpointReservation::CapacityRejected;
            }
        };
        let flow_slots = Arc::new(Semaphore::new(FLOW_QUEUE_CAPACITY));
        let accounting =
            match self.packet_accounting(data.as_slice().len(), &flow_slots, enqueued_at) {
                Ok(accounting) => accounting,
                Err(PacketAdmissionError::FlowQueueFull) => {
                    stats.record_udp_flow_queue_full();
                    return EndpointReservation::QueueFull;
                }
                Err(PacketAdmissionError::GlobalPayloadFull) => {
                    stats.record_udp_global_payload_full();
                    return EndpointReservation::QueueFull;
                }
            };
        let Some(first) = self.make_packet(data, accounting) else {
            stats.record_udp_capacity_rejection();
            return EndpointReservation::CapacityRejected;
        };
        #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
        let packet_source = {
            let mut packet_source = packet_source;
            if let Some(source) = &mut packet_source {
                let key = vacant.key();
                if let Err(error) = source.admit_udp_process(
                    SocketAddr::new(key.client_ip(), key.client_port),
                    SocketAddr::new(key.dst_ip(), key.dst_port),
                ) {
                    tracing::debug!(%error, "gateway Host UDP admission refused");
                    return EndpointReservation::IdentityMismatch;
                }
            }
            packet_source
        };
        let raw_dns_route = raw_dns_route.map(RawDnsRoute::into_owned);
        let (queue_tx, queue_rx) = mpsc::channel(FLOW_QUEUE_CAPACITY);
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let epoch_gate = self.initialization_epoch.lock();
        if self.terminal.load(Ordering::Acquire)
            || reservation_epoch != *epoch_gate
            || !packet_binding_active(packet_source.as_ref())
        {
            stats.record_udp_queue_closed();
            return EndpointReservation::QueueClosed;
        }
        let epoch = *epoch_gate;
        let initializer = Arc::new(InitializingEndpoint {
            owner,
            packet_source,
            generation,
            epoch,
            raw_dns_route,
            queue_tx,
            queue_rx: Mutex::new(Some(queue_rx)),
            flow_slots,
            endpoint_permit: Mutex::new(Some(endpoint_permit)),
            selected_node: Mutex::new(None),
            cancelled: AtomicBool::new(false),
            cancel_notify: Notify::new(),
            native_terminal: observation::InitializerTerminalSlot::new(),
            memory,
        });
        let key = *vacant.key();
        vacant.insert(EndpointEntry::Initializing(Arc::clone(&initializer)));
        drop(epoch_gate);
        self.foreign_replies.janitor_work.notify_one();
        #[cfg(test)]
        self.pause_after_reservation_publication();
        EndpointReservation::Initializing(UdpInitLease {
            pool: Arc::clone(self),
            key,
            generation,
            owner,
            first: Some(first),
            _slow_permit: slow_permit,
            cancellation,
            initializer,
            _initializer_guard: initializer_guard,
            connection_guard: None,
            packet_routing: None,
            packet_dscp: None,
            packet_observation: None,
            packet_route: PacketRouteSlot::ABSENT,
            packet_trace_id: None,
            committed: false,
        })
    }
    #[cfg(test)]
    /// Atomically reserve a cold tuple or synchronously enqueue onto its
    /// existing Initializing/Ready incarnation. No map or std-mutex guard is
    /// held across await because this entire operation is synchronous.
    pub(in crate::control) fn reserve_or_enqueue(
        self: &Arc<Self>,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        data: &[u8],
        slow_permit: OwnedSemaphorePermit,
        stats: &StatsManager,
    ) -> EndpointReservation {
        let expected_epoch = self.initialization_epoch();
        self.reserve_or_enqueue_at(
            scope,
            client,
            dst,
            data,
            None,
            UdpFlowOwner::new(0, None).expect("model UDP owner"),
            expected_epoch,
            slow_permit,
            queue_now(),
            stats,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) fn reserve_or_enqueue_at(
        self: &Arc<Self>,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        data: &[u8],
        raw_dns_route: Option<RawDnsRoute<&str>>,
        owner: UdpFlowOwner,
        expected_epoch: u64,
        slow_permit: OwnedSemaphorePermit,
        enqueued_at: u32,
        stats: &StatsManager,
    ) -> EndpointReservation {
        self.reserve_payload_or_enqueue_at(
            scope,
            client,
            dst,
            DatagramPayload::Borrowed(data),
            raw_dns_route,
            owner,
            expected_epoch,
            slow_permit,
            enqueued_at,
            stats,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) fn reserve_payload_or_enqueue_at(
        self: &Arc<Self>,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        mut data: DatagramPayload<'_>,
        raw_dns_route: Option<RawDnsRoute<&str>>,
        owner: UdpFlowOwner,
        expected_epoch: u64,
        slow_permit: OwnedSemaphorePermit,
        enqueued_at: u32,
        stats: &StatsManager,
        packet_source: Option<SourceWork>,
    ) -> EndpointReservation {
        self.reap_tasks();
        let key = EndpointKey::new(
            scope,
            client,
            dst,
            packet_source
                .as_ref()
                .and_then(SourceWork::optional_context)
                .map(|source| source.lineage),
        );
        if packet_source
            .as_ref()
            .is_some_and(|source| source.scope() != scope)
        {
            return EndpointReservation::IdentityMismatch;
        }
        loop {
            if self.terminal.load(Ordering::Acquire) {
                stats.record_udp_queue_closed();
                return EndpointReservation::QueueClosed;
            }
            match self.endpoints.entry(key) {
                dashmap::mapref::entry::Entry::Occupied(occupied) => {
                    if !packet_binding_active(packet_source.as_ref()) {
                        stats.record_udp_queue_closed();
                        return EndpointReservation::QueueClosed;
                    }
                    let entry = occupied.get();
                    let queue = match entry {
                        EndpointEntry::Initializing(initializing) => {
                            if initializing.owner != owner
                                || initializing.raw_dns_route.as_ref().map(RawDnsRoute::as_ref)
                                    != raw_dns_route
                            {
                                return EndpointReservation::IdentityMismatch;
                            }
                            let epoch_gate = self.initialization_epoch.lock();
                            if initializing.epoch != expected_epoch || *epoch_gate != expected_epoch
                            {
                                stats.record_udp_queue_closed();
                                return EndpointReservation::QueueClosed;
                            }
                            drop(epoch_gate);
                            Some((
                                &initializing.queue_tx,
                                &initializing.flow_slots,
                                initializing.native_terminal.get(),
                            ))
                        }
                        EndpointEntry::Ready(ready)
                            if ready.alive.load(Ordering::Acquire)
                                && !ready.endpoint.dead.load(Ordering::Acquire) =>
                        {
                            if ready.owner != owner
                                || ready.raw_dns_route.as_ref().map(RawDnsRoute::as_ref)
                                    != raw_dns_route
                            {
                                return EndpointReservation::IdentityMismatch;
                            }
                            Some((
                                &ready.queue_tx,
                                &ready.flow_slots,
                                ready.endpoint.native.terminal(),
                            ))
                        }
                        EndpointEntry::Ready(_) => None,
                        EndpointEntry::Retiring { .. } => {
                            stats.record_udp_queue_closed();
                            return EndpointReservation::QueueClosed;
                        }
                    };
                    if let Some((sender, slots, terminal)) = queue {
                        match self.enqueue_at(sender, slots, data, enqueued_at, stats, terminal) {
                            Ok(result) => return result,
                            Err(payload) => data = payload,
                        }
                    }
                    let (stale_token, stale_generation) = (entry.owner().token, entry.generation());
                    drop(occupied);
                    self.retire_if_same(key, stale_token, stale_generation);
                }
                dashmap::mapref::entry::Entry::Vacant(vacant) => {
                    return self.reserve_new_at(
                        vacant,
                        data,
                        owner,
                        raw_dns_route,
                        expected_epoch,
                        slow_permit,
                        enqueued_at,
                        stats,
                        packet_source,
                    );
                }
            }
        }
    }

    /// Admit a retained NFQUEUE allocation without duplicating its payload.
    /// A fresh call uses `None`; followers name the exact published generation.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) fn reserve_owned_or_enqueue(
        self: &Arc<Self>,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        data: Bytes,
        decision_token: u32,
        expected_generation: Option<u64>,
        slow_permit: OwnedSemaphorePermit,
        stats: &StatsManager,
    ) -> EndpointReservation {
        self.reserve_owned_or_enqueue_at(
            scope,
            client,
            dst,
            data,
            UdpFlowOwner::new(decision_token, None).expect("model UDP owner"),
            expected_generation,
            slow_permit,
            std::time::Instant::now(),
            stats,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(any(feature = "legacy-tc", test))]
    pub(in crate::control) fn reserve_owned_or_enqueue_at(
        self: &Arc<Self>,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        data: Bytes,
        owner: UdpFlowOwner,
        expected_generation: Option<u64>,
        slow_permit: OwnedSemaphorePermit,
        enqueued_at: std::time::Instant,
        stats: &StatsManager,
    ) -> EndpointReservation {
        let enqueued_at = queue_timestamp(enqueued_at);
        if self.terminal.load(Ordering::Acquire) {
            stats.record_udp_queue_closed();
            return EndpointReservation::QueueClosed;
        }
        if owner.token == 0 {
            return EndpointReservation::IdentityMismatch;
        }

        let key = EndpointKey::new(scope, client, dst, None);
        match self.endpoints.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(occupied) => {
                let Some(generation) = expected_generation else {
                    return if matches!(occupied.get(), EndpointEntry::Retiring { .. }) {
                        EndpointReservation::QueueClosed
                    } else {
                        EndpointReservation::IdentityMismatch
                    };
                };
                if occupied.get().generation() != generation || occupied.get().owner() != owner {
                    return EndpointReservation::IdentityMismatch;
                }
                match occupied.get() {
                    EndpointEntry::Initializing(initializing) => self
                        .enqueue_at(
                            &initializing.queue_tx,
                            &initializing.flow_slots,
                            DatagramPayload::Owned(data),
                            enqueued_at,
                            stats,
                            initializing.native_terminal.get(),
                        )
                        .unwrap_or(EndpointReservation::QueueClosed),
                    EndpointEntry::Ready(ready)
                        if ready.alive.load(Ordering::Acquire)
                            && !ready.endpoint.dead.load(Ordering::Acquire) =>
                    {
                        self.enqueue_at(
                            &ready.queue_tx,
                            &ready.flow_slots,
                            DatagramPayload::Owned(data),
                            enqueued_at,
                            stats,
                            ready.endpoint.native.terminal(),
                        )
                        .unwrap_or(EndpointReservation::QueueClosed)
                    }
                    EndpointEntry::Ready(_) | EndpointEntry::Retiring { .. } => {
                        stats.record_udp_queue_closed();
                        EndpointReservation::QueueClosed
                    }
                }
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                if expected_generation.is_some() {
                    return EndpointReservation::IdentityMismatch;
                }
                self.reserve_new_at(
                    vacant,
                    DatagramPayload::Owned(data),
                    owner,
                    None,
                    self.initialization_epoch(),
                    slow_permit,
                    enqueued_at,
                    stats,
                    None,
                )
            }
        }
    }

    /// Reconstruct an expired terminal Proxy cell from the same-token live
    /// initializer or Ready entry and return its generation with the enqueue.
    #[cfg(test)]
    pub(in crate::control) fn enqueue_owned_by_token(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        data: Bytes,
        decision_token: u32,
        stats: &StatsManager,
    ) -> Result<u64, OwnedEnqueueError> {
        self.enqueue_owned_by_token_at(
            scope,
            client,
            dst,
            data,
            UdpFlowOwner::new(decision_token, None).expect("model UDP owner"),
            std::time::Instant::now(),
            stats,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(any(feature = "legacy-tc", test))]
    pub(in crate::control) fn enqueue_owned_by_token_at(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        data: Bytes,
        owner: UdpFlowOwner,
        enqueued_at: std::time::Instant,
        stats: &StatsManager,
    ) -> Result<u64, OwnedEnqueueError> {
        let enqueued_at = queue_timestamp(enqueued_at);
        if owner.token == 0 {
            return Err(OwnedEnqueueError::IdentityMismatch);
        }
        if self.terminal.load(Ordering::Acquire) {
            stats.record_udp_queue_closed();
            return Err(OwnedEnqueueError::QueueClosed);
        }
        let Some(entry) = self
            .endpoints
            .get(&EndpointKey::new(scope, client, dst, None))
        else {
            return Err(OwnedEnqueueError::IdentityMismatch);
        };
        if entry.owner() != owner {
            return Err(OwnedEnqueueError::IdentityMismatch);
        }
        let (generation, result) = match entry.value() {
            EndpointEntry::Initializing(initializing) if initializing.owner == owner => (
                initializing.generation,
                self.enqueue_at(
                    &initializing.queue_tx,
                    &initializing.flow_slots,
                    DatagramPayload::Owned(data),
                    enqueued_at,
                    stats,
                    initializing.native_terminal.get(),
                )
                .unwrap_or(EndpointReservation::QueueClosed),
            ),
            EndpointEntry::Ready(ready)
                if ready.owner == owner
                    && ready.alive.load(Ordering::Acquire)
                    && !ready.endpoint.dead.load(Ordering::Acquire) =>
            {
                (
                    ready.generation,
                    self.enqueue_at(
                        &ready.queue_tx,
                        &ready.flow_slots,
                        DatagramPayload::Owned(data),
                        enqueued_at,
                        stats,
                        ready.endpoint.native.terminal(),
                    )
                    .unwrap_or(EndpointReservation::QueueClosed),
                )
            }
            EndpointEntry::Retiring { owner: current, .. } if *current == owner => {
                stats.record_udp_queue_closed();
                return Err(OwnedEnqueueError::QueueClosed);
            }
            _ => return Err(OwnedEnqueueError::IdentityMismatch),
        };
        match result {
            EndpointReservation::Enqueued => Ok(generation),
            EndpointReservation::QueueFull => Err(OwnedEnqueueError::QueueFull),
            EndpointReservation::QueueClosed => Err(OwnedEnqueueError::QueueClosed),
            EndpointReservation::Initializing(_)
            | EndpointReservation::CapacityRejected
            | EndpointReservation::IdentityMismatch => {
                unreachable!("enqueue-by-token returned an impossible reservation")
            }
        }
    }

    /// Receive-loop fast path: only a live Ready entry may be enqueued here.
    /// Initializing followers must take the slow admission path so they
    /// acquire the bounded slow permit before any payload copy/queue work.
    /// Closed entries are tombstoned by exact identity and reject the packet;
    /// the tuple remains fenced until the removal worker acknowledges cleanup.
    /// Terminal shutdown returns `QueueClosed` directly
    /// so the listener drops the datagram instead of attempting slow admission.
    #[cfg(test)]
    pub(in crate::control) fn fast_path_enqueue(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        data: &[u8],
        stats: &StatsManager,
    ) -> Option<EndpointReservation> {
        self.fast_path_enqueue_at(scope, client, dst, data, None, queue_now(), stats)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) fn fast_path_enqueue_at(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        data: &[u8],
        raw_dns_route: Option<RawDnsRoute<&str>>,
        enqueued_at: u32,
        stats: &StatsManager,
    ) -> Option<EndpointReservation> {
        self.fast_path_enqueue_payload_at(
            scope,
            client,
            dst,
            DatagramPayload::Borrowed(data),
            raw_dns_route,
            enqueued_at,
            stats,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) fn fast_path_enqueue_payload_at(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        data: DatagramPayload<'_>,
        raw_dns_route: Option<RawDnsRoute<&str>>,
        enqueued_at: u32,
        stats: &StatsManager,
        packet_lineage: Option<NonZeroU64>,
    ) -> Option<EndpointReservation> {
        self.bound_packet(scope, client, dst, packet_lineage)
            .enqueue(data, raw_dns_route, enqueued_at, stats, None, None)
            .ok()
            .map(|(reservation, _)| reservation)
    }

    pub(in crate::control) fn bound_packet(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        lineage: Option<NonZeroU64>,
    ) -> BoundPacket<'_> {
        BoundPacket {
            pool: self,
            entry: self
                .endpoints
                .get(&EndpointKey::new(scope, client, dst, lineage)),
        }
    }

    pub(in crate::control) fn close_packet_admission(&self) {
        self.terminal.store(true, Ordering::Release);
        // Each Ready sender holds its shard read lock through queue publication.
        // A write barrier on every shard joins those sends without removing owners before shutdown.
        self.endpoints.retain(|_, _| true);
    }

    #[cfg(test)]
    pub(in crate::control) fn get(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
    ) -> Option<Arc<UdpEndpoint>> {
        let entry = self
            .endpoints
            .get(&EndpointKey::new(scope, client, dst, None))?;
        match entry.value() {
            EndpointEntry::Ready(ready)
                if ready.alive.load(Ordering::Acquire)
                    && !ready.endpoint.dead.load(Ordering::Acquire) =>
            {
                Some(Arc::clone(&ready.endpoint))
            }
            _ => None,
        }
    }

    pub(in crate::control) fn initialization_epoch(&self) -> u64 {
        *self.initialization_epoch.lock()
    }

    pub(in crate::control) fn initialization_epoch_is(&self, expected: u64) -> bool {
        !self.terminal.load(Ordering::Acquire) && *self.initialization_epoch.lock() == expected
    }

    pub(super) fn advance_initialization_epoch(&self, terminal: bool) {
        // This synchronous gate is the cancellation linearization point. It
        // is shared with reservation publication and commit_ready, and is
        // released before waiting for leases to drop.
        let next = {
            let mut epoch = self.initialization_epoch.lock();
            if terminal {
                self.terminal.store(true, Ordering::Release);
            }
            *epoch = epoch
                .checked_add(1)
                .expect("UDP initializer epoch overflow");
            self.cancel_epoch.send_replace(*epoch);
            *epoch
        };
        debug_assert_ne!(next, 0);
    }

    pub(super) async fn wait_for_initializers(&self) -> bool {
        let wait = async {
            loop {
                if self.active_initializers.load(Ordering::Acquire) == 0 {
                    return;
                }
                let notified = self.initializers_empty.notified();
                if self.active_initializers.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .is_ok()
    }

    pub(in crate::control) fn spawn_slow_path<F>(&self, future: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut tasks = self.slow_tasks.lock();
        while let Some(result) = tasks.try_join_next() {
            if let Err(error) = result
                && !error.is_cancelled()
            {
                debug!("UDP slow-path task join failed: {}", error);
            }
        }
        if tasks.closed {
            return false;
        }
        let admitted = tasks.spawn(future, 0).is_ok();
        if admitted {
            self.foreign_replies.janitor_work.notify_one();
        }
        admitted
    }

    pub(in crate::control) async fn cancel_initializers_and_wait(&self) -> bool {
        self.advance_initialization_epoch(false);
        self.wait_for_initializers().await
    }
}
