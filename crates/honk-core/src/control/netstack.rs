//! Bounded L3 termination, not capture/classification or native continuation.
//!
//! One externally joined `PacketOwner` drives timers and queues complete IP packets, unless
//! validated endpoint start hands that right to one device-owned `PacketDriver`. That driver
//! can instead emit into already-reserved device storage. The original owner stays parked in
//! its joined task and resumes for actual finish or abandoned-driver cleanup. `OutputLease`
//! is a CPU-packet capability; both CPU and direct output retain their original scope credit
//! until actual I/O completion or explicit local disposal, never a fabricated NIC CQ.

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::Arc;
#[cfg(packet_datapath)]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use honk_datapath::ScopeId;
use honk_datapath::buffer::{FrameConfig, FrameLease, FrameLedger, TxClass};
#[cfg(target_os = "linux")]
use honk_netstack::wire::icmp::Quote;
use honk_netstack::{
    AcceptOpts, Config, CongestionControl, DropReason, FlowId, Mode, Ready, ReceiveOptions, Rx,
    RxMeta, SourceContext, Stack, StackStats, SynInfo, Transmit, TxCaps, UdpError,
};
use honk_quota::{MemoryBudget, MemoryReservation};
use parking_lot::{Mutex, MutexGuard};
use tokio::sync::Notify;

use super::sockets;

#[cfg(target_os = "linux")]
mod burst;
#[cfg(packet_datapath)]
mod device;
#[cfg(packet_datapath)]
use device::CAPTURE_CONTROL_FRAMES;
#[cfg(packet_datapath)]
pub use device::capture_scope_with_output;
#[cfg(packet_datapath)]
pub(in crate::control) mod direct_reply;
#[cfg(target_os = "linux")]
mod fragment_peer;
#[cfg(packet_datapath)]
pub(crate) mod local;
#[cfg(target_os = "linux")]
mod physical;
mod realm;
mod realm_receive;
mod slot_index;
use slot_index::SlotIndex;
#[cfg(packet_datapath)]
pub(in crate::control) mod remote;
#[cfg(target_os = "linux")]
pub(crate) use self::{
    auxiliary::auxiliary_scope,
    physical::{CAPTURE_WIDE_BULK_FRAMES, PhysicalPacket, RealmRxBatch, SCOPE_BULK_TIERS},
    realm::{capture_realm_for_workers, capture_tun_realm},
};

#[cfg(target_os = "linux")]
pub(crate) fn congestion_control(
    cc: honk_config::datapath::TcpCongestionControl,
) -> CongestionControl {
    match cc {
        honk_config::datapath::TcpCongestionControl::Cubic => CongestionControl::Cubic,
        honk_config::datapath::TcpCongestionControl::Bbr => CongestionControl::Bbr,
    }
}
#[cfg(packet_datapath)]
pub(in crate::control) use self::remote::{RemoteCounters, RemoteProgress};
#[cfg(target_os = "linux")]
pub(in crate::control) use self::source::gateway::GatewayDnsQuery;
#[cfg(target_os = "linux")]
use self::{
    fragment_peer::FragmentPeer,
    physical::{PeerCapacity, PeerTables, PhysicalState, Reassembled, output_obligation},
};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use realm::capture_realm;
use realm::{HalfOpenHold, RealmResources};
pub(crate) use realm::{PacketRealm, PacketRealmPlan, TcpClaim};

mod auxiliary;
#[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
mod host;
use auxiliary::Auxiliary;
pub(crate) use auxiliary::AuxiliaryWork;
mod source;
pub use source::HostIngress;
pub(in crate::control) use source::ProcessMeta;
pub(in crate::control) use source::SourceWork;
use source::Sources;

mod stream;
#[cfg(packet_datapath)]
pub(crate) use self::{
    device::{CAPTURE_MEMORY, TunOutput},
    stream::stream_error,
};
pub use stream::{FlowIo, FlowRetirement};

#[cfg(test)]
pub(crate) mod tests;

type Received = (
    Rx,
    super::packet_endpoint::PacketReceive,
    Option<SourceWork>,
);

const BATCH: usize = 64;
// Budget refunds in another scope have no protocol event in this Stack.
const READINESS_FALLBACK: std::time::Duration = std::time::Duration::from_millis(100);

#[cfg(all(target_os = "linux", test))]
pub(crate) fn capture_scope(
    mtu: u32,
    realms: usize,
    bulk_frames: usize,
    budget: &Arc<MemoryBudget>,
) -> anyhow::Result<(PacketScope, PacketOwner)> {
    capture_scope_with_output(
        mtu,
        realms,
        bulk_frames,
        usize::try_from(mtu.max(1280))?,
        TxCaps::NONE,
        CongestionControl::Cubic,
        budget,
    )
}

/// Fixed metadata and frame ceilings for one scope, all funded by the supplied shared budget.
#[derive(Clone, Copy, Debug)]
pub struct RuntimeLimits {
    pub max_slots: usize,
    pub control_frames: usize,
    pub bulk_frames: usize,
    pub max_waiters: usize,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            max_slots: 4096,
            control_frames: 16,
            bulk_frames: 64,
            max_waiters: 256,
        }
    }
}

#[derive(Clone)]
pub struct PacketScope(Arc<Shared>);

impl fmt::Debug for PacketScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketScope")
            .field("scope", &self.scope())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub(crate) struct DirectRelayOwner {
    pub(in crate::control) runtime: tokio::runtime::Handle,
    pub(in crate::control) fence: Arc<DirectRelayFence>,
}

const RELAY_CLOSED: usize = 1 << (usize::BITS - 1);

pub(crate) struct DirectRelayFence {
    state: AtomicUsize,
    changed: Notify,
    _memory: MemoryReservation,
}

pub(in crate::control) struct DirectRelayLease(Arc<DirectRelayFence>);

#[cfg(packet_datapath)]
pub(in crate::control) struct TunReplyCtx<'a> {
    inner: &'a mut Inner,
    scope: &'a PacketScope,
    waiters: &'a mut Vec<Waker>,
}

#[cfg(packet_datapath)]
impl TunReplyCtx<'_> {
    pub(in crate::control) fn reborrow(&mut self) -> TunReplyCtx<'_> {
        TunReplyCtx {
            inner: self.inner,
            scope: self.scope,
            waiters: self.waiters,
        }
    }
}

impl Drop for DirectRelayLease {
    fn drop(&mut self) {
        if self.0.state.fetch_sub(1, Ordering::AcqRel) == RELAY_CLOSED + 1 {
            self.0.changed.notify_waiters();
        }
    }
}

#[cfg(any(packet_datapath, test))]
impl DirectRelayFence {
    pub(crate) fn new(budget: &Arc<MemoryBudget>) -> io::Result<Arc<Self>> {
        let memory = budget
            .reserve(size_of::<Self>() + 2 * size_of::<usize>())
            .ok_or_else(capacity)?;
        Ok(Arc::new(Self {
            state: AtomicUsize::new(0),
            changed: Notify::new(),
            _memory: memory,
        }))
    }

    pub(crate) fn close(&self) {
        let previous = self.state.fetch_or(RELAY_CLOSED, Ordering::AcqRel);
        if previous != 0 && previous & RELAY_CLOSED == 0 {
            self.changed.notify_waiters();
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn join_closed(&self) {
        loop {
            let notified = self.changed.notified();
            if self.state.load(Ordering::Acquire) == RELAY_CLOSED {
                return;
            }
            notified.await;
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn close_and_join(&self) {
        self.close();
        self.join_closed().await;
    }
}

impl DirectRelayFence {
    pub(in crate::control) fn try_join_lease(self: &Arc<Self>) -> Option<DirectRelayLease> {
        self.state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state < RELAY_CLOSED - 1).then(|| state + 1)
            })
            .ok()?;
        Some(DirectRelayLease(Arc::clone(self)))
    }

    /// Wait while holding an active join lease. Calls after closure return immediately.
    pub(in crate::control) async fn wait_closed(&self) {
        let notified = self.changed.notified();
        if self.state.load(Ordering::Acquire) & RELAY_CLOSED == 0 {
            notified.await;
        }
    }
}

fn packet_source(packet: &[u8]) -> Option<IpAddr> {
    honk_netstack::wire::packet_addresses(packet)
        .ok()
        .map(|(source, _)| source)
}

struct Shared {
    scope: ScopeId,
    project_dns: bool,
    worker: usize,
    workers: usize,
    #[cfg(packet_datapath)]
    device: device::DeviceBindings,
    budget: Arc<MemoryBudget>,
    auxiliary: Option<Arc<Auxiliary>>,
    inner: Mutex<ScopeState>,
    // Mirrors only the stack in this mutex, not a physical worker's private Stack.
    stack_present: AtomicBool,
    // Host binding is one-way. Publish it under the scope lock before handing off the driver.
    is_host: AtomicBool,
    tcp_capacity_saturated: AtomicBool,
    #[cfg(packet_datapath)]
    local: OnceLock<Box<local::LocalShared>>,
    owner_wake: Notify,
    #[cfg(test)]
    startup_pause: Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    // Includes the Arc allocation, shared state and the frame-independent arrays.
    _metadata: MemoryReservation,
}

// Only TcpNew installs this stamp. A retransmission and a queued application
// must both spend the original SYN's time, on the original network.
enum BareSyn {
    Pending(Instant, honk_outbound::util::NetworkEpoch),
    Held(Instant, honk_outbound::util::NetworkEpoch),
}

struct FlowSlot {
    id: FlowId,
    client: SocketAddr,
    destination: SocketAddr,
    app_open: bool,
    #[cfg(packet_datapath)]
    driver_owned: bool,
    close_pending: bool,
    retiring: bool,
    outputs: usize,
    #[cfg(target_os = "linux")]
    peer_cell: Option<usize>,
    rx: Option<Waker>,
    tx: Option<Waker>,
    retire: Option<(u64, Waker)>,
    callback: Option<RetirementCallback>,
    syn: Option<BareSyn>,
    accepted: bool,
    rx_admitted: bool,
    routing: Option<super::packet_endpoint::EndpointAdmission>,
    process: Option<ProcessMeta>,
    source_mac: Option<[u8; 6]>,
    source: Option<SourceContext>,
}

impl FlowSlot {
    fn new(id: FlowId, client: SocketAddr, destination: SocketAddr) -> Self {
        Self {
            id,
            client,
            destination,
            app_open: true,
            #[cfg(packet_datapath)]
            driver_owned: false,
            close_pending: false,
            retiring: false,
            outputs: 0,
            #[cfg(target_os = "linux")]
            peer_cell: None,
            rx: None,
            tx: None,
            retire: None,
            callback: None,
            syn: None,
            accepted: false,
            rx_admitted: false,
            routing: None,
            process: None,
            source_mac: None,
            source: None,
        }
    }
}

struct RetirementCallback {
    callback: Box<dyn FnOnce() + Send>,
    _memory: MemoryReservation,
}

#[derive(Clone, Copy)]
struct OutputTarget {
    slot: Option<usize>,
    address: IpAddr,
}

#[derive(Clone, Copy)]
struct Queued {
    #[cfg(packet_datapath)]
    tun_staged: bool,
    lease: FrameLease,
    tx: Transmit,
    class: TxClass,
}

#[derive(Clone, Copy)]
struct QueuedOwner {
    lease: FrameLease,
    source: Option<SourceContext>,
    flow: Option<FlowId>,
    class: TxClass,
}

impl From<Queued> for QueuedOwner {
    fn from(q: Queued) -> Self {
        Self {
            lease: q.lease,
            source: q.tx.source,
            flow: q.tx.flow,
            class: q.class,
        }
    }
}

/// The one mutex-protected authority for who may drive this scope and whom mutations wake.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rights {
    /// The original PacketOwner drives (ordinary, or reclaimed after a driver).
    Task,
    /// The unique PacketDriver drives; the original owner is parked.
    Driven,
    /// The driver irrevocably returned after actual finish.
    Returned,
    /// The driver disappeared without a successful return.
    Abandoned,
}

struct Custody {
    #[cfg(packet_datapath)]
    local_tcp: Option<local::TcpPins>,
    worker: usize,
    rights: Rights,
    source_work: Sources,
    resources: Option<Arc<RealmResources>>,
    capture_admission: Option<Arc<std::sync::atomic::AtomicBool>>,
    closing: bool,
    aborted: bool,
    finished: bool,
}

#[allow(
    clippy::large_enum_variant,
    reason = "the scope funds its shared protocol inline until the device takes it"
)]
enum ScopeState {
    Shared(Inner),
    #[cfg(packet_datapath)]
    Local(Custody),
}

impl ScopeState {
    fn active(&self) -> Option<&Inner> {
        match self {
            Self::Shared(inner) => Some(inner),
            #[cfg(packet_datapath)]
            Self::Local(_) => None,
        }
    }
    fn active_mut(&mut self) -> Option<&mut Inner> {
        match self {
            Self::Shared(inner) => Some(inner),
            #[cfg(packet_datapath)]
            Self::Local(_) => None,
        }
    }
    fn set_accepting(&mut self, _scope: &PacketScope, open: bool) -> io::Result<()> {
        match self {
            Self::Shared(inner) => inner.stack.as_mut().ok_or_else(closed)?.set_accepting(open),
            #[cfg(packet_datapath)]
            Self::Local(_) => _scope.0.local.get().expect("local owner").accepting(open),
        }
        Ok(())
    }

    fn device_wake(&mut self) -> Option<Option<Waker>> {
        (self.rights == Rights::Driven).then(|| self.active_mut().and_then(Inner::take_output_wake))
    }
}

impl std::ops::Deref for ScopeState {
    type Target = Custody;
    fn deref(&self) -> &Custody {
        match self {
            Self::Shared(s) => &s.custody,
            #[cfg(packet_datapath)]
            Self::Local(c) => c,
        }
    }
}
impl std::ops::DerefMut for ScopeState {
    fn deref_mut(&mut self) -> &mut Custody {
        match self {
            Self::Shared(s) => &mut s.custody,
            #[cfg(packet_datapath)]
            Self::Local(c) => c,
        }
    }
}

struct Inner {
    protocol: ProtocolCore,
    custody: Custody,
    #[cfg(packet_datapath)]
    tun_payload: Option<Box<honk_netstack::TcpPayload>>,
    #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
    host_process: Option<host::HostProcessBinding>,
    #[cfg(target_os = "linux")]
    local_peers: Option<local::LocalPeers>,
    local_owner: bool,
    output_waker: Option<Waker>,
    endpoint_prepared: bool,
    bare_stats: Option<Arc<crate::stats::StatsManager>>,
}

impl std::ops::Deref for Inner {
    type Target = ProtocolCore;
    fn deref(&self) -> &ProtocolCore {
        &self.protocol
    }
}

impl std::ops::DerefMut for Inner {
    fn deref_mut(&mut self) -> &mut ProtocolCore {
        &mut self.protocol
    }
}

struct ProtocolCore {
    #[cfg(target_os = "linux")]
    physical: PhysicalState,
    #[cfg(packet_datapath)]
    local_pending: Vec<FlowId>,
    stack: Option<Stack>,
    ledger: FrameLedger<Option<FlowId>>,
    frames: Box<[Option<Box<[u8]>>]>,
    output_peers: Box<[Option<IpAddr>]>,
    queue: Box<[Option<Queued>]>,
    head: usize,
    queued: usize,
    exported_cpu: [usize; 2],
    frame_size: usize,
    control_frame_size: usize,
    cpu_tx_caps: TxCaps,
    next_tx: TxClass,
    slots: Box<[Option<FlowSlot>]>,
    slot_index: SlotIndex,
    half_open: Box<[Option<(FlowId, HalfOpenHold)>]>,
    pending_closes: usize,
    closed_apps: usize,
    // Accepted shared streams that can poll concurrently with the device.
    #[cfg(packet_datapath)]
    shared_apps: usize,
    // Stack TX counts handoff to the lease. Scope stats count publication.
    #[cfg(packet_datapath)]
    unpublished_tun: u64,
    // Packets consumed locally as TUN write-pressure drops rather than delivered to the kernel.
    #[cfg(packet_datapath)]
    dropped_tun: u64,
    reap_pending: bool,
    pending_routing: usize,
    waiters: Box<[Option<Registration>]>,
    credit_waiters: usize,
    retire_waiters: usize,
    next_retire_token: u64,
    tx_waiters: usize,
    // While a generated turn owns service, mutations record a rescan instead of waking it.
    turn_needs_scan: Option<[bool; 2]>,
    // After protocol disposal, each slot below this cursor still needs its terminal wake.
    abort_wake_end: usize,
    // Backs CPU frame bytes and their dependent arrays through the final output return.
    _storage: MemoryReservation,
}

const MAX_CONTROL_FRAME: usize = 1500;

struct ScopeFrameLayout {
    config: FrameConfig,
    control_frame_size: usize,
    max_slots: usize,
    aliases: usize,
    #[cfg(target_os = "linux")]
    peer_capacity: PeerCapacity,
    metadata_bytes: usize,
    storage_bytes: usize,
}

impl ScopeFrameLayout {
    fn new(
        limits: RuntimeLimits,
        frame_size: usize,
        _worker: usize,
        _workers: usize,
        _capture: bool,
    ) -> io::Result<Self> {
        let frames = limits
            .control_frames
            .checked_add(limits.bulk_frames)
            .ok_or_else(|| invalid("frame count overflow"))?;
        let aliases = limits
            .max_slots
            .checked_add(frames)
            .ok_or_else(|| invalid("flow retention capacity overflow"))?;
        #[cfg(target_os = "linux")]
        let peer_capacity = PeerCapacity::new(aliases, frames, _worker, _workers, _capture)?;
        let config = FrameConfig {
            base_address: 0,
            frame_size,
            rx_frames: 0,
            control_frames: limits.control_frames,
            bulk_frames: limits.bulk_frames,
            fill_capacity: 0,
            rx_capacity: 0,
            control_descriptors: limits.control_frames,
            bulk_descriptors: limits.bulk_frames,
            tx_capacity: frames,
            completion_capacity: frames,
        };
        // Validate the ledger before reserving or allocating its backing.
        FrameLedger::<Option<FlowId>>::metadata_bytes(config).map_err(io::Error::other)?;
        let control_frame_size = frame_size.min(MAX_CONTROL_FRAME);
        let storage_bytes = limits
            .control_frames
            .checked_mul(control_frame_size)
            .and_then(|c| c.checked_add(limits.bulk_frames.checked_mul(frame_size)?))
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or_else(|| invalid("frame storage overflow"))?;
        let metadata_bytes = aliases
            .checked_mul(size_of::<Option<FlowSlot>>())
            .and_then(|n| n.checked_add(SlotIndex::bytes(limits.max_slots, aliases)?));
        #[cfg(target_os = "linux")]
        let metadata_bytes =
            metadata_bytes.and_then(|n| n.checked_add(peer_capacity.bytes(frames)?));
        let metadata_bytes = metadata_bytes
            .and_then(|n| n.checked_add(frames.checked_mul(size_of::<Option<Box<[u8]>>>())?))
            .and_then(|n| n.checked_add(frames.checked_mul(size_of::<Option<IpAddr>>())?))
            .and_then(|n| n.checked_add(Sources::bytes(aliases)?))
            .and_then(|n| n.checked_add(frames.checked_mul(size_of::<Option<Queued>>())?))
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or_else(|| invalid("runtime metadata overflow"))?;
        Ok(Self {
            config,
            control_frame_size,
            max_slots: limits.max_slots,
            aliases,
            #[cfg(target_os = "linux")]
            peer_capacity,
            metadata_bytes,
            storage_bytes,
        })
    }

    fn allocate(&self, retained_frames: usize) -> ScopeFrames {
        let frame_count = self.config.tx_capacity;
        let control_frames = self.config.control_frames;
        let control_frame_size = self.control_frame_size;
        let frame_size = self.config.frame_size;
        ScopeFrames {
            frames: (0..retained_frames)
                .map(|_| None)
                .chain((retained_frames..frame_count).map(|i| {
                    let len = if i < control_frames {
                        control_frame_size
                    } else {
                        frame_size
                    };
                    Some(vec![0; len].into_boxed_slice())
                }))
                .collect(),
            output_peers: (0..frame_count).map(|_| None).collect(),
            #[cfg(target_os = "linux")]
            physical: PeerTables::new(self),
            source_work: Sources::new(self.aliases),
            queue: (0..frame_count).map(|_| None).collect(),
            slots: (0..self.aliases).map(|_| None).collect(),
            slot_index: SlotIndex::new(self.max_slots, self.aliases),
        }
    }
}

struct ScopeFrames {
    frames: Box<[Option<Box<[u8]>>]>,
    output_peers: Box<[Option<IpAddr>]>,
    #[cfg(target_os = "linux")]
    physical: PeerTables,
    source_work: Sources,
    queue: Box<[Option<Queued>]>,
    slots: Box<[Option<FlowSlot>]>,
    slot_index: SlotIndex,
}

#[cfg(target_os = "linux")]
impl ScopeFrames {
    fn exchange(mut self, inner: &mut Inner) -> Self {
        // Keep the original frame bytes. The closed capture gate guarantees there is no lease.
        self.frames[..inner.frames.len()].swap_with_slice(&mut inner.frames);
        std::mem::swap(&mut self.frames, &mut inner.frames);
        std::mem::swap(&mut self.output_peers, &mut inner.output_peers);
        if let Some(local) = &inner.local_peers {
            local.exchange_gateway_outputs(&mut self.physical.quotes);
        } else {
            std::mem::swap(&mut self.physical.quotes, &mut inner.physical.tables.quotes);
        }
        std::mem::swap(&mut self.physical.holds, &mut inner.physical.tables.holds);
        std::mem::swap(&mut self.source_work, &mut inner.custody.source_work);
        std::mem::swap(&mut self.queue, &mut inner.queue);
        std::mem::swap(&mut self.slots, &mut inner.slots);
        std::mem::swap(&mut self.slot_index, &mut inner.slot_index);
        std::mem::swap(
            &mut self.physical.sources,
            &mut inner.physical.tables.sources,
        );
        self
    }
}

struct OutputReservation<'a> {
    inner: &'a mut Inner,
    lease: Option<FrameLease>,
}

impl Drop for OutputReservation<'_> {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.take() {
            self.inner
                .ledger
                .cancel_tx(lease)
                .expect("unpublished scope output reservation");
        }
    }
}

impl PacketScope {
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(in crate::control) fn udp_refuse(
        &self,
        scope: ScopeId,
        binding: u64,
        network: honk_outbound::util::NetworkEpoch,
        original: &[u8],
        how: honk_netstack::UdpRefuse,
        shutdown: &Arc<super::ShutdownIntent>,
    ) {
        if self.scope() != scope
            || self.binding() != binding
            || binding & 1 != 0
            || shutdown.requested()
        {
            return;
        }
        if let Some(shared) = self.0.local.get() {
            shared.refuse(original, network, how, shutdown);
        } else {
            self.0
                .with(|inner| inner.send_refusal(Instant::now(), network, original, how, shutdown));
        }
    }
}
#[cfg(all(feature = "embedded", packet_datapath))]
impl Inner {
    fn send_refusal(
        &mut self,
        now: Instant,
        network: honk_outbound::util::NetworkEpoch,
        original: &[u8],
        how: honk_netstack::UdpRefuse,
        shutdown: &super::ShutdownIntent,
    ) {
        let inner = self;
        if inner.bare_stats.is_none()
            || inner.custody.closing
            || inner.custody.aborted
            || inner.custody.finished
            || inner.custody.rights != Rights::Driven
            || inner
                .custody
                .capture_admission
                .as_ref()
                .is_some_and(|gate| !gate.load(Ordering::Acquire))
            || !inner.protocol.stack.as_ref().is_some_and(Stack::accepting)
        {
            return;
        }
        let _ = network.with_current(|| {
            if shutdown.requested() {
                return;
            }
            let Ok(Some(lease)) = inner.reserve_output(TxClass::Control) else {
                return;
            };
            let mut reservation = OutputReservation {
                inner,
                lease: Some(lease),
            };
            let index = reservation.inner.index(lease);
            let core = &mut reservation.inner.protocol;
            let Some(stack) = core.stack.as_mut() else {
                return;
            };
            let out = core.frames[index].as_mut().expect("reserved control frame");
            let Ok(Some(len)) = stack.udp_refuse(now, how, original, out) else {
                return;
            };
            let tx = Transmit {
                len,
                gso: None,
                csum: honk_netstack::TxCsum::Full,
                flow: None,
                source: None,
            };
            reservation.lease = None;
            reservation.inner.publish(lease, tx, TxClass::Control, None);
        });
    }
}
impl PacketScope {
    /// The returned owner must be run and joined by the embedding endpoint/task owner.
    /// No task is spawned and no network/capture authority is granted here.
    pub fn new(
        cfg: Config,
        budget: Arc<MemoryBudget>,
        limits: RuntimeLimits,
        now: Instant,
    ) -> io::Result<(Self, PacketOwner)> {
        let capacity = usize::from(cfg.mtu.max(1280));
        Self::new_with_output(cfg, budget, limits, now, TxCaps::NONE, capacity)
    }

    pub(crate) fn new_with_output(
        cfg: Config,
        budget: Arc<MemoryBudget>,
        limits: RuntimeLimits,
        now: Instant,
        caps: TxCaps,
        frame_size: usize,
    ) -> io::Result<(Self, PacketOwner)> {
        let scope = ScopeId::allocate().ok_or_else(|| invalid("scope identities exhausted"))?;
        Self::new_partition(
            cfg, budget, limits, now, caps, frame_size, scope, 0, 1, None, false, true, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_partition(
        mut cfg: Config,
        budget: Arc<MemoryBudget>,
        limits: RuntimeLimits,
        now: Instant,
        caps: TxCaps,
        frame_size: usize,
        scope: ScopeId,
        worker: usize,
        workers: usize,
        resources: Option<Arc<RealmResources>>,
        capture: bool,
        project_dns: bool,
        auxiliary: Option<Arc<Auxiliary>>,
    ) -> io::Result<(Self, PacketOwner)> {
        if !matches!(cfg.mode, Mode::Transparent { .. }) {
            return Err(invalid(
                "packet termination requires transparent stack mode",
            ));
        }
        if limits.max_slots == 0 || limits.max_waiters == 0 {
            return Err(invalid("zero runtime metadata capacity"));
        }
        if frame_size < usize::from(cfg.mtu.max(1280)) {
            return Err(invalid("output capacity is below logical MTU"));
        }
        let layout = ScopeFrameLayout::new(limits, frame_size, worker, workers, capture)?;
        #[cfg(target_os = "linux")]
        let fragment_slots = if capture && worker == 0 { 80 } else { 0 };
        let metadata_bytes = size_of::<Shared>()
            .checked_add(2 * size_of::<usize>())
            .and_then(|n| {
                n.checked_add(
                    resources
                        .as_ref()
                        .map_or(0, |_| limits.max_slots)
                        .checked_mul(size_of::<Option<(FlowId, HalfOpenHold)>>())?,
                )
            });
        #[cfg(target_os = "linux")]
        let metadata_bytes = metadata_bytes
            .and_then(|n| n.checked_add(fragment_slots * size_of::<Option<FragmentPeer>>()));
        let metadata_bytes = metadata_bytes
            .and_then(|n| {
                n.checked_add(
                    limits
                        .max_waiters
                        .checked_mul(size_of::<Option<Registration>>())?,
                )
            })
            .filter(|&n| {
                n.checked_add(layout.metadata_bytes)
                    .is_some_and(|total| total <= isize::MAX as usize)
            })
            .ok_or_else(|| invalid("runtime metadata overflow"))?;
        let metadata = budget.reserve(metadata_bytes).ok_or_else(capacity)?;
        let storage = budget
            .reserve(layout.storage_bytes + layout.metadata_bytes)
            .ok_or_else(capacity)?;
        let ledger = FrameLedger::new(layout.config, &budget).map_err(io::Error::other)?;
        cfg.shared_budget = Some(Arc::clone(&budget));
        #[cfg(packet_datapath)]
        let device = device::DeviceBindings::new(limits.max_slots, cfg.max_flows);
        let mut stack = match &resources {
            Some(shared) => Stack::new_accounted_shard(
                cfg,
                now,
                limits.max_slots,
                worker,
                workers,
                Arc::clone(&shared.udp_pending),
            ),
            None => Stack::new_accounted(cfg, now, limits.max_slots),
        }
        .map_err(io::Error::other)?;
        let paused = auxiliary.is_some();
        if paused {
            stack.set_accepting(false);
        }
        let frames = layout.allocate(0);
        let half_open = (0..resources.as_ref().map_or(0, |_| limits.max_slots))
            .map(|_| None)
            .collect();
        let shared = Arc::new(Shared {
            scope,
            project_dns,
            worker,
            workers,
            #[cfg(packet_datapath)]
            device,
            budget,
            auxiliary,
            stack_present: AtomicBool::new(true),
            is_host: AtomicBool::new(false),
            tcp_capacity_saturated: AtomicBool::new(false),
            inner: Mutex::new(ScopeState::Shared(Inner {
                custody: Custody {
                    #[cfg(packet_datapath)]
                    local_tcp: None,
                    worker,
                    rights: Rights::Task,
                    source_work: frames.source_work,
                    resources,
                    capture_admission: None,
                    closing: false,
                    aborted: paused,
                    finished: false,
                },
                protocol: ProtocolCore {
                    #[cfg(target_os = "linux")]
                    physical: PhysicalState::new(frames.physical, fragment_slots),
                    #[cfg(packet_datapath)]
                    local_pending: Vec::new(),
                    stack: Some(stack),
                    ledger,
                    frames: frames.frames,
                    output_peers: frames.output_peers,
                    queue: frames.queue,
                    head: 0,
                    queued: 0,
                    exported_cpu: [0; 2],
                    frame_size,
                    control_frame_size: layout.control_frame_size,
                    cpu_tx_caps: caps,
                    next_tx: TxClass::Control,
                    slots: frames.slots,
                    slot_index: frames.slot_index,
                    half_open,
                    pending_closes: 0,
                    closed_apps: 0,
                    #[cfg(packet_datapath)]
                    shared_apps: 0,
                    #[cfg(packet_datapath)]
                    unpublished_tun: 0,
                    #[cfg(packet_datapath)]
                    dropped_tun: 0,
                    reap_pending: false,
                    pending_routing: 0,
                    waiters: (0..limits.max_waiters).map(|_| None).collect(),
                    credit_waiters: 0,
                    retire_waiters: 0,
                    next_retire_token: 0,
                    tx_waiters: 0,
                    turn_needs_scan: None,
                    abort_wake_end: 0,
                    _storage: storage,
                },
                #[cfg(packet_datapath)]
                tun_payload: None,
                #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
                host_process: None,
                #[cfg(target_os = "linux")]
                local_peers: None,
                local_owner: false,
                output_waker: None,
                endpoint_prepared: false,
                bare_stats: None,
            })),
            owner_wake: Notify::new(),
            #[cfg(packet_datapath)]
            local: OnceLock::new(),
            #[cfg(test)]
            startup_pause: Mutex::new(None),
            _metadata: metadata,
        });
        let scope = Self(shared);
        Ok((scope.clone(), PacketOwner { scope }))
    }

    pub(in crate::control) fn prepare_endpoint(
        &self,
        bare_stats: Option<Arc<crate::stats::StatsManager>>,
    ) -> io::Result<usize> {
        self.0
            .with(|inner| {
                let stack = inner.protocol.stack.as_mut().ok_or_else(closed)?;
                if inner.custody.closing
                    || !stack.is_quiescent()
                    || inner.protocol.slots.iter().any(Option::is_some)
                    || inner.protocol.ledger.outstanding_tx().next().is_some()
                {
                    return Err(invalid("packet scope is already in use"));
                }
                stack.set_accepting(false);
                inner.endpoint_prepared = true;
                inner.bare_stats = bare_stats;
                Ok(inner.protocol.slots.len())
            })
            .unwrap_or_else(|| Err(closed()))
    }

    pub(in crate::control) fn open_admission_if(
        &self,
        allowed: impl FnOnce() -> bool,
    ) -> io::Result<()> {
        let mut state = self.0.inner.lock();
        if state.closing || !allowed() {
            return Err(closed());
        }
        if self.auxiliary_active() {
            state.set_accepting(self, true)?;
        }
        self.0.finish_with(state, None);
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::control) fn pause_startup(
        &self,
        entered: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.0.startup_pause.lock() = Some((entered, release));
    }

    #[cfg(test)]
    pub(in crate::control) async fn startup_checkpoint(&self) {
        let pause = self.0.startup_pause.lock().take();
        if let Some((entered, release)) = pause {
            let _ = entered.send(());
            let _ = release.await;
        }
    }

    pub(in crate::control) fn project_dns(&self) -> bool {
        self.0.project_dns
    }

    pub fn scope(&self) -> ScopeId {
        self.0.scope
    }

    pub(crate) fn worker(&self) -> usize {
        self.0.worker
    }

    pub(in crate::control) fn is_sharded(&self) -> bool {
        self.0.workers > 1
    }

    pub(crate) fn same_owner(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub fn budget(&self) -> Arc<MemoryBudget> {
        Arc::clone(
            self.0
                .auxiliary
                .as_ref()
                .map_or(&self.0.budget, |aux| &aux.root),
        )
    }

    fn reserve_memory(&self, bytes: usize) -> Option<MemoryReservation> {
        #[cfg(packet_datapath)]
        if let Some(shared) = self.0.local.get() {
            return shared.reserve(bytes);
        }
        self.0.budget.reserve(bytes)
    }

    /// Borrowed `Rx` ranges index `packet`: consume/copy them before recycling input storage.
    /// Closing admission does not stop delivery to existing TCP/TIME_WAIT incarnations.
    pub fn receive(&self, packet: &[u8], now: Instant) -> Rx {
        self.0
            .with(|inner| {
                if inner.custody.aborted {
                    return Rx::Dropped(DropReason::Stale);
                }
                if inner.custody.source_work.is_host() {
                    return Rx::Dropped(DropReason::NotForUs);
                }
                #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
                if inner.host_process.is_some() {
                    return self
                        .receive_process(inner, packet, RxMeta::VERIFY, now, |_| true)
                        .0;
                }
                if inner.custody.resources.is_some() || inner.bare_stats.is_some() {
                    return inner
                        .receive_checked(packet, RxMeta::VERIFY, now, now, None, |_| true)
                        .0;
                }
                match &mut inner.stack {
                    Some(stack) => stack.receive(now, packet),
                    None => Rx::Dropped(DropReason::Stale),
                }
            })
            .unwrap_or(Rx::Dropped(DropReason::Stale))
    }

    /// The callback runs under the scope's existing output mutex, before protocol
    /// mutation/output wakes. It must not re-enter this scope or block on I/O.
    /// With `check_output`, the callback's second argument reports older unexported
    /// replies under that same mutex; false skips the reclamation-only scan.
    pub fn receive_with_source(
        &self,
        packet: &[u8],
        now: Instant,
        check_output: bool,
        on_source: impl FnMut(honk_netstack::ValidatedSource, bool) -> bool,
    ) -> (Rx, super::packet_endpoint::PacketReceive) {
        self.receive_with_meta_source(packet, RxMeta::VERIFY, now, check_output, on_source)
    }

    /// Applies driver metadata through the same locked source/admission reporting path.
    pub fn receive_with_meta_source(
        &self,
        packet: &[u8],
        meta: RxMeta,
        now: Instant,
        check_output: bool,
        mut on_source: impl FnMut(honk_netstack::ValidatedSource, bool) -> bool,
    ) -> (Rx, super::packet_endpoint::PacketReceive) {
        self.0
            .with(|inner| {
                if inner.custody.source_work.is_host() {
                    return (Rx::Dropped(DropReason::NotForUs), Default::default());
                }
                let pending = check_output && inner.pending_source_output(packet_source(packet));
                #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
                if inner.host_process.is_some() {
                    return self.receive_process(inner, packet, meta, now, |source| {
                        on_source(source, pending)
                    });
                }
                let (rx, report) = inner.receive_checked(packet, meta, now, now, None, |source| {
                    on_source(source, pending)
                });
                (rx, inner.receive_result(report))
            })
            .unwrap_or((Rx::Dropped(DropReason::Stale), Default::default()))
    }

    pub(crate) fn retains_tcp(&self, source: SocketAddr, destination: SocketAddr) -> bool {
        self.retains_tcp_with_lineage(source, destination, None)
    }

    pub(crate) fn retains_source(&self, address: IpAddr) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(local) = self.0.local.get()
            && local.retains_source(address)
        {
            return true;
        }
        let state = self.0.inner.lock();
        if state.source_work.retains_address(address) {
            return true;
        }
        let Some(inner) = state.active() else {
            #[cfg(target_os = "linux")]
            return state
                .resources
                .as_ref()
                .is_some_and(|r| r.retains_tcp_source_on(self.worker(), address));
            #[cfg(not(target_os = "linux"))]
            return false;
        };
        inner.protocol.retains_source(address)
    }

    #[cfg(test)]
    pub(in crate::control) fn receive_admitted_with_source(
        &self,
        packet: &[u8],
        now: Instant,
        admission: &mut Option<super::packet_endpoint::EndpointAdmission>,
        check_output: bool,
        on_source: impl FnMut(honk_netstack::ValidatedSource, bool) -> bool,
    ) -> (Rx, super::packet_endpoint::PacketReceive) {
        let result = self.receive_timed_with_meta_source(
            (packet, RxMeta::VERIFY),
            now,
            now,
            admission,
            check_output,
            on_source,
        );
        self.after_receive();
        result
    }

    pub(in crate::control) fn receive_timed_with_meta_source(
        &self,
        (packet, meta): (&[u8], RxMeta),
        ingress_at: Instant,
        service_at: Instant,
        admission: &mut Option<super::packet_endpoint::EndpointAdmission>,
        check_output: bool,
        mut on_source: impl FnMut(honk_netstack::ValidatedSource, bool) -> bool,
    ) -> (Rx, super::packet_endpoint::PacketReceive) {
        self.0
            .with_silent(|inner| {
                if inner.custody.source_work.is_host() {
                    return (Rx::Dropped(DropReason::NotForUs), Default::default());
                }
                let pending = check_output && inner.pending_source_output(packet_source(packet));
                let (rx, report) = inner.receive_checked(
                    packet,
                    meta,
                    ingress_at,
                    service_at,
                    Some(admission),
                    |source| on_source(source, pending),
                );
                if inner.custody.resources.is_some() {
                    inner.advance(service_at);
                }
                (rx, inner.receive_result(report))
            })
            .unwrap_or((Rx::Dropped(DropReason::Stale), Default::default()))
    }

    #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
    fn receive_process(
        &self,
        inner: &mut Inner,
        packet: &[u8],
        meta: RxMeta,
        now: Instant,
        on_source: impl FnMut(honk_netstack::ValidatedSource) -> bool,
    ) -> (Rx, super::packet_endpoint::PacketReceive) {
        let (rx, report) = inner.receive_checked(packet, meta, now, now, None, on_source);
        inner.bind_host_process(rx, report, |inner, source| {
            inner
                .host_process
                .as_ref()
                .expect("gateway Host binding")
                .process(self.binding(), source.src, source.dst, source.protocol)
        })
    }

    pub(in crate::control) fn tcp_capacity_saturated(&self) -> &AtomicBool {
        &self.0.tcp_capacity_saturated
    }

    pub(in crate::control) fn has_pending_accept(&self) -> bool {
        let inner = self.0.inner.lock();
        !inner.closing
            && inner
                .active()
                .and_then(|s| s.stack.as_ref())
                .is_some_and(Stack::has_pending_accept)
    }

    /// Bare TUN transfers a still-pending SYN; other scopes immediately queue SYN-ACK.
    pub fn poll_accept(&self) -> Option<(SynInfo, FlowIo)> {
        self.0
            .with(|inner| {
                if inner.custody.closing {
                    return None;
                }
                let vacant = inner.protocol.slots.iter().position(Option::is_none);
                if vacant.is_none()
                    && inner.protocol.pending_routing == 0
                    && inner.bare_stats.is_none()
                {
                    return None;
                }
                let stack = inner.protocol.stack.as_mut()?;
                let syn = stack.poll_accept()?;
                let pending = inner
                    .protocol
                    .slot_index
                    .get(&syn.id)
                    .and_then(|&i| inner.protocol.slots[i].as_mut());
                if vacant.is_none() && pending.is_none() {
                    if let Some(stats) = &inner.bare_stats
                        && stack.accepting()
                    {
                        stats.record_pre_accept_drop();
                    }
                    stack.tcp_refuse(syn.id, honk_netstack::Refuse::Drop);
                    return None;
                }
                let process = pending.as_ref().and_then(|slot| slot.process);
                #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
                if inner.host_process.is_some() && process.is_none() {
                    stack.tcp_refuse(syn.id, honk_netstack::Refuse::Drop);
                    return None;
                }
                if inner.bare_stats.is_none() && !ProtocolCore::accept(stack, syn.id) {
                    stack.tcp_abort(syn.id);
                    return None;
                }
                let source = pending.as_ref().and_then(|slot| slot.source);
                let source_mac = pending.as_ref().and_then(|slot| slot.source_mac);
                let routing = if let Some(slot) = pending {
                    slot.accepted = true;
                    inner.protocol.pending_routing -= 1;
                    slot.routing.take()
                } else {
                    let Some(vacant) = vacant else {
                        stack.tcp_abort(syn.id);
                        return None;
                    };
                    inner.protocol.slots[vacant] = Some(FlowSlot {
                        accepted: true,
                        ..FlowSlot::new(syn.id, syn.client, syn.original_dst)
                    });
                    inner.protocol.slot_index.insert(syn.id, vacant);
                    None
                };
                #[cfg(packet_datapath)]
                {
                    inner.protocol.shared_apps += 1;
                }
                let mut flow = FlowIo::new(self.clone(), syn, process, source_mac);
                flow.set_routing(routing);
                if let Some(context) = source {
                    let work = SourceWork::retained(self, &mut inner.custody.source_work, context)
                        .expect("admitted TCP source owner");
                    flow.set_packet_source(work);
                }
                Some((syn, flow))
            })
            .flatten()
    }

    pub fn datagram_sender(&self, source: SocketAddr) -> DatagramSender {
        DatagramSender {
            scope: self.clone(),
            binding: self.binding(),
            source,
            packet_source: None,
            realm: None,
        }
    }

    pub fn close_admission(&self) {
        let mut state = self.0.inner.lock();
        let _ = state.set_accepting(self, false);
        self.0.finish_with(state, None);
    }

    /// Graceful shutdown preserves protocol timers and existing ingress. Abort explicitly
    /// disposes queued CPU packets/protocol state, but cannot reclaim exported output leases.
    pub fn shutdown(&self, abort: bool) {
        let mut state = self.0.inner.lock();
        let Some(inner) = state.active_mut() else {
            #[cfg(packet_datapath)]
            {
                let local = self.0.local.get().expect("local owner");
                local.begin_shutdown(&mut state, abort);
                drop(state);
                local.finish_shutdown();
            }
            return;
        };
        let wake_credit = !inner.custody.closing && inner.credit_waiters != 0;
        inner.custody.closing = true;
        if let Some(aux) = &self.0.auxiliary {
            aux.close();
        }
        if let Some(stack) = &mut inner.stack {
            stack.set_accepting(false);
        }
        let output = if abort {
            inner.turn_needs_scan = None;
            let output = inner.output_waker.take();
            inner.abort();
            self.0.stack_present.store(false, Ordering::Release);
            output
        } else {
            None
        };
        let mut wakes = Shared::events(&mut state, None);
        if wake_credit {
            Shared::wake_terminal_waiters(&mut state, WaitFor::Credit, &mut wakes);
        }
        let device = state.device_wake();
        let reap = state.active().is_some_and(|s| s.closed_apps != 0);
        drop(state);
        deliver_wakes(output.into_iter(), &mut wakes);
        wakes = wakes.and(catch_unwind(AssertUnwindSafe(|| self.0.wake_owner(device))));
        if reap {
            wakes = wakes.and(catch_unwind(AssertUnwindSafe(|| self.0.reap())));
        }
        resume_wake_panic(wakes);
    }

    /// Explicit-clock driving for an embedding owner or deterministic packet script.
    /// Do not run this concurrently with `PacketOwner::run` as a second timer owner.
    pub fn drive(&self, now: Instant) {
        self.0.with(|inner| {
            inner.drive(now);
        });
    }

    /// One L3 output consumer per scope. Retain the lease through actual I/O completion.
    pub fn poll_output(&self, cx: &mut Context<'_>) -> Poll<Option<OutputLease>> {
        self.poll_output_from(cx, None)
    }

    /// Oldest queued output of `class`, so a device without bulk credit can still drain control.
    pub fn poll_output_class(
        &self,
        cx: &mut Context<'_>,
        class: TxClass,
    ) -> Poll<Option<OutputLease>> {
        self.poll_output_from(cx, Some(class))
    }

    /// Fill empty lease cells with the oldest outputs of `class`, in queue order.
    /// The destination must contain 1..=64 empty cells; retain leases through actual I/O.
    pub fn poll_outputs_class(
        &self,
        cx: &mut Context<'_>,
        class: TxClass,
        outputs: &mut [Option<OutputLease>],
    ) -> Poll<Option<usize>> {
        self.poll_outputs_from(cx, Some(class), outputs)
    }

    fn poll_output_from(
        &self,
        cx: &mut Context<'_>,
        class: Option<TxClass>,
    ) -> Poll<Option<OutputLease>> {
        let mut outputs = [None];
        self.poll_outputs_from(cx, class, &mut outputs)
            .map(|count| count.map(|_| outputs[0].take().expect("exported output")))
    }

    fn poll_outputs_from(
        &self,
        cx: &mut Context<'_>,
        class: Option<TxClass>,
        outputs: &mut [Option<OutputLease>],
    ) -> Poll<Option<usize>> {
        #[cfg(packet_datapath)]
        if self.is_local() {
            return Poll::Ready(None);
        }
        self.0
            .with(|inner| inner.export(self, cx, class, outputs))
            .unwrap_or(Poll::Ready(None))
    }

    pub async fn next_output(&self) -> Option<OutputLease> {
        poll_fn(|cx| self.poll_output(cx)).await
    }

    /// No live TCP/TIME_WAIT/control protocol state and no flow slot; exported leases may remain.
    pub fn is_protocol_quiescent(&self) -> bool {
        #[cfg(packet_datapath)]
        if let Some(local) = self.0.local.get() {
            return local.snapshot.lock().1;
        }
        self.0.protocol().is_some_and(|s| s.quiescent())
    }

    pub fn stats(&self) -> Option<StackStats> {
        #[cfg(packet_datapath)]
        if let Some(local) = self.0.local.get() {
            return local.snapshot.lock().0;
        }
        let core = self.0.protocol()?;
        let stats = core.stack.as_ref()?.stats();
        #[cfg(packet_datapath)]
        let stats = StackStats {
            tx_packets: stats
                .tx_packets
                .saturating_sub(core.unpublished_tun + core.dropped_tun)
                + u64::from(self.0.device.published.load(Ordering::Acquire)),
            ..stats
        };
        Some(stats)
    }
}

fn deliver_wakes(mut wakers: impl Iterator<Item = Waker>, delivered: &mut std::thread::Result<()>) {
    // The iterator advances before calling arbitrary application code. A panicking wake
    // cannot consume its siblings; report the first failure after delivering the rest.
    while let Err(panic) = catch_unwind(AssertUnwindSafe(|| {
        for waker in wakers.by_ref() {
            waker.wake();
        }
    })) {
        if delivered.is_ok() {
            *delivered = Err(panic);
        }
    }
}

fn resume_wake_panic(delivered: std::thread::Result<()>) {
    // Scope or stream Drop may already be unwinding the original actor's panic.
    if let Err(panic) = delivered
        && !std::thread::panicking()
    {
        resume_unwind(panic);
    }
}

impl Shared {
    fn protocol(&self) -> Option<parking_lot::MappedMutexGuard<'_, Inner>> {
        MutexGuard::try_map(self.inner.lock(), ScopeState::active_mut).ok()
    }

    fn with_silent<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> Option<R> {
        self.inner.lock().active_mut().map(f)
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> Option<R> {
        let mut inner = self.inner.lock();
        let result = f(inner.active_mut()?);
        self.finish_with(inner, None);
        Some(result)
    }

    fn finish_with(
        &self,
        mut inner: MutexGuard<'_, ScopeState>,
        first: Option<[Option<Waker>; 2]>,
    ) {
        let mut wakes = Self::events(&mut inner, first);
        let closed_apps = inner.active().is_some_and(|core| core.closed_apps != 0);
        let device = inner.device_wake();
        drop(inner);
        wakes = wakes.and(catch_unwind(AssertUnwindSafe(|| self.wake_owner(device))));
        if closed_apps {
            wakes = wakes.and(catch_unwind(AssertUnwindSafe(|| self.reap())));
        }
        resume_wake_panic(wakes);
    }

    fn events(
        inner: &mut MutexGuard<'_, ScopeState>,
        mut first: Option<[Option<Waker>; 2]>,
    ) -> std::thread::Result<()> {
        let Some(active) = inner.active_mut() else {
            return Ok(());
        };
        active.drain_stream_state();
        let mut delivered = Ok(());
        while let Some(first) = first
            .take()
            .or_else(|| inner.active_mut()?.next_stream_wakers())
        {
            // Reserve both directions before consuming another coalesced Stack event.
            let mut batch = [const { [None, None] }; BATCH / 2];
            batch[0] = first;
            let mut count = 1;
            for cell in &mut batch[1..] {
                let Some(pair) = inner.active_mut().and_then(Inner::next_stream_wakers) else {
                    break;
                };
                *cell = pair;
                count += 1;
            }
            MutexGuard::unlocked(inner, || {
                deliver_wakes(
                    batch.into_iter().take(count).flatten().flatten(),
                    &mut delivered,
                );
            });
            if count < BATCH / 2 {
                break;
            }
        }
        if let Some(stack) = inner.active_mut().and_then(|s| s.stack.as_mut()) {
            stack.take_tx_wakeup();
        }
        delivered
    }

    fn wake_terminal_waiters(
        inner: &mut MutexGuard<'_, ScopeState>,
        reason: WaitFor,
        wakes: &mut std::thread::Result<()>,
    ) {
        // Each future keeps its cell until it observes completion or cancels, even
        // while an unlocked waker re-enters the scope and registers another wait.
        for start in (0..inner.active().map_or(0, |s| s.waiters.len())).step_by(BATCH) {
            let Some(s) = inner.active() else {
                break;
            };
            let mut matches = s.waiters[start..]
                .iter()
                .take(BATCH)
                .flatten()
                .filter(|registration| registration.reason == reason);
            let mut batch = [const { None }; BATCH];
            for (cell, registration) in batch.iter_mut().zip(&mut matches) {
                *cell = Some(registration.waker.clone());
            }
            if batch[0].is_some() {
                MutexGuard::unlocked(inner, || deliver_wakes(batch.into_iter().flatten(), wakes));
            }
        }
    }

    fn reap(&self) {
        let mut wakes = Ok(());
        loop {
            let (index, id, callback) = {
                let mut state = self.inner.lock();
                let Some(inner) = state.active_mut() else {
                    break;
                };
                if !inner.needs_reap() {
                    break;
                }
                let found = inner.slots.iter().position(|slot| {
                    slot.as_ref().is_some_and(|slot| {
                        !slot.app_open
                            && !slot.retiring
                            && slot.outputs == 0
                            && !inner
                                .stack
                                .as_ref()
                                .is_some_and(|stack| stack.tcp_retained(slot.id))
                    })
                });
                let Some(index) = found else {
                    inner.reap_pending = false;
                    break;
                };
                // An unlocked callback can re-enter and drain the remaining eligible slots.
                inner.reap_pending = true;
                let slot = inner.slots[index].as_mut().expect("retiring exact slot");
                slot.retiring = true;
                (index, slot.id, slot.callback.take())
            };
            if let Some(callback) = callback {
                wakes = wakes.and(catch_unwind(AssertUnwindSafe(callback.callback)));
            }
            let mut state = self.inner.lock();
            let inner = state.active_mut().expect("retiring original flow");
            let slot = inner.slots[index]
                .take()
                .expect("retirement callback owns exact slot");
            assert_eq!(slot.id, id);
            inner.slot_index.remove(&id);
            inner.tx_waiters -= usize::from(slot.tx.is_some());
            if let Some(resources) = &inner.custody.resources {
                resources.retire_tcp(self.worker, id, slot.client, slot.destination);
            }
            inner.closed_apps -= 1;
            let mut primary = slot.retire.map(|(_, waker)| waker);
            let has_extra = inner.retire_waiters != 0;
            let device = state.device_wake();
            if has_extra {
                if let Some(waker) = primary.take() {
                    MutexGuard::unlocked(&mut state, || {
                        deliver_wakes(std::iter::once(waker), &mut wakes)
                    });
                }
                Self::wake_terminal_waiters(&mut state, WaitFor::Retirement(id), &mut wakes);
            }
            drop(state);
            if let Some(waker) = primary {
                deliver_wakes(std::iter::once(waker), &mut wakes);
            }
            wakes = wakes.and(catch_unwind(AssertUnwindSafe(|| self.wake_owner(device))));
        }
        resume_wake_panic(wakes);
    }

    /// Applies `Inner::device_wake` after unlocking. Notify carries a permit even if the
    /// owner has not started awaiting yet.
    fn wake_owner(&self, device: Option<Option<Waker>>) {
        #[cfg(packet_datapath)]
        if let Some(local) = self.local.get() {
            local.wake.wake();
        }
        match device {
            Some(Some(waker)) => waker.wake(),
            // The driver is scheduled, entering its first service, or recording a turn rescan.
            Some(None) => {}
            None => self.owner_wake.notify_one(),
        }
    }
}

impl ProtocolCore {
    fn retains_source(&self, address: IpAddr) -> bool {
        self.stack
            .as_ref()
            .is_some_and(|stack| stack.retains_source(address))
            || self
                .slots
                .iter()
                .flatten()
                .any(|slot| slot.client.ip() == address)
            || self.output_peers.contains(&Some(address))
    }

    fn accept(stack: &mut Stack, id: FlowId) -> bool {
        Self::accept_when(stack, id, honk_netstack::AcceptWhen::Now)
    }

    fn accept_when(stack: &mut Stack, id: FlowId, when: honk_netstack::AcceptWhen) -> bool {
        stack
            .tcp_accept(
                id,
                AcceptOpts {
                    when,
                    keepalive: Some(honk_netstack::Keepalive {
                        idle: sockets::CLIENT_KEEPALIVE_IDLE,
                        interval: sockets::CLIENT_KEEPALIVE_INTERVAL,
                        probes: sockets::CLIENT_KEEPALIVE_RETRIES,
                    }),
                    ..Default::default()
                },
            )
            .is_ok()
    }

    fn reserve_output(&mut self, class: TxClass) -> io::Result<Option<FrameLease>> {
        use honk_datapath::buffer::LedgerError;
        match self.ledger.reserve_tx(class) {
            Ok(lease) => Ok(Some(lease)),
            Err(LedgerError::NoFrame | LedgerError::NoDescriptor) => Ok(None),
            Err(e) => Err(io::Error::other(e)),
        }
    }

    fn quiescent(&self) -> bool {
        self.stack.as_ref().is_none_or(Stack::is_quiescent)
            && self.slot_index.is_empty()
            && self.slots.iter().all(Option::is_none)
    }

    fn advance(&mut self, now: Instant) {
        if let Some(stack) = &mut self.stack {
            stack.handle_timeout(now);
            if self.pending_closes != 0 {
                // Drop may follow a timer-free idle; close needs this owner's fresh clock.
                for slot in self.slots.iter_mut().flatten() {
                    if std::mem::take(&mut slot.close_pending) {
                        stack.tcp_close(slot.id);
                    }
                }
                self.pending_closes = 0;
            }
        }
    }

    fn needs_reap(&mut self) -> bool {
        if self.closed_apps == 0 {
            return false;
        }
        self.reap_pending |= self
            .stack
            .as_mut()
            .is_some_and(Stack::take_tcp_retention_change);
        self.reap_pending
    }

    fn receive_from_slot(
        report: honk_netstack::ReceiveReport,
        owner: Option<&FlowSlot>,
    ) -> super::packet_endpoint::PacketReceive {
        super::packet_endpoint::PacketReceive {
            source: report.source,
            source_context: report.source_context,
            qualified_rx: matches!(
                report.outcome,
                honk_netstack::ReceiveOutcome::TcpAccepted(_)
            ) && owner.is_some_and(|slot| slot.rx_admitted),
            taken_over: owner.is_some(),
        }
    }

    fn slot_index(&self, id: FlowId) -> Option<usize> {
        self.slot_index.get(&id).copied()
    }

    fn slot(&mut self, id: FlowId) -> Option<&mut FlowSlot> {
        let index = self.slot_index(id)?;
        self.slots[index].as_mut()
    }

    fn register_tx(&mut self, id: FlowId, waker: &Waker) {
        if let Some(slot) = self.slot(id) {
            let new = slot.tx.is_none();
            register(&mut slot.tx, waker);
            self.tx_waiters += usize::from(new);
        }
    }

    fn take_stream_wakers(&mut self, index: usize, read: bool, write: bool) -> [Option<Waker>; 2] {
        let slot = self.slots[index].as_mut().expect("retained stream slot");
        let tx = write.then(|| slot.tx.take()).flatten();
        self.tx_waiters -= usize::from(tx.is_some());
        [read.then(|| slot.rx.take()).flatten(), tx]
    }

    fn index(&self, lease: FrameLease) -> usize {
        lease.address() as usize / self.frame_size
    }

    fn queue_offset(&self, class: Option<TxClass>) -> Option<usize> {
        (0..self.queued).find(|&i| {
            class.is_none_or(|class| {
                self.queue[(self.head + i) % self.queue.len()]
                    .is_some_and(|queued| queued.class == class)
            })
        })
    }

    fn pop(&mut self, class: Option<TxClass>) -> Option<Queued> {
        let at = self.queue_offset(class)?;
        Some(self.pop_at(at))
    }

    // ponytail: O(queued) shift, bounded by the scope's TX frames; per-class rings if measured.
    fn pop_at(&mut self, at: usize) -> Queued {
        let len = self.queue.len();
        let queued = self.queue[(self.head + at) % len]
            .take()
            .expect("selected queued output");
        for i in (0..at).rev() {
            self.queue[(self.head + i + 1) % len] = self.queue[(self.head + i) % len].take();
        }
        self.head = (self.head + 1) % len;
        self.queued -= 1;
        queued
    }

    fn output_target(
        &self,
        flow: Option<FlowId>,
        packet: &[u8],
    ) -> Result<OutputTarget, honk_netstack::wire::ParseError> {
        let slot = flow.and_then(|id| self.slot_index(id));
        let address = match slot.and_then(|i| self.slots[i].as_ref()) {
            // Accepted passive TCP emits toward its original client. Retiring aliases still own credit.
            Some(s) if s.accepted && s.app_open && !s.retiring => {
                debug_assert_eq!(
                    honk_netstack::wire::packet_addresses(packet)?.1,
                    s.client.ip()
                );
                s.client.ip()
            }
            _ => honk_netstack::wire::packet_addresses(packet)?.1,
        };
        Ok(OutputTarget { slot, address })
    }
}

impl Inner {
    #[cfg(packet_datapath)]
    #[inline]
    fn retry_on_udp_busy<T, C>(
        &mut self,
        lease: FrameLease,
        mut cache: C,
        drain: impl FnOnce(&mut C),
        send: impl Fn(&mut Self, FrameLease, &C) -> io::Result<T>,
    ) -> io::Result<T> {
        let result = send(self, lease, &cache);
        if result
            .as_ref()
            .err()
            .and_then(io::Error::get_ref)
            .and_then(|e| e.downcast_ref::<UdpError>())
            != Some(&UdpError::Busy)
        {
            return result;
        }
        drain(&mut cache);
        let retry = self
            .reserve_output(TxClass::Bulk)?
            .expect("cancelled grant");
        send(self, retry, &cache)
    }

    fn udp_prefix(&self, _client: SocketAddr, payloads: &[&[u8]], _plain: bool) -> (usize, usize) {
        #[cfg(packet_datapath)]
        if _plain
            && payloads.len() > 1
            && self.cpu_tx_caps.uso(_client.is_ipv6())
            && payloads[0].len()
                <= self
                    .stack
                    .as_ref()
                    .unwrap()
                    .udp_segment_capacity(_client.is_ipv6())
        {
            let cap = self
                .frame_size
                .min(usize::from(u16::MAX))
                .saturating_sub(honk_netstack::wire::ip_header_len(_client.is_ipv6()) + 8);
            return honk_io::udp::gso_prefix(payloads, cap);
        }
        (1, payloads[0].len())
    }

    fn send_run(
        &mut self,
        lease: FrameLease,
        source: SocketAddr,
        client: SocketAddr,
        run: &[&[u8]],
        context: Option<SourceContext>,
    ) -> io::Result<()> {
        let index = self.index(lease);
        let core = &mut self.protocol;
        let stack = core.stack.as_mut().expect("open scope stack");
        let out = core.frames[index].as_mut().expect("reserved frame storage");
        let result = match (run, context) {
            ([one], Some(ctx)) => stack.udp_send_from_with_context(source, client, one, ctx, out),
            ([one], None) => stack.udp_send_from_with(source, client, one, core.cpu_tx_caps, out),
            _ => stack.udp_send_gso_slices_from((source, client), run, core.cpu_tx_caps, out),
        };
        match result {
            Ok(tx) => {
                self.publish(lease, tx, TxClass::Bulk, None);
                Ok(())
            }
            Err(error) => {
                self.protocol
                    .ledger
                    .cancel_tx(lease)
                    .expect("failed datagram consumed no output");
                let kind = if error == UdpError::Busy {
                    io::ErrorKind::OutOfMemory
                } else {
                    io::ErrorKind::InvalidInput
                };
                Err(io::Error::new(kind, error))
            }
        }
    }

    fn receive_result(
        &self,
        report: honk_netstack::ReceiveReport,
    ) -> super::packet_endpoint::PacketReceive {
        let core = &self.protocol;
        use honk_netstack::ReceiveOutcome::{TcpAccepted, TcpNew};

        let owner = match report.outcome {
            TcpAccepted(id) | TcpNew(id) if !self.custody.closing && !self.custody.finished => {
                core.slot_index(id).and_then(|i| core.slots[i].as_ref())
            }
            _ => None,
        };
        ProtocolCore::receive_from_slot(report, owner)
    }

    fn take_output_wake(&mut self) -> Option<Waker> {
        if let Some(rescan) = &mut self.protocol.turn_needs_scan {
            *rescan = [true; 2];
            None
        } else {
            self.output_waker.take()
        }
    }

    /// The one CPU-output consumer body, shared by `Shared::with` and the device driver.
    fn export(
        &mut self,
        scope: &PacketScope,
        cx: &Context<'_>,
        class: Option<TxClass>,
        outputs: &mut [Option<OutputLease>],
    ) -> Poll<Option<usize>> {
        assert!(!outputs.is_empty() && outputs.len() <= BATCH);
        assert!(
            outputs.iter().all(Option::is_none),
            "empty output destination"
        );
        let mut count = 0;
        for output in outputs {
            let Some(queued) = self.pop(class) else { break };
            #[cfg(packet_datapath)]
            if queued.tun_staged {
                self.unpublished_tun -= 1;
            }
            let index = self.index(queued.lease);
            #[cfg(packet_datapath)]
            if queued.tun_staged
                && queued.class == TxClass::Bulk
                && let Some(payload) = self.tun_payload.as_mut()
            {
                // Only an explicit contiguous CPU export after EAGAIN needs a gather.
                let bytes = self.protocol.frames[index].as_mut().unwrap();
                let mut pos = queued.tx.len - payload.payload_len();
                for part in payload.parts(&mut [&[]; honk_netstack::TCP_PAYLOAD_PARTS]) {
                    bytes[pos..pos + part.len()].copy_from_slice(part);
                    pos += part.len();
                }
                self.release_tun_payload();
            }
            let bytes = self.frames[index]
                .take()
                .expect("queued frame owns storage");
            self.exported_cpu[usize::from(queued.class == TxClass::Bulk)] += 1;
            *output = Some(OutputLease {
                #[cfg(target_os = "linux")]
                local_peer: scope
                    .0
                    .local
                    .get()
                    .and_then(|_| self.physical.tables.holds.get_mut(index)?.take()),
                tx: queued.tx,
                owner: OutputOwner {
                    #[cfg(target_os = "linux")]
                    local_peer: None,
                    scope: scope.clone(),
                    queued: Some(queued.into()),
                    bytes: Some(bytes),
                },
            });
            count += 1;
        }
        if count != 0 {
            return Poll::Ready(Some(count));
        }
        if self.custody.finished || self.custody.aborted {
            return Poll::Ready(None);
        }
        if self.turn_needs_scan.is_none() {
            register(&mut self.output_waker, cx.waker());
        }
        Poll::Pending
    }

    fn pending_source_output(&self, source: Option<IpAddr>) -> bool {
        let Some(address) = source else {
            return false;
        };
        self.protocol
            .stack
            .as_ref()
            .is_some_and(|stack| stack.retains_source_output(address))
            || self
                .protocol
                .queue
                .iter()
                .flatten()
                .any(|queued| self.protocol.output_peers[self.index(queued.lease)] == Some(address))
    }

    fn push(&mut self, queued: Queued) {
        assert!(
            self.queued < self.queue.len(),
            "reserved frame funds its output queue cell"
        );
        let tail = (self.head + self.queued) % self.queue.len();
        self.queue[tail] = Some(queued);
        self.queued += 1;
        if let Some(waker) = self.take_output_wake() {
            waker.wake();
        }
    }

    fn submit_output(
        &mut self,
        lease: FrameLease,
        tx: Transmit,
        class: TxClass,
        slot: Option<usize>,
    ) -> io::Result<Queued> {
        let core = &mut self.protocol;
        if let Some(context) = tx.source {
            assert!(
                self.custody.source_work.facts(context).is_some(),
                "emitted original Host source"
            );
        }
        core.ledger
            .submit_tx(lease, tx.len, tx.flow)
            .map_err(io::Error::other)?;
        if let Some(context) = tx.source {
            self.custody.source_work.retain_output(context);
        }
        if let Some(index) = slot {
            core.slots[index]
                .as_mut()
                .expect("original output slot")
                .outputs += 1;
        }
        Ok(Queued {
            lease,
            tx,
            class,
            #[cfg(packet_datapath)]
            tun_staged: false,
        })
    }

    fn install(
        &mut self,
        lease: FrameLease,
        #[cfg(target_os = "linux")] obligation: Option<Quote>,
        tx: Transmit,
        class: TxClass,
        target: OutputTarget,
        _fragment: Option<honk_netstack::FragmentInfo>,
    ) -> io::Result<Queued> {
        let index = self.index(lease);
        let queued = self.submit_output(lease, tx, class, target.slot)?;
        self.output_peers[index] = Some(target.address);
        #[cfg(target_os = "linux")]
        self.retain_output(index, target, obligation, _fragment);
        Ok(queued)
    }

    fn publish(
        &mut self,
        lease: FrameLease,
        tx: Transmit,
        class: TxClass,
        fragment: Option<honk_netstack::FragmentInfo>,
    ) {
        let index = self.index(lease);
        let bytes = &self.frames[index]
            .as_ref()
            .expect("reserved output storage")[..tx.len];
        let target = self
            .output_target(tx.flow, bytes)
            .expect("stack output has IP addresses");
        #[cfg(target_os = "linux")]
        let obligation = if target.slot.is_none() {
            output_obligation(bytes, fragment)
        } else {
            None
        };
        let queued = self
            .install(
                lease,
                #[cfg(target_os = "linux")]
                obligation,
                tx,
                class,
                target,
                fragment,
            )
            .expect("reserved complete output frame");
        self.push(queued);
        #[cfg(target_os = "linux")]
        if target.slot.is_none() {
            self.refresh_local_pending();
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn note_empty_output_class(&mut self, class: TxClass) {
        #[cfg(target_os = "linux")]
        self.refresh_local_pending();
        // The CPU prefix and this protocol class were both checked by the same owner.
        // Only advance() can service a newly pending close.
        if self.pending_closes == 0
            && !self.custody.closing
            && let Some(rescan) = &mut self.turn_needs_scan
        {
            rescan[usize::from(class == TxClass::Bulk)] = false;
        }
    }

    fn release(&mut self, queued: QueuedOwner) {
        let index = self.index(queued.lease);
        let _destination = self.output_peers[index].take();
        #[cfg(target_os = "linux")]
        {
            self.unpin_gateway_output(index, queued.flow, _destination);
            if let Some(peer) = self.physical.tables.holds.get_mut(index) {
                peer.take();
            }
        }
        let owner = self
            .ledger
            .release_tx(queued.lease)
            .expect("unique local output lease release");
        assert_eq!(owner, queued.flow);
        if let Some(context) = queued.source {
            self.custody.source_work.release_output(context);
        }
        if let Some(id) = owner
            && let Some(slot) = self.slot(id)
        {
            slot.outputs = slot.outputs.checked_sub(1).expect("original output owner");
            if slot.outputs == 0 && !slot.app_open {
                self.reap_pending = true;
            }
        }
    }

    fn release_output(&mut self, queued: QueuedOwner, bytes: Option<Box<[u8]>>) {
        let index = self.index(queued.lease);
        if let Some(bytes) = bytes {
            self.exported_cpu[usize::from(queued.class == TxClass::Bulk)] -= 1;
            assert!(
                self.frames[index].replace(bytes).is_none(),
                "exclusive output storage"
            );
        } else {
            assert!(self.frames[index].is_some(), "funded direct output storage");
        }
        self.release(queued);
    }

    fn pull(&mut self, now: Instant, class: TxClass) -> bool {
        let Some(stack) = &mut self.protocol.stack else {
            return false;
        };
        let Ok(lease) = self.protocol.ledger.reserve_tx(class) else {
            return false;
        };
        let index = lease.address() as usize / self.protocol.frame_size;
        let out = self.protocol.frames[index]
            .as_mut()
            .expect("free frame owns storage");
        let tx = Self::transmit_accounted(
            stack,
            &self.custody.resources,
            now,
            class,
            out,
            self.protocol.cpu_tx_caps,
        );
        if let Ok(Some((tx, fragment))) = tx {
            self.publish(lease, tx, class, fragment);
            true
        } else {
            self.protocol
                .ledger
                .cancel_tx(lease)
                .expect("unused output reservation");
            #[cfg(target_os = "linux")]
            self.refresh_local_pending();
            false
        }
    }

    fn advance(&mut self, now: Instant) {
        self.protocol.advance(now);
        self.drain_half_open();
    }

    fn fill(&mut self, now: Instant) -> bool {
        let mut sent = 0;
        for _ in 0..BATCH {
            let first = self.next_tx;
            let second = match first {
                TxClass::Control => TxClass::Bulk,
                TxClass::Bulk => TxClass::Control,
            };
            if self.pull(now, first) {
                self.next_tx = second;
            } else if self.pull(now, second) {
                self.next_tx = first;
            } else {
                break;
            }
            sent += 1;
        }
        if sent != 0 {
            self.wake_credit_waiters();
        }
        sent == BATCH
    }

    fn drive(&mut self, now: Instant) -> bool {
        self.advance(now);
        self.fill(now)
    }

    fn drain_stream_state(&mut self) {
        self.drain_half_open();
        let core = &mut self.protocol;
        if core.pending_routing != 0 {
            for slot in core.slots.iter_mut().flatten() {
                if !slot.accepted
                    && slot.app_open
                    && !core
                        .stack
                        .as_ref()
                        .is_some_and(|stack| stack.tcp_retained(slot.id))
                {
                    slot.app_open = false;
                    slot.routing.take();
                    core.closed_apps += 1;
                    core.reap_pending = true;
                    core.pending_routing -= 1;
                }
            }
        }
        #[cfg(target_os = "linux")]
        self.reap_peers();
    }

    fn next_stream_wakers(&mut self) -> Option<[Option<Waker>; 2]> {
        while self.abort_wake_end != 0 {
            self.abort_wake_end -= 1;
            if let Some(slot) = &mut self.protocol.slots[self.protocol.abort_wake_end]
                && (slot.rx.is_some() || slot.tx.is_some())
            {
                return Some(
                    self.protocol
                        .take_stream_wakers(self.abort_wake_end, true, true),
                );
            }
        }
        while let Some((id, ready)) = self.stack.as_mut().and_then(Stack::poll_event) {
            let Some(index) = self.slot_index(id) else {
                continue;
            };
            let rx = ready.contains(Ready::READABLE)
                || ready.contains(Ready::READ_CLOSED)
                || ready.contains(Ready::ERROR);
            let tx = ready.contains(Ready::WRITABLE)
                || ready.contains(Ready::CONNECTED)
                || ready.contains(Ready::ERROR);
            let wakers = self.take_stream_wakers(index, rx, tx);
            if wakers.iter().any(Option::is_some) {
                return Some(wakers);
            }
        }
        None
    }

    fn wake_credit_waiters(&self) {
        let core = &self.protocol;
        if core.credit_waiters != 0 && !self.custody.closing {
            for registration in core.waiters.iter().flatten() {
                if registration.reason == WaitFor::Credit {
                    registration.waker.wake_by_ref();
                }
            }
        }
    }

    fn abort(&mut self) {
        if !self.custody.aborted {
            self.abort_wake_end = self.slots.len();
        }
        self.custody.aborted = true;
        #[cfg(packet_datapath)]
        self.tun_payload.take();
        // Dropping the stack is explicit protocol disposal, never a fabricated device return.
        self.stack = None;
        self.reap_pending = true;
        for grant in &mut self.half_open {
            grant.take();
        }
        while let Some(queued) = self.pop(None) {
            self.release(queued.into());
        }
    }

    fn finish(&mut self) -> bool {
        if !self.custody.closing || !self.protocol.quiescent() {
            return self.custody.finished;
        }
        self.custody
            .source_work
            .reclaim(self.protocol.stack.as_ref(), &self.protocol.slots)
            .expect("retained source identities remain valid through close");
        if self.queued == 0
            && self.custody.source_work.is_empty()
            && self.ledger.outstanding_tx().next().is_none()
        {
            self.custody.finished = true;
            self.protocol.stack = None;
            for grant in &mut self.protocol.half_open {
                grant.take();
            }
            #[cfg(target_os = "linux")]
            self.reap_peers();
            self.protocol.ledger.close();
        }
        self.custody.finished
    }
}

/// The timer/output future belongs to the embedding endpoint's joined task set.
/// Dropping/cancelling it explicitly aborts protocol work without reclaiming consumer leases.
pub struct PacketOwner {
    scope: PacketScope,
}

impl PacketOwner {
    pub fn scope(&self) -> ScopeId {
        self.scope.scope()
    }
    pub(crate) async fn shutdown(self) {
        self.scope.shutdown(true);
        self.run().await;
    }

    /// The validated endpoint start's one-time Task → Driven transfer. This original owner
    /// keeps the joined finish obligation: park it in `reclaim`, then run it.
    pub(in crate::control) fn hand_off(&self) -> PacketDriver {
        let mut inner = self.scope.0.inner.lock();
        #[cfg(packet_datapath)]
        assert!(
            self.scope.0.local.get().is_none(),
            "a physical driving right is single-use"
        );
        assert!(
            inner.rights == Rights::Task,
            "one driving right per original owner"
        );
        inner.rights = Rights::Driven;
        // Only configured vnet queues on one executor can borrow across writev.
        // Bare embedders may poll their driver from an unrelated OS thread.
        #[cfg(packet_datapath)]
        let serial_tun = inner
            .active()
            .is_some_and(|s| s.endpoint_prepared && s.cpu_tx_caps != TxCaps::NONE)
            && tokio::runtime::Handle::try_current().is_ok_and(|runtime| {
                runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread
                    || (tokio::task::try_id().is_some() && runtime.metrics().num_workers() == 1)
            });
        drop(inner);
        PacketDriver {
            #[cfg(packet_datapath)]
            local: None,
            #[cfg(packet_datapath)]
            serial_tun,
            #[cfg(packet_datapath)]
            udp_live_cap: None,
            scope: self.scope.clone(),
            fallback: None,
            deadline: None,
        }
    }

    /// Park while a device drives this scope, then take the right back. True only for a
    /// return after actual finish; either way the caller must still run this owner.
    pub(in crate::control) async fn reclaim(&self) -> bool {
        loop {
            // The state is authoritative; an armed Notify only hints that it changed.
            let notified = self.scope.0.owner_wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.scope.0.inner.lock();
                #[cfg(packet_datapath)]
                if let Some(local) = self.scope.0.local.get() {
                    MutexGuard::unlocked(&mut inner, || local.deliver_callbacks());
                }
                if inner.rights != Rights::Driven {
                    let returned = inner.rights == Rights::Returned && inner.finished;
                    inner.rights = Rights::Task;
                    drop(inner);
                    #[cfg(packet_datapath)]
                    if let Some(local) = self.scope.0.local.get() {
                        local.deliver_callbacks();
                    }
                    return returned;
                }
            }
            notified.await;
        }
    }

    pub async fn run(self) {
        #[cfg(packet_datapath)]
        if let Some(local) = self.scope.0.local.get() {
            local.finish_abandoned(&self.scope).await;
            return;
        }
        loop {
            let notified = self.scope.0.owner_wake.notified();
            tokio::pin!(notified);
            // The owner does not use Shared::with: its own work must not self-notify forever.
            let (more, deadline) = {
                let mut state = self.scope.0.inner.lock();
                let inner = state.active_mut().expect("shared protocol owner");
                let now = Instant::now();
                let more = inner.drive(now);
                resume_wake_panic(Shared::events(&mut state, None));
                let inner = state.active().expect("shared protocol owner");
                let mut deadline = inner.stack.as_ref().and_then(Stack::poll_timeout);
                if inner.credit_waiters != 0 || inner.tx_waiters != 0 {
                    let readiness = now + READINESS_FALLBACK;
                    deadline = Some(deadline.map_or(readiness, |due| due.min(readiness)));
                }
                (more, deadline)
            };
            self.scope.0.reap();
            {
                let mut state = self.scope.0.inner.lock();
                let inner = state.active_mut().expect("shared protocol owner");
                if inner.finish() {
                    self.scope.0.stack_present.store(false, Ordering::Release);
                    let output = inner.output_waker.take();
                    drop(state);
                    if let Some(waker) = output {
                        waker.wake();
                    }
                    return;
                }
            }
            if more {
                tokio::task::yield_now().await;
                continue;
            }
            if let Some(deadline) = deadline {
                tokio::select! {
                    _ = &mut notified => {},
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                        self.scope.0.inner.lock().active().expect("shared protocol owner").wake_credit_waiters();
                    },
                }
            } else {
                notified.await;
            }
        }
    }
}

impl Drop for PacketOwner {
    fn drop(&mut self) {
        let finished = self.scope.0.inner.lock().finished;
        if !finished {
            self.scope.shutdown(true);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[allow(
    clippy::large_enum_variant,
    reason = "boxing the original frame owner would allocate for every generated packet"
)]
pub(crate) enum MaterializedOutput {
    Idle,
    ScopeCreditExhausted,
    Closed,
    CpuQueuePending,
    Packet(DirectOutput),
}

#[cfg(any(target_os = "linux", test))]
pub(crate) struct DirectOutput {
    pub(crate) owner: OutputOwner,
    pub(crate) l3_len: usize,
    pub(crate) csum: honk_netstack::TxCsum,
    #[cfg(target_os = "linux")]
    pub(crate) path: Option<crate::xdp::ReturnPath>,
    #[cfg(target_os = "linux")]
    pub(crate) ipv6: bool,
    #[cfg(all(target_os = "linux", test))]
    pub(crate) destination: IpAddr,
}

/// The exclusive driving right handed to one device owner. Not Clone; only `hand_off` makes
/// one. Keep it in the outer device owner, never inside a scope callback or lock holder.
pub struct PacketDriver {
    #[cfg(packet_datapath)]
    local: Option<Box<local::LocalOwner>>,
    #[cfg(packet_datapath)]
    serial_tun: bool,
    #[cfg(packet_datapath)]
    pub(in crate::control) udp_live_cap: Option<Arc<MemoryBudget>>,
    scope: PacketScope,
    // Kept until serviced so frequent unrelated device polls cannot postpone it.
    fallback: Option<Instant>,
    deadline: Option<Instant>,
}

impl PacketDriver {
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn scope(&self) -> ScopeId {
        self.scope.scope()
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn worker(&self) -> usize {
        self.scope.worker()
    }

    /// The protocol or conditional refund-readiness deadline found by the last service.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn protocol_deadline(&self) -> Option<Instant> {
        // A deadline shared with the credit retry is not an independent protocol witness.
        self.deadline.filter(|&due| self.fallback != Some(due))
    }

    /// Complete CPU service for startup-only driving and realms using the CPU/SG path.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn service(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let more = self.begin(now, Some(cx), |inner| inner.fill(now));
        self.finish_turn(cx, now);
        more
    }

    /// Advance timers and pending closes before a bounded direct-output turn.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn begin_turn(&mut self, now: Instant) {
        self.begin(now, None, |inner| {
            inner.turn_needs_scan.get_or_insert([false; 2]);
            false
        });
    }

    fn begin(
        &mut self,
        now: Instant,
        _cx: Option<&Context<'_>>,
        output: impl FnOnce(&mut Inner) -> bool,
    ) -> bool {
        #[cfg(packet_datapath)]
        if let Some(owner) = &mut self.local {
            owner.start_turn(&self.scope, now, _cx);
            if self.scope.local_failed() {
                return false;
            }
            return output(&mut owner.inner);
        }
        let mut inner = self.scope.0.inner.lock();
        if inner.rights != Rights::Driven {
            self.deadline = None;
            return false;
        }
        let inner = inner.active_mut().expect("shared driver");
        let armed = inner.output_waker.take();
        if self.fallback.is_some_and(|due| due <= now) {
            self.fallback = None;
            inner.wake_credit_waiters();
        }
        inner.advance(now);
        let more = output(inner);
        inner.output_waker = armed;
        more
    }

    /// Rearm after the last emission or disposal, preserving any unserviced mutation.
    pub(crate) fn finish_turn(&mut self, cx: &mut Context<'_>, now: Instant) {
        self.finish_scan(cx, now, false, false, false);
    }

    // Only callers that synchronously consume the continuation may skip the wake.
    #[cfg(packet_datapath)]
    #[must_use]
    pub(crate) fn finish_tun_turn(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        continuing: bool,
        outputs_deferred: bool,
    ) -> bool {
        self.finish_scan(cx, now, true, continuing, outputs_deferred)
    }

    fn finish_scan(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        inline: bool,
        continuing: bool,
        outputs_deferred: bool,
    ) -> bool {
        #[cfg(packet_datapath)]
        if let Some(owner) = &mut self.local {
            self.deadline = owner.finish_turn(&self.scope, cx, now, outputs_deferred);
            return false;
        }
        let shared = &self.scope.0;
        let mut state = shared.inner.lock();
        let inner = state.active_mut().expect("shared driver");
        if inner.custody.rights != Rights::Driven {
            self.deadline = None;
            return false;
        }
        if inner.turn_needs_scan.is_none() {
            register(&mut inner.output_waker, cx.waker());
        }
        let wakes = Shared::events(&mut state, None);
        if state.active_mut().is_some_and(|s| s.needs_reap()) {
            MutexGuard::unlocked(&mut state, || shared.reap());
        }
        let inner = state.active_mut().expect("shared driver");
        let armed = inner.output_waker.take();
        if inner.finish() {
            shared.stack_present.store(false, Ordering::Release);
            inner.turn_needs_scan = None;
            inner.custody.rights = Rights::Returned;
            drop(state);
            drop(armed);
            self.fallback = None;
            self.deadline = None;
            shared.owner_wake.notify_one();
            resume_wake_panic(wakes);
            return false;
        }
        // A continuing turn owns the next poll, even after a cooperative yield.
        if !continuing {
            inner.output_waker = armed;
            register(&mut inner.output_waker, cx.waker());
        }
        let blocked = inner.credit_waiters != 0 || inner.tx_waiters != 0;
        // Only TUN samples the clock; explicit-clock drivers must stay deterministic.
        self.fallback = blocked.then(|| {
            self.fallback.unwrap_or_else(|| {
                let at = if inline { now.max(Instant::now()) } else { now };
                at + READINESS_FALLBACK
            })
        });
        self.deadline = [
            inner.stack.as_ref().and_then(Stack::poll_timeout),
            self.fallback,
        ]
        .into_iter()
        .flatten()
        .min();
        // A mutation after either class's last empty pull (or its budget cutoff) needs
        // one more poll unless output emission is currently backed off on write pressure.
        // Later producers see the registration under the same mutex.
        let rescan = inner
            .turn_needs_scan
            .take()
            .filter(|_| !outputs_deferred)
            .is_some_and(|classes| classes.contains(&true));
        let wake =
            (rescan && !inline).then(|| inner.output_waker.take().expect("armed driving device"));
        drop(state);
        if let Some(wake) = wake {
            wake.wake();
        }
        resume_wake_panic(wakes);
        rescan
    }

    /// Emit into an already-reserved L3 frame, only after older CPU work of this class.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn materialize_into(
        &mut self,
        now: Instant,
        class: TxClass,
        l3: &mut [u8],
    ) -> io::Result<MaterializedOutput> {
        #[cfg(packet_datapath)]
        if self.scope.local_failed() {
            return Ok(MaterializedOutput::Closed);
        }
        let mut shared: Option<parking_lot::MappedMutexGuard<'_, Inner>> = None;
        #[cfg(packet_datapath)]
        let local = self.local.as_deref_mut().map(|o| &mut o.inner);
        #[cfg(not(packet_datapath))]
        let local = None;
        let inner = local.unwrap_or_else(|| {
            &mut **shared.insert(self.scope.0.protocol().expect("shared driver"))
        });
        if inner.custody.rights != Rights::Driven
            || inner.custody.aborted
            || inner.custody.finished
            || inner.stack.is_none()
        {
            return Ok(MaterializedOutput::Closed);
        }
        let frame_size = inner.frame_size;
        if l3.len() < frame_size {
            return Err(invalid("short direct output frame"));
        }
        if inner.queued != 0
            && inner
                .queue
                .iter()
                .flatten()
                .any(|queued| queued.class == class)
        {
            if let Some(rescan) = &mut inner.turn_needs_scan {
                rescan[usize::from(class == TxClass::Bulk)] = true;
            } else if let Some(wake) = inner.output_waker.take() {
                drop(shared);
                wake.wake();
            }
            return Ok(MaterializedOutput::CpuQueuePending);
        }
        let Some(lease) = inner.reserve_output(class)? else {
            return Ok(MaterializedOutput::ScopeCreditExhausted);
        };
        let mut reservation = OutputReservation {
            inner,
            lease: Some(lease),
        };
        let packet = &mut l3[..frame_size];
        let state = &mut *reservation.inner;
        let tx = Inner::transmit_accounted(
            state.protocol.stack.as_mut().expect("live driven stack"),
            &state.custody.resources,
            now,
            class,
            packet,
            state.protocol.cpu_tx_caps,
        );
        state.drain_half_open();
        let Some((tx, fragment)) = tx? else {
            state.note_empty_output_class(class);
            return Ok(MaterializedOutput::Idle);
        };
        if tx.len == 0 || tx.len > frame_size {
            return Err(io::Error::other("invalid direct output extent"));
        }
        let target = reservation
            .inner
            .output_target(tx.flow, &packet[..tx.len])
            .map_err(io::Error::other)?;
        #[cfg(target_os = "linux")]
        let obligation = if target.slot.is_none() {
            output_obligation(&packet[..tx.len], fragment)
        } else {
            None
        };
        let queued = reservation.inner.install(
            lease,
            #[cfg(target_os = "linux")]
            obligation,
            tx,
            class,
            target,
            fragment,
        )?;
        reservation.lease = None;
        #[cfg(target_os = "linux")]
        let (path, local_peer) = {
            let index = reservation.inner.index(lease);
            if target.slot.is_none() {
                reservation.inner.refresh_local_pending();
            }
            let path = reservation
                .inner
                .physical
                .tables
                .holds
                .get(index)
                .and_then(Option::as_ref)
                .filter(|hold| hold.learned())
                .map(|hold| hold.original_path());
            let local_peer = if reservation.inner.local_peers.is_some() {
                reservation
                    .inner
                    .physical
                    .tables
                    .holds
                    .get_mut(index)
                    .and_then(Option::take)
            } else {
                None
            };
            (path, local_peer)
        };
        drop(reservation);
        drop(shared);
        Ok(MaterializedOutput::Packet(DirectOutput {
            owner: OutputOwner {
                #[cfg(target_os = "linux")]
                local_peer: local_peer.map(crate::xdp::worker::PeerHold::into_pin),
                scope: self.scope.clone(),
                queued: Some(queued.into()),
                bytes: None,
            },
            l3_len: tx.len,
            csum: tx.csum,
            #[cfg(target_os = "linux")]
            path,
            #[cfg(target_os = "linux")]
            ipv6: target.address.is_ipv6(),
            #[cfg(all(target_os = "linux", test))]
            destination: target.address,
        }))
    }

    /// `PacketScope::poll_outputs_class` for the driving device, without `Shared::with`.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn poll_outputs_class(
        &mut self,
        cx: &mut Context<'_>,
        class: TxClass,
        outputs: &mut [Option<OutputLease>],
    ) -> Poll<Option<usize>> {
        #[cfg(packet_datapath)]
        if let Some(owner) = &mut self.local {
            if self.scope.local_failed() {
                return Poll::Ready(None);
            }
            return owner.inner.export(&self.scope, cx, Some(class), outputs);
        }
        let mut inner = self.scope.0.inner.lock();
        if inner.rights != Rights::Driven {
            return Poll::Ready(None);
        }
        inner
            .active_mut()
            .expect("shared driver")
            .export(&self.scope, cx, Some(class), outputs)
    }
}

impl Drop for PacketDriver {
    /// The parked original owner retains protocol/output cleanup after abandonment.
    fn drop(&mut self) {
        #[cfg(packet_datapath)]
        if let Some(owner) = self.local.take() {
            owner.return_right(&self.scope);
            return;
        }
        let stale = {
            let mut inner = self.scope.0.inner.lock();
            if inner.rights != Rights::Driven {
                return;
            }
            inner.rights = Rights::Abandoned;
            let inner = inner.active_mut().expect("shared driver");
            inner.turn_needs_scan = None;
            inner.output_waker.take()
        };
        drop(stale);
        self.scope.0.owner_wake.notify_one();
    }
}

/// An immutable local output capability, not an AF_XDP completion descriptor.
/// Dropping/releasing it means the actual consumer has finished I/O or explicitly disposed it.
pub struct OutputLease {
    #[cfg(target_os = "linux")]
    local_peer: Option<crate::xdp::worker::PeerHold>,
    tx: Transmit,
    owner: OutputOwner,
}

pub(crate) struct OutputOwner {
    #[cfg(target_os = "linux")]
    pub(crate) local_peer: Option<crate::xdp::worker::PeerPin>,
    scope: PacketScope,
    queued: Option<QueuedOwner>,
    bytes: Option<Box<[u8]>>,
}

impl OutputLease {
    pub fn packet(&self) -> &[u8] {
        self.owner
            .cpu_bytes(self.tx.len)
            .expect("CPU output storage")
    }
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn transmit(&self) -> Transmit {
        self.tx
    }
    #[cfg(test)]
    pub(crate) fn host_return(&self) -> Option<honk_ebpf_common::host::HostSourceFacts> {
        self.owner.host_return()
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn peer_hold(&self) -> Option<crate::xdp::worker::PeerHold> {
        if self.owner.scope.0.local.get().is_some() {
            return self.local_peer.clone();
        }
        let queued = self.owner.queued?;
        let state = self.owner.scope.0.inner.lock();
        let inner = state.active()?;
        inner
            .physical
            .tables
            .holds
            .get(inner.index(queued.lease))
            .and_then(Clone::clone)
    }
    pub fn flow_id(&self) -> Option<FlowId> {
        self.owner.flow_id()
    }
    pub fn scope(&self) -> ScopeId {
        self.owner.scope()
    }
    pub fn class(&self) -> TxClass {
        self.owner.class()
    }
    pub fn release(self) {
        drop(self);
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn into_owner(self) -> OutputOwner {
        #[cfg(target_os = "linux")]
        {
            let mut owner = self.owner;
            owner.local_peer = self.local_peer.map(crate::xdp::worker::PeerHold::into_pin);
            owner
        }
        #[cfg(not(target_os = "linux"))]
        self.owner
    }

    /// Return completed or explicitly disposed outputs without moving their owners.
    /// References may belong to several scopes; retirement callbacks run unlocked.
    /// Returned leases are inert: only their later destruction is valid.
    pub fn release_batch(outputs: &mut [Option<&mut OutputLease>]) {
        assert!(outputs.len() <= BATCH);
        let mut owners: [Option<&mut OutputOwner>; BATCH] = std::array::from_fn(|_| None);
        for (owner, output) in owners.iter_mut().zip(outputs.iter_mut()) {
            *owner = output.take().map(|output| {
                #[cfg(target_os = "linux")]
                output.local_peer.take();
                &mut output.owner
            });
        }
        OutputOwner::release_batch(&mut owners[..outputs.len()]);
    }
}

impl OutputOwner {
    #[cfg(test)]
    pub(crate) fn host_return(&self) -> Option<honk_ebpf_common::host::HostSourceFacts> {
        let context = self.queued.as_ref()?.source?;
        Some(
            *self
                .scope
                .0
                .inner
                .lock()
                .source_work
                .facts(context)
                .expect("output retains original Host source"),
        )
    }

    fn flow_id(&self) -> Option<FlowId> {
        self.queued.expect("live output").flow
    }

    pub(crate) fn scope(&self) -> ScopeId {
        self.scope.scope()
    }

    fn class(&self) -> TxClass {
        self.queued.expect("live output").class
    }

    pub(crate) fn cpu_bytes(&self, len: usize) -> Option<&[u8]> {
        self.bytes.as_ref().map(|bytes| &bytes[..len])
    }

    pub(crate) fn release_batch(outputs: &mut [Option<&mut OutputOwner>]) {
        assert!(outputs.len() <= BATCH);
        #[cfg(packet_datapath)]
        for entry in &mut *outputs {
            if let Some(owner) = entry
                && owner.return_local()
            {
                entry.take();
            }
        }
        // ponytail: at most 64x64 scope comparisons; index only if measured batches need it.
        while let Some(shared) = outputs
            .iter()
            .flatten()
            .find_map(|output| output.queued.map(|_| Arc::clone(&output.scope.0)))
        {
            shared.with(|inner| {
                for output in outputs.iter_mut() {
                    if !output.as_ref().is_some_and(|output| {
                        output.queued.is_some() && Arc::ptr_eq(&shared, &output.scope.0)
                    }) {
                        continue;
                    }
                    let output = output.take().expect("matching output scope");
                    let queued = output.queued.take().expect("live output");
                    inner.release_output(queued, output.bytes.take());
                }
                inner.wake_credit_waiters();
            });
        }
    }
}

impl AsRef<[u8]> for OutputLease {
    fn as_ref(&self) -> &[u8] {
        self.packet()
    }
}

impl fmt::Debug for OutputLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutputLease")
            .field("scope", &self.scope())
            .field("flow", &self.flow_id())
            .field("len", &self.packet().len())
            .finish()
    }
}

impl Drop for OutputOwner {
    fn drop(&mut self) {
        #[cfg(packet_datapath)]
        if self.return_local() {
            return;
        }
        if let Some(queued) = self.queued.take() {
            let bytes = self.bytes.take();
            self.scope.0.with(|inner| {
                inner.release_output(queued, bytes);
                inner.wake_credit_waiters();
            });
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("auxiliary packet binding retired")]
pub(in crate::control) struct AuxiliaryBindingRetired;

/// Confirmed logical datagrams, not queue enrollment or NIC completion.
#[derive(Debug, Default)]
pub struct BatchSend {
    pub accepted: usize,
    pub bytes: usize,
    pub error: Option<io::Error>,
}

#[derive(Clone, Debug)]
pub struct DatagramSender {
    scope: PacketScope,
    binding: u64,
    source: SocketAddr,
    packet_source: Option<SourceWork>,
    realm: Option<PacketRealm>,
}

impl DatagramSender {
    pub fn scope(&self) -> ScopeId {
        self.scope.scope()
    }

    pub(in crate::control) fn source_context(&self) -> Option<SourceContext> {
        self.packet_source
            .as_ref()
            .and_then(SourceWork::optional_context)
    }

    fn output_scope(&self, client: SocketAddr) -> io::Result<&PacketScope> {
        if self
            .packet_source
            .as_ref()
            .and_then(SourceWork::plain_client)
            .is_some_and(|bound| {
                bound.port() != client.port()
                    || bound.ip().to_canonical() != client.ip().to_canonical()
            })
        {
            return Err(invalid("exact UDP source belongs to another client"));
        }
        Ok(self.realm.as_ref().map_or(&self.scope, |realm| {
            &realm.owners()[realm.worker_for_udp(client)]
        }))
    }

    pub(in crate::control) fn supports_uso(&self, client: SocketAddr) -> bool {
        if !cfg!(packet_datapath) {
            return false;
        }
        let Ok(scope) = self.output_scope(client) else {
            return false;
        };
        #[cfg(packet_datapath)]
        if let Some(local) = scope.0.local.get() {
            return self.binding == scope.binding()
                && self.binding & 1 == 0
                && !local.physical
                && local.cpu_tx_caps.uso(client.is_ipv6());
        }
        scope.0.protocol().is_some_and(|inner| {
            self.binding == scope.binding()
                && self.binding & 1 == 0
                && inner.cpu_tx_caps.uso(client.is_ipv6())
        })
    }

    pub(in crate::control) fn physical_scope(
        &self,
        client: SocketAddr,
    ) -> io::Result<Option<PacketScope>> {
        let _scope = self.output_scope(client)?;
        #[cfg(packet_datapath)]
        if _scope.is_local() {
            return Ok(Some(_scope.clone()));
        }
        Ok(None)
    }

    /// A packet is accepted only after funded Stack or physical producer publication.
    pub async fn send_to(&self, payload: &[u8], client: SocketAddr) -> io::Result<usize> {
        let scope = self.output_scope(client)?;
        #[cfg(packet_datapath)]
        if let Some(local) = scope.0.local.get() {
            return local.send_udp(self, payload, client).await;
        }
        let mut sent = BatchSend::default();
        let mut waiter = Waiter::new(scope);
        poll_fn(|cx| self.poll_cpu_batch(&[payload], client, &mut waiter, cx, &mut sent)).await?;
        Ok(sent.bytes)
    }

    /// Never replay the accepted prefix, including when a later datagram fails.
    pub async fn send_batch(&self, payloads: &[&[u8]], client: SocketAddr) -> BatchSend {
        let sent = Mutex::default();
        let error = self
            .send_batch_checked(payloads, client, &sent, &|| true)
            .await
            .err();
        BatchSend {
            error,
            ..sent.into_inner()
        }
    }

    pub(in crate::control) async fn send_batch_checked(
        &self,
        payloads: &[&[u8]],
        client: SocketAddr,
        sent: &Mutex<BatchSend>,
        suffix_current: &(dyn Fn() -> bool + Sync),
    ) -> io::Result<()> {
        let scope = self.output_scope(client)?;
        #[cfg(packet_datapath)]
        if let Some(local) = scope.0.local.get() {
            return local
                .send_udp_batch(self, payloads, client, sent, suffix_current)
                .await;
        }
        let mut waiter = Waiter::new(scope);
        poll_fn(|cx| {
            let end = if payloads.len() > 1 && !suffix_current() {
                1
            } else {
                payloads.len()
            };
            let mut sent = sent.lock();
            if sent.accepted >= end {
                return Poll::Ready(Ok(()));
            }
            self.poll_cpu_batch(&payloads[..end], client, &mut waiter, cx, &mut sent)
        })
        .await
    }

    fn poll_cpu_batch(
        &self,
        payloads: &[&[u8]],
        client: SocketAddr,
        waiter: &mut Waiter<'_>,
        cx: &Context<'_>,
        sent: &mut BatchSend,
    ) -> Poll<io::Result<()>> {
        let scope = waiter.scope;
        let mut displaced = None;
        let result = scope
            .0
            .with(|inner| {
                if self.send_cpu_batch(scope, inner, payloads, client, sent)? {
                    Poll::Ready(Ok(()))
                } else {
                    let (poll, old) = waiter.pending(inner, cx, WaitFor::Credit);
                    displaced = old;
                    poll
                }
            })
            .unwrap_or_else(|| Poll::Ready(Err(closed())));
        drop(displaced);
        result
    }

    /// False means the owner must register for Bulk credit before releasing the scope.
    fn send_cpu_batch(
        &self,
        scope: &PacketScope,
        inner: &mut Inner,
        payloads: &[&[u8]],
        client: SocketAddr,
        sent: &mut BatchSend,
    ) -> io::Result<bool> {
        let current = scope.binding();
        if self.binding != current || current & 1 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                AuxiliaryBindingRetired,
            ));
        }
        if inner.custody.closing || inner.custody.aborted || inner.custody.finished {
            return Err(closed());
        }
        if self.packet_source.is_none() && inner.custody.source_work.is_host() {
            return Err(invalid("Host output requires original source"));
        }
        #[cfg(target_os = "linux")]
        if let Some(peer) = self.packet_source.as_ref().and_then(SourceWork::peer) {
            inner.remember_peer(peer);
        }
        let context = self.source_context();
        while sent.accepted < payloads.len() {
            let Some(lease) = inner.reserve_output(TxClass::Bulk)? else {
                return Ok(false);
            };
            let rest = &payloads[sent.accepted..];
            let (n, bytes) = inner.udp_prefix(client, rest, context.is_none());
            let send = |inner: &mut Inner, lease| {
                inner.send_run(lease, self.source, client, &rest[..n], context)
            };
            #[cfg(packet_datapath)]
            if let Some(shared) = scope.0.local.get() {
                inner.retry_on_udp_busy(
                    lease,
                    shared,
                    |shared| {
                        shared.pool.drain();
                        shared.drain_reply_cache();
                    },
                    |inner, lease, _| send(inner, lease),
                )?;
            } else {
                send(inner, lease)?;
            }
            #[cfg(not(packet_datapath))]
            send(inner, lease)?;
            sent.accepted += n;
            sent.bytes += bytes;
        }
        Ok(true)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitFor {
    Credit,
    Retirement(FlowId),
}

struct Registration {
    reason: WaitFor,
    waker: Waker,
}

struct Waiter<'a> {
    scope: &'a PacketScope,
    index: Option<usize>,
}

impl<'a> Waiter<'a> {
    fn new(scope: &'a PacketScope) -> Self {
        Self { scope, index: None }
    }

    fn pending(
        &mut self,
        inner: &mut Inner,
        cx: &Context<'_>,
        reason: WaitFor,
    ) -> (Poll<io::Result<()>>, Option<Waker>) {
        if let Some(index) = self.index {
            let registration = inner.waiters[index].as_mut().expect("registered waiter");
            return (
                Poll::Pending,
                displace_waker(&mut registration.waker, cx.waker()),
            );
        }
        let Some(index) = inner.waiters.iter().position(Option::is_none) else {
            return (Poll::Ready(Err(capacity())), None);
        };
        inner.waiters[index] = Some(Registration {
            reason,
            waker: cx.waker().clone(),
        });
        inner.credit_waiters += usize::from(reason == WaitFor::Credit);
        inner.retire_waiters += usize::from(matches!(reason, WaitFor::Retirement(_)));
        self.index = Some(index);
        (Poll::Pending, None)
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        if let Some(index) = self.index {
            let mut inner = self.scope.0.inner.lock();
            let active = inner.active_mut().expect("registered waiter");
            let registration = active.waiters[index].take().expect("registered waiter");
            active.credit_waiters -= usize::from(registration.reason == WaitFor::Credit);
            active.retire_waiters -=
                usize::from(matches!(registration.reason, WaitFor::Retirement(_)));
            let device = (inner.aborted && !inner.closing).then(|| inner.device_wake());
            let terminal = inner.closing;
            drop(inner);
            drop(registration);
            if let Some(device) = device {
                self.scope.0.wake_owner(device);
            }
            if terminal && let Some(aux) = &self.scope.0.auxiliary {
                aux.released.notify_one();
            }
        }
    }
}

fn displace_waker(previous: &mut Waker, current: &Waker) -> Option<Waker> {
    (!previous.will_wake(current)).then(|| std::mem::replace(previous, current.clone()))
}

fn register(slot: &mut Option<Waker>, waker: &Waker) {
    if !slot
        .as_ref()
        .is_some_and(|previous| previous.will_wake(waker))
    {
        *slot = Some(waker.clone());
    }
}
fn capacity() -> io::Error {
    io::Error::new(io::ErrorKind::OutOfMemory, "packet runtime capacity")
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "packet scope closed")
}
