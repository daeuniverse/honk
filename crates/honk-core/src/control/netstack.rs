//! Bounded L3 termination, not capture/classification or native continuation.
//!
//! One externally joined `PacketOwner` drives timers and queues complete IP packets, unless
//! validated endpoint start hands that right to one device-owned `PacketDriver`. That driver
//! can instead emit into already-reserved device storage. The original owner stays parked in
//! its joined task and resumes for actual finish or abandoned-driver cleanup. `OutputLease`
//! is a CPU-packet capability; both CPU and direct output retain their original scope credit
//! until actual I/O completion or explicit local disposal, never a fabricated NIC CQ.

#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::fmt;
use std::future::poll_fn;
#[cfg(target_os = "linux")]
use std::hash::{BuildHasherDefault, Hasher};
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
#[cfg(packet_datapath)]
use honk_netstack::IovTransmit;
#[cfg(target_os = "linux")]
use honk_netstack::wire::icmp::Quote;
use honk_netstack::{
    AcceptOpts, Config, DropReason, FlowId, MemoryBudget, MemoryReservation, Mode, Ready,
    ReceiveOptions, Rx, RxMeta, SourceContext, Stack, StackStats, SynInfo, Transmit, TxCaps,
    UdpError,
};
use parking_lot::{Mutex, MutexGuard};
#[cfg(target_os = "linux")]
pub(in crate::control) use source::GatewayDnsQuery;
use tokio::sync::Notify;

#[cfg(target_os = "linux")]
mod burst;
#[cfg(packet_datapath)]
pub(in crate::control) mod direct_reply;
#[cfg(target_os = "linux")]
mod fragment_peer;
#[cfg(target_os = "linux")]
pub(crate) mod local;
mod realm;
mod realm_receive;
#[cfg(packet_datapath)]
pub(in crate::control) mod remote;
#[cfg(packet_datapath)]
mod tun_direct;
#[cfg(target_os = "linux")]
use fragment_peer::FragmentPeer;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use realm::capture_realm;
use realm::{HalfOpenHold, RealmResources};
pub(crate) use realm::{PacketRealm, PacketRealmPlan, TcpClaim};
#[cfg(target_os = "linux")]
pub(crate) use realm::{capture_realm_for_workers, capture_tun_realm};
#[cfg(target_os = "linux")]
pub(crate) use realm_receive::RealmRxBatch;
#[cfg(target_os = "linux")]
pub(in crate::control) use remote::RemoteCounters;
#[cfg(packet_datapath)]
pub(in crate::control) use remote::RemoteProgress;

mod auxiliary;
#[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
mod host;
use auxiliary::Auxiliary;
pub(in crate::control) use auxiliary::AuxiliaryWork;
#[cfg(target_os = "linux")]
pub(crate) use auxiliary::auxiliary_scope;
mod source;
pub use source::HostIngress;
pub(in crate::control) use source::ProcessMeta;
pub(in crate::control) use source::SourceWork;
use source::Sources;

mod stream;
#[cfg(packet_datapath)]
pub(crate) use stream::stream_error;
pub use stream::{FlowIo, FlowRetirement};

#[cfg(test)]
mod tests;

type Received = (
    Rx,
    super::packet_endpoint::PacketReceive,
    Option<SourceWork>,
);
#[cfg(target_os = "linux")]
type Reassembled = Option<(
    honk_netstack::OwnedPacket,
    Option<crate::xdp::worker::PeerHold>,
)>;

const BATCH: usize = 64;
// Budget refunds in another scope have no protocol event in this Stack.
const READINESS_FALLBACK: std::time::Duration = std::time::Duration::from_millis(100);

#[cfg(packet_datapath)]
pub(crate) const CAPTURE_MEMORY: usize = 384 << 20;
#[cfg(packet_datapath)]
const CAPTURE_CONTROL_FRAMES: usize = 32;
#[cfg(target_os = "linux")]
pub(crate) const CAPTURE_WIDE_BULK_FRAMES: usize = 256;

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
        budget,
    )
}

#[cfg(packet_datapath)]
pub fn capture_scope_with_output(
    mtu: u32,
    realms: usize,
    bulk_frames: usize,
    output_capacity: usize,
    caps: TxCaps,
    budget: &Arc<MemoryBudget>,
) -> anyhow::Result<(PacketScope, PacketOwner)> {
    let (mut scopes, mut owners) = realm::capture_partition(
        mtu,
        realms,
        bulk_frames,
        1,
        output_capacity,
        caps,
        budget,
        0,
        false,
    )?;
    Ok((
        scopes.pop().expect("singleton realm scope"),
        owners.pop().expect("singleton realm owner"),
    ))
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

impl DirectRelayLease {
    pub(in crate::control) async fn wait_closed(&self) {
        self.0.wait_closed().await;
    }
}

impl Drop for DirectRelayLease {
    fn drop(&mut self) {
        if self.0.state.fetch_sub(1, Ordering::AcqRel) == RELAY_CLOSED + 1 {
            self.0.changed.notify_waiters();
        }
    }
}

impl DirectRelayFence {
    #[cfg(any(packet_datapath, test))]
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

    #[cfg(any(packet_datapath, test))]
    pub(crate) fn close(&self) {
        let previous = self.state.fetch_or(RELAY_CLOSED, Ordering::AcqRel);
        if previous != 0 && previous & RELAY_CLOSED == 0 {
            self.changed.notify_waiters();
        }
    }

    #[cfg(any(packet_datapath, test))]
    pub(crate) async fn join_closed(&self) {
        loop {
            let notified = self.changed.notified();
            if self.state.load(Ordering::Acquire) == RELAY_CLOSED {
                return;
            }
            notified.await;
        }
    }

    #[cfg(any(packet_datapath, test))]
    pub(crate) async fn close_and_join(&self) {
        self.close();
        self.join_closed().await;
    }
}

struct Shared {
    scope: ScopeId,
    worker: usize,
    workers: usize,
    #[cfg(packet_datapath)]
    configured_slots: usize,
    budget: Arc<MemoryBudget>,
    auxiliary: Option<Arc<Auxiliary>>,
    inner: Mutex<ScopeState>,
    // Mirrors only the stack in this mutex, not a physical worker's private Stack.
    stack_present: AtomicBool,
    #[cfg(target_os = "linux")]
    local: OnceLock<Box<local::LocalShared>>,
    owner_wake: Notify,
    #[cfg(packet_datapath)]
    direct_relay_runtime: OnceLock<DirectRelayOwner>,
    #[cfg(packet_datapath)]
    udp_queue: Mutex<std::sync::Weak<super::udp_endpoint::direct::Queue>>,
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

#[cfg(target_os = "linux")]
pub(crate) type FlowIdMap<V> = HashMap<FlowId, V, BuildHasherDefault<FlowIdHasher>>;

// Stack-issued FlowIds hash their slot index and generation as two u32s.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct FlowIdHasher(u64);

#[cfg(target_os = "linux")]
impl Hasher for FlowIdHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 << 8) | u64::from(byte);
        }
    }

    fn write_u32(&mut self, word: u32) {
        self.0 = (self.0 << 32) | u64::from(word);
    }

    fn finish(&self) -> u64 {
        let mixed = self.0.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        mixed ^ (mixed >> 32)
    }
}

struct FlowSlot {
    id: FlowId,
    client: SocketAddr,
    destination: SocketAddr,
    app_open: bool,
    close_pending: bool,
    retiring: bool,
    outputs: usize,
    #[cfg(target_os = "linux")]
    peer_cell: Option<usize>,
    rx: Option<Waker>,
    tx: Option<Waker>,
    callback: Option<RetirementCallback>,
    accepted: bool,
    rx_admitted: bool,
    routing: Option<super::packet_endpoint::EndpointAdmission>,
    process: Option<ProcessMeta>,
    source: Option<SourceContext>,
}

impl FlowSlot {
    fn new(id: FlowId, client: SocketAddr, destination: SocketAddr) -> Self {
        Self {
            id,
            client,
            destination,
            app_open: true,
            close_pending: false,
            retiring: false,
            outputs: 0,
            #[cfg(target_os = "linux")]
            peer_cell: None,
            rx: None,
            tx: None,
            callback: None,
            accepted: false,
            rx_admitted: false,
            routing: None,
            process: None,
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

#[cfg(target_os = "linux")]
fn output_obligation(
    packet: &[u8],
    fragment: Option<honk_netstack::FragmentInfo>,
) -> Option<Quote> {
    use honk_netstack::wire;
    if let Some(reply) = wire::icmp::parse_quoted(packet) {
        return Some(Quote {
            source: reply.dst,
            destination: reply.src,
            protocol: reply.proto,
            ports: Some((reply.dst_port, reply.src_port)),
        });
    }
    if let Ok(ip) = wire::parse_ip(packet) {
        if matches!(ip.proto, wire::PROTO_ICMP | wire::PROTO_ICMPV6)
            && let Some(quote) = packet[ip.payload]
                .get(8..)
                .and_then(wire::icmp::parse_quoted)
        {
            return Some(Quote {
                source: quote.src,
                destination: quote.dst,
                protocol: quote.proto,
                ports: Some((quote.src_port, quote.dst_port)),
            });
        }
        return fragment.map(|f| Quote {
            source: f.identity.src,
            destination: f.identity.dst,
            protocol: f.identity.proto,
            ports: None,
        });
    }
    // Only generated UDP replies fragment. Noninitial fragments have no ports.
    let (destination, source) = wire::packet_addresses(packet).ok()?;
    let ports = wire::icmp::quote_metadata(packet)
        .and_then(|q| q.ports)
        .map(|(s, d)| (d, s));
    Some(Quote {
        source,
        destination,
        protocol: wire::PROTO_UDP,
        ports,
    })
}

#[derive(Clone, Copy)]
struct Queued {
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
    #[cfg(target_os = "linux")]
    Local(Custody),
}

impl ScopeState {
    fn active(&self) -> Option<&Inner> {
        match self {
            Self::Shared(inner) => Some(inner),
            #[cfg(target_os = "linux")]
            Self::Local(_) => None,
        }
    }
    fn active_mut(&mut self) -> Option<&mut Inner> {
        match self {
            Self::Shared(inner) => Some(inner),
            #[cfg(target_os = "linux")]
            Self::Local(_) => None,
        }
    }
    fn set_accepting(&mut self, _scope: &PacketScope, open: bool) -> io::Result<()> {
        match self {
            Self::Shared(inner) => inner.stack.as_mut().ok_or_else(closed)?.set_accepting(open),
            #[cfg(target_os = "linux")]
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
            #[cfg(target_os = "linux")]
            Self::Local(c) => c,
        }
    }
}
impl std::ops::DerefMut for ScopeState {
    fn deref_mut(&mut self) -> &mut Custody {
        match self {
            Self::Shared(s) => &mut s.custody,
            #[cfg(target_os = "linux")]
            Self::Local(c) => c,
        }
    }
}

struct Inner {
    protocol: ProtocolCore,
    custody: Custody,
    #[cfg(packet_datapath)]
    tun_direct: Option<Box<tun_direct::Bindings>>,
    #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
    host_process: Option<host::HostProcessBinding>,
    #[cfg(target_os = "linux")]
    local_peers: Option<local::LocalPeers>,
    output_waker: Option<Waker>,
    endpoint_prepared: bool,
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
    local_slots: Option<local::SlotIndex>,
    #[cfg(target_os = "linux")]
    local_pending: Vec<FlowId>,
    stack: Option<Stack>,
    ledger: FrameLedger<Option<FlowId>>,
    frames: Box<[Option<Box<[u8]>>]>,
    output_peers: Box<[Option<IpAddr>]>,
    #[cfg(target_os = "linux")]
    gateway_outputs: Box<[Option<Quote>]>,
    #[cfg(target_os = "linux")]
    output_peer_holds: Box<[Option<crate::xdp::worker::PeerHold>]>,
    queue: Box<[Option<Queued>]>,
    head: usize,
    queued: usize,
    exported_cpu: [usize; 2],
    frame_size: usize,
    cpu_tx_caps: TxCaps,
    next_tx: TxClass,
    slots: Box<[Option<FlowSlot>]>,
    half_open: Box<[Option<(FlowId, HalfOpenHold)>]>,
    #[cfg(target_os = "linux")]
    peers: Box<[Option<crate::xdp::worker::PeerHold>]>,
    // All slots at or beyond this bound are vacant; holes inside it retain their indices.
    #[cfg(target_os = "linux")]
    peer_end: usize,
    #[cfg(target_os = "linux")]
    fragment_peers: Box<[Option<FragmentPeer>]>,
    #[cfg(target_os = "linux")]
    fragment_peer_count: usize,
    pending_closes: usize,
    closed_apps: usize,
    reap_pending: bool,
    pending_routing: usize,
    waiters: Box<[Option<Registration>]>,
    credit_waiters: usize,
    tx_waiters: usize,
    // While a generated turn owns service, mutations record a rescan instead of waking it.
    turn_needs_scan: Option<[bool; 2]>,
    // After protocol disposal, each slot below this cursor still needs its terminal wake.
    abort_wake_end: usize,
    // Backs CPU frame bytes and their dependent arrays through the final output return.
    _storage: MemoryReservation,
}

struct ScopeFrameLayout {
    config: FrameConfig,
    aliases: usize,
    #[cfg(target_os = "linux")]
    peer_capacity: usize,
    #[cfg(target_os = "linux")]
    output_peer_capacity: usize,
    metadata_bytes: usize,
    storage_bytes: usize,
}

impl ScopeFrameLayout {
    fn new(
        limits: RuntimeLimits,
        frame_size: usize,
        worker: usize,
        workers: usize,
        capture: bool,
    ) -> io::Result<Self> {
        let frames = limits
            .control_frames
            .checked_add(limits.bulk_frames)
            .ok_or_else(|| invalid("frame count overflow"))?;
        let aliases = limits
            .max_slots
            .checked_add(frames)
            .ok_or_else(|| invalid("flow retention capacity overflow"))?;
        let peer_capacity = if capture {
            aliases
                .checked_mul(2)
                .and_then(|n| n.checked_add(frames))
                .and_then(|n| n.checked_add(128 / workers + usize::from(worker < 128 % workers)))
                .and_then(|n| n.checked_add(if worker == 0 { 64 } else { 0 }))
                .ok_or_else(|| invalid("peer retention capacity overflow"))?
                .min(4096)
        } else {
            0
        };
        let output_peer_capacity = if capture { frames } else { 0 };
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
        let storage_bytes = frame_size
            .checked_mul(frames)
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or_else(|| invalid("frame storage overflow"))?;
        let metadata_bytes = aliases
            .checked_mul(size_of::<Option<FlowSlot>>())
            .and_then(|n| {
                n.checked_add(PacketScope::peer_bytes(
                    peer_capacity.checked_add(output_peer_capacity)?,
                )?)
            })
            .and_then(|n| n.checked_add(frames.checked_mul(size_of::<Option<Box<[u8]>>>())?))
            .and_then(|n| n.checked_add(frames.checked_mul(size_of::<Option<IpAddr>>())?))
            .and_then(|n| {
                n.checked_add(frames.checked_mul(if cfg!(target_os = "linux") {
                    size_of::<Option<honk_netstack::wire::icmp::Quote>>()
                } else {
                    0
                })?)
            })
            .and_then(|n| n.checked_add(Sources::bytes(aliases)?))
            .and_then(|n| n.checked_add(frames.checked_mul(size_of::<Option<Queued>>())?))
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or_else(|| invalid("runtime metadata overflow"))?;
        Ok(Self {
            config,
            aliases,
            #[cfg(target_os = "linux")]
            peer_capacity,
            #[cfg(target_os = "linux")]
            output_peer_capacity,
            metadata_bytes,
            storage_bytes,
        })
    }

    fn allocate(&self, retained_frames: usize) -> ScopeFrames {
        let frame_count = self.config.tx_capacity;
        let frame_size = self.config.frame_size;
        ScopeFrames {
            frames: (0..retained_frames)
                .map(|_| None)
                .chain(
                    (retained_frames..frame_count)
                        .map(|_| Some(vec![0; frame_size].into_boxed_slice())),
                )
                .collect(),
            output_peers: (0..frame_count).map(|_| None).collect(),
            #[cfg(target_os = "linux")]
            gateway_outputs: vec![None; frame_count].into_boxed_slice(),
            #[cfg(target_os = "linux")]
            output_peer_holds: (0..self.output_peer_capacity).map(|_| None).collect(),
            source_work: Sources::new(self.aliases),
            queue: (0..frame_count).map(|_| None).collect(),
            slots: (0..self.aliases).map(|_| None).collect(),
            #[cfg(target_os = "linux")]
            peers: (0..self.peer_capacity).map(|_| None).collect(),
        }
    }
}

struct ScopeFrames {
    frames: Box<[Option<Box<[u8]>>]>,
    output_peers: Box<[Option<IpAddr>]>,
    #[cfg(target_os = "linux")]
    gateway_outputs: Box<[Option<Quote>]>,
    #[cfg(target_os = "linux")]
    output_peer_holds: Box<[Option<crate::xdp::worker::PeerHold>]>,
    source_work: Sources,
    queue: Box<[Option<Queued>]>,
    slots: Box<[Option<FlowSlot>]>,
    #[cfg(target_os = "linux")]
    peers: Box<[Option<crate::xdp::worker::PeerHold>]>,
}

#[cfg(target_os = "linux")]
impl ScopeFrames {
    fn exchange(mut self, inner: &mut Inner) -> Self {
        // Keep the original frame bytes. The closed capture gate guarantees there is no lease.
        self.frames[..inner.frames.len()].swap_with_slice(&mut inner.frames);
        std::mem::swap(&mut self.frames, &mut inner.frames);
        std::mem::swap(&mut self.output_peers, &mut inner.output_peers);
        if let Some(local) = &inner.local_peers {
            local.exchange_gateway_outputs(&mut self.gateway_outputs);
        } else {
            std::mem::swap(&mut self.gateway_outputs, &mut inner.gateway_outputs);
        }
        std::mem::swap(&mut self.output_peer_holds, &mut inner.output_peer_holds);
        std::mem::swap(&mut self.source_work, &mut inner.custody.source_work);
        std::mem::swap(&mut self.queue, &mut inner.queue);
        std::mem::swap(&mut self.slots, &mut inner.slots);
        std::mem::swap(&mut self.peers, &mut inner.peers);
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
            cfg, budget, limits, now, caps, frame_size, scope, 0, 1, None, false, None,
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
        let metadata_bytes = size_of::<Shared>()
            .checked_add(2 * size_of::<usize>())
            .and_then(|n| {
                n.checked_add(
                    resources
                        .as_ref()
                        .map_or(0, |_| limits.max_slots)
                        .checked_mul(size_of::<Option<(FlowId, HalfOpenHold)>>())?,
                )
            })
            .and_then(|n| n.checked_add(Self::fragment_peer_bytes(capture && worker == 0)))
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
            worker,
            workers,
            #[cfg(packet_datapath)]
            configured_slots: limits.max_slots,
            budget,
            auxiliary,
            stack_present: AtomicBool::new(true),
            inner: Mutex::new(ScopeState::Shared(Inner {
                custody: Custody {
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
                    local_slots: None,
                    #[cfg(target_os = "linux")]
                    local_pending: Vec::new(),
                    stack: Some(stack),
                    ledger,
                    frames: frames.frames,
                    output_peers: frames.output_peers,
                    #[cfg(target_os = "linux")]
                    gateway_outputs: frames.gateway_outputs,
                    #[cfg(target_os = "linux")]
                    output_peer_holds: frames.output_peer_holds,
                    queue: frames.queue,
                    head: 0,
                    queued: 0,
                    exported_cpu: [0; 2],
                    frame_size,
                    cpu_tx_caps: caps,
                    next_tx: TxClass::Control,
                    slots: frames.slots,
                    half_open,
                    #[cfg(target_os = "linux")]
                    peers: frames.peers,
                    #[cfg(target_os = "linux")]
                    peer_end: 0,
                    #[cfg(target_os = "linux")]
                    fragment_peers: (0..if capture && worker == 0 { 80 } else { 0 })
                        .map(|_| None)
                        .collect(),
                    #[cfg(target_os = "linux")]
                    fragment_peer_count: 0,
                    pending_closes: 0,
                    closed_apps: 0,
                    reap_pending: false,
                    pending_routing: 0,
                    waiters: (0..limits.max_waiters).map(|_| None).collect(),
                    credit_waiters: 0,
                    tx_waiters: 0,
                    turn_needs_scan: None,
                    abort_wake_end: 0,
                    _storage: storage,
                },
                #[cfg(packet_datapath)]
                tun_direct: None,
                #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
                host_process: None,
                #[cfg(target_os = "linux")]
                local_peers: None,
                output_waker: None,
                endpoint_prepared: false,
            })),
            owner_wake: Notify::new(),
            #[cfg(target_os = "linux")]
            local: OnceLock::new(),
            #[cfg(packet_datapath)]
            direct_relay_runtime: OnceLock::new(),
            #[cfg(packet_datapath)]
            udp_queue: Mutex::default(),
            #[cfg(test)]
            startup_pause: Mutex::new(None),
            _metadata: metadata,
        });
        let scope = Self(shared);
        Ok((scope.clone(), PacketOwner { scope }))
    }

    pub(in crate::control) fn prepare_endpoint(&self) -> io::Result<usize> {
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

    #[cfg(packet_datapath)]
    pub(crate) fn install_udp_queue(
        &self,
        queue: &Arc<super::udp_endpoint::direct::Queue>,
    ) -> bool {
        let mut slot = self.0.udp_queue.lock();
        if slot.strong_count() != 0 {
            return false;
        }
        *slot = Arc::downgrade(queue);
        true
    }

    #[cfg(packet_datapath)]
    pub(in crate::control) fn direct_udp_queue(
        &self,
    ) -> Option<Arc<super::udp_endpoint::direct::Queue>> {
        self.0.udp_queue.lock().upgrade()
    }

    #[cfg(packet_datapath)]
    pub(crate) fn direct_relay_published(&self) -> bool {
        self.0.direct_relay_runtime.get().is_some()
    }

    #[cfg(packet_datapath)]
    pub(crate) fn publish_direct_relay_runtime(
        &self,
        runtime: tokio::runtime::Handle,
        fence: Arc<DirectRelayFence>,
    ) -> io::Result<()> {
        self.0
            .direct_relay_runtime
            .set(DirectRelayOwner { runtime, fence })
            .map_err(|_| invalid("direct relay runtime already published"))
    }

    fn peer_bytes(aliases: usize) -> Option<usize> {
        #[cfg(target_os = "linux")]
        {
            aliases.checked_mul(size_of::<Option<crate::xdp::worker::PeerHold>>())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = aliases;
            Some(0)
        }
    }

    fn fragment_peer_bytes(physical_owner_zero: bool) -> usize {
        #[cfg(target_os = "linux")]
        {
            if physical_owner_zero {
                80 * size_of::<Option<FragmentPeer>>()
            } else {
                0
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = physical_owner_zero;
            0
        }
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
        #[cfg(target_os = "linux")]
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
                if inner.custody.resources.is_some() {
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
                let pending = check_output && inner.pending_source_output(packet);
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

    #[cfg(target_os = "linux")]
    pub(crate) fn retains_gateway_work(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
        protocol: u8,
    ) -> bool {
        use honk_netstack::wire::PROTO_TCP;
        let local_work = |local: &local::LocalShared| {
            (protocol == PROTO_TCP && self.retains_tcp(client, destination))
                || local.retains_gateway_work(client, destination, protocol)
        };
        if let Some(local) = self.0.local.get() {
            return local_work(local);
        }
        let state = self.0.inner.lock();
        let Some(inner) = state.active() else {
            drop(state);
            return local_work(self.0.local.get().expect("local protocol owner"));
        };
        #[cfg(feature = "packet-ebpf")]
        if protocol == honk_netstack::wire::PROTO_UDP
            && inner
                .host_process
                .as_ref()
                .is_some_and(|host| host.udp.find(client, destination).is_some())
        {
            return true;
        }
        (protocol == PROTO_TCP && state.retains_tcp(client, destination, None))
            || inner
                .stack
                .as_ref()
                .is_some_and(|s| s.retains_packet_obligation(client, destination, protocol))
            || inner
                .gateway_outputs
                .iter()
                .flatten()
                .any(|q| q.retains(client, destination, protocol))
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
                let pending = check_output && inner.pending_source_output(packet);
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

    pub(in crate::control) fn has_pending_accept(&self) -> bool {
        let inner = self.0.inner.lock();
        !inner.closing
            && inner
                .active()
                .and_then(|s| s.stack.as_ref())
                .is_some_and(Stack::has_pending_accept)
    }

    /// Accepts with an immediate SYN-ACK. This is not kernel accepted-child evidence.
    pub fn poll_accept(&self) -> Option<(SynInfo, FlowIo)> {
        self.0
            .with(|inner| {
                if inner.custody.closing {
                    return None;
                }
                let vacant = inner.protocol.slots.iter().position(Option::is_none);
                if vacant.is_none() && inner.protocol.pending_routing == 0 {
                    return None;
                }
                let stack = inner.protocol.stack.as_mut()?;
                let syn = stack.poll_accept()?;
                let pending = inner
                    .protocol
                    .slots
                    .iter_mut()
                    .flatten()
                    .find(|slot| slot.id == syn.id);
                if vacant.is_none() && pending.is_none() {
                    stack.tcp_refuse(syn.id, honk_netstack::Refuse::Drop);
                    return None;
                }
                let process = pending.as_ref().and_then(|slot| slot.process);
                #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
                if inner.host_process.is_some() && process.is_none() {
                    stack.tcp_refuse(syn.id, honk_netstack::Refuse::Drop);
                    return None;
                }
                if !ProtocolCore::accept(stack, syn.id) {
                    stack.tcp_abort(syn.id);
                    return None;
                }
                let source = pending.as_ref().and_then(|slot| slot.source);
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
                    None
                };
                let mut flow = FlowIo::new(self.clone(), syn, process);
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
            state.closing = true;
            drop(state);
            #[cfg(target_os = "linux")]
            self.0.local.get().expect("local owner").shutdown(abort);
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
        #[cfg(target_os = "linux")]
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
        #[cfg(target_os = "linux")]
        if let Some(local) = self.0.local.get() {
            return local.snapshot.lock().1;
        }
        self.0.protocol().is_some_and(|s| s.quiescent())
    }

    pub fn stats(&self) -> Option<StackStats> {
        #[cfg(target_os = "linux")]
        if let Some(local) = self.0.local.get() {
            return local.snapshot.lock().0;
        }
        let core = self.0.protocol()?;
        core.stack.as_ref().map(Stack::stats)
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
            inner.tx_waiters -= usize::from(slot.tx.is_some());
            if let Some(resources) = &inner.custody.resources {
                resources.retire_tcp(self.worker, id, slot.client, slot.destination);
            }
            inner.closed_apps -= 1;
            let device = state.device_wake();
            Self::wake_terminal_waiters(&mut state, WaitFor::Retirement(id), &mut wakes);
            drop(state);
            wakes = wakes.and(catch_unwind(AssertUnwindSafe(|| self.wake_owner(device))));
        }
        resume_wake_panic(wakes);
    }

    /// Applies `Inner::device_wake` after unlocking. Notify carries a permit even if the
    /// owner has not started awaiting yet.
    fn wake_owner(&self, device: Option<Option<Waker>>) {
        #[cfg(target_os = "linux")]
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
        stack.tcp_accept(id, AcceptOpts::default()).is_ok()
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

    // ponytail: bounded linear owner lookup; use a fixed index if measured flow counts need it.
    fn slot_index(&self, id: FlowId) -> Option<usize> {
        #[cfg(target_os = "linux")]
        if let Some(indexes) = &self.local_slots {
            return indexes.get(&id).copied();
        }
        self.slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|slot| slot.id == id))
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
    fn send_reserved_udp(
        &mut self,
        lease: FrameLease,
        source: SocketAddr,
        client: SocketAddr,
        payload: &[u8],
        context: Option<SourceContext>,
    ) -> io::Result<usize> {
        let index = self.index(lease);
        let stack = self.protocol.stack.as_mut().expect("open scope stack");
        let out = self.protocol.frames[index]
            .as_mut()
            .expect("reserved frame storage");
        let result = if let Some(context) = context {
            stack.udp_send_from_with_context(source, client, payload, context, out)
        } else {
            stack.udp_send_from_with(source, client, payload, self.protocol.cpu_tx_caps, out)
        };
        self.finish_reserved_udp(lease, result)?;
        Ok(payload.len())
    }

    #[cfg(packet_datapath)]
    fn send_reserved_udp_gso(
        &mut self,
        lease: FrameLease,
        source: SocketAddr,
        client: SocketAddr,
        segments: &[&[u8]],
    ) -> io::Result<()> {
        let index = self.index(lease);
        let stack = self.protocol.stack.as_mut().expect("open scope stack");
        let out = self.protocol.frames[index]
            .as_mut()
            .expect("reserved frame storage");
        let result = stack.udp_send_gso_slices_from(
            (source, client),
            segments,
            self.protocol.cpu_tx_caps,
            out,
        );
        self.finish_reserved_udp(lease, result)
    }

    fn finish_reserved_udp(
        &mut self,
        lease: FrameLease,
        result: Result<Transmit, UdpError>,
    ) -> io::Result<()> {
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
                #[cfg(target_os = "linux")]
                if let Some(indexes) = &core.local_slots {
                    return ProtocolCore::receive_from_slot(
                        report,
                        indexes.get(&id).and_then(|&i| core.slots[i].as_ref()),
                    );
                }
                core.slots.iter().flatten().find(|slot| slot.id == id)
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
            let index = self.index(queued.lease);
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
                    .and_then(|_| self.output_peer_holds.get_mut(index)?.take()),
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

    fn pending_source_output(&self, packet: &[u8]) -> bool {
        let Ok((address, _)) = honk_netstack::wire::packet_addresses(packet) else {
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
        Ok(Queued { lease, tx, class })
    }

    fn install(
        &mut self,
        lease: FrameLease,
        #[cfg(target_os = "linux")] obligation: Option<Quote>,
        tx: Transmit,
        class: TxClass,
        target: OutputTarget,
        fragment: Option<honk_netstack::FragmentInfo>,
    ) -> io::Result<Queued> {
        #[cfg(not(target_os = "linux"))]
        let _ = fragment;
        let index = self.index(lease);
        let queued = self.submit_output(lease, tx, class, target.slot)?;
        self.output_peers[index] = Some(target.address);
        #[cfg(target_os = "linux")]
        if target.slot.is_none() {
            self.pin_gateway_output(index, target.address, obligation);
        }
        #[cfg(target_os = "linux")]
        let held = if fragment.is_none() && index < self.output_peer_holds.len() {
            self.output_peer(target).cloned()
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        if let Some(output) = self.protocol.output_peer_holds.get_mut(index) {
            *output = match fragment {
                Some(info) if self.protocol.fragment_peer_count != 0 => self
                    .protocol
                    .fragment_peers
                    .iter()
                    .flatten()
                    .find(|peer| {
                        info.incarnation.is_some() && peer.info.incarnation == info.incarnation
                    })
                    .and_then(|peer| peer.peer.clone()),
                Some(_) => None,
                None => held,
            };
        }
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
        let destination = self.output_peers[index].take();
        #[cfg(target_os = "linux")]
        self.unpin_gateway_output(index, queued.flow, destination);
        #[cfg(not(target_os = "linux"))]
        let _ = destination;
        #[cfg(target_os = "linux")]
        if let Some(peer) = self.output_peer_holds.get_mut(index) {
            peer.take();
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

    #[cfg(packet_datapath)]
    fn tun_idle(&mut self, class_index: usize) -> TunOutput {
        let core = &mut self.protocol;
        if core.pending_closes == 0
            && !self.custody.closing
            && let Some(rescan) = &mut core.turn_needs_scan
        {
            // Credit returns, external lease releases and new work all wake the driver.
            rescan[class_index] = false;
        }
        TunOutput::Idle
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
            #[cfg(packet_datapath)]
            if self
                .tun_direct
                .as_mut()
                .is_some_and(|bindings| bindings.mark(id))
            {
                continue;
            }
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
        #[cfg(target_os = "linux")]
        assert!(
            self.scope.0.local.get().is_none(),
            "a physical driving right is single-use"
        );
        assert!(
            inner.rights == Rights::Task,
            "one driving right per original owner"
        );
        inner.rights = Rights::Driven;
        drop(inner);
        PacketDriver {
            #[cfg(target_os = "linux")]
            local: None,
            #[cfg(packet_datapath)]
            tun_pump: None,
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
                #[cfg(target_os = "linux")]
                if let Some(local) = self.scope.0.local.get() {
                    MutexGuard::unlocked(&mut inner, || local.deliver_callbacks());
                }
                if inner.rights != Rights::Driven {
                    let returned = inner.rights == Rights::Returned && inner.finished;
                    inner.rights = Rights::Task;
                    drop(inner);
                    #[cfg(target_os = "linux")]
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
        #[cfg(target_os = "linux")]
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

#[cfg(packet_datapath)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TunOutput {
    Idle,
    Closed,
    Progress,
    Packet(usize),
}

#[allow(
    clippy::large_enum_variant,
    reason = "boxing the original frame owner would allocate for every generated packet"
)]
pub(crate) enum MaterializedOutput {
    Idle,
    Closed,
    CpuQueuePending,
    Packet(DirectOutput),
}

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
    #[cfg(target_os = "linux")]
    local: Option<Box<local::LocalOwner>>,
    #[cfg(packet_datapath)]
    tun_pump: Option<Box<crate::control::direct_io::tcp::DirectReactor>>,
    scope: PacketScope,
    // Kept until serviced so frequent unrelated device polls cannot postpone it.
    fallback: Option<Instant>,
    deadline: Option<Instant>,
}

impl PacketDriver {
    #[cfg(packet_datapath)]
    pub(crate) fn owner_scope(&self) -> &PacketScope {
        &self.scope
    }

    #[cfg(packet_datapath)]
    pub(crate) fn bare_tun_budget(&self, budget: &Arc<MemoryBudget>) -> bool {
        Arc::ptr_eq(&self.scope.0.budget, budget)
            && self
                .scope
                .0
                .inner
                .lock()
                .active()
                .is_some_and(|s| s.cpu_tx_caps == TxCaps::NONE)
    }

    #[cfg(packet_datapath)]
    pub(crate) fn tun_direct_udp_ready(&self) -> bool {
        self.tun_pump.is_some() && self.scope.direct_udp_queue().is_some()
    }

    pub(crate) fn scope(&self) -> ScopeId {
        self.scope.scope()
    }

    pub(crate) fn worker(&self) -> usize {
        self.scope.worker()
    }

    /// The protocol or conditional refund-readiness deadline found by the last service.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        #[cfg(packet_datapath)]
        if let Some(pump) = &self.tun_pump {
            return self.deadline.into_iter().chain(pump.deadline()).min();
        }
        self.deadline
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn protocol_deadline(&self) -> Option<Instant> {
        // A deadline shared with the credit retry is not an independent protocol witness.
        self.deadline.filter(|&due| self.fallback != Some(due))
    }

    /// Complete CPU service for startup-only driving and realms using the CPU/SG path.
    pub(crate) fn service(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let more = self.begin(now, Some(cx), |inner| inner.fill(now));
        self.finish_turn(cx, now);
        more
    }

    /// Advance timers and pending closes before a bounded direct-output turn.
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
        #[cfg(target_os = "linux")]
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
        #[cfg(target_os = "linux")]
        if let Some(owner) = &mut self.local {
            self.deadline = owner.finish_turn(&self.scope, cx, now);
            return;
        }
        let shared = &self.scope.0;
        let mut state = shared.inner.lock();
        let inner = state.active_mut().expect("shared driver");
        if inner.custody.rights != Rights::Driven {
            self.deadline = None;
            return;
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
            return;
        }
        inner.output_waker = armed;
        register(&mut inner.output_waker, cx.waker());
        let blocked = inner.credit_waiters != 0 || inner.tx_waiters != 0;
        self.fallback = blocked.then(|| self.fallback.unwrap_or(now + READINESS_FALLBACK));
        self.deadline = [
            inner.stack.as_ref().and_then(Stack::poll_timeout),
            self.fallback,
        ]
        .into_iter()
        .flatten()
        .min();
        // A mutation after either class's last empty pull (or its budget cutoff) needs
        // one more poll. Later producers see the registration under the same mutex.
        let rescan = inner
            .turn_needs_scan
            .take()
            .is_some_and(|classes| classes.contains(&true));
        #[cfg(packet_datapath)]
        let rescan = rescan
            || inner
                .tun_direct
                .as_ref()
                .is_some_and(|bindings| !bindings.ready.is_empty());
        if rescan {
            let wake = inner.output_waker.take().expect("armed driving device");
            drop(state);
            wake.wake();
        }
        resume_wake_panic(wakes);
    }

    /// A failed synchronous device round can enter asynchronous teardown before service resumes.
    #[cfg(target_os = "linux")]
    pub(crate) fn interrupt_turn(&mut self, cx: &Context<'_>) {
        if let Some(owner) = &mut self.local {
            owner.turn = local::LocalTurn::Idle;
            owner.inner.turn_needs_scan = None;
            cx.waker().wake_by_ref();
            return;
        }
        let mut inner = self.scope.0.inner.lock();
        if let Some(active) = inner.active_mut()
            && active.turn_needs_scan.take().is_some()
        {
            register(&mut active.output_waker, cx.waker());
            drop(inner);
            // Even a clean output scan may have advanced a protocol deadline since the last arm.
            cx.waker().wake_by_ref();
        }
    }

    /// Discard only locally queued packets. Exported owners still need their actual CQ.
    #[cfg(packet_datapath)]
    pub(crate) fn service_closing(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let more = self.begin(now, Some(cx), |inner| {
            for _ in 0..BATCH {
                let Some(queued) = inner.pop(None) else { break };
                inner.release(queued.into());
            }
            inner.queued != 0
        });
        self.finish_turn(cx, now);
        more
    }

    /// Emit into an already-reserved L3 frame, only after older CPU work of this class.
    pub(crate) fn materialize_into(
        &mut self,
        now: Instant,
        class: TxClass,
        l3: &mut [u8],
    ) -> io::Result<MaterializedOutput> {
        #[cfg(target_os = "linux")]
        if self.scope.local_failed() {
            return Ok(MaterializedOutput::Closed);
        }
        let mut shared: Option<parking_lot::MappedMutexGuard<'_, Inner>> = None;
        #[cfg(target_os = "linux")]
        let local = self.local.as_deref_mut().map(|o| &mut o.inner);
        #[cfg(not(target_os = "linux"))]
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
            return Ok(MaterializedOutput::Idle);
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
        let index = reservation.inner.index(lease);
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
        if target.slot.is_none() {
            reservation.inner.refresh_local_pending();
        }
        #[cfg(target_os = "linux")]
        let path = reservation
            .inner
            .output_peer_holds
            .get(index)
            .and_then(Option::as_ref)
            .filter(|hold| hold.learned())
            .map(|hold| hold.original_path());
        #[cfg(target_os = "linux")]
        let local_peer = if reservation.inner.local_slots.is_some() {
            reservation
                .inner
                .output_peer_holds
                .get_mut(index)
                .and_then(Option::take)
        } else {
            None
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

    /// Write a single standalone TUN record with the exclusive scope lock held. The sink
    /// can only do synchronous device I/O and reports success after accepting the whole record.
    #[cfg(packet_datapath)]
    pub(crate) fn write_tun(
        &mut self,
        now: Instant,
        class: TxClass,
        mut emit: impl FnMut(&[u8], &[&[u8]], Transmit) -> io::Result<()>,
    ) -> io::Result<TunOutput> {
        let mut state = self.scope.0.inner.lock();
        let Some(inner) = state.active_mut() else {
            return Ok(TunOutput::Closed);
        };
        if inner.custody.rights != Rights::Driven
            || inner.custody.aborted
            || inner.custody.finished
            || inner.stack.is_none()
        {
            return Ok(TunOutput::Closed);
        }
        debug_assert!(self.scope.0.auxiliary.is_none());
        let class_index = usize::from(class == TxClass::Bulk);
        if inner.exported_cpu[class_index] != 0 {
            return Ok(inner.tun_idle(class_index));
        }
        if let Some(at) = inner.queue_offset(Some(class)) {
            let queued =
                inner.queue[(inner.head + at) % inner.queue.len()].expect("selected queued output");
            let packet = inner.frames[inner.index(queued.lease)]
                .as_ref()
                .expect("queued frame owns storage");
            emit(&packet[..queued.tx.len], &[], queued.tx)?;
            let queued = inner.pop_at(at);
            inner.release(queued.into());
            inner.wake_credit_waiters();
            return Ok(TunOutput::Packet(queued.tx.len));
        }

        let Some(lease) = inner.reserve_output(class)? else {
            return Ok(inner.tun_idle(class_index));
        };
        let mut reservation = OutputReservation {
            inner,
            lease: Some(lease),
        };
        let state = &mut *reservation.inner;
        let max_len = state.protocol.frame_size;
        let caps = state.protocol.cpu_tx_caps;
        let control = class == TxClass::Control;
        let mut emit = |header: &[u8], parts: &[&[u8]], tx: Transmit| {
            if tx.len == 0 || tx.len > max_len {
                return Err(invalid("invalid scatter output extent"));
            }
            emit(header, parts, tx)
        };
        let stack = state.protocol.stack.as_mut().expect("live driven stack");
        let mut tx = IovTransmit::Idle;
        let mut service_at = now;
        for _ in 0..3 {
            tx = stack.poll_transmit_iov(service_at, max_len, caps, control, None, &mut emit)?;
            if !matches!(tx, IovTransmit::NeedsIcmp) {
                break;
            }
            let resources = state
                .custody
                .resources
                .as_ref()
                .expect("shared ICMP limiter");
            // Retain scope-first lock ordering through the shared limiter transaction.
            let mut icmp = resources.icmp.lock();
            service_at = Instant::now().max(icmp.1);
            icmp.1 = service_at;
            tx = stack.poll_transmit_iov(
                service_at,
                max_len,
                caps,
                control,
                Some(&mut icmp.0),
                &mut emit,
            )?;
            if !matches!(tx, IovTransmit::Idle) {
                break;
            }
        }
        match tx {
            IovTransmit::Packet(tx) => {
                // The protocol owner stayed live under this lock through the write. Record
                // its exact identity and return the credit before any stream/source reap.
                let slot = tx.flow.and_then(|id| state.slot_index(id));
                let queued = state
                    .submit_output(lease, tx, class, slot)
                    .expect("complete reserved TUN output");
                reservation.lease = None;
                reservation.inner.release(queued.into());
                reservation.inner.wake_credit_waiters();
                Ok(TunOutput::Packet(tx.len))
            }
            IovTransmit::Progress => Ok(TunOutput::Progress),
            IovTransmit::Idle | IovTransmit::Deferred => Ok(state.tun_idle(class_index)),
            IovTransmit::BufferTooSmall => Err(invalid("TUN output exceeds funded frame extent")),
            IovTransmit::NeedsIcmp => unreachable!("ICMP limiter supplied"),
        }
    }

    /// `PacketScope::poll_outputs_class` for the driving device, without `Shared::with`.
    pub(crate) fn poll_outputs_class(
        &mut self,
        cx: &mut Context<'_>,
        class: TxClass,
        outputs: &mut [Option<OutputLease>],
    ) -> Poll<Option<usize>> {
        #[cfg(target_os = "linux")]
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
        self.close_tun_direct();
        #[cfg(target_os = "linux")]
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
            .output_peer_holds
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

    pub(crate) fn into_owner(self) -> OutputOwner {
        let mut owner = self.owner;
        #[cfg(target_os = "linux")]
        {
            owner.local_peer = self.local_peer.map(crate::xdp::worker::PeerHold::into_pin);
        }
        owner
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
        #[cfg(target_os = "linux")]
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
        #[cfg(target_os = "linux")]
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

    pub(in crate::control) fn physical_scope(
        &self,
        client: SocketAddr,
    ) -> io::Result<Option<PacketScope>> {
        let scope = self.output_scope(client)?;
        #[cfg(target_os = "linux")]
        if scope.0.local.get().is_some() {
            return Ok(Some(scope.clone()));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = scope;
        Ok(None)
    }

    /// A packet is accepted only after funded Stack or physical producer publication.
    pub async fn send_to(&self, payload: &[u8], client: SocketAddr) -> io::Result<usize> {
        let scope = self.output_scope(client)?;
        #[cfg(target_os = "linux")]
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
        #[cfg(target_os = "linux")]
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
        scope
            .0
            .with(|inner| {
                let current = scope.binding();
                if self.binding != current || current & 1 != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        AuxiliaryBindingRetired,
                    )));
                }
                if inner.custody.closing || inner.custody.aborted {
                    return Poll::Ready(Err(closed()));
                }
                if self.packet_source.is_none() && inner.custody.source_work.is_host() {
                    return Poll::Ready(Err(invalid("Host output requires original source")));
                }
                #[cfg(target_os = "linux")]
                if let Some(peer) = self.packet_source.as_ref().and_then(SourceWork::peer) {
                    inner.remember_peer(peer);
                }
                let context = self.source_context();
                #[cfg(packet_datapath)]
                let (segment_cap, payload_cap) = if payloads.len() > 1
                    && context.is_none()
                    && inner.cpu_tx_caps.uso(client.is_ipv6())
                {
                    (
                        inner
                            .stack
                            .as_ref()
                            .expect("open scope stack")
                            .udp_segment_capacity(client.is_ipv6()),
                        inner.frame_size.min(usize::from(u16::MAX)).saturating_sub(
                            honk_netstack::wire::ip_header_len(client.is_ipv6()) + 8,
                        ),
                    )
                } else {
                    (0, 0)
                };
                while let Some(&first) = payloads.get(sent.accepted) {
                    let Some(lease) = inner.reserve_output(TxClass::Bulk)? else {
                        return waiter.pending(inner, cx, WaitFor::Credit);
                    };
                    let (n, bytes) = {
                        #[cfg(packet_datapath)]
                        if !first.is_empty() && first.len() <= segment_cap {
                            honk_netstack::udp_gso_prefix(&payloads[sent.accepted..], payload_cap)
                        } else {
                            (1, first.len())
                        }
                        #[cfg(not(packet_datapath))]
                        {
                            (1, first.len())
                        }
                    };
                    if n == 1 {
                        inner.send_reserved_udp(lease, self.source, client, first, context)?;
                    } else {
                        #[cfg(packet_datapath)]
                        inner.send_reserved_udp_gso(
                            lease,
                            self.source,
                            client,
                            &payloads[sent.accepted..sent.accepted + n],
                        )?;
                    }
                    sent.accepted += n;
                    sent.bytes += bytes;
                }
                Poll::Ready(Ok(()))
            })
            .unwrap_or_else(|| Poll::Ready(Err(closed())))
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

    fn pending<T>(
        &mut self,
        inner: &mut Inner,
        cx: &Context<'_>,
        reason: WaitFor,
    ) -> Poll<io::Result<T>> {
        if let Some(index) = self.index {
            let registration = inner.waiters[index].as_mut().expect("registered waiter");
            registration.waker.clone_from(cx.waker());
        } else {
            let Some(index) = inner.waiters.iter().position(Option::is_none) else {
                return Poll::Ready(Err(capacity()));
            };
            inner.waiters[index] = Some(Registration {
                reason,
                waker: cx.waker().clone(),
            });
            inner.credit_waiters += usize::from(reason == WaitFor::Credit);
            self.index = Some(index);
        }
        Poll::Pending
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        if let Some(index) = self.index {
            let mut inner = self.scope.0.inner.lock();
            let active = inner.active_mut().expect("registered waiter");
            let registration = active.waiters[index].take().expect("registered waiter");
            active.credit_waiters -= usize::from(registration.reason == WaitFor::Credit);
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
