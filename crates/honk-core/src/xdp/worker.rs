use super::*;
use crate::control::netstack::{RealmRxBatch, TcpClaim};
mod adaptive;
pub(crate) mod epoll;
mod runtime;
#[cfg(test)]
mod startup_tests;
#[cfg(test)]
mod tests;
use futures::task::AtomicWaker;
use parking_lot::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::AtomicUsize;
use tokio::sync::{mpsc, oneshot};

pub(crate) const CELLS: usize = 512;
pub(super) const THREAD_STACK: usize = 2 << 20;
const DESTINATION: usize = 256;

#[derive(Debug)]
struct PeerSlot {
    address: IpAddr,
    scope: ScopeId,
    path: ReturnPath,
    generation: u64,
    last_seen: Instant,
    conflict: Option<Instant>,
}

impl PeerSlot {
    fn observe(
        &mut self,
        authority: &PeerAuthority,
        path: ReturnPath,
        now: Instant,
        can_relearn: bool,
        rst: bool,
        pending: bool,
    ) -> bool {
        let changed = self.conflict.is_some() || (!pending && !rst && self.path != path);
        if !self.path.same_identity(path) || self.conflict.is_some() {
            if rst || !can_relearn {
                return false;
            }
            if !self
                .conflict
                .is_some_and(|at| now.saturating_duration_since(at) >= PEER_CONFLICT_HOLD)
            {
                if self.conflict != Some(now) {
                    self.conflict = Some(now);
                    authority.invalidate();
                }
                return false;
            }
            self.conflict = None;
        }
        if !rst {
            if !pending {
                self.path = path;
            }
            self.last_seen = self.last_seen.max(now);
        }
        if changed {
            authority.invalidate();
        }
        true
    }
}

#[derive(Debug)]
pub(crate) struct PeerAuthority {
    slots: Mutex<Vec<PeerSlot>>,
    pins: Box<[AtomicUsize]>,
    _memory: MemoryReservation,
    admission: Arc<AtomicBool>,
    coordinator_wake: Arc<AtomicWaker>,
    revision: std::sync::atomic::AtomicU64,
}

/// Repeating last_seen = max(last_seen, ingress_at) at the same timestamp is idempotent.
/// Observe the first checked packet immediately; batch end never writes a potentially older path.
pub(crate) struct PeerObservation<'a> {
    authority: &'a PeerAuthority,
    scope: ScopeId,
    slot: usize,
    generation: u64,
    path: ReturnPath,
    ingress_at: Instant,
    revision: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PeerPathChanged;

#[derive(Debug)]
pub(crate) struct PeerPin {
    authority: Arc<PeerAuthority>,
    slot: usize,
}

const _: () = assert!(size_of::<Option<PeerPin>>() == 2 * size_of::<usize>());

#[derive(Clone, Debug)]
pub(crate) struct PeerHold {
    pin: PeerPin,
    generation: u64,
    address: IpAddr,
    path: ReturnPath,
}

pub(crate) struct CheckedReplyPath {
    authority: Arc<PeerAuthority>,
    scope: ScopeId,
    slot: usize,
    generation: u64,
    client: IpAddr,
    path: ReturnPath,
    revision: u64,
}

impl PeerHold {
    pub(crate) fn address(&self) -> IpAddr {
        self.address
    }
    pub(crate) fn learned(&self) -> bool {
        self.pin.slot != usize::MAX
    }
    pub(super) fn path(&self) -> Option<ReturnPath> {
        self.learned().then_some(self.path)
    }
    pub(crate) fn original_path(&self) -> ReturnPath {
        self.path
    }
    pub(crate) fn current_reply_path(&self, scope: ScopeId, client: IpAddr) -> Option<ReturnPath> {
        self.reply_revision(scope, client).map(|_| self.path)
    }

    pub(crate) fn cached_reply_path(
        &self,
        scope: ScopeId,
        client: IpAddr,
        cache: &mut Option<CheckedReplyPath>,
    ) -> Option<ReturnPath> {
        if let Some(old) = cache.as_ref()
            && old.scope == scope
            && old.client == client
            && self.address == client
            && old.slot == self.pin.slot
            && old.generation == self.generation
            && old.path == self.path
            && Arc::ptr_eq(&old.authority, &self.pin.authority)
            && old.revision != u64::MAX
            && old.revision == self.pin.authority.revision.load(Ordering::Acquire)
        {
            return Some(self.path);
        }
        let revision = self.reply_revision(scope, client)?;
        *cache = Some(CheckedReplyPath {
            authority: Arc::clone(&self.pin.authority),
            scope,
            slot: self.pin.slot,
            generation: self.generation,
            client,
            path: self.path,
            revision,
        });
        Some(self.path)
    }

    fn reply_revision(&self, scope: ScopeId, client: IpAddr) -> Option<u64> {
        if !self.learned() || self.address != client {
            return None;
        }
        let peers = self.pin.authority.slots.lock();
        let peer = peers.get(self.pin.slot)?;
        (peer.scope == scope
            && peer.generation == self.generation
            && peer.path == self.path
            && peer.conflict.is_none())
        .then(|| self.pin.authority.revision.load(Ordering::Relaxed))
    }
    pub(crate) fn reserve_pins(&self, count: usize) -> Option<FundedPins> {
        if count == 0 || !self.learned() {
            return None;
        }
        let pin = &self.pin;
        pin.authority.pin_many(pin.slot, count, true)?;
        Some(FundedPins {
            pin: Some(PeerPin {
                authority: Arc::clone(&pin.authority),
                slot: pin.slot,
            }),
            remaining: count,
        })
    }
    pub(crate) fn into_pin(self) -> PeerPin {
        self.pin
    }
    #[cfg(test)]
    pub(crate) fn for_test(address: IpAddr, path: ReturnPath) -> Self {
        Self::unlearned(
            PeerAuthority::isolated(Arc::new(AtomicBool::new(true))),
            address,
            path,
        )
    }
    fn unlearned(authority: Arc<PeerAuthority>, address: IpAddr, path: ReturnPath) -> Self {
        Self {
            pin: PeerPin {
                authority,
                slot: usize::MAX,
            },
            generation: 0,
            address,
            path,
        }
    }
}

impl Clone for PeerPin {
    fn clone(&self) -> Self {
        if self.slot != usize::MAX {
            self.authority
                .pin_many(self.slot, 1, true)
                .expect("invalid peer pin count");
        }
        Self {
            authority: Arc::clone(&self.authority),
            slot: self.slot,
        }
    }
}

impl PeerPin {
    fn release(&mut self, count: usize) {
        if std::thread::panicking() {
            self.authority.admission.store(false, Ordering::SeqCst);
            failure_step(true, "wake coordinator on peer unwind", || {
                self.authority.coordinator_wake.wake()
            });
        }
        let slot = std::mem::replace(&mut self.slot, usize::MAX);
        if slot != usize::MAX {
            self.authority.unpin_many(slot, count);
        }
    }
}

impl Drop for PeerPin {
    fn drop(&mut self) {
        self.release(1);
    }
}

pub(crate) struct FundedPins {
    pin: Option<PeerPin>,
    remaining: usize,
}

impl FundedPins {
    pub(crate) fn take(&mut self) -> PeerPin {
        self.remaining = self.remaining.checked_sub(1).expect("funded peer pin");
        if self.remaining == 0 {
            return self.pin.take().unwrap();
        }
        let pin = self.pin.as_ref().unwrap();
        PeerPin {
            authority: Arc::clone(&pin.authority),
            slot: pin.slot,
        }
    }
}

impl Drop for FundedPins {
    fn drop(&mut self) {
        if let Some(pin) = &mut self.pin {
            pin.release(self.remaining);
        }
    }
}

#[derive(Default)]
pub(super) struct BatchUnpin(Option<(PeerPin, usize)>);

impl BatchUnpin {
    pub(super) fn push(&mut self, mut pin: Option<PeerPin>) {
        if let (Some((old, count)), Some(next)) = (&mut self.0, &mut pin)
            && old.slot == next.slot
            && Arc::ptr_eq(&old.authority, &next.authority)
        {
            *count += 1;
            // Transfer its counter debit to the guard; the Arc still drops normally.
            next.slot = usize::MAX;
            return;
        }
        self.flush();
        self.0 = pin.map(|p| (p, 1));
    }

    fn flush(&mut self) {
        if let Some((mut pin, count)) = self.0.take() {
            pin.release(count);
        }
    }
}

impl Drop for BatchUnpin {
    fn drop(&mut self) {
        self.flush();
    }
}

impl PeerAuthority {
    const STORAGE: usize = size_of::<Self>()
        + 2 * size_of::<usize>()
        + PEERS * (size_of::<PeerSlot>() + size_of::<AtomicUsize>());

    pub(crate) fn new(
        admission: Arc<AtomicBool>,
        coordinator_wake: Arc<AtomicWaker>,
        budget: &Arc<MemoryBudget>,
    ) -> io::Result<Arc<Self>> {
        let memory = budget
            .reserve(Self::STORAGE)
            .ok_or_else(|| io::Error::other("XDP peer storage capacity"))?;
        Ok(Arc::new(Self {
            slots: Mutex::new(Vec::with_capacity(PEERS)),
            pins: (0..PEERS).map(|_| AtomicUsize::new(0)).collect(),
            _memory: memory,
            admission,
            coordinator_wake,
            revision: 0.into(),
        }))
    }

    #[cfg(test)]
    pub(crate) fn isolated(admission: Arc<AtomicBool>) -> Arc<Self> {
        Self::new(
            admission,
            Default::default(),
            &MemoryBudget::new(Self::STORAGE),
        )
        .unwrap()
    }

    #[cfg(test)]
    pub(crate) fn test_open(budget: &Arc<MemoryBudget>) -> Arc<Self> {
        Self::new(Arc::new(true.into()), Default::default(), budget).unwrap()
    }

    fn pin_count(&self, slot: usize) -> usize {
        self.pins[slot].load(Ordering::Acquire)
    }

    fn pin_many(&self, slot: usize, count: usize, require_live: bool) -> Option<()> {
        debug_assert_ne!(count, 0);
        self.pins[slot]
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                if require_live && n == 0 {
                    return None;
                }
                let total = n.checked_add(count)?;
                if total == usize::MAX {
                    self.revision.store(u64::MAX, Ordering::Release);
                }
                Some(total)
            })
            .ok()
            .map(|_| ())
    }

    fn unpin_many(&self, slot: usize, count: usize) {
        let previous = self.pins[slot].fetch_sub(count, Ordering::Release);
        assert!(previous >= count, "peer hold underflow");
    }

    fn invalidate(&self) {
        let _ = self
            .revision
            .try_update(Ordering::Release, Ordering::Relaxed, |n| n.checked_add(1));
    }

    #[cfg(test)]
    pub(crate) fn saturate_revision_for_test(&self) {
        let _slots = self.slots.lock();
        self.revision.store(u64::MAX, Ordering::Release);
    }

    pub(crate) fn retain(
        self: &Arc<Self>,
        scope: ScopeId,
        source: honk_netstack::ValidatedSource,
        path: ReturnPath,
        now: Instant,
        pending: bool,
    ) -> Option<PeerHold> {
        let address = source.src.ip();
        if address.is_unspecified() || address.is_multicast() || path.mac[0] & 1 != 0 {
            return None;
        }
        let rst = source
            .tcp_flags
            .is_some_and(|flags| flags & wire::tcp::RST != 0);
        let opens = source.protocol == wire::PROTO_UDP
            || source.tcp_flags.is_some_and(|flags| {
                flags & (wire::tcp::SYN | wire::tcp::ACK | wire::tcp::RST | wire::tcp::FIN)
                    == wire::tcp::SYN
            });
        let mut peers = self.slots.lock();
        let slot = if let Some(slot) = peers
            .iter()
            .position(|peer| peer.scope == scope && peer.address == address)
        {
            if !peers[slot].observe(
                self,
                path,
                now,
                opens && self.pin_count(slot) == 0,
                rst,
                pending,
            ) {
                return None;
            }
            slot
        } else {
            // Stray control cannot learn a reverse delivery identity.
            if !opens {
                return Some(PeerHold::unlearned(Arc::clone(self), address, path));
            }
            let slot = if peers.len() < PEERS {
                peers.len()
            } else {
                peers
                    .iter()
                    .enumerate()
                    .filter(|(slot, peer)| {
                        self.pin_count(*slot) == 0
                            && peer.conflict.is_none_or(|at| {
                                now.saturating_duration_since(at) >= PEER_CONFLICT_HOLD
                            })
                    })
                    .min_by_key(|(_, peer)| peer.last_seen)
                    .map(|(slot, _)| slot)?
            };
            let generation = if slot == peers.len() {
                1
            } else {
                peers[slot].generation.checked_add(1)?
            };
            let peer = PeerSlot {
                address,
                scope,
                path,
                generation,
                last_seen: now,
                conflict: None,
            };
            if slot == peers.len() {
                peers.push(peer);
            } else {
                peers[slot] = peer;
            }
            self.invalidate();
            slot
        };
        let peer = &peers[slot];
        self.pin_many(slot, 1, false)?;
        Some(PeerHold {
            pin: PeerPin {
                authority: Arc::clone(self),
                slot,
            },
            generation: peer.generation,
            address,
            path: peer.path,
        })
    }

    /// A live realm hold pins this exact generation. Other workers can still change its path.
    #[inline]
    pub(crate) fn confirm_tcp<'a, const SHARDED: bool>(
        &'a self,
        held: &PeerHold,
        scope: ScopeId,
        source: honk_netstack::ValidatedSource,
        path: ReturnPath,
        now: Instant,
        checked: &mut Option<PeerObservation<'a>>,
    ) -> Result<bool, PeerPathChanged> {
        if !std::ptr::eq(self, held.pin.authority.as_ref())
            || !held.learned()
            || held.address != source.src.ip()
            || held.path != path
            || source.protocol != wire::PROTO_TCP
            || !source.tcp_flags.is_some_and(|flags| {
                flags & (wire::tcp::SYN | wire::tcp::FIN | wire::tcp::RST | wire::tcp::ACK)
                    == wire::tcp::ACK
            })
        {
            return Ok(false);
        }
        if checked.as_ref().is_some_and(|previous| {
            std::ptr::eq(previous.authority, self)
                && previous.scope == scope
                && previous.slot == held.pin.slot
                && previous.generation == held.generation
                && previous.path == path
                && previous.ingress_at == now
                && previous.revision != u64::MAX
                && previous.revision == self.revision.load(Ordering::Acquire)
        }) {
            return Ok(true);
        }
        let mut peers = self.slots.lock();
        let peer = &mut peers[held.pin.slot];
        if peer.scope != scope || peer.generation != held.generation {
            return Ok(false);
        }
        let pins = self.pin_count(held.pin.slot);
        if SHARDED {
            if peer.address != held.address
                || pins == 0
                || pins == usize::MAX
                || peer.conflict.is_some()
            {
                return Ok(false);
            }
            if peer.path != path {
                return Err(PeerPathChanged);
            }
            peer.last_seen = peer.last_seen.max(now);
        } else if !peer.observe(self, path, now, false, false, false) || pins == usize::MAX {
            return Ok(false);
        }
        *checked = Some(PeerObservation {
            authority: self,
            scope,
            slot: held.pin.slot,
            generation: held.generation,
            path,
            ingress_at: now,
            revision: self.revision.load(Ordering::Relaxed),
        });
        Ok(true)
    }

    fn pin_fragment(
        self: &Arc<Self>,
        scope: ScopeId,
        address: IpAddr,
        path: ReturnPath,
    ) -> io::Result<Option<PeerHold>> {
        let peers = self.slots.lock();
        let Some(slot) = peers
            .iter()
            .position(|peer| peer.scope == scope && peer.address == address)
        else {
            return Ok(Some(PeerHold::unlearned(Arc::clone(self), address, path)));
        };
        let peer = &peers[slot];
        if !peer.path.same_identity(path) || peer.conflict.is_some() {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        self.pin_many(slot, 1, false)
            .ok_or_else(|| io::Error::other("peer hold exhausted"))?;
        Ok(Some(PeerHold {
            pin: PeerPin {
                authority: Arc::clone(self),
                slot,
            },
            generation: peer.generation,
            address,
            path: peer.path,
        }))
    }
}

struct CellPool {
    free: Mutex<Vec<(usize, Box<[u8]>)>>,
    _memory: MemoryReservation,
}

pub(super) struct Cell {
    pool: Arc<CellPool>,
    slot: usize,
    bytes: Option<Box<[u8]>>,
    length: usize,
    metadata: usize,
}

impl Cell {
    fn copy(&mut self, segments: &[&[u8]], metadata: &[u8]) -> io::Result<()> {
        let bytes = self.bytes.as_mut().expect("owned handoff storage");
        let length = segments
            .iter()
            .try_fold(metadata.len(), |sum, bytes| sum.checked_add(bytes.len()))
            .ok_or_else(|| io::Error::other("handoff extent overflow"))?;
        if length > bytes.len() {
            return Err(io::Error::other("handoff exceeds admitted MTU"));
        }
        bytes[..metadata.len()].copy_from_slice(metadata);
        let mut offset = metadata.len();
        for segment in segments {
            bytes[offset..offset + segment.len()].copy_from_slice(segment);
            offset += segment.len();
        }
        self.metadata = metadata.len();
        self.length = length;
        Ok(())
    }
    pub(super) fn packet(&self) -> &[u8] {
        &self.bytes.as_ref().unwrap()[self.metadata..self.length]
    }
}

impl Drop for Cell {
    fn drop(&mut self) {
        if let Some(bytes) = self.bytes.take() {
            self.pool.free.lock().push((self.slot, bytes));
        }
    }
}

impl CellPool {
    fn new(
        extent: usize,
        workers: u8,
        ports: usize,
        budget: &Arc<MemoryBudget>,
    ) -> io::Result<Arc<Self>> {
        // Each bounded mailbox can straddle two Tokio blocks and retain a spare. Its
        // backing is per destination even though the packet bytes share CELLS globally.
        let per_owner = THREAD_STACK
            + 256 * 1024
            + size_of::<WorkerRuntime>()
            + size_of::<OwnerSlot>()
            + size_of::<State>()
            + size_of::<OwnerContext>()
            + size_of::<RelayOwner>()
            + size_of::<Worker>()
            + 3 * DESTINATION * (size_of::<Envelope>() + 4 * size_of::<usize>())
            + 4096;
        let bytes = extent
            .checked_mul(CELLS)
            .and_then(|n| n.checked_add(CELLS * (size_of::<Cell>() + 128)))
            .and_then(|n| n.checked_add(usize::from(workers) * per_owner))
            .and_then(|n| n.checked_add(ports.checked_mul(4096)?))
            .and_then(|n| n.checked_add(size_of::<Shared>() + 65536))
            .ok_or_else(|| io::Error::other("worker storage overflow"))?;
        let memory = budget
            .reserve(bytes)
            .ok_or_else(|| io::Error::other("XDP worker storage capacity"))?;
        let mut free = Vec::new();
        free.try_reserve_exact(CELLS).map_err(io::Error::other)?;
        for slot in 0..CELLS {
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(extent).map_err(io::Error::other)?;
            bytes.resize(extent, 0);
            free.push((slot, bytes.into_boxed_slice()));
        }

        Ok(Arc::new(Self {
            free: Mutex::new(free),
            _memory: memory,
        }))
    }
    fn take(self: &Arc<Self>) -> Option<Cell> {
        self.free.lock().pop().map(|(slot, bytes)| Cell {
            pool: Arc::clone(self),
            slot,
            bytes: Some(bytes),
            length: 0,
            metadata: 0,
        })
    }
}
pub(super) struct Placement {
    pub(super) realm_id: u32,
    pub(super) realm: crate::control::netstack::PacketRealm,
    pub(super) device: usize,
    pub(super) link: LogicalLink,
}

pub(super) struct Placements {
    pub(super) entries: Vec<Placement>,
    _memory: MemoryReservation,
}

impl Placements {
    pub(super) fn new(count: usize, budget: &Arc<MemoryBudget>) -> io::Result<Self> {
        let bytes = count
            .checked_mul(size_of::<Placement>())
            .and_then(|bytes| bytes.checked_add(size_of::<Self>() + 2 * size_of::<usize>()))
            .ok_or_else(|| io::Error::other("XDP placement storage overflow"))?;
        let memory = budget
            .reserve(bytes)
            .ok_or_else(|| io::Error::other("XDP placement storage capacity"))?;
        let mut entries = Vec::new();
        entries.try_reserve_exact(count).map_err(io::Error::other)?;
        Ok(Self {
            entries,
            _memory: memory,
        })
    }
}

pub(super) enum Payload {
    Fragment,
    Endpoint {
        owner: PacketScope,
        check_output: bool,
    },
}

pub(super) struct Envelope {
    pub(super) scope: ScopeId,
    pub(super) path: ReturnPath,
    pub(super) ingress_at: Instant,
    pub(super) cell: Cell,
    pub(super) body: Option<honk_netstack::OwnedPacket>,
    pub(super) peer: Option<PeerHold>,
    pub(super) l3_offset: usize,
    pub(super) l3_length: usize,
    pub(super) payload: Payload,
    _claim: Option<TcpClaim>,
}

#[derive(Clone, Copy, Default)]
enum Drain {
    #[default]
    Unarmed,
    Until(Instant),
    Revoked,
    Quiesced,
}

impl Drain {
    fn deadline(self) -> Option<Instant> {
        match self {
            Self::Until(deadline) => Some(deadline),
            _ => None,
        }
    }
}

#[derive(Default)]
struct State {
    ready: bool,
    queues_registered: bool,
    drain: Drain,
    stop: bool,
    exited: bool,
    failure: Option<anyhow::Error>,
}

struct LifecycleState {
    owners: Box<[State]>,
    activated: bool,
    rollback: bool,
    startup_error: Option<anyhow::Error>,
}

impl LifecycleState {
    fn failure(&self) -> Option<anyhow::Error> {
        self.owners
            .iter()
            .find_map(|s| s.failure.as_ref())
            .map(|e| anyhow::anyhow!("{e:#}"))
    }
}

#[derive(Clone, Copy)]
enum KickGate {
    Active,
    Until(Instant),
    Revoked,
}

type OwnerContext = Option<Result<String, &'static str>>;

struct OwnerSlot {
    sender: mpsc::Sender<Envelope>,
    wake: futures::task::AtomicWaker,
    kick_gate: Mutex<KickGate>,
    context_changed: AtomicBool,
    #[cfg(test)]
    control: OnceLock<Arc<polling::testing::Control>>,
    #[cfg(test)]
    close_before_drain: AtomicBool,
}

struct RelayOwner {
    handle: OnceLock<tokio::runtime::Handle>,
    fence: Arc<DirectRelayFence>,
    _runtime_memory: MemoryReservation,
}

impl RelayOwner {
    fn reserve(budget: &Arc<MemoryBudget>) -> io::Result<Self> {
        Ok(Self {
            handle: OnceLock::new(),
            fence: DirectRelayFence::new(budget)?,
            _runtime_memory: budget
                .reserve(THREAD_STACK + 256 * 1024)
                .ok_or(io::ErrorKind::OutOfMemory)?,
        })
    }

    fn start(&self, owner: usize) -> io::Result<tokio::runtime::Runtime> {
        // A legacy child must keep running while its capture thread blocks in epoll.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name(format!("honk-xdp-relay{owner}"))
            .thread_stack_size(THREAD_STACK)
            .enable_all()
            .build()?;
        self.handle
            .set(runtime.handle().clone())
            .expect("one relay runtime per owner");
        Ok(runtime)
    }
}

pub(super) struct Shared {
    pool: Arc<CellPool>,
    slots: Box<[OwnerSlot]>,
    pub(super) coordinator_wake: Arc<AtomicWaker>,
    lifecycle: Mutex<LifecycleState>,
    admission: Arc<AtomicBool>,
    relays: OnceLock<Box<[RelayOwner]>>,
    pub(super) auxiliary: OnceLock<super::aux_tasks::AuxTasks>,
    closing: AtomicBool,
    peers: Arc<PeerAuthority>,
    pub(super) workers: u8,
    pub(super) placements: OnceLock<Arc<Placements>>,
    contexts: Mutex<Box<[OwnerContext]>>,
    pub(super) diagnostics: OnceLock<Arc<Diagnostics>>,
}

impl Shared {
    pub(super) fn new(
        workers: u8,
        extent: usize,
        ports: usize,
        budget: &Arc<MemoryBudget>,
        admission: Arc<AtomicBool>,
    ) -> io::Result<(Arc<Self>, Vec<mpsc::Receiver<Envelope>>)> {
        if workers == 0 {
            return Err(io::Error::other("XDP capture requires an owner"));
        }
        let pool = CellPool::new(extent, workers, ports, budget)?;
        let coordinator_wake = Arc::<AtomicWaker>::default();
        let peers = PeerAuthority::new(
            Arc::clone(&admission),
            Arc::clone(&coordinator_wake),
            budget,
        )?;
        let mut inboxes = Vec::with_capacity(usize::from(workers));
        let slots = (0..workers)
            .map(|_| {
                let (sender, receiver) = mpsc::channel(DESTINATION);
                inboxes.push(receiver);
                OwnerSlot {
                    sender,
                    wake: Default::default(),
                    kick_gate: Mutex::new(KickGate::Active),
                    context_changed: AtomicBool::new(true),
                    #[cfg(test)]
                    control: OnceLock::new(),
                    #[cfg(test)]
                    close_before_drain: AtomicBool::new(false),
                }
            })
            .collect();
        Ok((
            Arc::new(Self {
                pool,
                peers,
                slots,
                coordinator_wake,
                lifecycle: Mutex::new(LifecycleState {
                    owners: (0..workers).map(|_| State::default()).collect(),
                    activated: false,
                    rollback: false,
                    startup_error: None,
                }),
                contexts: Mutex::new((0..workers).map(|_| None).collect()),
                admission,
                workers,
                closing: AtomicBool::new(false),
                relays: OnceLock::new(),
                auxiliary: OnceLock::new(),
                placements: OnceLock::new(),
                diagnostics: OnceLock::new(),
            }),
            inboxes,
        ))
    }

    #[cfg(test)]
    fn test_control(&self, owner: usize) -> &Arc<polling::testing::Control> {
        self.slots[owner]
            .control
            .get()
            .expect("registered secondary polling participant")
    }

    // Reserve the complete set before handing any fence to a worker or publishing a scope.
    pub(super) fn prepare_relays(
        &self,
        budget: &Arc<MemoryBudget>,
    ) -> io::Result<Option<tokio::runtime::Runtime>> {
        let owners: io::Result<Box<[_]>> = (0..self.workers)
            .map(|_| RelayOwner::reserve(budget))
            .collect();
        let owners = match owners {
            Ok(owners) => owners,
            Err(error) if error.kind() == io::ErrorKind::OutOfMemory => return Ok(None),
            Err(error) => return Err(error),
        };
        self.relays
            .set(owners)
            .map_err(|_| io::Error::other("XDP relay owners already reserved"))?;
        self.start_relay(0)
    }

    fn start_relay(&self, id: usize) -> io::Result<Option<tokio::runtime::Runtime>> {
        self.relays
            .get()
            .map(|owners| owners[id].start(id))
            .transpose()
    }

    fn publish_relays(
        &self,
        realm: &PacketRealm,
        shutdown: &crate::control::ShutdownIntent,
    ) -> io::Result<()> {
        let Some(relays) = self.relays.get() else {
            return Ok(());
        };
        let owners = realm.owners();
        if owners.len() != usize::from(self.workers) {
            return Ok(());
        }
        if relays.iter().any(|owner| owner.handle.get().is_none()) {
            return Err(io::Error::other("XDP relay owner not ready"));
        }
        // Only the coordinator publishes during startup, with capture admission still closed.
        if owners.iter().any(PacketScope::direct_relay_published) {
            return Err(io::Error::other("XDP relay scope already published"));
        }
        let _start = shutdown.lock_capture_start()?;
        for (scope, relay) in owners.iter().zip(relays.iter()) {
            scope.publish_direct_relay_runtime(
                relay.handle.get().unwrap().clone(),
                Arc::clone(&relay.fence),
            )?;
        }
        Ok(())
    }

    fn close_relays(&self, isolate: bool) {
        if let Some(relays) = self.relays.get() {
            for relay in relays {
                failure_step(isolate, "close relay fence", || relay.fence.close());
            }
        }
    }

    async fn close_and_join_relays(&self) {
        self.close_relays(false);
        if let Some(relays) = self.relays.get() {
            for relay in relays {
                relay.fence.join_closed().await;
            }
        }
    }

    // Boxing the returned envelope would allocate when packet dispatch is full.
    #[allow(clippy::result_large_err)]
    pub(super) fn send(&self, destination: usize, envelope: Envelope) -> Result<(), Envelope> {
        let bytes = envelope
            .body
            .as_ref()
            .map_or(envelope.l3_length, |body| body.as_ref().len());
        let endpoint = matches!(envelope.payload, Payload::Endpoint { .. });
        let sent = self.slots[destination].sender.try_send(envelope);
        if let Some(diagnostics) = self.diagnostics.get() {
            diagnostics.record_worker_handoff(destination, endpoint, bytes, sent.is_ok());
        }
        sent.map_err(|error| error.into_inner())
    }

    fn handoff_cell(
        &self,
        destination: usize,
        endpoint: bool,
        bytes: impl FnOnce() -> usize,
    ) -> io::Result<Cell> {
        self.pool.take().ok_or_else(|| {
            if let Some(diagnostics) = self.diagnostics.get() {
                diagnostics.record_worker_handoff(destination, endpoint, bytes(), false);
            }
            io::Error::from(io::ErrorKind::WouldBlock)
        })
    }

    fn wake_coordinator(&self) {
        self.coordinator_wake.wake();
    }

    pub(super) fn wake_all(&self) {
        for id in 0..self.slots.len() {
            self.wake_worker(id);
        }
    }

    pub(super) fn arm_primary(&self, cx: &Context<'_>) {
        self.slots[0].wake.register(cx.waker());
        self.coordinator_wake.register(cx.waker());
    }

    pub(super) fn wake_worker(&self, worker: usize) {
        self.slots[worker].wake.wake();
    }

    pub(super) fn wake_others(&self, owner: usize) {
        for (id, slot) in self.slots.iter().enumerate() {
            if id != owner {
                slot.wake.wake();
            }
        }
    }

    async fn join_relay(&self, id: usize) {
        if let Some(relays) = self.relays.get() {
            relays[id].fence.close_and_join().await;
        }
    }

    fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    pub(super) fn was_activated(&self) -> bool {
        self.lifecycle.lock().activated
    }

    pub(super) fn activate<'a>(
        &self,
        shutdown: &crate::control::ShutdownIntent,
        endpoints: &PacketEndpoints,
        candidates: impl Iterator<Item = (&'a PacketRealm, usize, bool)>,
    ) -> anyhow::Result<()> {
        // Serialize the all-owner decision with close, including singleton captures.
        let starting = || -> anyhow::Result<parking_lot::MutexGuard<'_, LifecycleState>> {
            let state = self.lifecycle.lock();
            ensure!(
                !state.activated
                    && !self.is_closing()
                    && state.owners.iter().all(|s| s.ready
                        && !s.stop
                        && !s.exited
                        && s.failure.is_none()
                        && matches!(s.drain, Drain::Unarmed))
                    && !endpoints.is_closing(),
                "XDP capture closed or already activated"
            );
            Ok(state)
        };
        if self.relays.get().is_some() {
            // Probe the PF outside status locks. A close during any probe invalidates the
            // entire startup: neither publishing bindings nor opening capture may revive it.
            for (realm, members, physical) in candidates {
                if direct_relay_eligible(self.workers, realm.owners().len(), members, physical) {
                    let _state = starting()?;
                    self.publish_relays(realm, shutdown)?;
                }
            }
        }
        let mut state = starting()?;
        shutdown.open_capture(&self.admission)?;
        state.activated = true;
        drop(state);
        if self.auxiliary.get().is_none()
            && let Err(error) = endpoints.capture_ready()
        {
            self.begin_close();
            return Err(error.into());
        }
        // An RX edge can arrive while admission is closed. Recheck those same rings on open.
        self.wake_all();
        Ok(())
    }

    pub(super) fn begin_close(&self) {
        self.fence_admission(self.lifecycle.lock(), KickGate::Active, false);
    }

    fn fence_admission(
        &self,
        state: parking_lot::MutexGuard<'_, LifecycleState>,
        next: KickGate,
        isolate: bool,
    ) {
        self.closing.store(true, Ordering::Release);
        self.admission.store(false, Ordering::SeqCst);
        drop(state);
        // No lifecycle guard nests with a kick. Revocation waits out the actual syscall.
        match next {
            KickGate::Active => {}
            KickGate::Until(_) => {
                for slot in &self.slots[1..] {
                    let mut gate = slot.kick_gate.lock();
                    if matches!(*gate, KickGate::Active) {
                        *gate = next;
                    }
                }
            }
            KickGate::Revoked => {
                for slot in &self.slots {
                    *slot.kick_gate.lock() = next;
                }
            }
        }
        failure_step(isolate, "wake fenced coordinator", || {
            self.wake_coordinator()
        });
        for slot in &self.slots {
            failure_step(isolate, "wake fenced worker", || slot.wake.wake());
        }
        self.close_relays(isolate);
    }

    pub(super) fn close(&self) {
        let mut state = self.lifecycle.lock();
        for owner in &mut state.owners {
            owner.drain = Drain::Revoked;
        }
        self.fence_admission(state, KickGate::Revoked, std::thread::panicking());
    }

    pub(super) fn quiesce(&self, deadline: Instant) {
        let mut state = self.lifecycle.lock();
        for owner in &mut state.owners[1..] {
            if matches!(owner.drain, Drain::Unarmed) {
                owner.drain = Drain::Until(deadline);
            }
        }
        self.fence_admission(state, KickGate::Until(deadline), false);
    }

    fn with_kick_gate(
        &self,
        id: usize,
        allow_active: bool,
        kick: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let gate = self.slots[id].kick_gate.lock();
        match *gate {
            KickGate::Active if allow_active => kick(),
            KickGate::Until(at) if Instant::now() < at => kick(),
            _ => Ok(()),
        }
    }

    fn acknowledge_quiescence(&self, id: usize) {
        {
            let mut gate = self.slots[id].kick_gate.lock();
            if !matches!(*gate, KickGate::Until(at) if Instant::now() < at) {
                return;
            }
            *gate = KickGate::Revoked;
        }
        let mut lifecycle = self.lifecycle.lock();
        let state = &mut lifecycle.owners[id];
        if state.failure.is_none()
            && state
                .drain
                .deadline()
                .is_some_and(|deadline| Instant::now() < deadline)
        {
            state.drain = Drain::Quiesced;
            drop(lifecycle);
            self.wake_coordinator();
        }
    }

    #[cold]
    pub(super) fn unquiesced_workers(&self) -> Vec<usize> {
        self.lifecycle
            .lock()
            .owners
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(id, owner)| (!matches!(owner.drain, Drain::Quiesced)).then_some(id))
            .collect()
    }

    pub(super) fn poll_quiesced(&self, cx: &mut Context<'_>) -> Poll<anyhow::Result<()>> {
        if self.workers == 1 {
            return Poll::Ready(Ok(()));
        }
        self.coordinator_wake.register(cx.waker());
        let state = self.lifecycle.lock();
        let mut complete = true;
        for (id, owner) in state.owners.iter().enumerate().skip(1) {
            if let Some(error) = &owner.failure {
                return Poll::Ready(Err(anyhow::anyhow!("{error:#}")));
            }
            if !matches!(owner.drain, Drain::Quiesced) {
                if owner.exited {
                    return Poll::Ready(Err(anyhow::anyhow!(
                        "XDP worker {id} exited before quiescence"
                    )));
                }
                complete = false;
            }
        }
        if complete {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    pub(super) fn failed(&self, id: usize, error: anyhow::Error) {
        let mut state = self.lifecycle.lock();
        state.owners[id].failure.get_or_insert(error);
        for owner in &mut state.owners {
            owner.drain = Drain::Revoked;
        }
        self.fence_admission(state, KickGate::Revoked, true);
    }

    pub(super) fn reject_startup(&self, error: anyhow::Error) {
        let mut state = self.lifecycle.lock();
        state.startup_error.get_or_insert(error);
        self.fence_admission(state, KickGate::Active, false);
    }
}

pub(super) fn queue_owner(id: u32, workers: usize) -> usize {
    id as usize % workers
}

pub(super) fn admit(
    workers: u8,
    mut queues: impl Iterator<Item = usize>,
    affinity: impl FnOnce() -> Result<[u8; libc::CPU_SETSIZE as usize / 8], &'static str>,
) -> anyhow::Result<()> {
    ensure!(
        (1..=MAX_XDP_WORKERS).contains(&workers),
        "XDP requires 1..={MAX_XDP_WORKERS} physical workers"
    );
    if workers == 1 {
        return Ok(());
    }
    ensure!(
        queues.any(|count| count >= usize::from(workers)),
        "workers: {workers} requires at least {workers} bidirectional queues on one physical member"
    );
    let affinity = affinity().map_err(anyhow::Error::msg)?;
    ensure!(
        affinity.iter().map(|byte| byte.count_ones()).sum::<u32>() >= u32::from(workers),
        "workers: {workers} requires at least {workers} CPUs in the inherited effective cpuset"
    );
    Ok(())
}

impl Envelope {
    pub(super) fn ip(&self) -> &[u8] {
        self.body.as_ref().map_or_else(
            || &self.cell.packet()[self.l3_offset..self.l3_offset + self.l3_length],
            AsRef::as_ref,
        )
    }

    fn receive_endpoint(
        &self,
        shared: &Shared,
        endpoints: &PacketEndpoints,
        now: Instant,
        driver: Option<&mut PacketDriver>,
    ) -> io::Result<PacketReceive> {
        let Payload::Endpoint {
            owner,
            check_output,
        } = &self.payload
        else {
            return Err(io::Error::other(
                "Endpoint worker received coordinator-only ingress",
            ));
        };
        shared.receive_with_output_check(
            endpoints,
            owner,
            self.ip(),
            self.ingress_at,
            now,
            self.path,
            *check_output,
            driver,
        )
    }
}

/// Port drops this closure before replenishing FILL or kicking the socket, even on partial RX.
/// Only the scope lock lives across callbacks. Each packet borrow ends inside its callback.
pub(super) fn receive_batch<'a>(
    port: &mut Port<Retained>,
    limit: usize,
    metadata_len: usize,
    mut packet: impl FnMut(
        &mut Option<RealmRxBatch<'a>>,
        &[&[u8]],
        &[u8],
        &mut honk_xsk::TxSink<'_, Retained>,
    ),
) -> io::Result<usize> {
    let mut batch = None;
    port.receive_segments_with(
        limit.min(BATCH),
        metadata_len,
        move |segments, metadata, sink| {
            packet(&mut batch, segments, metadata, sink);
        },
    )
}

#[inline(never)]
fn linearize<'a>(view: PacketView<'_>, staging: &'a mut [u8]) -> Option<&'a [u8]> {
    let bytes = staging.get_mut(..view.len())?;
    view.copy_to(0..view.len(), bytes)?;
    Some(bytes)
}

impl Shared {
    pub(super) fn placements(&self) -> &[Placement] {
        &self
            .placements
            .get()
            .expect("published physical placements")
            .entries
    }

    pub(super) fn placement(&self, scope: ScopeId) -> io::Result<&Placement> {
        self.placements()
            .iter()
            .find(|placement| placement.realm.scope() == scope)
            .ok_or_else(|| io::Error::other("unregistered physical realm"))
    }

    pub(super) fn established<'a>(
        &'a self,
        batch: &mut Option<RealmRxBatch<'a>>,
        owner: &'a PacketScope,
        packet: &[u8],
        times: (Instant, Instant),
        path: ReturnPath,
        endpoints: &PacketEndpoints,
    ) -> Option<PacketReceive> {
        RealmRxBatch::receive(batch, owner, packet, times, path, &self.peers, || {
            endpoints.can_batch_tcp()
        })
    }

    pub(super) fn established_sharded<'a>(
        &'a self,
        batch: &mut Option<RealmRxBatch<'a>>,
        owner: &'a PacketScope,
        packet: &[u8],
        times: (Instant, Instant),
        path: ReturnPath,
        endpoints: &PacketEndpoints,
    ) -> Result<Option<PacketReceive>, PeerPathChanged> {
        RealmRxBatch::receive_sharded(batch, owner, packet, times, path, &self.peers, || {
            endpoints.can_batch_tcp()
        })
    }

    pub(super) fn receive(
        &self,
        endpoints: &PacketEndpoints,
        owner: &PacketScope,
        packet: &[u8],
        ingress_at: Instant,
        service_at: Instant,
        path: ReturnPath,
    ) -> io::Result<PacketReceive> {
        self.receive_with_output_check(
            endpoints, owner, packet, ingress_at, service_at, path, false, None,
        )
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn receive_with_output_check(
        &self,
        endpoints: &PacketEndpoints,
        owner: &PacketScope,
        packet: &[u8],
        ingress_at: Instant,
        service_at: Instant,
        path: ReturnPath,

        force_output_check: bool,
        driver: Option<&mut PacketDriver>,
    ) -> io::Result<PacketReceive> {
        let previous = wire::packet_addresses(packet)
            .ok()
            .and_then(|(source, _)| match &driver {
                Some(local) => local.local_peer_hold(source),
                None => owner.peer_hold(source),
            });
        let check_output = force_output_check
            || previous
                .as_ref()
                .and_then(PeerHold::path)
                .is_some_and(|old| old != path);
        let retain = |source: honk_netstack::ValidatedSource, pending| {
            let hold = self
                .peers
                .retain(owner.scope(), source, path, ingress_at, pending)?;
            if pending {
                previous
                    .as_ref()
                    .filter(|held| held.address() == source.src.ip())
                    .cloned()
                    .or(Some(hold))
            } else {
                Some(hold)
            }
        };
        match driver {
            Some(local) => endpoints.receive_local_on_timed(
                local,
                packet,
                ingress_at,
                service_at,
                check_output,
                retain,
            ),
            None => endpoints.receive_on_timed(
                owner,
                packet,
                ingress_at,
                service_at,
                check_output,
                retain,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn physical_endpoint<'a>(
        &'a self,
        batch: &mut Option<RealmRxBatch<'a>>,
        endpoints: &PacketEndpoints,
        realm: &'a PacketRealm,
        local: usize,
        segments: &[&[u8]],
        view: PacketView<'_>,
        staging: &mut [u8],
        times: (Instant, Instant),
        path: ReturnPath,
        mut driver: Option<&mut PacketDriver>,
        checked: &mut Option<PeerObservation<'a>>,
    ) -> io::Result<PacketReceive> {
        if driver.is_none() && self.workers == 1 && realm.owners().len() == 1 {
            let owner = &realm.owners()[0];
            let packet = if let [packet] = segments {
                *packet
            } else {
                batch.take();
                let Some(packet) = linearize(view, staging) else {
                    return Ok(PacketReceive::default());
                };
                packet
            };
            if matches!(wire::parse_ip(packet), Err(wire::ParseError::Fragment)) {
                batch.take();
                return self.endpoint_fragment(
                    endpoints,
                    realm.scope(),
                    packet,
                    times.0,
                    path,
                    None,
                );
            }
            if segments.len() == 1
                && let Some(report) = self.established(batch, owner, packet, times, path, endpoints)
            {
                return Ok(report);
            }
            batch.take();
            return self.receive(endpoints, owner, packet, times.0, times.1, path);
        }
        let mut check_output = false;
        if let Some(owner) = driver.as_deref_mut()
            && endpoints.can_batch_tcp()
            && let [packet] = segments
        {
            match owner.try_local_established(packet, times, path, &self.peers, checked) {
                Ok(Some(report)) => return Ok(report),
                Ok(None) => {}
                Err(_) => check_output = true,
            }
        }
        let fixed = if let Some(owner) = driver.as_deref() {
            if realm.owners().len() == 1 || locally_retained_tcp(owner, view) {
                Some((&realm.owners()[local], None))
            } else {
                Some(self.dispatch_owner(realm, local, view)?)
            }
        } else if realm.queue_affine() {
            None
        } else {
            Some(self.dispatch_owner(realm, local, view)?)
        };
        let tentative = fixed.as_ref().map_or(local, |(owner, _)| owner.worker());
        if driver.is_none()
            && local < realm.owners().len()
            && tentative == local
            && let [packet] = segments
        {
            match self.established_sharded(
                batch,
                &realm.owners()[local],
                packet,
                times,
                path,
                endpoints,
            ) {
                Ok(Some(report)) => return Ok(report),
                Ok(None) => {}
                Err(_) => check_output = true,
            }
        }
        batch.take();
        let (owner, claim) = match fixed {
            Some(route) => route,
            None => self.dispatch_owner(realm, local, view)?,
        };
        if owner.worker() != local {
            let payload = if matches!(view.parse_ip(), Err(wire::ParseError::Fragment)) {
                Payload::Fragment
            } else {
                Payload::Endpoint {
                    owner: owner.clone(),
                    check_output,
                }
            };
            return self.handoff_segments(
                owner.worker(),
                realm.scope(),
                segments,
                times.0,
                path,
                payload,
                claim,
            );
        }
        let packet = if let [packet] = segments {
            *packet
        } else if let Some(packet) = linearize(view, staging) {
            packet
        } else {
            return Ok(PacketReceive::default());
        };
        if matches!(wire::parse_ip(packet), Err(wire::ParseError::Fragment)) {
            return self.endpoint_fragment(endpoints, realm.scope(), packet, times.0, path, driver);
        }
        self.receive_with_output_check(
            endpoints,
            owner,
            packet,
            times.0,
            times.1,
            path,
            check_output,
            driver,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn handoff_segments(
        &self,
        target: usize,
        scope: ScopeId,
        segments: &[&[u8]],
        ingress_at: Instant,
        path: ReturnPath,
        payload: Payload,
        claim: Option<TcpClaim>,
    ) -> io::Result<PacketReceive> {
        let mut cell =
            self.handoff_cell(target, matches!(payload, Payload::Endpoint { .. }), || {
                segments.iter().map(|s| s.len()).sum()
            })?;
        cell.copy(segments, &[])?;
        let peer = if matches!(payload, Payload::Fragment) {
            self.fragment_peer(scope, cell.packet(), path)?
        } else {
            None
        };
        let envelope = Envelope {
            scope,
            path,
            ingress_at,
            l3_offset: 0,
            l3_length: cell.packet().len(),
            cell,
            body: None,
            peer,
            payload,
            _claim: claim,
        };
        self.send(target, envelope)
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        Ok(PacketReceive::default())
    }

    #[inline(never)]
    pub(super) fn endpoint_fragment(
        &self,
        endpoints: &PacketEndpoints,
        scope: ScopeId,
        fragment: &[u8],
        ingress_at: Instant,
        path: ReturnPath,
        mut driver: Option<&mut PacketDriver>,
    ) -> io::Result<PacketReceive> {
        let realm = endpoints
            .realm(scope)
            .ok_or_else(|| io::Error::other("unregistered physical realm"))?;
        let peer = self.fragment_peer(scope, fragment, path)?;
        let completed = match driver.as_deref_mut() {
            Some(local) => {
                local.reassemble_for_dispatch_with_peer(fragment, ingress_at, Instant::now(), peer)
            }
            None => endpoints.reassemble_for_dispatch_on(
                &realm.owners()[0],
                fragment,
                ingress_at,
                Instant::now(),
                peer,
            ),
        };
        let (packet, peer) = match completed {
            Ok(Some(packet)) => packet,
            Ok(None) | Err(_) => return Ok(PacketReceive::default()),
        };
        let path = peer.as_ref().map(PeerHold::original_path).unwrap_or(path);
        let ingress_at = packet.completion_ingress();
        let (owner, claim) =
            self.dispatch_owner(realm, 0, PacketView::from_slice(packet.as_ref()))?;
        if owner.worker() == 0 {
            return self.receive_with_output_check(
                endpoints,
                owner,
                packet.as_ref(),
                ingress_at,
                Instant::now(),
                path,
                false,
                driver,
            );
        }
        let envelope = Envelope {
            scope,
            path,
            ingress_at,
            cell: self.handoff_cell(owner.worker(), true, || packet.as_ref().len())?,
            body: Some(packet),
            peer,
            l3_offset: 0,
            l3_length: 0,
            payload: Payload::Endpoint {
                owner: owner.clone(),
                check_output: false,
            },
            _claim: claim,
        };
        self.send(owner.worker(), envelope)
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        Ok(PacketReceive::default())
    }

    pub(super) fn ready(&self, worker: usize) {
        self.lifecycle.lock().owners[worker].ready = true;
        self.wake_coordinator();
    }

    pub(super) fn all_ready(&self, cx: &mut Context<'_>) -> Poll<anyhow::Result<()>> {
        self.poll_ready(cx, false)
    }

    pub(super) fn poll_ready(
        &self,
        cx: &mut Context<'_>,
        queues_only: bool,
    ) -> Poll<anyhow::Result<()>> {
        self.coordinator_wake.register(cx.waker());
        let mut ready = true;
        let mut exited = false;
        let lifecycle = self.lifecycle.lock();
        if let Some(error) = &lifecycle.startup_error {
            return Poll::Ready(Err(anyhow::anyhow!("{error:#}")));
        }
        for state in &lifecycle.owners {
            if let Some(error) = &state.failure {
                return Poll::Ready(Err(anyhow::anyhow!("{error:#}")));
            }
            exited |= state.exited;
            ready &= state.ready || queues_only && state.queues_registered;
        }
        if self.is_closing() || exited {
            Poll::Ready(Err(anyhow::anyhow!("XDP worker closed before readiness")))
        } else if ready {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    pub(super) fn poll_worker_failure(&self, cx: &mut Context<'_>) -> Poll<anyhow::Error> {
        self.coordinator_wake.register(cx.waker());
        let state = self.lifecycle.lock();
        if let Some(error) = state.failure() {
            return Poll::Ready(error);
        }
        if !self.is_closing()
            && let Some(id) = state.owners.iter().position(|o| o.exited)
        {
            return Poll::Ready(anyhow::anyhow!("XDP worker {id} exited before close"));
        }
        Poll::Pending
    }
}

// Placement only: the Stack still verifies the full transport header and checksum.
fn locally_retained_tcp(driver: &PacketDriver, view: PacketView<'_>) -> bool {
    let Ok(ip) = view.parse_ip() else {
        return false;
    };
    if ip.proto != wire::PROTO_TCP || ip.payload.len() < 4 {
        return false;
    }
    let mut ports = [0; 4];
    if view
        .copy_to(ip.payload.start..ip.payload.start + 4, &mut ports)
        .is_none()
    {
        return false;
    }
    driver.local_retains_tcp(
        (ip.src, u16::from_be_bytes([ports[0], ports[1]])).into(),
        (ip.dst, u16::from_be_bytes([ports[2], ports[3]])).into(),
    )
}

struct WorkerDevice {
    index: usize,
    info: Arc<DeviceInfo>,
    capture: GeneralCapture,
    role: InterfaceRole,
    queues: Vec<Queue>,
    features: Option<FeatureQuery>,
}

impl WorkerDevice {
    fn split(devices: &mut [Device], workers: usize) -> Vec<Vec<Self>> {
        let mut groups: Vec<Vec<Self>> = (1..workers)
            .map(|_| Vec::with_capacity(devices.len()))
            .collect();
        if groups.is_empty() {
            return groups;
        }
        for (index, device) in devices.iter_mut().enumerate() {
            let count = device.queues.len();
            for (slot, group) in groups.iter_mut().enumerate() {
                let id = slot + 1;
                group.push(Self {
                    index,
                    info: Arc::clone(&device.info),
                    capture: device.capture.clone(),
                    role: device.role,
                    queues: Vec::with_capacity(count / workers + usize::from(id < count % workers)),
                    features: None,
                });
            }
            let original = std::mem::replace(
                &mut device.queues,
                Vec::with_capacity(count.div_ceil(workers)),
            );
            for queue in original {
                let id = queue_owner(queue.id, workers);
                if id == 0 {
                    device.queues.push(queue);
                } else {
                    groups[id - 1][index].queues.push(queue);
                }
            }
        }
        groups
    }

    fn restore(owned: Vec<Self>, devices: &mut [Device]) {
        for mut member in owned {
            if !member.queues.is_empty() {
                let queues = &mut devices[member.index].queues;
                queues.append(&mut member.queues);
                queues.sort_unstable_by_key(|q| q.id);
            }
        }
    }
}

type ParkedRealms = [Vec<Realm>; MAX_XDP_WORKERS as usize - 1];

pub(super) struct StartupGrant {
    realms: Vec<Realm>,
    window: Option<(WindowLoan, oneshot::Sender<()>, oneshot::Receiver<()>)>,
}

// Only the issuer takes its drivers out, even if the coordinator cancels while
// borrowing their window storage. In particular no other thread drops a UDP ring.
struct WindowLoan {
    groups: Arc<Mutex<ParkedRealms>>,
    index: usize,
}

impl WindowLoan {
    fn take(&self) -> Vec<Realm> {
        std::mem::take(&mut self.groups.lock()[self.index])
    }
}

impl Drop for WindowLoan {
    fn drop(&mut self) {
        drop(self.take());
    }
}

impl StartupGrant {
    async fn bind(mut self, epoll: &WorkerEpoll) -> anyhow::Result<Vec<Realm>> {
        for (index, realm) in self.realms.iter_mut().enumerate() {
            realm
                .driver
                .bind_worker_epoll(Arc::clone(&epoll.fd), index)?;
        }
        if let Some((loan, bound, resume)) = self.window {
            loan.groups.lock()[loan.index] = self.realms;
            bound
                .send(())
                .map_err(|_| anyhow::anyhow!("XDP window coordinator stopped"))?;
            resume.await.context("XDP window decision cancelled")?;
            self.realms = loan.take();
        }
        Ok(self.realms)
    }

    pub(super) async fn dispatch(
        grants: Vec<oneshot::Sender<Self>>,
        secondary: &mut [Vec<Realm>],
        widen: Option<impl FnOnce(&mut [Vec<Realm>])>,
    ) -> anyhow::Result<()> {
        assert_eq!(grants.len(), secondary.len());
        let parked = widen
            .as_ref()
            .map(|_| Arc::new(Mutex::new(ParkedRealms::default())));
        let mut votes = [const { None }; MAX_XDP_WORKERS as usize - 1];
        for (index, (grant, realms)) in grants.into_iter().zip(secondary.iter_mut()).enumerate() {
            let window = parked.as_ref().map(|groups| {
                let (bound, wait) = oneshot::channel();
                let (release, resume) = oneshot::channel();
                votes[index] = Some((wait, release));
                (
                    WindowLoan {
                        groups: Arc::clone(groups),
                        index,
                    },
                    bound,
                    resume,
                )
            });
            grant
                .send(Self {
                    realms: std::mem::take(realms),
                    window,
                })
                .map_err(|_| anyhow::anyhow!("XDP worker stopped before final registration"))?;
        }
        if let (Some(parked), Some(widen)) = (parked, widen) {
            for (bound, _) in votes.iter_mut().flatten() {
                bound
                    .await
                    .context("XDP worker stopped before binding its issuers")?;
            }
            widen(&mut parked.lock()[..secondary.len()]);
            for (_, release) in votes.into_iter().flatten() {
                release
                    .send(())
                    .map_err(|_| anyhow::anyhow!("XDP worker stopped before window commit"))?;
            }
        }
        Ok(())
    }
}

pub(super) struct Worker {
    owner_id: usize,
    shared: Arc<Shared>,
    thread: Option<std::thread::JoinHandle<Vec<WorkerDevice>>>,
}

struct WorkerRuntime {
    owner_id: usize,
    shared: Arc<Shared>,
    devices: Vec<WorkerDevice>,
    realms: Vec<Realm>,
    endpoints: PacketEndpoints,
    receiver: mpsc::Receiver<Envelope>,
    staging: Vec<u8>,
    pressure: Pressure,
    closing: bool,
    polling: AdaptivePoll,
    polling_budget: Arc<MemoryBudget>,
    polling_prefix: Result<ContextDigest, &'static str>,
    tokio_workers: usize,
    host_realms_present: bool,
    polling_affinity: Option<[u8; libc::CPU_SETSIZE as usize / 8]>,
    context_revision: u64,
    context_recheck: bool,
    qualified_rx: u64,
    qualification_unavailable: bool,
    shutdown: Arc<crate::control::ShutdownIntent>,
    rx_device: usize,
    rx_queue: usize,
    tx_realm: usize,
    tx_class: usize,
    round_cut_short: bool,
}

impl Worker {
    #[allow(clippy::too_many_arguments)]
    fn start(
        owner_id: usize,
        shared: Arc<Shared>,
        devices: &mut Vec<WorkerDevice>,
        endpoints: PacketEndpoints,
        receiver: mpsc::Receiver<Envelope>,
        startup: oneshot::Receiver<StartupGrant>,
        polling: AdaptivePoll,
        polling_budget: Arc<MemoryBudget>,
        tokio_workers: usize,
        host_realms_present: bool,
        shutdown: Arc<crate::control::ShutdownIntent>,
    ) -> io::Result<Self> {
        #[cfg(test)]
        assert!(
            shared.slots[owner_id]
                .control
                .set(polling.test_control())
                .is_ok()
        );
        // A refused OS spawn must return its original Ports to the coordinator.
        let thread_shared = Arc::clone(&shared);
        let pending = Arc::new(Mutex::new(std::mem::take(devices)));
        let thread_pending = Arc::clone(&pending);
        let thread = std::thread::Builder::new()
            .name(format!("honk-xdp-{owner_id}"))
            .stack_size(THREAD_STACK)
            .spawn(move || {
                let owned = std::mem::take(&mut *thread_pending.lock());
                let mut worker = WorkerRuntime {
                    owner_id,
                    shared: Arc::clone(&thread_shared),
                    devices: owned,
                    realms: Vec::new(),
                    endpoints,
                    receiver,
                    staging: vec![0; 65536],
                    pressure: Pressure::new(Instant::now()),
                    closing: false,
                    polling,
                    polling_prefix: Err("context_unavailable"),
                    tokio_workers,
                    host_realms_present,
                    polling_budget,
                    polling_affinity: None,
                    context_revision: 0,
                    context_recheck: true,
                    qualified_rx: 0,
                    qualification_unavailable: false,
                    shutdown,
                    rx_device: 0,
                    rx_queue: 0,
                    tx_realm: 0,
                    tx_class: 0,
                    round_cut_short: false,
                };
                let mut relay_runtime = None;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    worker.run(startup, &mut relay_runtime)
                }));
                let ready = thread_shared.lifecycle.lock().owners[owner_id].ready;
                let failure = match result {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) if !ready => {
                        // Setup never published this owner. Return the actual queues for normal
                        // detach and CQ accounting. Dropping its drivers restores their join rights.
                        thread_shared.reject_startup(error);
                        worker.drain_startup_mailbox();
                        futures::executor::block_on(thread_shared.join_relay(owner_id));
                        None
                    }
                    Ok(Err(error)) => Some(error),
                    Err(_) => Some(anyhow::anyhow!(
                        "XDP worker {owner_id} panicked; retaining actual owners"
                    )),
                };
                if let Some(error) = failure {
                    retain_on_failure(
                        worker,
                        || thread_shared.failed(owner_id, error),
                        |worker| {
                            fail_local_applications(&mut worker.realms, true);
                        },
                    );
                    futures::executor::block_on(thread_shared.join_relay(owner_id));
                    loop {
                        std::thread::park();
                    }
                }
                drop(relay_runtime);
                thread_shared.lifecycle.lock().owners[owner_id].exited = true;
                thread_shared.wake_coordinator();
                worker.devices
            });
        let thread = match thread {
            Ok(thread) => thread,
            Err(error) => {
                *devices = std::mem::take(&mut *pending.lock());
                return Err(error);
            }
        };
        Ok(Self {
            owner_id,
            shared,
            thread: Some(thread),
        })
    }

    #[cfg(test)]
    pub(super) fn test_control(&self) -> Arc<polling::testing::Control> {
        Arc::clone(self.shared.test_control(self.owner_id))
    }

    async fn join(&mut self, devices: &mut [Device]) -> anyhow::Result<()> {
        {
            let mut lifecycle = self.shared.lifecycle.lock();
            if !lifecycle.owners[self.owner_id].stop {
                lifecycle.owners[self.owner_id].stop = true;
                self.shared
                    .fence_admission(lifecycle, KickGate::Active, false);
            }
        }
        poll_fn(|cx| {
            self.shared.coordinator_wake.register(cx.waker());
            let lifecycle = self.shared.lifecycle.lock();
            if let Some(error) = lifecycle.failure() {
                return Poll::Ready(Err(error));
            }
            if lifecycle.owners[self.owner_id].exited {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })
        .await?;
        if let Some(thread) = self.thread.take() {
            let owned = tokio::task::spawn_blocking(move || thread.join())
                .await
                .map_err(anyhow::Error::from)?
                .map_err(|_| anyhow::anyhow!("XDP worker {} thread panicked", self.owner_id))?;
            WorkerDevice::restore(owned, devices);
        }
        Ok(())
    }

    pub(super) async fn stop_and_join(
        shared: &Shared,
        threads: &mut Vec<Self>,
        devices: &mut [Device],
        rollback: bool,
    ) -> anyhow::Result<()> {
        {
            let mut state = shared.lifecycle.lock();
            if rollback && state.activated {
                return Ok(());
            }
            state.rollback |= rollback;
            for owner in &mut state.owners[1..] {
                owner.stop = true;
            }
            shared.fence_admission(state, KickGate::Active, false);
        }
        let mut failure = None;
        for worker in threads.iter_mut() {
            fold_capture_result(&mut failure, worker.join(devices).await);
        }
        if failure.is_none() {
            threads.clear();
        }
        failure.map_or(Ok(()), Err)
    }
}

impl Runtime {
    pub(super) fn start_workers(
        &mut self,
        receivers: impl ExactSizeIterator<Item = mpsc::Receiver<Envelope>>,
        shutdown: &Arc<crate::control::ShutdownIntent>,
    ) -> io::Result<Vec<oneshot::Sender<StartupGrant>>> {
        if self.workers.is_closing() {
            return Err(io::Error::other("XDP worker startup closed"));
        }
        let mut groups = WorkerDevice::split(&mut self.devices, usize::from(self.workers.workers));
        assert_eq!(groups.len(), receivers.len());
        let mut grants = Vec::with_capacity(groups.len());
        for (slot, receiver) in receivers.enumerate() {
            let id = slot + 1;
            let started = if self.workers.is_closing() {
                Err(io::Error::other("XDP worker startup closed"))
            } else {
                let (grant, startup) = oneshot::channel();
                grants.push(grant);
                Worker::start(
                    id,
                    Arc::clone(&self.workers),
                    &mut groups[slot],
                    self.endpoints.clone(),
                    receiver,
                    startup,
                    self.polling.participant(),
                    Arc::clone(&self.polling_budget),
                    self.tokio_workers,
                    !self.gateway_maps.host_realms().is_empty(),
                    Arc::clone(shutdown),
                )
            };
            match started {
                Ok(worker) => self.secondaries.push(worker),
                Err(error) => {
                    self.workers.begin_close();
                    for group in groups {
                        WorkerDevice::restore(group, &mut self.devices);
                    }
                    return Err(error);
                }
            }
        }
        Ok(grants)
    }
}

impl Shared {
    fn dispatch_envelope(
        &self,
        endpoints: &PacketEndpoints,
        mut envelope: Envelope,
        mut driver: Option<&mut PacketDriver>,
    ) -> io::Result<PacketReceive> {
        let Payload::Fragment = envelope.payload else {
            return Err(io::Error::other("expected coordinator fragment"));
        };
        if !matches!(
            wire::parse_ip(envelope.ip()),
            Err(wire::ParseError::Fragment)
        ) {
            return Ok(PacketReceive::default());
        }
        let placement = self.placement(envelope.scope)?;
        let peer = envelope.peer.take();
        let completed = match driver.as_deref_mut() {
            Some(local) => local.reassemble_for_dispatch_with_peer(
                envelope.ip(),
                envelope.ingress_at,
                Instant::now(),
                peer,
            ),
            None => endpoints.reassemble_for_dispatch_on(
                placement.realm.owner(0).unwrap(),
                envelope.ip(),
                envelope.ingress_at,
                Instant::now(),
                peer,
            ),
        };
        let (packet, peer) = match completed {
            Ok(Some(packet)) => packet,
            Ok(None) | Err(_) => return Ok(PacketReceive::default()),
        };
        envelope.path = peer
            .as_ref()
            .map(PeerHold::original_path)
            .unwrap_or(envelope.path);
        envelope.peer = peer;
        envelope.ingress_at = packet.completion_ingress();
        envelope.body = Some(packet);
        let realm = endpoints
            .realm(envelope.scope)
            .ok_or_else(|| io::Error::other("unregistered physical realm"))?;
        let (owner, claim) =
            self.dispatch_owner(realm, 0, PacketView::from_slice(envelope.ip()))?;
        if owner.worker() == 0 {
            return self.receive_with_output_check(
                endpoints,
                owner,
                envelope.ip(),
                envelope.ingress_at,
                Instant::now(),
                envelope.path,
                false,
                driver,
            );
        }
        envelope._claim = claim;
        envelope.payload = Payload::Endpoint {
            owner: owner.clone(),
            check_output: false,
        };
        self.send(owner.worker(), envelope)
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        Ok(PacketReceive::default())
    }
}

impl Runtime {
    pub(super) fn poll_handoffs(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
    ) -> anyhow::Result<usize> {
        if let Poll::Ready(error) = self.workers.poll_worker_failure(cx) {
            return Err(error);
        }
        let mut progress = 0;
        for _ in 0..BATCH {
            let envelope = match self.inbox.poll_recv(cx) {
                Poll::Ready(Some(envelope)) => envelope,
                _ => break,
            };
            if self.closing {
                progress += 1;
                continue;
            }
            let local = self
                .realms
                .iter_mut()
                .find(|r| r.realm_id == envelope.path.realm && r.driver.is_local())
                .map(|r| &mut r.driver);
            let result = match envelope.payload {
                Payload::Endpoint { .. } => {
                    envelope.receive_endpoint(&self.workers, &self.endpoints, now, local)
                }
                Payload::Fragment => {
                    self.workers
                        .dispatch_envelope(&self.endpoints, envelope, local)
                }
            };
            match result {
                Ok(report) if report.qualified_rx => {
                    qualify_packet(&mut self.qualified_rx, &mut self.qualification_unavailable)
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
                    ) => {}
                Err(error) => return Err(error.into()),
            }
            progress += 1;
        }
        Ok(progress)
    }
}

struct CoordinatorJoin {
    thread: Option<std::thread::JoinHandle<()>>,
    completion: Option<tokio::sync::oneshot::Receiver<(Option<ControlPlane>, anyhow::Result<()>)>>,
    shutdown: Arc<crate::control::ShutdownIntent>,
    admission: Arc<AtomicBool>,
    shared_runtime: tokio::runtime::Handle,
}

impl Drop for CoordinatorJoin {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.shutdown.request();
            self.admission.store(false, Ordering::SeqCst);
            if let Some(completion) = self.completion.take() {
                self.shared_runtime.spawn(async move {
                    match completion.await {
                        Ok(result) if result.0.is_some() || result.1.is_ok() => {
                            let _ = tokio::task::spawn_blocking(move || thread.join()).await;
                            drop(result);
                        }
                        _ => std::mem::forget(thread),
                    }
                });
            } else {
                std::mem::forget(thread);
            }
        }
    }
}

async fn finish_coordinator(
    outcome: std::thread::Result<(Option<ControlPlane>, anyhow::Result<()>)>,
    capture: Option<&(Arc<Shared>, PacketEndpoints)>,
) -> (Option<ControlPlane>, anyhow::Result<()>) {
    let mut result = outcome.unwrap_or_else(|_| {
        (
            None,
            Err(anyhow::anyhow!(
                "XDP coordinator panicked; retaining actual owners"
            )),
        )
    });
    if let Some((workers, endpoints)) = capture {
        if result.0.is_none() && result.1.is_err() {
            workers.close();
            // Closing a scope can deliver application wakers. Even a panicking wake must
            // leave this reactor driving its admitted TCP children until their parents join.
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| endpoints.close())).is_err()
            {
                result.1 = result.1.map_err(|error| {
                    error.context("packet endpoint close panicked while retaining capture")
                });
            }
        }
        if let Some(auxiliary) = workers.auxiliary.get() {
            auxiliary.stop();
            if let Err(aux) = auxiliary.join().await {
                result.1 = Err(match result.1 {
                    Ok(()) => aux,
                    Err(error) => {
                        error.context(format!("auxiliary TUN teardown also failed: {aux:#}"))
                    }
                });
            }
        }
        // The shared TCP parent holds its lease until it collects the actual owner task.
        workers.close_and_join_relays().await;
    }
    result
}

pub(super) async fn run_coordinator(
    plane: ControlPlane,
    admission: Arc<AtomicBool>,
    pname_support: crate::ebpf::PnameSupportCell,
) -> (Option<ControlPlane>, anyhow::Result<()>) {
    let shared_runtime = tokio::runtime::Handle::current();
    let shutdown = plane.shutdown_intent();
    let (send, receive) = tokio::sync::oneshot::channel();
    let runtime_handle = shared_runtime.clone();
    let thread_admission = Arc::clone(&admission);
    let pending_plane = Arc::new(Mutex::new(Some(plane)));
    let thread_plane = Arc::clone(&pending_plane);
    let thread = match std::thread::Builder::new()
        .name("honk-xdp-0".into())
        .stack_size(THREAD_STACK)
        .spawn(move || {
            let plane = thread_plane
                .lock()
                .take()
                .expect("one coordinator plane handoff");
            // The caller keeps driving Tokio I/O, timers and spawned tasks while capture
            // occupies this thread. Cold capture futures still run on the coordinator.
            let mut capture = None;
            let mut primary_relay = None;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                runtime_handle.block_on(super::run_capture(
                    plane,
                    thread_admission,
                    pname_support,
                    runtime_handle.clone(),
                    &mut capture,
                    &mut primary_relay,
                ))
            }));
            let result = runtime_handle.block_on(finish_coordinator(outcome, capture.as_ref()));
            // Its children and their parents have joined; Tokio runtime destruction can block.
            drop(primary_relay);
            let retained = result.0.is_none() && result.1.is_err();
            let _ = send.send(result);
            if retained {
                loop {
                    std::thread::park();
                }
            }
        }) {
        Ok(thread) => thread,
        Err(error) => return (pending_plane.lock().take(), Err(error.into())),
    };
    let mut join = CoordinatorJoin {
        thread: Some(thread),
        completion: Some(receive),
        shutdown,
        admission,
        shared_runtime,
    };
    let result = join
        .completion
        .as_mut()
        .expect("coordinator result custody")
        .await;
    join.completion.take();
    let result = match result {
        Ok(result) => result,
        Err(error) => return (None, Err(error.into())),
    };
    if result.0.is_none() && result.1.is_err() {
        // The fenced thread and its I/O runtime are still retaining real custody.
        std::mem::forget(join.thread.take());
        return result;
    }
    let thread = join.thread.take().unwrap();
    match tokio::task::spawn_blocking(move || thread.join()).await {
        Ok(Ok(())) => result,
        Ok(Err(_)) => (
            None,
            Err(anyhow::anyhow!("XDP coordinator thread panicked")),
        ),
        Err(error) => (None, Err(error.into())),
    }
}

impl Shared {
    pub(super) fn fragment_peer(
        &self,
        scope: ScopeId,
        packet: &[u8],
        path: ReturnPath,
    ) -> io::Result<Option<PeerHold>> {
        let (source, _) = wire::packet_addresses(packet).map_err(io::Error::other)?;
        self.peers.pin_fragment(scope, source, path)
    }
}

impl Shared {
    pub(super) fn peer_count(&self) -> usize {
        self.peers.slots.lock().len()
    }
}
