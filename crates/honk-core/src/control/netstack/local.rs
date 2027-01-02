//! Device-owned protocol state. The shared endpoint carries commands and original output receipts.
use super::remote::RemoteChunkPool;
use super::*;
use crate::connection_tracker::CloseSignal;
use crate::control::direct_io::tcp::{DirectAttach, DirectHandle, DirectReactor};
#[cfg(target_os = "linux")]
use crate::control::udp_endpoint::direct::DirectUdpReactor;
use crate::control::udp_endpoint::direct::UdpRingBudget;
use crate::sniffing::{MAX_CLIENT_HELLO_SIZE, SNIFF_TIMEOUT, SniffResult};
#[cfg(target_os = "linux")]
use crate::xdp::worker::PeerHold;
use futures::task::AtomicWaker;
use honk_netstack::{StreamError, TcpState};
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::collections::{BTreeMap, HashMap, LinkedList, VecDeque};
use std::sync::{
    Weak,
    atomic::{AtomicBool, AtomicU8, AtomicU64},
};
use std::task::Wake;
use tokio::sync::oneshot;

const UDP_FRAMES: usize = 256;
#[cfg(target_os = "linux")]
const UDP_BYTES: usize = 2 << 20;
const QUOTA: usize = 256 << 10;
const CLOSE: u8 = 1;
const ABORT: u8 = 2;
const ADMITTED: u8 = 4;
const DIRECT_CLAIMED: u8 = 8;
const DROP_SYN: u8 = 16;
const DROP_SYN_CAP: u8 = 32;
const SYN_COMMITTED: u8 = 32;
const RX_CLEAN_EOF: u8 = 64;
// Binding precedes admission. Snapshot the actual backend, not the requested policy.
const EPOLL_TUN: u8 = 128;
pub(in crate::control) fn tun_status(physical: bool, backend: Option<honk_io::BackendKind>) -> u8 {
    if cfg!(target_os = "linux") && !physical && backend == Some(honk_io::BackendKind::Epoll) {
        EPOLL_TUN
    } else {
        0
    }
}
const ESTABLISHED: u8 = 1;
const TERMINAL: u8 = 2;
const RETIRED: u8 = 4;
const CANCELLED: u8 = 8;
const FAILED: u8 = 16;
const FLOW_SIGNAL_BYTES: usize = size_of::<FlowSignal>() + 384;

mod replies;
#[cfg(target_os = "linux")]
pub(super) use replies::PhysicalReceipts;
use replies::Replies;
#[cfg(target_os = "linux")]
pub(crate) use replies::ReplyBatch;
#[cfg(target_os = "linux")]
use replies::ReplyRoute;

type Returned = (QueuedOwner, Option<Box<[u8]>>);

pub(super) type TcpPins = Arc<Mutex<HashMap<(SocketAddr, SocketAddr), usize>>>;

// The caller chooses the working set before the parked owner gives up the Stack.
pub(crate) struct LocalOwnerProfile {
    physical: bool,
    deferred_syn: bool,
    direct_tcp_slots: usize,
    replies_slots: usize,
    replies_live_cap: usize,
    replies_cache_cap: usize,
    remote_pool_cap: usize,
    local_tcp_slots: usize,
    #[cfg(feature = "embedded")]
    udp_refuse_cap: usize,
    direct_udp: UdpRingBudget,
}

fn checked_sum(parts: &[Option<usize>]) -> Option<usize> {
    parts
        .iter()
        .try_fold(0usize, |sum, &part| sum.checked_add(part?))
}

impl LocalOwnerProfile {
    #[cfg(target_os = "linux")]
    fn xdp(driver: &PacketDriver, pools: usize) -> Self {
        let limit = driver.scope.0.budget.limit() / pools.max(1);
        Self {
            physical: true,
            deferred_syn: false,
            direct_tcp_slots: driver.scope.0.device.configured_slots,
            replies_slots: UDP_FRAMES,
            replies_live_cap: UDP_BYTES,
            replies_cache_cap: (limit / 32).min(2 << 20),
            remote_pool_cap: (limit / 16).min(1 << 20),
            local_tcp_slots: 0,
            #[cfg(feature = "embedded")]
            udp_refuse_cap: 0,
            direct_udp: UdpRingBudget {
                budget_denied: false,
                allow_uring: true,
                max_buffers: 64,
            },
        }
    }
    #[cfg(target_os = "linux")]
    fn standalone_tun(driver: &PacketDriver, queues: usize) -> Self {
        Self {
            physical: false,
            local_tcp_slots: driver.scope.0.device.configured_slots,
            direct_udp: UdpRingBudget {
                allow_uring: std::env::var_os("HONK_UDP_IO_BACKEND")
                    .is_some_and(|v| v == "io_uring"),
                // Provided-buffer rings need a power of two even for uneven queue counts.
                max_buffers: 1 << (64 / queues).clamp(8, 64).ilog2(),
                budget_denied: false,
            },
            ..Self::xdp(driver, queues)
        }
    }
    #[cfg(any(test, feature = "embedded"))]
    pub(crate) fn bare_tun(budget: &MemoryBudget) -> Self {
        Self {
            physical: false,
            deferred_syn: true,
            direct_tcp_slots: realm::flow_limits(budget.limit(), 1).0,
            replies_slots: 64,
            replies_live_cap: 512 << 10,
            replies_cache_cap: 128 << 10,
            remote_pool_cap: 256 << 10,
            local_tcp_slots: 0,
            #[cfg(feature = "embedded")]
            udp_refuse_cap: 64,
            direct_udp: UdpRingBudget::default(),
        }
    }
}

#[cfg(feature = "embedded")]
struct UdpRefusal {
    original: Box<[u8]>,
    network: honk_outbound::util::NetworkEpoch,
    how: honk_netstack::UdpRefuse,
    shutdown: Arc<crate::control::ShutdownIntent>,
    _memory: MemoryReservation,
}
pub(super) struct LocalShared {
    pub(super) wake: AtomicWaker,
    admission: AtomicU8,
    shutdown: AtomicU8,
    failed: AtomicBool,
    ready: Mutex<VecDeque<FlowId>>,
    has_ready: AtomicBool,
    returns: Mutex<VecDeque<Returned>>,
    has_returns: AtomicBool,
    callbacks: Mutex<LinkedList<(LocalFlow, Option<RetirementCallback>)>>,
    replies: Mutex<Replies>,
    has_replies: AtomicBool,
    abandoned: Mutex<Option<Box<LocalOwner>>>,
    remote_backpressure: Arc<AtomicU64>,
    pub(super) pool: Arc<RemoteChunkPool>,
    udp_queue_full: AtomicU64,
    pub(super) snapshot: Mutex<(Option<StackStats>, bool)>,
    pub(super) physical: bool,
    #[cfg(feature = "embedded")]
    has_udp_refuses: AtomicBool,
    #[cfg(feature = "embedded")]
    udp_refuses: Mutex<VecDeque<UdpRefusal>>,
    bare_stats: Option<Arc<crate::stats::StatsManager>>,
    pub(super) cpu_tx_caps: TxCaps,
    local_tcp: Option<TcpPins>,
    #[cfg(target_os = "linux")]
    retained: Option<Arc<Mutex<SourceView>>>,
    #[cfg(target_os = "linux")]
    window_growth: OnceLock<MemoryReservation>,
    _memory: MemoryReservation,
}

#[inline]
fn is_pure_syn(source: honk_netstack::ValidatedSource) -> bool {
    use honk_netstack::wire::tcp::{ACK, FIN, RST, SYN};
    source
        .tcp_flags
        .is_some_and(|flags| flags & (SYN | ACK | RST | FIN) == SYN)
}

impl LocalShared {
    #[inline]
    fn drain_if_below_syn_floor(
        &self,
        budget: &MemoryBudget,
        floor: usize,
        source: honk_netstack::ValidatedSource,
    ) {
        if is_pure_syn(source) && budget.limit().saturating_sub(budget.used()) < floor {
            self.pool.drain();
            if !self.physical {
                self.drain_reply_cache();
            }
        }
    }

    pub(super) fn reserve(&self, bytes: usize) -> Option<MemoryReservation> {
        self.pool.reserve(bytes)
    }

    #[cfg(feature = "embedded")]
    pub(super) fn refuse(
        &self,
        original: &[u8],
        network: honk_outbound::util::NetworkEpoch,
        how: honk_netstack::UdpRefuse,
        shutdown: &Arc<crate::control::ShutdownIntent>,
    ) {
        let Some(memory) = self.reserve(original.len()) else {
            return;
        };
        let mut queue = self.udp_refuses.lock();
        if queue.len() == queue.capacity() || self.shutdown.load(Ordering::Acquire) != 0 {
            return;
        }
        queue.push_back(UdpRefusal {
            original: original.into(),
            network,
            how,
            shutdown: shutdown.clone(),
            _memory: memory,
        });
        self.has_udp_refuses.store(true, Ordering::Release);
        drop(queue);
        self.wake.wake();
    }
    pub(super) fn accepting(&self, open: bool) {
        self.admission
            .store(if open { 1 } else { 2 }, Ordering::Release);
        self.wake.wake();
    }
    // Publish to lock-free readers before releasing custody to cold admissions.
    pub(super) fn begin_shutdown(&self, custody: &mut Custody, abort: bool) {
        self.shutdown
            .fetch_max(if abort { 2 } else { 1 }, Ordering::AcqRel);
        custody.closing = true;
    }
    pub(super) fn finish_shutdown(&self) {
        #[cfg(feature = "embedded")]
        {
            let mut queue = self.udp_refuses.lock();
            queue.clear();
            self.has_udp_refuses.store(false, Ordering::Release);
        }
        self.close_replies();
        self.wake.wake();
    }
    /// Producers wake only an empty FIFO, so whoever ends or unblocks a partial drain
    /// must wake for the replies left in it.
    pub(super) fn wake_queued_replies(&self) {
        if self.has_replies.load(Ordering::Acquire) {
            self.wake.wake();
        }
    }
    fn has_unarmed_work(&self) -> bool {
        #[cfg(feature = "embedded")]
        if self.has_udp_refuses.load(Ordering::Acquire) {
            return true;
        }
        self.has_returns.load(Ordering::Acquire)
            || self.has_replies.load(Ordering::Acquire)
            || self.admission.load(Ordering::Relaxed) != 0
            || self.shutdown.load(Ordering::Acquire) != 0
    }
    pub(super) fn deliver_callbacks(&self) {
        let mut outcome = Ok(());
        loop {
            let retired = self.callbacks.lock().pop_front();
            let Some((flow, callback)) = retired else {
                break;
            };
            if let Some(cb) = callback {
                outcome = outcome.and(catch_unwind(AssertUnwindSafe(cb.callback)));
            }
            flow.0.status.fetch_or(RETIRED, Ordering::Release);
            flow.0.changed.notify_waiters();
        }
        resume_wake_panic(outcome);
    }
    pub(super) fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }
    #[cfg(target_os = "linux")]
    fn source_update(&self, address: Option<IpAddr>) -> SourceUpdate<'_> {
        let Some(view) = &self.retained else {
            return SourceUpdate(None);
        };
        if let Some(address) = address {
            let mut view = view.lock();
            debug_assert!(view.publishing.is_none());
            view.publishing = Some(address.to_canonical());
        }
        SourceUpdate(address.map(|_| view.as_ref()))
    }
    #[cfg(target_os = "linux")]
    pub(super) fn retains_source(&self, address: IpAddr) -> bool {
        let canonical = address.to_canonical();
        self.retained.as_ref().is_some_and(|view| {
            let view = view.lock();
            view.publishing == Some(canonical) || view.contains(address)
        }) || self.local_tcp.as_ref().is_some_and(|tcp| {
            tcp.lock()
                .keys()
                .any(|(client, _)| client.ip().to_canonical() == canonical)
        }) || (self.retained.is_none()
            && self
                .replies
                .lock()
                .retains(|r| r.client.ip().to_canonical() == canonical))
    }
    #[cfg(target_os = "linux")]
    pub(super) fn retains_gateway_work(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
        protocol: u8,
    ) -> bool {
        // Publication installs the output before releasing the corresponding reply slot.
        if protocol == honk_netstack::wire::PROTO_UDP
            && self
                .replies
                .lock()
                .retains(|r| r.client == client && r.source == destination)
        {
            return true;
        }
        self.retained.as_ref().is_some_and(|retained| {
            let view = retained.lock();
            view.pending_flows
                .iter()
                .any(|q| q.retains(client, destination, protocol))
                || (!view.outputs.is_empty()
                    && view
                        .gateway_outputs
                        .iter()
                        .flatten()
                        .any(|q| q.retains(client, destination, protocol)))
        })
    }

    pub(super) async fn finish_abandoned(&self, scope: &PacketScope) {
        if self.failed() {
            self.deliver_callbacks();
            return;
        }
        let owner = self.abandoned.lock().take();
        let Some(mut owner) = owner else {
            self.deliver_callbacks();
            return;
        };
        poll_fn(|cx| {
            let now = Instant::now();
            owner.start_turn(scope, now, Some(cx));
            if owner.dispatch(scope, now) {
                cx.waker().wake_by_ref();
            }
            self.deliver_callbacks();
            owner.finish_turn(scope, cx, now, false);
            if owner.inner.custody.finished {
                self.deliver_callbacks();
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

enum FlowWork {
    App,
    Protocol(Ready),
    Deadline,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalTurn {
    Idle,
    Armed,
    Unarmed,
}

pub(crate) struct LocalOwner {
    pub(super) inner: Inner,
    tcp_capacity_saturated: AtomicBool,
    pub(super) turn: LocalTurn,
    generated_udp: bool,
    deferred_syn: bool,
    clock: Instant,
    direct_udp: UdpRingBudget,
    pub(super) physical: bool,
    direct: DirectReactor,
    pub(super) local_udp_credit_waiters: Vec<Waker>,
    bindings: Box<[Option<Binding>]>,
    tuples: Option<HashMap<(SocketAddr, SocketAddr), FlowId>>,
    retiring: Vec<FlowId>,
    writer_retry: Option<Instant>,
    // Sniff, remote credit retry and interrupted bare half-close deadlines.
    deadlines: BTreeMap<(Instant, usize), FlowId>,
    // The sole publisher keeps its last exact value. make_local funds the owner inline.
    published_snapshot: (Option<StackStats>, bool),
}

struct Binding {
    handle: LocalFlow,
    remote: Option<remote::RemoteOwner>,
    direct: Option<DirectHandle>,
    closing: bool,
    deadline: Option<Instant>,
    sniff: Option<oneshot::Sender<io::Result<SniffResult>>>,
}

impl Binding {
    fn schedule(
        &mut self,
        deadlines: &mut BTreeMap<(Instant, usize), FlowId>,
        at: Option<Instant>,
    ) {
        if self.deadline == at {
            return;
        }
        // A live binding owns this allocation until its last deadline has been removed.
        let key = Arc::as_ptr(&self.handle.0) as usize;
        if let Some(old) = self.deadline {
            deadlines.remove(&(old, key));
        }
        if let Some(at) = at {
            deadlines.insert((at, key), self.handle.0.id);
        }
        self.deadline = at;
    }
}

enum Request {
    Syn(stream::BareSynOp, oneshot::Sender<stream::SynResult>),
    Sniff(oneshot::Sender<io::Result<SniffResult>>),
    Remote(
        Option<remote::RemoteCounters>,
        oneshot::Sender<io::Result<remote::RemoteEndpoint>>,
    ),
    Direct(DirectAttach, Option<oneshot::Sender<io::Result<()>>>),
}

struct LocalRetirement {
    callback: RetirementCallback,
    #[cfg(any(target_os = "linux", test))]
    on_failure: Option<Arc<CloseSignal>>,
}

struct FlowSignal {
    scope: Weak<Shared>,
    id: FlowId,
    flags: AtomicU8,
    status: AtomicU8,
    queued: AtomicBool,
    detached: AtomicBool,
    changed: Notify,
    request: Mutex<Option<Request>>,
    callback: Mutex<Option<LocalRetirement>>,
    _memory: MemoryReservation,
}
impl Wake for FlowSignal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if self.detached.load(Ordering::Acquire) || self.queued.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(shared) = self.scope.upgrade()
            && let Some(local) = shared.local.get()
        {
            let mut ready = local.ready.lock();
            if self.detached.load(Ordering::Acquire) {
                return;
            }
            let wake = ready.is_empty();
            ready.push_back(self.id);
            local.has_ready.store(true, Ordering::Release);
            drop(ready);
            if wake {
                local.wake.wake();
            }
        }
    }
}
#[derive(Clone)]
pub(crate) struct LocalFlow(Arc<FlowSignal>);
impl fmt::Debug for LocalFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LocalFlow").field(&self.0.id).finish()
    }
}
impl LocalFlow {
    fn set(&self, bit: u8) {
        self.0.flags.fetch_or(bit, Ordering::Release);
        self.0.wake_by_ref();
    }
    #[cfg(all(test, feature = "rprx", target_os = "linux"))]
    pub(crate) fn aborting(&self) -> bool {
        self.0.flags.load(Ordering::Acquire) & ABORT != 0
    }
    pub(crate) fn abort(&self) {
        self.set(ABORT);
    }
    pub(crate) fn abort_and_close(&self) {
        if self.0.flags.fetch_or(ABORT | CLOSE, Ordering::AcqRel) & (ABORT | CLOSE) != ABORT | CLOSE
        {
            self.0.wake_by_ref();
        }
    }
    pub(crate) fn cancel_direct(&self) {
        // Exact retirement also resolves CloseSignal. Never reset a flow whose pump
        // already published its final close, even if that notification wins the race.
        if self
            .0
            .flags
            .try_update(Ordering::AcqRel, Ordering::Acquire, |flags| {
                (flags & (CLOSE | ABORT) == 0).then_some(flags | ABORT)
            })
            .is_ok()
        {
            self.0.wake_by_ref();
        }
    }
    fn claim_direct(&self) -> bool {
        // This transition and cancel_direct's ABORT share one modification order.
        // Only a successful claim may hand the buffered prefix and socket to the pump.
        self.0
            .flags
            .try_update(Ordering::AcqRel, Ordering::Acquire, |flags| {
                (flags & (CLOSE | ABORT | DIRECT_CLAIMED) == 0).then_some(flags | DIRECT_CLAIMED)
            })
            .is_ok()
    }
    pub(crate) fn close(&self) {
        if self.0.flags.fetch_or(CLOSE, Ordering::AcqRel) & CLOSE == 0 {
            self.0.wake_by_ref();
        }
    }
    pub(crate) fn mark_rx_admitted(&self) {
        self.set(ADMITTED);
    }
    pub(crate) fn reserve(&self, bytes: usize) -> Option<MemoryReservation> {
        self.0.scope.upgrade()?.local.get()?.reserve(bytes)
    }
    #[cfg(test)]
    pub(crate) fn reserve_direct(&self) -> Option<MemoryReservation> {
        DirectAttach::credit(|bytes| self.reserve(bytes))
    }
    pub(super) fn set_retirement_callback(
        &self,
        callback: RetirementCallback,
        _on_failure: Option<Arc<CloseSignal>>,
    ) -> io::Result<()> {
        let mut cell = self.0.callback.lock();
        if self.0.status.load(Ordering::Acquire) & FAILED != 0 {
            return Err(worker_failed());
        }
        if self.0.detached.load(Ordering::Acquire) {
            return Err(closed());
        }
        if cell.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "retirement callback already installed",
            ));
        }
        *cell = Some(LocalRetirement {
            callback,
            #[cfg(any(target_os = "linux", test))]
            on_failure: _on_failure,
        });
        Ok(())
    }
    fn mark_terminal(&self) {
        // An established flow's remaining waiters need the exact retirement callback.
        if self.0.status.fetch_or(TERMINAL, Ordering::Release) & (ESTABLISHED | TERMINAL) == 0 {
            self.0.changed.notify_waiters();
        }
    }
    async fn status(&self, bit: u8) -> io::Result<()> {
        loop {
            // notify_waiters is observed from creation, even before the first poll.
            let notified = self.0.changed.notified();
            let state = self.0.status.load(Ordering::Acquire);
            if state & FAILED != 0 {
                return Err(worker_failed());
            }
            if state & bit != 0 {
                return Ok(());
            }
            if bit == ESTABLISHED && state & TERMINAL != 0 {
                return Err(closed());
            }
            notified.await;
        }
    }
    pub(crate) async fn wait_established(&self) -> io::Result<()> {
        self.status(ESTABLISHED).await
    }
    pub(crate) async fn wait(&self) -> io::Result<()> {
        self.status(RETIRED).await
    }
    fn unavailable(&self) -> io::Error {
        if self.0.status.load(Ordering::Acquire) & FAILED != 0 {
            worker_failed()
        } else {
            closed()
        }
    }
    pub(crate) fn is_established(&self) -> bool {
        self.0.status.load(Ordering::Acquire) & ESTABLISHED != 0
    }
    pub(super) fn clean_eof(&self) -> bool {
        self.0.status.load(Ordering::Acquire) & (RX_CLEAN_EOF | FAILED | CANCELLED) == RX_CLEAN_EOF
    }
    pub(super) fn drop_syn(&self, capacity: bool) {
        self.set(DROP_SYN | if capacity { DROP_SYN_CAP } else { 0 });
    }
    pub(in crate::control) fn record_budget_abort(&self) {
        if self.0.status.load(Ordering::Acquire) & (TERMINAL | CANCELLED | RETIRED) == 0
            && let Some(scope) = self.0.scope.upgrade()
            && let Some(shared) = scope.local.get()
            && shared.shutdown.load(Ordering::Acquire) == 0
            && let Some(stats) = &shared.bare_stats
        {
            stats.record_post_accept_abort();
        }
    }
    pub(super) async fn syn(&self, op: stream::BareSynOp) -> stream::SynResult {
        let (tx, rx) = oneshot::channel();
        {
            let mut request = self.0.request.lock();
            if self.0.detached.load(Ordering::Acquire)
                || request.is_some()
                || self.0.flags.load(Ordering::Acquire) & (CLOSE | ABORT) != 0
            {
                return Err(StreamError::Closed);
            }
            *request = Some(Request::Syn(op, tx));
        }
        self.0.wake_by_ref();
        rx.await.unwrap_or(Err(StreamError::Closed))
    }
    fn can_bind(&self) -> bool {
        let state = self.0.status.load(Ordering::Acquire);
        !self.0.detached.load(Ordering::Acquire)
            && state & (RETIRED | CANCELLED | FAILED) == 0
            && state & ESTABLISHED != 0
    }
    async fn request<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<io::Result<T>>) -> Request,
    ) -> io::Result<T> {
        let rx = {
            let mut request = self.0.request.lock();
            if !self.can_bind() {
                return Err(self.unavailable());
            }
            if request.is_some() {
                return Err(invalid("concurrent TCP binding requests"));
            }
            let (tx, rx) = oneshot::channel();
            *request = Some(make(tx));
            rx
        };
        self.0.wake_by_ref();
        rx.await.map_err(|_| self.unavailable())?
    }
    pub(crate) async fn sniff(&self) -> io::Result<SniffResult> {
        self.request(Request::Sniff).await
    }
    pub(super) async fn attach_remote(
        &self,
        counters: Option<remote::RemoteCounters>,
    ) -> io::Result<remote::RemoteEndpoint> {
        self.request(|done| Request::Remote(counters, done)).await
    }
    pub(crate) fn epoll_tun(&self) -> bool {
        self.0.status.load(Ordering::Acquire) & EPOLL_TUN != 0
    }
    pub(crate) fn submit_direct(&self, attach: DirectAttach) -> io::Result<()> {
        self.queue_direct(attach, None)
    }
    #[cfg(test)]
    pub(crate) async fn attach_direct(&self, attach: DirectAttach) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.queue_direct(attach, Some(tx))?;
        rx.await.map_err(|_| self.unavailable())?
    }
    fn queue_direct(
        &self,
        attach: DirectAttach,
        done: Option<oneshot::Sender<io::Result<()>>>,
    ) -> io::Result<()> {
        let mut request = self.0.request.lock();
        if (!self.can_bind()
            && self.0.status.load(Ordering::Acquire)
                & (SYN_COMMITTED | TERMINAL | CANCELLED | RETIRED | FAILED)
                != SYN_COMMITTED)
            || self.0.flags.load(Ordering::Acquire) & (CLOSE | ABORT) != 0
        {
            drop(request);
            attach.cancel();
            return Err(self.unavailable());
        }
        if request.is_some() {
            drop(request);
            attach.reject();
            return Err(io::ErrorKind::WouldBlock.into());
        }
        *request = Some(Request::Direct(attach, done));
        drop(request);
        self.0.wake_by_ref();
        Ok(())
    }
}

impl PacketScope {
    pub(crate) fn is_local(&self) -> bool {
        self.0.local.get().is_some()
    }
    pub(crate) fn local_failed(&self) -> bool {
        self.0.local.get().is_some_and(|local| local.failed())
    }
    pub(in crate::control) fn local_source_work(
        &self,
        client: SocketAddr,
    ) -> io::Result<Option<SourceWork>> {
        let mut parked = self.0.inner.lock();
        (!parked.closing && !parked.finished)
            .then(|| SourceWork::plain(self, &mut parked, client))
            .transpose()
    }
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn local_counters(&self) -> Option<(u64, u64)> {
        let local = self.0.local.get()?;
        Some((
            local.udp_queue_full.load(Ordering::Relaxed),
            local.remote_backpressure.load(Ordering::Relaxed),
        ))
    }
}

impl OutputOwner {
    pub(super) fn return_local(&mut self) -> bool {
        let Some(local) = self.scope.0.local.get() else {
            return false;
        };
        if let Some(queued) = self.queued.take() {
            #[cfg(target_os = "linux")]
            self.local_peer.take();
            let mut returns = local.returns.lock();
            returns.push_back((queued, self.bytes.take()));
            local.has_returns.store(true, Ordering::Release);
            drop(returns);
            local.wake.wake();
        }
        true
    }
}

impl PacketDriver {
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn is_local(&self) -> bool {
        self.local.is_some()
    }
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn fail_local_applications(&mut self) {
        let Some(owner) = &mut self.local else {
            return;
        };
        if owner.inner.custody.finished {
            return;
        }
        let shared = self.scope.0.local.get().expect("local driver failure");
        if shared.failed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(gate) = &owner.inner.custody.capture_admission {
            gate.store(false, Ordering::SeqCst);
        }
        {
            let mut parked = self.scope.0.inner.lock();
            shared.begin_shutdown(&mut parked, true);
            parked.rights = Rights::Abandoned;
        }
        shared.pool.close();
        owner.close_direct();
        shared.finish_shutdown();
        for binding in owner.bindings.iter_mut().flatten() {
            let state = &binding.handle.0;
            let on_failure = {
                let mut pending = state.callback.lock();
                state.status.fetch_or(TERMINAL | FAILED, Ordering::Release);
                // Failure answers the close request; the callback still owns unreturned output.
                pending.as_mut().and_then(|p| p.on_failure.take())
            };
            if let Some(signal) = on_failure {
                signal.finish(false);
            }
            if let Some(remote) = binding.remote.take() {
                remote.fail(StreamError::Reset);
            }
            let request = state.request.lock().take();
            if let Some(Request::Direct(attach, _)) = request {
                attach.cancel();
            }
            binding.sniff.take();
            state.detached.store(true, Ordering::Release);
            state.changed.notify_waiters();
        }
        self.scope.0.owner_wake.notify_one();
    }
    // A single CQ holds only this owner's view, and only for non-flow outputs.
    #[cfg(target_os = "linux")]
    pub(crate) fn local_completer(&mut self) -> impl FnMut(&mut OutputOwner) -> bool + '_ {
        let (scope, local) = (&self.scope, &mut self.local);
        let mut view = None;
        move |output| {
            let Some(owner) = local.as_mut() else {
                return false;
            };
            if !scope.same_owner(&output.scope) {
                return false;
            }
            if let Some(queued) = output.queued.take() {
                output.local_peer.take();
                let inner = &mut owner.inner;
                if owner.physical && !inner.local_flow_accounts_output(queued.flow) {
                    let index = inner.index(queued.lease);
                    let shared = scope.0.local.get().expect("local output owner");
                    let retained =
                        view.get_or_insert_with(|| shared.retained.as_ref().unwrap().lock());
                    // Consume the address exactly once; the common release still owns
                    // the frame, ledger, flow and any remaining physical sidecars.
                    if let Some(address) = inner.output_peers[index].take()
                        && retained.unpin_output(index, address)
                    {
                        inner.release_output_peer(address);
                    }
                }
                owner.complete(queued, output.bytes.take());
            }
            true
        }
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn complete_local(&mut self, output: &mut OutputOwner) -> bool {
        self.local_completer()(output)
    }
    #[cfg(test)]
    pub(crate) fn local_direct_attached(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> bool {
        self.local.as_ref().is_some_and(|owner| {
            owner
                .inner
                .slots
                .iter()
                .flatten()
                .find(|slot| slot.client == client && slot.destination == destination)
                .map(|slot| &slot.id)
                .and_then(|id| owner.active_slot(*id))
                .and_then(|index| owner.bindings[index].as_ref())
                .is_some_and(|binding| binding.direct.is_some())
        })
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn make_local(&mut self, total_pools: usize) -> io::Result<()> {
        self.make_local_with(LocalOwnerProfile::xdp(self, total_pools))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn make_local_tun(&mut self, total_pools: usize) -> io::Result<MemoryReservation> {
        self.make_local_with(LocalOwnerProfile::standalone_tun(self, total_pools))?;
        let owner = self.local.as_mut().unwrap();
        owner.direct.standalone_tun = true;
        let stack = owner.inner.stack.as_ref().unwrap();
        let floor = self.scope.0.device.configured_slots * stack.passive_floor_bytes();
        self.scope.0.budget.reserve(floor).ok_or_else(capacity)
    }

    // Shard zero has the largest partition. Hold every floor while sizing the
    // optional rings, including the live UDP ceiling shared by all workers.
    #[cfg(target_os = "linux")]
    pub(crate) fn tun_ring_budget(&self, queues: usize) -> UdpRingBudget {
        use honk_io::epoll::{FD_BYTES, WATCH_BYTES};
        let mut ring = self.local.as_ref().expect("local TUN owner").direct_udp;
        if !ring.allow_uring {
            return ring;
        }
        let slots = self.scope.0.device.configured_slots;
        let per_queue = |b: &MemoryBudget| b.limit().saturating_sub(b.used()) / queues;
        let poller = 2 * (FD_BYTES + WATCH_BYTES);
        let mut available = per_queue(&self.scope.0.budget).saturating_sub(poller);
        if let Some(cap) = &self.udp_live_cap {
            available = available.min(per_queue(cap));
        }
        ring.max_buffers = ring.max_buffers.min(slots.next_power_of_two().max(8));
        loop {
            let required = DirectUdpReactor::ring_bytes(slots, ring.max_buffers);
            if required <= available {
                return ring;
            }
            if ring.max_buffers == 8 {
                tracing::warn!(
                    queues,
                    available,
                    required,
                    "HONK_UDP_IO_BACKEND=io_uring exceeds capture memory budget per queue; using epoll"
                );
                ring.allow_uring = false;
                ring.budget_denied = true;
                return ring;
            }
            ring.max_buffers /= 2;
        }
    }

    pub(crate) fn make_local_with(&mut self, profile: LocalOwnerProfile) -> io::Result<()> {
        let physical = profile.physical;
        let shared = &self.scope.0;
        let mut state = shared.inner.lock();
        let guard = state
            .active_mut()
            .ok_or_else(|| invalid("local driver already owns protocol"))?;
        let custody = &guard.custody;
        if custody.rights != Rights::Driven
            || custody.closing
            || custody.aborted
            || shared.auxiliary.is_some()
            || custody.finished
            || custody
                .capture_admission
                .as_ref()
                .is_some_and(|gate| gate.load(Ordering::Acquire))
            || (physical
                && custody
                    .resources
                    .as_ref()
                    .is_none_or(|resources| !resources.local_eligible))
            || custody.source_work.is_host()
            || guard.queued != 0
            || guard.slots.iter().any(Option::is_some)
            || !guard.ledger.drain_state().is_drained()
            || guard.waiters.iter().any(Option::is_some)
            || !custody.source_work.is_empty()
            || !guard.stack.as_ref().is_some_and(|s| {
                s.is_quiescent() && s.stats().rx_packets == 0 && s.stats().tx_packets == 0
            })
        {
            return Err(invalid("local handoff requires the original unused driver"));
        }
        let budget = &shared.budget;
        let pool = RemoteChunkPool::with_cap(budget, profile.remote_pool_cap)?;
        let slots = guard.slots.len();
        let max_slots = shared.device.configured_slots;
        let frames = guard.frames.len();
        #[cfg(target_os = "linux")]
        let (peers, ancillary) = (
            guard.physical.tables.sources.len(),
            guard.stack.as_ref().unwrap().pending_source_bound(),
        );
        let storage = if physical {
            #[cfg(target_os = "linux")]
            {
                window_bytes(slots, frames, peers, ancillary, true)
            }
            #[cfg(not(target_os = "linux"))]
            return Err(invalid("physical capture requires Linux"));
        } else {
            checked_sum(&[
                slots.checked_mul(size_of::<Option<Binding>>() + 3 * size_of::<FlowId>()),
                profile
                    .local_tcp_slots
                    .checked_mul(4 * (size_of::<((SocketAddr, SocketAddr), usize)>() + 1)),
                frames.checked_mul(size_of::<Returned>()),
                Some(UDP_FRAMES * size_of::<Waker>() + 512),
            ])
        };
        let bytes = checked_sum(&[
            storage,
            #[cfg(feature = "embedded")]
            profile.udp_refuse_cap.checked_mul(size_of::<UdpRefusal>()),
            max_slots.checked_mul(size_of::<FlowId>()),
            Replies::metadata_bytes(profile.replies_slots),
            Some(size_of::<LocalOwner>() + size_of::<LocalShared>()),
        ])
        .ok_or_else(capacity)?;
        let memory = pool.reserve(bytes).ok_or_else(capacity)?;
        let direct =
            DirectReactor::new_unbound(profile.direct_tcp_slots, |bytes| pool.reserve(bytes))?;
        let snapshot = (guard.stack.as_ref().map(Stack::stats), true);
        let local = LocalShared {
            wake: AtomicWaker::new(),
            admission: AtomicU8::new(0),
            shutdown: AtomicU8::new(0),
            failed: AtomicBool::new(false),
            ready: Mutex::new(VecDeque::with_capacity(slots)),
            has_ready: AtomicBool::new(false),
            returns: Mutex::new(VecDeque::with_capacity(frames)),
            has_returns: AtomicBool::new(false),
            callbacks: Mutex::new(LinkedList::new()),
            #[cfg(feature = "embedded")]
            has_udp_refuses: AtomicBool::new(false),
            #[cfg(feature = "embedded")]
            udp_refuses: Mutex::new(VecDeque::with_capacity(profile.udp_refuse_cap)),
            bare_stats: guard.bare_stats.clone(),
            replies: Mutex::new(Replies::new(
                profile.replies_slots,
                profile.replies_live_cap,
                profile.replies_cache_cap,
            )),
            has_replies: AtomicBool::new(false),
            abandoned: Mutex::new(None),
            remote_backpressure: Arc::new(AtomicU64::new(0)),
            pool,
            udp_queue_full: AtomicU64::new(0),
            snapshot: Mutex::new(snapshot),
            physical,
            cpu_tx_caps: guard.protocol.cpu_tx_caps,
            local_tcp: (profile.local_tcp_slots != 0)
                .then(|| Arc::new(Mutex::new(HashMap::with_capacity(profile.local_tcp_slots)))),
            #[cfg(target_os = "linux")]
            retained: physical.then(|| {
                Arc::new(Mutex::new(SourceView::new(
                    ancillary,
                    frames,
                    std::mem::take(&mut guard.physical.tables.quotes),
                )))
            }),
            #[cfg(target_os = "linux")]
            window_growth: OnceLock::new(),
            _memory: memory,
        };
        guard.custody.local_tcp = local.local_tcp.clone();
        let custody = Custody {
            local_tcp: local.local_tcp.clone(),
            source_work: std::mem::replace(&mut guard.custody.source_work, Sources::new(0)),
            resources: guard.custody.resources.clone(),
            capture_admission: guard.custody.capture_admission.clone(),
            worker: shared.worker,
            rights: Rights::Driven,
            closing: false,
            aborted: false,
            finished: false,
        };
        let ScopeState::Shared(mut inner) =
            std::mem::replace(&mut *state, ScopeState::Local(custody))
        else {
            unreachable!()
        };
        shared.stack_present.store(false, Ordering::Release);
        inner.local_owner = true;
        inner.protocol.local_pending = Vec::with_capacity(max_slots);
        #[cfg(target_os = "linux")]
        {
            inner.local_peers = local
                .retained
                .as_ref()
                .map(|view| LocalPeers::new(peers, slots, ancillary, Arc::clone(view)));
        }
        self.local = Some(Box::new(LocalOwner {
            inner,
            tcp_capacity_saturated: AtomicBool::new(false),
            deferred_syn: profile.deferred_syn,
            clock: Instant::now(),
            direct_udp: profile.direct_udp,
            turn: LocalTurn::Idle,
            generated_udp: false,
            physical,
            direct,
            local_udp_credit_waiters: Vec::with_capacity(if physical { 0 } else { UDP_FRAMES }),
            bindings: (0..slots).map(|_| None).collect(),
            tuples: physical.then(|| HashMap::with_capacity(slots)),
            retiring: Vec::with_capacity(slots),
            writer_retry: None,
            deadlines: BTreeMap::new(),
            published_snapshot: snapshot,
        }));
        assert!(shared.local.set(Box::new(local)).is_ok());
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn local_retains_tcp(&self, client: SocketAddr, destination: SocketAddr) -> bool {
        self.local
            .as_ref()
            .and_then(|owner| owner.inner.stack.as_ref())
            .is_some_and(|stack| stack.retains_tcp_with_lineage(client, destination, None))
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn local_peer_hold(&self, address: IpAddr) -> Option<PeerHold> {
        let state = &self.local.as_ref()?.inner;
        state.peer_hold_at(address).cloned()
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn reassemble_for_dispatch_with_peer(
        &mut self,
        packet: &[u8],
        ingress_at: Instant,
        service_at: Instant,
        peer: Option<PeerHold>,
    ) -> Result<Reassembled, DropReason> {
        let owner = self.local.as_mut().ok_or(DropReason::Stale)?;
        if self.scope.local_failed() {
            return Err(DropReason::Stale);
        }
        owner.prepare_rx(&self.scope, service_at);
        if owner.inner.custody.worker != 0 {
            return Err(DropReason::NotForUs);
        }
        let source = packet_source(packet);
        let shared = self.scope.0.local.get().expect("physical owner");
        let _source_update = shared.source_update(source);
        let result = owner
            .inner
            .reassemble_for_dispatch_with_peer(packet, ingress_at, service_at, peer);
        owner.refresh_pending_source(source);
        result
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn reassemble_tun_local(
        &mut self,
        packet: &[u8],
        ingress: Instant,
    ) -> Option<honk_netstack::OwnedPacket> {
        debug_assert_eq!(self.worker(), 0);
        if self.scope.local_failed() {
            return None;
        }
        let owner = self.local.as_mut()?;
        owner.clock = owner.clock.max(Instant::now()).max(ingress);
        let now = owner.clock;
        owner.prepare_rx(&self.scope, now);
        owner
            .inner
            .stack
            .as_mut()?
            .reassemble_for_dispatch(ingress, now, packet)
            .ok()?
            .packet
    }

    pub(in crate::control) fn receive_tun_local(
        &mut self,
        packet: &[u8],
        meta: RxMeta,
        ingress_at: Instant,
        service_at: Instant,
    ) -> io::Result<Received> {
        let owner = self.local.as_mut().ok_or_else(closed)?;
        if self.scope.local_failed() {
            return Err(worker_failed());
        }
        // A queued record can outlive its ingress turn. Preserve the original
        // timestamp without rewinding the receiving owner's protocol clock.
        let service_at = if self.scope.0.workers > 1 {
            Instant::now().max(service_at)
        } else {
            service_at
        };
        owner.prepare_rx(&self.scope, service_at);
        let shared = self.scope.0.local.get().expect("local TUN owner");
        let budget = &self.scope.0.budget;
        let floor = owner.syn_floor();
        owner.clock = owner.clock.max(service_at);
        let service_at = owner.clock;
        let ingress_at = if owner.deferred_syn {
            service_at
        } else {
            ingress_at
        };
        let (rx, report) =
            owner
                .inner
                .receive_checked(packet, meta, ingress_at, service_at, None, |source| {
                    shared.drain_if_below_syn_floor(budget, floor, source);
                    true
                });
        let received = owner.inner.receive_result(report);
        let src = match &rx {
            Rx::Transparent { src, .. }
            | Rx::TransparentOwned { src, .. }
            | Rx::TransparentSplit { src, .. } => *src,
            _ => return Ok((rx, received, None)),
        };
        match owner.direct.standalone_tun {
            true if shared.shutdown.load(Ordering::Acquire) == 0 => Ok((rx, received, None)),
            false if let Some(work) = self.scope.local_source_work(src)? => {
                Ok((rx, received, Some(work)))
            }
            _ => Ok((Rx::Dropped(DropReason::Stale), received, None)),
        }
    }

    #[cfg(target_os = "linux")]
    pub(in crate::control) fn receive_realm_timed(
        &mut self,
        packet: &PhysicalPacket<'_>,
        ingress_at: Instant,
        service_at: Instant,
        admission: &mut Option<super::super::packet_endpoint::EndpointAdmission>,
        check_output: bool,
        mut on_source: impl FnMut(honk_netstack::ValidatedSource, bool) -> Option<PeerHold>,
    ) -> io::Result<Received> {
        let owner = self.local.as_mut().ok_or_else(closed)?;
        if self.scope.local_failed() {
            return Err(worker_failed());
        }
        owner.prepare_rx(&self.scope, service_at);
        let source = packet.source();
        let shared = self.scope.0.local.get().expect("physical owner");
        let _source_update = shared.source_update(source);
        let budget = &self.scope.0.budget;
        let floor = owner.syn_floor();
        let result = owner.inner.receive_realm_timed(
            &self.scope,
            (packet.bytes(), source),
            ingress_at,
            service_at,
            admission,
            check_output,
            |source, pending| {
                let peer = on_source(source, pending);
                if peer.is_some() {
                    shared.drain_if_below_syn_floor(budget, floor, source);
                }
                peer
            },
        );
        owner.refresh_pending_source(source);
        result
    }
    pub(crate) fn poll_accept_local(&mut self) -> io::Result<Option<(SynInfo, FlowIo)>> {
        let owner = self.local.as_mut().ok_or_else(closed)?;
        let inner = &mut owner.inner;
        let local = self.scope.0.local.get().expect("local driver");
        if inner.custody.closing || local.shutdown.load(Ordering::Acquire) != 0 {
            return Ok(None);
        }
        let Some(stack) = inner.protocol.stack.as_mut() else {
            return Ok(None);
        };
        let Some(syn) = stack.poll_accept() else {
            return Ok(None);
        };
        let Some(memory) = local.reserve(FLOW_SIGNAL_BYTES) else {
            if let Some(stats) = &inner.bare_stats {
                stats.record_pre_accept_drop();
            }
            inner.protocol.reap_pending = true;
            stack.tcp_refuse(syn.id, honk_netstack::Refuse::Drop);
            return Ok(None);
        };
        if local.shutdown.load(Ordering::Acquire) != 0 {
            inner.protocol.reap_pending = true;
            stack.tcp_refuse(syn.id, honk_netstack::Refuse::Drop);
            return Ok(None);
        }
        if !owner.deferred_syn && !ProtocolCore::accept(stack, syn.id) {
            stack.tcp_abort(syn.id);
            stack.tcp_close(syn.id);
            inner.protocol.reap_pending = true;
            return Ok(None);
        }
        let handle = LocalFlow(Arc::new(FlowSignal {
            scope: Arc::downgrade(&self.scope.0),
            id: syn.id,
            flags: AtomicU8::new(0),
            status: AtomicU8::new(tun_status(owner.physical, owner.direct.udp_backend())),
            queued: AtomicBool::new(false),
            detached: AtomicBool::new(false),
            changed: Notify::new(),
            request: Mutex::new(None),
            callback: Mutex::new(None),
            _memory: memory,
        }));
        let index = inner.slot_index(syn.id).expect("admitted original SYN");
        let slot = inner.protocol.slots[index]
            .as_mut()
            .expect("funded local flow");
        slot.accepted = true;
        let routing = slot.routing.take();
        let process = slot.process.take();
        let source_mac = slot.source_mac;
        inner.protocol.pending_routing -= 1;
        if let Some(i) = inner
            .protocol
            .local_pending
            .iter()
            .position(|&id| id == syn.id)
        {
            inner.protocol.local_pending.swap_remove(i);
        }
        let mut flow =
            FlowIo::new_local(self.scope.clone(), syn, handle.clone(), process, source_mac);
        flow.set_routing(routing);
        if let Some(tuples) = &mut owner.tuples {
            tuples.insert((syn.client, syn.original_dst), syn.id);
        }
        let previous = owner.bindings[index].replace(Binding {
            handle,
            remote: None,
            direct: None,
            closing: false,
            deadline: None,
            sniff: None,
        });
        assert!(previous.is_none(), "physical binding slot already occupied");
        Ok(Some((syn, flow)))
    }
    pub(crate) fn begin_local_turn(&mut self, cx: &Context<'_>, now: Instant) {
        if let Some(owner) = &mut self.local {
            owner.start_turn(&self.scope, now, Some(cx));
        }
    }
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn local_turn_open(&self) -> bool {
        self.local
            .as_ref()
            .is_some_and(|owner| owner.turn != LocalTurn::Idle)
    }
    #[cfg(test)]
    pub(crate) fn has_submitted_direct(&self) -> bool {
        self.local.as_ref().is_some_and(|owner| {
            owner.bindings.iter().flatten().any(|binding| {
                matches!(
                    binding.handle.0.request.lock().as_ref(),
                    Some(Request::Direct(_, None))
                )
            })
        })
    }
    #[cfg(test)]
    pub(crate) fn close_local_direct(&mut self) {
        self.local.as_mut().expect("local driver").close_direct();
    }
    #[cfg(feature = "embedded")]
    pub(crate) fn bind_bare_epoll(
        &mut self,
        poll: &honk_io::epoll::Poller,
        fence: Arc<DirectRelayFence>,
    ) -> io::Result<()> {
        let profile = LocalOwnerProfile::bare_tun(&self.scope.0.budget);
        let ring = profile.direct_udp;
        self.make_local_with(profile)?;
        self.bind_worker_epoll(poll.fd.clone(), 0, Some((fence, ring)))?;
        self.udp_backend().ok_or_else(capacity).map(drop)
    }
    pub(crate) fn bind_worker_epoll(
        &mut self,
        epoll: Arc<honk_io::epoll::EpollFd>,
        realm_index: usize,
        tun: Option<(Arc<DirectRelayFence>, UdpRingBudget)>,
    ) -> io::Result<()> {
        if let Some(owner) = &mut self.local {
            owner.direct.bind_worker_epoll(epoll, realm_index)?;
            let udp = tun.or_else(|| {
                if owner.physical && !owner.generated_udp {
                    return None;
                }
                Some((
                    DirectRelayFence::new(&self.scope.0.budget).ok()?,
                    owner.direct_udp,
                ))
            });
            if let Some((fence, ring)) = udp {
                owner.direct.enable_udp_budgeted(
                    &self.scope,
                    fence,
                    self.udp_live_cap.as_ref(),
                    ring,
                );
            }
        }
        Ok(())
    }

    pub(crate) fn udp_backend(&self) -> Option<honk_io::udp::BackendKind> {
        self.local.as_ref()?.direct.udp_backend()
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn direct_udp_counters(
        &self,
    ) -> Option<crate::control::udp_endpoint::direct::DirectUdpCounters> {
        self.local.as_ref()?.direct.udp_counts
    }

    #[cfg(test)]
    pub(in crate::control) fn direct_udp_for_test(
        &mut self,
    ) -> &mut crate::control::udp_endpoint::direct::DirectUdpReactor {
        self.local
            .as_mut()
            .expect("local packet driver")
            .direct
            .udp_for_test()
    }

    pub(crate) fn direct_socket_ready(&mut self, token: u64, events: u32) {
        if let Some(owner) = &mut self.local {
            owner.direct.socket_ready(token, events);
        }
    }
    // Quota-limited readers requeue every turn. A short read clears socket
    // readiness, so give its refill the same opportunity even under bulk load.
    pub(crate) fn tun_poll_due(&self, turns: usize) -> bool {
        turns >= 16
            || self
                .local
                .as_ref()
                .is_some_and(|owner| owner.direct.tcp_waiting())
            || (turns >= 4 && self.direct_epoll_waiters() != 0)
    }

    pub(crate) fn direct_epoll_waiters(&self) -> usize {
        self.local
            .as_ref()
            .map_or(0, |owner| owner.direct.epoll_waiters())
    }
    pub(crate) fn poll_local_io_sync(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
    ) -> io::Result<bool> {
        let Some(owner) = self.local.as_deref_mut() else {
            return Ok(false);
        };
        let shared = self.scope.0.local.get().expect("local driver");
        if shared.failed() {
            return Err(worker_failed());
        }
        let standalone = owner.turn == LocalTurn::Idle;
        owner.start_turn(&self.scope, now, Some(cx));
        let more = owner.dispatch(&self.scope, now);
        let now = owner.clock.max(now);
        let socket = if owner.inner.stack.is_some() {
            let mut turn = owner
                .direct
                .begin_service_with_caps(shared.cpu_tx_caps)
                .inspect_err(|_| {
                    if standalone {
                        owner.turn = LocalTurn::Idle;
                    }
                })?;
            while let Some((id, publish)) = owner.direct.next_finished(
                owner.inner.stack.as_mut().expect("live local stack"),
                now,
                &mut turn,
            ) {
                let index = owner.active_slot(id).expect("attached Direct flow");
                let binding = owner.bindings[index]
                    .as_mut()
                    .expect("attached Direct binding");
                assert!(binding.direct.take().is_some());
                binding.closing = true;
                binding.handle.0.flags.fetch_or(CLOSE, Ordering::Release);
                if owner.deferred_syn {
                    let stack = owner.inner.stack.as_mut().unwrap();
                    match stack.tcp_peek_rx(id, 1).map(|(_, n, eof)| (n, eof)) {
                        Ok((0, true)) => {
                            binding
                                .handle
                                .0
                                .status
                                .fetch_or(RX_CLEAN_EOF, Ordering::Release);
                        }
                        // tcp_close invalidates the handle. Keep a failed half-close
                        // interruptible by UID policy until peer FIN or the orphan limit.
                        Err(StreamError::WouldBlock) if stack.tcp_shutdown(id).is_ok() => {
                            binding
                                .schedule(&mut owner.deadlines, Some(now + device::BARE_FIN_WAIT));
                            publish();
                            continue;
                        }
                        _ => (),
                    }
                }
                let slot = owner.inner.slot(id).expect("attached Direct slot");
                if slot.app_open {
                    slot.app_open = false;
                    owner.inner.stack.as_mut().unwrap().tcp_close(id);
                    owner.retiring.push(id);
                    owner.reap_retiring(&self.scope, owner.retiring.len() - 1);
                }
                publish();
            }
            owner.direct.finish_service(&turn);
            let reply = (!owner.physical).then_some(TunReplyCtx {
                inner: &mut owner.inner,
                scope: &self.scope,
                waiters: &mut owner.local_udp_credit_waiters,
            });
            owner.direct.service_udp(cx, now, reply) || turn.worked
        } else {
            false
        };
        if standalone {
            self.deadline = owner.finish_turn(&self.scope, cx, now, false);
        }
        Ok(more || socket)
    }
    pub(in crate::control) fn local_accept_saturation(&self) -> Option<&AtomicBool> {
        self.local
            .as_ref()
            .map(|owner| &owner.tcp_capacity_saturated)
    }

    pub(crate) fn has_pending_accept_local(&self) -> bool {
        self.local.as_ref().is_some_and(|owner| {
            !owner.inner.custody.closing
                && owner
                    .inner
                    .stack
                    .as_ref()
                    .is_some_and(Stack::has_pending_accept)
        })
    }
}

impl LocalOwner {
    #[inline]
    fn syn_floor(&self) -> usize {
        self.inner
            .stack
            .as_ref()
            .map_or(0, Stack::passive_floor_bytes)
    }
    #[cfg(target_os = "linux")]
    fn refresh_pending_source(&mut self, address: Option<IpAddr>) {
        self.inner.refresh_local_pending();
        if let Some(address) = address {
            self.inner.release_unused_local_peer(address);
        }
    }
    fn complete(&mut self, queued: QueuedOwner, bytes: Option<Box<[u8]>>) {
        self.inner.release_output(queued, bytes);
    }
    pub(super) fn start_turn(
        &mut self,
        scope: &PacketScope,
        now: Instant,
        cx: Option<&Context<'_>>,
    ) {
        let shared = scope.0.local.get().expect("local owner");
        if self.turn != LocalTurn::Idle {
            self.observe_shutdown(shared, now);
            return;
        }
        self.turn = match cx {
            Some(cx) => {
                shared.wake.register(cx.waker());
                LocalTurn::Armed
            }
            None => LocalTurn::Unarmed,
        };
        self.begin(shared, now);
    }
    fn prepare_rx(&mut self, scope: &PacketScope, service_at: Instant) {
        let shared = scope.0.local.get().expect("local owner");
        if self.turn == LocalTurn::Idle {
            self.begin(shared, service_at);
        } else if !self.inner.custody.finished {
            self.advance(shared, service_at, false);
        }
    }
    fn begin(&mut self, shared: &LocalShared, now: Instant) {
        if self.inner.custody.finished || shared.failed() {
            return;
        }
        // The actual CQ or an explicit pre-NIC disposal put the unique original receipt here.
        if shared.has_returns.load(Ordering::Acquire) {
            let mut returned = shared.returns.lock();
            while let Some((queued, bytes)) = returned.pop_front() {
                self.complete(queued, bytes);
            }
            shared.has_returns.store(false, Ordering::Release);
        }
        self.advance(shared, now, true);
        #[cfg(feature = "embedded")]
        if self.deferred_syn && shared.has_udp_refuses.load(Ordering::Acquire) {
            // Bound the turn to its initial backlog. Never hold the queue across the epoch check.
            let pending = shared.udp_refuses.lock().len();
            for _ in 0..pending {
                let mut queue = shared.udp_refuses.lock();
                let Some(cmd) = queue.pop_front() else { break }; // shutdown drained it
                shared
                    .has_udp_refuses
                    .store(!queue.is_empty(), Ordering::Release);
                drop(queue);
                self.inner.send_refusal(
                    self.clock,
                    cmd.network,
                    &cmd.original,
                    cmd.how,
                    &cmd.shutdown,
                );
            }
        }
        if !self.inner.custody.closing && !self.generated_udp {
            self.reply_turn(shared);
        }
    }
    fn observe_shutdown(&mut self, shared: &LocalShared, now: Instant) {
        if !self.inner.custody.aborted && shared.shutdown.load(Ordering::Acquire) != 0 {
            self.advance(shared, now, false);
        }
    }
    fn advance(&mut self, shared: &LocalShared, now: Instant, starting: bool) {
        self.clock = self.clock.max(now);
        let now = self.clock;

        if shared.admission.load(Ordering::Relaxed) != 0
            && let state @ (1 | 2) = shared.admission.swap(0, Ordering::AcqRel)
            && let Some(stack) = &mut self.inner.protocol.stack
        {
            stack.set_accepting(state == 1 && !self.inner.custody.closing);
        }
        let shutdown = shared.shutdown.load(Ordering::Acquire);
        if shutdown != 0 && !self.inner.custody.closing {
            self.inner.custody.closing = true;
            if let Some(stack) = &mut self.inner.protocol.stack {
                stack.set_accepting(false);
            }
        }
        let aborting = shutdown == 2 && !self.inner.custody.aborted;
        if aborting {
            self.abort(shared);
        }
        let timed = self
            .inner
            .protocol
            .stack
            .as_ref()
            .and_then(Stack::poll_timeout)
            .is_some_and(|at| at <= now);
        if self.writer_retry.is_some_and(|at| at <= now) {
            self.writer_retry = None;
        }
        // A scalar RX within a turn can carry a later service time or a new shutdown.
        if !starting && !timed && !aborting {
            return;
        }
        self.inner.advance(now);
        #[cfg(target_os = "linux")]
        if timed || aborting {
            self.inner.refresh_local_pending();
            self.inner.reap_fragment_peers();
        }
    }
    fn reply_turn(&mut self, shared: &LocalShared) {
        for _ in 0..BATCH {
            if !shared.has_replies.load(Ordering::Acquire) {
                return;
            }
            let mut replies = shared.replies.lock();
            if !shared.has_replies.load(Ordering::Relaxed) {
                return;
            }
            let grant = self.inner.ledger.reserve_tx(TxClass::Bulk);
            if matches!(
                grant,
                Err(honk_datapath::buffer::LedgerError::NoDescriptor
                    | honk_datapath::buffer::LedgerError::NoFrame)
            ) {
                return;
            }
            let first_id = replies.claim(shared).expect("funded queued reply");
            if replies.refused_follower(first_id) {
                if let Ok(lease) = grant {
                    self.inner
                        .ledger
                        .cancel_tx(lease)
                        .expect("unpublished UDP credit");
                }
                let waker = replies.finish(first_id, Err(closed()));
                drop(replies);
                if let Some(waker) = waker {
                    waker.wake();
                }
                shared.wake_room();
                continue;
            }
            let route = replies.packet(first_id).0;
            let client = route.client;
            let source = route.source;
            #[cfg(target_os = "linux")]
            let _source_update = shared.source_update(Some(client.ip()));
            let mut ids = [first_id; honk_netstack::MAX_USO_TX];
            let count = if !self.physical && grant.is_ok() {
                replies.claim_prefix(shared, &self.inner, &mut ids)
            } else {
                1
            };
            let lengths = std::array::from_fn::<_, { honk_netstack::MAX_USO_TX }, _>(|i| {
                if i < count {
                    replies.packet(ids[i]).1.len()
                } else {
                    0
                }
            });
            let result = grant.map_err(io::Error::other).and_then(|lease| {
                #[cfg(target_os = "linux")]
                if self.physical {
                    let (route, payload) = replies.packet(first_id);
                    return self.send_cpu_reply(shared, lease, route, payload).map(drop);
                }
                self.inner.retry_on_udp_busy(
                    lease,
                    &mut *replies,
                    |replies| {
                        // We already hold the FIFO lock. Only unclaimed cache storage is disposable.
                        replies.drain_cached();
                        shared.pool.drain();
                    },
                    |inner, lease, replies| {
                        let mut slices = [&[][..]; honk_netstack::MAX_USO_TX];
                        for i in 0..count {
                            slices[i] = replies.packet(ids[i]).1;
                        }
                        inner.send_run(lease, source, client, &slices[..count], None)
                    },
                )
            });
            let mut error = result.err();
            let kind = error.as_ref().map(io::Error::kind);
            #[cfg(target_os = "linux")]
            if error.is_some() {
                self.inner.release_unused_local_peer(client.ip());
            }
            let mut waiters = [const { None }; honk_netstack::MAX_USO_TX];
            for i in 0..count {
                let receipt = match error.take() {
                    Some(e) => Err(e),
                    None => kind.map_or(Ok(lengths[i]), |k| Err(io::Error::from(k))),
                };
                waiters[i] = replies.finish(ids[i], receipt);
            }
            let room = !replies.room.is_empty();
            #[cfg(target_os = "linux")]
            drop(_source_update);
            drop(replies);
            if room {
                shared.wake_room();
            }
            for waiter in waiters.into_iter().take(count).flatten() {
                waiter.wake();
            }
        }
        shared.wake_queued_replies();
    }
    #[cfg(target_os = "linux")]
    fn send_cpu_reply(
        &mut self,
        shared: &LocalShared,
        lease: FrameLease,
        route: &ReplyRoute,
        payload: &[u8],
    ) -> io::Result<usize> {
        if let Err(error) = self.remember_reply_peer(route) {
            self.inner
                .ledger
                .cancel_tx(lease)
                .expect("original reply credit");
            return Err(error);
        }
        self.inner.retry_on_udp_busy(
            lease,
            &shared.pool,
            |pool| pool.drain(),
            |inner, lease, _| {
                inner
                    .send_run(lease, route.source, route.client, &[payload], None)
                    .map(|()| payload.len())
            },
        )
    }
    #[cfg(target_os = "linux")]
    fn remember_reply_peer(&mut self, route: &ReplyRoute) -> io::Result<()> {
        if let Some(peer) = route.peer.as_ref().filter(|peer| peer.learned()) {
            let index = self.inner.peer_cell(peer.address()).ok_or_else(capacity)?;
            if !self.inner.physical.tables.sources[index]
                .as_ref()
                .is_some_and(|installed| installed.same_snapshot(peer))
            {
                self.inner.remember_peer(peer);
            }
        }
        Ok(())
    }
    fn abort(&mut self, shared: &LocalShared) {
        shared.pool.close();
        self.close_direct();
        self.inner.abort();
        for binding in self.bindings.iter_mut().flatten() {
            binding
                .handle
                .0
                .status
                .fetch_or(TERMINAL | CANCELLED, Ordering::Release);
            binding.handle.0.changed.notify_waiters();
            if let Some(remote) = &binding.remote {
                remote.fail(StreamError::Reset);
            }
            binding.handle.0.wake_by_ref();
        }
    }
    fn close_direct(&mut self) {
        for binding in self.bindings.iter_mut().flatten() {
            binding.direct = None;
        }
        self.direct.close();
    }

    fn active_slot(&self, id: FlowId) -> Option<usize> {
        self.inner.slot_index.active(&id).copied()
    }
    fn dispatch(&mut self, scope: &PacketScope, now: Instant) -> bool {
        self.clock = self.clock.max(now);
        let now = self.clock;

        let shared = scope.0.local.get().expect("local owner");
        if shared.has_ready.load(Ordering::Acquire) {
            let mut queue = shared.ready.lock();
            if let Some(first) = queue.pop_front() {
                let mut batch = [first; BATCH];
                let rest = queue.len().min(BATCH - 1);
                for (cell, id) in batch[1..1 + rest].iter_mut().zip(queue.drain(..rest)) {
                    *cell = id;
                }
                shared.has_ready.store(!queue.is_empty(), Ordering::Release);
                drop(queue);
                for &id in &batch[..1 + rest] {
                    self.service_flow(scope, id, FlowWork::App, now);
                }
            }
        }
        let mut more = false;
        if self
            .inner
            .stack
            .as_ref()
            .is_some_and(Stack::has_pending_writers)
        {
            // The next event poll promotes pool writers against the refund epoch.
            shared.pool.drain_if_cached();
        }
        for n in 1..=BATCH {
            let Some((id, ready)) = self.inner.stack.as_mut().and_then(Stack::poll_event) else {
                break;
            };
            self.service_flow(scope, id, FlowWork::Protocol(ready), now);
            more |= n == BATCH;
        }
        for n in 1..=BATCH {
            let Some((&(due, _), &id)) = self.deadlines.first_key_value() else {
                break;
            };
            if due > now {
                break;
            }
            self.service_flow(scope, id, FlowWork::Deadline, now);
            more |= n == BATCH;
        }
        self.reap(scope);
        // Servicing a request can re-enqueue it after the batch was detached.
        more || shared.has_ready.load(Ordering::Acquire)
    }
    fn service_flow(&mut self, scope: &PacketScope, id: FlowId, work: FlowWork, now: Instant) {
        self.clock = self.clock.max(now);
        let now = self.clock;

        // Stack slot reuse can move a still-open flow into retiring_aliases after tcp_abort
        // frees its stack slot before CLOSE is processed; keep servicing by exact FlowId.
        let Some(index) = self.inner.slot_index(id) else {
            return;
        };
        let Some(binding) = self.bindings[index].as_mut() else {
            return;
        };
        let (ready, timed) = match work {
            FlowWork::App => {
                binding.handle.0.queued.swap(false, Ordering::AcqRel);
                (Ready::default(), false)
            }
            FlowWork::Protocol(ready) => {
                if let Some(direct) = binding.direct {
                    self.direct.mark_ready(direct);
                    return;
                }
                (ready, false)
            }
            FlowWork::Deadline => (Ready::default(), true),
        };
        let handle = binding.handle.clone();
        let flags = handle
            .0
            .flags
            .fetch_and(CLOSE | DIRECT_CLAIMED, Ordering::AcqRel);
        // Refuse an uncommitted SYN before tcp_close can turn a silent drop into RST.
        if flags & DROP_SYN != 0
            && let Some(stack) = &mut self.inner.protocol.stack
        {
            if flags & DROP_SYN_CAP != 0
                && stack.accepting()
                && stack.tcp_state(id) == Some(TcpState::SynReceived)
                && let Some(stats) = &self.inner.bare_stats
            {
                stats.record_pre_accept_drop();
            }
            stack.tcp_refuse(id, honk_netstack::Refuse::Drop);
        }
        binding.closing |= flags & CLOSE != 0;
        let state = self
            .inner
            .protocol
            .stack
            .as_ref()
            .and_then(|s| s.tcp_state(id));
        if (ready.contains(Ready::CONNECTED)
            || matches!(state, Some(TcpState::Established | TcpState::CloseWait)))
            && handle.0.status.fetch_or(ESTABLISHED, Ordering::Release) & ESTABLISHED == 0
        {
            handle.0.changed.notify_waiters();
        }
        if flags & ABORT != 0 {
            handle.0.status.fetch_or(CANCELLED, Ordering::Release);
            if let Some(direct) = binding.direct.take() {
                self.direct.abort(direct);
            }
            if let Some(s) = &mut self.inner.protocol.stack {
                s.tcp_abort(id);
            }
            if let Some(remote) = &binding.remote {
                remote.fail(StreamError::Reset);
            }
        }
        let terminal = flags & ABORT != 0
            || ready.contains(Ready::ERROR)
            || matches!(state, None | Some(TcpState::Closed | TcpState::TimeWait));
        if terminal {
            handle.mark_terminal();
        }
        if flags & ADMITTED != 0
            && handle.can_bind()
            && !terminal
            && !binding.closing
            && let Some(slot) = self.inner.protocol.slots[index].as_mut()
        {
            slot.rx_admitted = true;
        }
        let request = handle.0.request.lock().take();
        let mut due = binding.deadline;
        if let Some(request) = request {
            // A peer reset can follow already-buffered bytes while the shared dial is in flight.
            let readable = terminal
                && self
                    .inner
                    .protocol
                    .stack
                    .as_ref()
                    .is_some_and(|s| s.tcp_peek_rx(id, 1).is_ok_and(|(_, n, _)| n != 0));
            let available = handle.can_bind()
                && !binding.closing
                && !self.inner.custody.closing
                && (!terminal || readable)
                && binding.direct.is_none()
                && binding.remote.is_none()
                && binding.sniff.is_none();
            match request {
                Request::Syn(op, done) => {
                    let commits = op.commits;
                    let result = if !self.deferred_syn
                        || binding.closing
                        || flags & ABORT != 0
                        || done.is_closed()
                        || handle.0.callback.lock().is_none()
                    {
                        Err(StreamError::Closed)
                    } else {
                        op.apply(&mut self.inner, id, &mut self.clock)
                    };
                    if commits && result.is_ok() {
                        handle.0.status.fetch_or(SYN_COMMITTED, Ordering::Release);
                    }
                    let _ = done.send(result);
                }
                Request::Direct(attach, done) => {
                    // Deferred Direct has a socket before the client's final ACK. CONNECTED
                    // (or cancellation) services the original request without a ready loop.
                    if state == Some(TcpState::SynReceived)
                        && !terminal
                        && !binding.closing
                        && !self.inner.custody.closing
                        && !attach.cancelled()
                        && handle.0.status.load(Ordering::Acquire) & SYN_COMMITTED != 0
                    {
                        *handle.0.request.lock() = Some(Request::Direct(attach, done));
                        return;
                    }
                    if available && done.as_ref().is_some_and(oneshot::Sender::is_closed) {
                        // The original waiter withdrew before the socket or any prefix was used.
                        attach.reject();
                    } else if !available || attach.cancelled() || !handle.claim_direct() {
                        attach.cancel();
                        if let Some(done) = done {
                            let _ = done.send(Err(closed()));
                        }
                    } else {
                        let registered =
                            self.direct
                                .attach_deferred(id, attach, now)
                                .map(|(handle, wake)| {
                                    binding.direct = Some(handle);
                                    wake
                                });
                        match registered {
                            Ok(wake) => {
                                if let Some(wake) = wake {
                                    wake.wake();
                                }
                                if let Some(slot) = self.inner.protocol.slots[index].as_mut() {
                                    slot.rx_admitted = true;
                                }
                                if done.is_some_and(|done| done.send(Ok(())).is_err()) {
                                    self.direct
                                        .abort(binding.direct.take().expect("new Direct binding"));
                                    handle.abort();
                                }
                            }
                            Err(attach) => {
                                let flags =
                                    handle.0.flags.fetch_and(!DIRECT_CLAIMED, Ordering::AcqRel);
                                let error = if flags & (ABORT | CLOSE) != 0 {
                                    attach.cancel();
                                    closed()
                                } else {
                                    attach.reject();
                                    io::ErrorKind::WouldBlock.into()
                                };
                                if let Some(done) = done {
                                    let _ = done.send(Err(error));
                                }
                            }
                        }
                    }
                }
                Request::Sniff(done) => {
                    if available {
                        binding.sniff = Some(done);
                        due = Some(now + SNIFF_TIMEOUT);
                    } else {
                        let _ = done.send(Err(closed()));
                    }
                }
                Request::Remote(counters, done) => {
                    let pair = if available && !done.is_closed() {
                        let shared = scope.0.local.get().expect("local owner");
                        remote::pair(
                            id,
                            &scope.0.budget,
                            &shared.pool,
                            Waker::from(handle.0.clone()),
                            shared.remote_backpressure.clone(),
                            counters,
                        )
                    } else {
                        Err(closed())
                    };
                    match pair {
                        Ok((owner, endpoint)) => {
                            if done.send(Ok(endpoint)).is_ok() {
                                binding.remote = Some(owner);
                            } else {
                                handle.abort();
                            }
                        }
                        Err(error) => {
                            let _ = done.send(Err(error));
                        }
                    }
                }
            }
        }
        if let Some(done) = binding.sniff.take() {
            if done.is_closed() || binding.closing {
                due = None;
            } else {
                let ended = terminal
                    || ready.contains(Ready::READ_CLOSED)
                    || state == Some(TcpState::CloseWait)
                    || timed;
                let result = self.inner.protocol.stack.as_ref().and_then(|s| {
                    match s.tcp_peek_rx(id, MAX_CLIENT_HELLO_SIZE) {
                        Ok((slices, n, eof)) => sniff_slices(&slices[..n], ended || eof),
                        Err(StreamError::WouldBlock) if !ended => None,
                        _ => Some(SniffResult::unknown()),
                    }
                });
                if let Some(result) = result {
                    let _ = done.send(Ok(result));
                    due = None;
                } else if ended {
                    let _ = done.send(Err(closed()));
                    due = None;
                } else {
                    binding.sniff = Some(done);
                }
            }
        }
        if binding.closing
            && binding.remote.is_none()
            && due.is_some()
            && self.deferred_syn
            && !terminal
            && let Some(stack) = &mut self.inner.protocol.stack
            && matches!(stack.tcp_peek_rx(id, 1), Err(StreamError::WouldBlock))
        {
            if !timed {
                return;
            }
            stack.tcp_abort(id);
        }
        let mut can_close = true;
        if let (Some(remote), Some(stack)) = (&mut binding.remote, &mut self.inner.protocol.stack) {
            if timed {
                remote.retry_budget();
                due = None;
            }
            let unread = binding.closing
                && (remote.has_unread_rx()
                    || stack.tcp_peek_rx(id, 1).is_ok_and(|(_, n, _)| n != 0));
            if !unread && handle.0.status.load(Ordering::Acquire) & CANCELLED == 0 {
                let (again, pending) =
                    pump_remote(stack, id, remote, binding.closing, now, &handle);
                if again {
                    handle.0.wake_by_ref();
                }
                can_close = !pending;
                if remote.budget_blocked() {
                    due.get_or_insert(now + READINESS_FALLBACK);
                } else {
                    due = None;
                }
            }
        }
        let slot = self.inner.protocol.slots[index]
            .as_mut()
            .expect("closing exact flow");
        if binding.closing && can_close && slot.app_open {
            if let Some(direct) = binding.direct.take() {
                self.direct.abort(direct);
            }
            if let Some(stack) = &mut self.inner.protocol.stack {
                if binding
                    .remote
                    .as_ref()
                    .is_some_and(remote::RemoteOwner::has_unread_rx)
                {
                    stack.tcp_abort(id);
                }
                stack.tcp_close(id);
            }
            slot.app_open = false;
            self.retiring.push(id);
            self.inner.protocol.reap_pending = true;
            binding.remote = None;
            due = None;
        }
        binding.schedule(&mut self.deadlines, due);
    }

    fn reap(&mut self, scope: &PacketScope) {
        // Silent refusal can leave a half-open release without queued output to drain it.
        self.inner.drain_half_open();
        let changed = self
            .inner
            .stack
            .as_mut()
            .is_some_and(Stack::take_tcp_retention_change);
        if !std::mem::take(&mut self.inner.reap_pending) && !changed {
            return;
        }
        #[cfg(target_os = "linux")]
        if changed {
            self.inner.refresh_local_pending();
        }
        let mut pending = 0;
        while pending < self.inner.protocol.local_pending.len() {
            let id = self.inner.protocol.local_pending[pending];
            if self
                .inner
                .stack
                .as_ref()
                .is_some_and(|s| s.tcp_retained(id))
            {
                pending += 1;
                continue;
            }
            self.inner.protocol.local_pending.swap_remove(pending);
            let slot = self.inner.slot(id).expect("original unaccepted admission");
            slot.app_open = false;
            slot.routing.take();
            self.inner.pending_routing -= 1;
            self.retiring.push(id);
        }
        let mut i = 0;
        while i < self.retiring.len() {
            if !self.reap_retiring(scope, i) {
                i += 1;
            }
        }
    }

    fn reap_retiring(&mut self, scope: &PacketScope, i: usize) -> bool {
        let id = self.retiring[i];
        let slots = &mut self.inner.protocol.slot_index;
        let index = slots.get(&id).copied().expect("original retiring index");
        let slot = self.inner.protocol.slots[index]
            .as_ref()
            .expect("original retiring flow");
        debug_assert!(!slot.app_open);
        if self
            .inner
            .protocol
            .stack
            .as_ref()
            .is_some_and(|s| s.tcp_retained(id))
        {
            return false;
        }
        if slot.outputs != 0 {
            slots.move_to_alias(id);
            return false;
        }
        self.retiring.swap_remove(i);
        slots.remove(&id);
        let slot = self.inner.protocol.slots[index]
            .take()
            .expect("original retirement");
        if let Some(tuples) = &mut self.tuples
            && tuples.get(&(slot.client, slot.destination)) == Some(&id)
        {
            tuples.remove(&(slot.client, slot.destination));
        }
        #[cfg(target_os = "linux")]
        self.inner.unpin_local_tcp(slot.client.ip());
        if let Some(tcp) = &self.inner.custody.local_tcp {
            decrement(&mut tcp.lock(), (slot.client, slot.destination));
        }
        if let Some(resources) = &self.inner.custody.resources {
            resources.retire_tcp(self.inner.custody.worker, id, slot.client, slot.destination);
        }
        if let Some(mut binding) = self.bindings[index].take() {
            let shared = scope.0.local.get().expect("local owner");
            binding.schedule(&mut self.deadlines, None);
            let flow = binding.handle;
            flow.0.detached.store(true, Ordering::Release);
            if flow.0.queued.swap(false, Ordering::AcqRel) {
                let mut queue = shared.ready.lock();
                if let Some(i) = queue.iter().position(|&queued| queued == id) {
                    queue.remove(i);
                    if queue.is_empty() {
                        shared.has_ready.store(false, Ordering::Release);
                    }
                }
            }
            flow.mark_terminal();
            let request = flow.0.request.lock().take();
            if let Some(Request::Direct(attach, _)) = request {
                attach.cancel();
            }
            let cb = flow.0.callback.lock().take().map(|p| p.callback);
            let mut callbacks = shared.callbacks.lock();
            let wake = callbacks.is_empty();
            callbacks.push_back((flow, cb));
            drop(callbacks);
            if wake {
                scope.0.owner_wake.notify_one();
            }
        }
        true
    }
    fn publish_snapshot(&mut self, shared: &LocalShared, empty: bool) {
        let snapshot = (
            self.inner.stack.as_ref().map(|stack| {
                let stats = stack.stats();
                StackStats {
                    tx_packets: stats.tx_packets.saturating_sub(self.inner.dropped_tun),
                    ..stats
                }
            }),
            empty,
        );
        if self.published_snapshot != snapshot {
            *shared.snapshot.lock() = snapshot;
            self.published_snapshot = snapshot;
        }
    }

    pub(super) fn finish_turn(
        &mut self,
        scope: &PacketScope,
        cx: &Context<'_>,
        now: Instant,
        outputs_deferred: bool,
    ) -> Option<Instant> {
        self.clock = self.clock.max(now);
        let now = self.clock;

        let local = scope.0.local.get().expect("local owner");
        local.wake.register(cx.waker());
        let turn = std::mem::replace(&mut self.turn, LocalTurn::Idle);
        if local.failed() {
            return None;
        }
        if self.inner.custody.finished {
            return None;
        }
        if turn == LocalTurn::Idle {
            self.begin(local, now);
        } else {
            // A shortened RX round may reach finish without the post-RX I/O poll.
            self.observe_shutdown(local, now);
        }
        if turn == LocalTurn::Unarmed && local.has_unarmed_work() {
            // A standalone begin_turn has no Context. A producer may have raced registration.
            cx.waker().wake_by_ref();
        }
        if self.dispatch(scope, now) || self.direct.has_pending_work() {
            cx.waker().wake_by_ref();
        }
        let rescan = !outputs_deferred
            && self
                .inner
                .turn_needs_scan
                .take()
                .is_some_and(|classes| classes.contains(&true));
        let queued = self.inner.queued != 0;
        let tx = !outputs_deferred
            && self.inner.stack.as_mut().is_some_and(|stack| {
                stack.take_tx_wakeup()
                    && (queued || stack.may_have_transmit(false) || stack.may_have_transmit(true))
            });
        if rescan || tx {
            cx.waker().wake_by_ref();
        }
        let empty = self.inner.slot_index.is_empty()
            && self.inner.stack.as_ref().is_none_or(Stack::is_quiescent);
        self.publish_snapshot(local, empty);
        if self.inner.custody.closing
            && empty
            && scope.0.inner.lock().source_work.is_empty()
            && self.inner.finish()
        {
            local.pool.close();
            let mut parked = scope.0.inner.lock();
            parked.finished = true;
            parked.source_work = Sources::new(0);
            self.publish_snapshot(local, true);
            #[cfg(target_os = "linux")]
            if let Some(retained) = &local.retained {
                debug_assert!(retained.lock().outputs.is_empty());
            }
            if parked.rights == Rights::Driven {
                parked.rights = Rights::Returned;
            }
            drop(parked);
            scope.0.owner_wake.notify_one();
            return None;
        }
        self.writer_retry = self
            .inner
            .stack
            .as_ref()
            .is_some_and(Stack::has_pending_writers)
            .then(|| self.writer_retry.unwrap_or(now + READINESS_FALLBACK));
        [
            self.inner.stack.as_ref().and_then(Stack::poll_timeout),
            self.writer_retry,
            self.direct.deadline(),
            self.deadlines.first_key_value().map(|(&(at, _), _)| at),
        ]
        .into_iter()
        .flatten()
        .min()
    }
    pub(super) fn return_right(mut self: Box<Self>, scope: &PacketScope) {
        let local = scope.0.local.get().expect("local owner");
        self.turn = LocalTurn::Idle;
        if !self.inner.custody.finished {
            if local.failed() {
                *local.abandoned.lock() = Some(self);
                return;
            }
            if let Some(gate) = &self.inner.custody.capture_admission {
                gate.store(false, Ordering::SeqCst);
            }
            local.begin_shutdown(&mut self.inner.custody, true);
            local.finish_shutdown();
            if !self.inner.custody.aborted {
                self.abort(local);
                #[cfg(target_os = "linux")]
                self.inner.refresh_local_pending();
            }
            // The original joined owner can now drain application and actual CQ receipts. The
            // failed device's Stack and sockets have already been disposed by their sole writer.
            *local.abandoned.lock() = Some(self);
            let mut parked = scope.0.inner.lock();
            parked.closing = true;
            parked.rights = Rights::Abandoned;
        }
        scope.0.owner_wake.notify_one();
    }
}

fn pump_remote(
    stack: &mut Stack,
    id: FlowId,
    remote: &mut remote::RemoteOwner,
    closing: bool,
    now: Instant,
    handle: &LocalFlow,
) -> (bool, bool) {
    let mut read = 0;
    let mut wake_reader = false;
    while !closing && read < QUOTA {
        match stack.tcp_peek_rx(id, QUOTA - read) {
            Ok((slices, count, eof)) => {
                let total: usize = slices[..count].iter().map(|slice| slice.len()).sum();
                let (n, wake) = remote.push_rx_deferred(&slices[..count]);
                wake_reader |= wake;
                if eof && n == total {
                    handle.0.status.fetch_or(RX_CLEAN_EOF, Ordering::Release);
                    remote.finish_rx(None);
                }
                if n == 0 {
                    break;
                }
                stack
                    .tcp_consume_rx(id, n)
                    .expect("committing exact original RX loan");
                read += n;
            }
            Err(StreamError::WouldBlock) => break,
            Err(error) => {
                remote.finish_rx(Some(error));
                break;
            }
        }
    }
    if wake_reader {
        remote.wake_rx_reader();
    }
    let (full, blocked) = match remote.pump_tx(stack, QUOTA, now) {
        Ok(n) => (n == QUOTA, remote.tx_pending()),
        Err(StreamError::WouldBlock) => (false, true),
        Err(_) => (false, false),
    };
    if remote.shutdown_pending() {
        remote.finish_shutdown(stack.tcp_shutdown(id));
    }
    (read == QUOTA || full, blocked)
}

fn sniff_slices(slices: &[io::IoSlice<'_>], done: bool) -> Option<SniffResult> {
    match slices {
        [] => crate::sniffing::sniff_packet_tcp(&[], done),
        [one] => crate::sniffing::sniff_packet_tcp(one, done),
        several => {
            let mut bytes = [0; MAX_CLIENT_HELLO_SIZE];
            let mut n = 0;
            for slice in several {
                bytes[n..n + slice.len()].copy_from_slice(slice);
                n += slice.len();
            }
            crate::sniffing::sniff_packet_tcp(&bytes[..n], done)
        }
    }
}

#[cfg(target_os = "linux")]
impl PacketDriver {
    pub(crate) fn try_local_established<'a>(
        &mut self,
        packet: &PhysicalPacket<'_>,
        (ingress_at, service_at): (Instant, Instant),
        path: crate::xdp::ReturnPath,
        peers: &'a crate::xdp::worker::PeerAuthority,
        checked: &mut Option<crate::xdp::worker::PeerObservation<'a>>,
    ) -> Result<
        Option<super::super::packet_endpoint::PacketReceive>,
        crate::xdp::worker::PeerPathChanged,
    > {
        use honk_netstack::wire::{self, tcp};
        let Some(owner) = self.local.as_mut() else {
            return Ok(None);
        };
        if self
            .scope
            .0
            .local
            .get()
            .is_some_and(|local| local.shutdown.load(Ordering::Acquire) != 0)
        {
            return Ok(None);
        }
        let state = &mut owner.inner;
        if state.custody.closing
            || state
                .custody
                .capture_admission
                .as_ref()
                .is_some_and(|a| !a.load(Ordering::Acquire))
            || state.protocol.pending_routing != 0
        {
            return Ok(None);
        }
        let Ok(ip) = packet.ip() else {
            return Ok(None);
        };
        if ip.proto != wire::PROTO_TCP {
            return Ok(None);
        }
        let packet = packet.bytes();
        let Ok((hdr, _)) = tcp::parse(&packet[ip.payload.clone()]) else {
            return Ok(None);
        };
        if hdr.flags & (tcp::SYN | tcp::ACK | tcp::FIN | tcp::RST) != tcp::ACK {
            return Ok(None);
        }
        let tuple = (
            SocketAddr::new(ip.src, hdr.src_port),
            SocketAddr::new(ip.dst, hdr.dst_port),
        );
        let Some(&id) = owner.tuples.as_ref().and_then(|tuples| tuples.get(&tuple)) else {
            return Ok(None);
        };
        let Some(index) = state.protocol.slot_index.active(&id) else {
            return Ok(None);
        };
        let slot = state.protocol.slots[*index]
            .as_ref()
            .expect("original local TCP slot");
        if !slot.rx_admitted || !slot.app_open {
            return Ok(None);
        }
        let Some(peer) = state
            .local_peers
            .as_ref()
            .expect("physical peer index")
            .existing(ip.src)
        else {
            return Ok(None);
        };
        let Some(held) = state.protocol.physical.tables.sources[peer]
            .as_ref()
            .filter(|peer| peer.original_path() == path)
        else {
            return Ok(None);
        };
        let Some(stack) = &mut state.protocol.stack else {
            return Ok(None);
        };
        if stack.tcp_state(id) != Some(TcpState::Established)
            || stack.poll_timeout().is_some_and(|at| at <= service_at)
        {
            return Ok(None);
        }
        let report = stack.try_receive_realm_tcp(ingress_at, service_at, packet, |source| {
            peers.confirm_tcp::<true>(held, self.scope.scope(), source, path, ingress_at, checked)
        })?;
        let slot =
            (report.outcome == honk_netstack::ReceiveOutcome::TcpAccepted(id)).then_some(slot);
        Ok(Some(ProtocolCore::receive_from_slot(report, slot)))
    }
}

#[cfg(target_os = "linux")]
pub(super) struct LocalWindowGrowth {
    bindings: Box<[Option<Binding>]>,
    tuples: HashMap<(SocketAddr, SocketAddr), FlowId>,
    retiring: Vec<FlowId>,
    ready: VecDeque<FlowId>,
    returns: VecDeque<Returned>,
    peers: LocalPeers,
    outputs: HashMap<IpAddr, usize>,
    growth: MemoryReservation,
    _overlap: MemoryReservation,
}
#[cfg(target_os = "linux")]
impl LocalOwner {
    pub(super) fn udp_ready_for_growth(&self) -> bool {
        !self.generated_udp || self.direct.has_udp()
    }

    pub(super) fn prepare_wide(
        &self,
        scope: &PacketScope,
        slots: usize,
        frames: usize,
        peers: usize,
    ) -> Option<LocalWindowGrowth> {
        if scope.0.local.get()?.window_growth.get().is_some()
            || !self.inner.slot_index.is_empty()
            || !self.inner.stack.as_ref()?.is_quiescent()
        {
            return None;
        }
        let local = scope.0.local.get()?;
        let ancillary = self.inner.stack.as_ref()?.pending_source_bound();
        let old = window_bytes(
            self.inner.slots.len(),
            self.inner.frames.len(),
            self.inner.physical.tables.sources.len(),
            ancillary,
            self.physical,
        )?;
        let new = window_bytes(slots, frames, peers, ancillary, self.physical)?;
        let growth = local.reserve(new.checked_sub(old)?)?;
        let overlap = local.reserve(old)?;
        Some(LocalWindowGrowth {
            bindings: (0..slots).map(|_| None).collect(),
            tuples: HashMap::with_capacity(slots),
            retiring: Vec::with_capacity(slots),
            ready: VecDeque::with_capacity(slots),
            returns: VecDeque::with_capacity(frames),
            peers: LocalPeers::new(
                peers,
                slots,
                ancillary,
                Arc::clone(local.retained.as_ref().expect("physical retained view")),
            ),
            outputs: HashMap::with_capacity(frames),
            growth,
            _overlap: overlap,
        })
    }
}
#[cfg(target_os = "linux")]
impl LocalWindowGrowth {
    pub(super) fn install(mut self, owner: &mut LocalOwner, scope: &PacketScope) {
        let shared = scope.0.local.get().expect("local owner startup");
        owner.bindings = self.bindings;
        owner.tuples = Some(self.tuples);
        owner.retiring = self.retiring;
        owner.inner.local_peers = Some(self.peers);
        {
            let mut ready = shared.ready.lock();
            self.ready.append(&mut ready);
            *ready = self.ready;
            shared.has_ready.store(!ready.is_empty(), Ordering::Release);
        }
        {
            let mut returns = shared.returns.lock();
            self.returns.append(&mut returns);
            *returns = self.returns;
            shared
                .has_returns
                .store(!returns.is_empty(), Ordering::Release);
        }
        if let Some(retained) = &shared.retained {
            retained.lock().outputs = self.outputs;
        }
        assert!(shared.window_growth.set(self.growth).is_ok());
    }
}

// Hashbrown reserves control bytes, a load-factor margin and power-of-two buckets. Four
// buckets per requested item also cover the allocation header and the old/new map peaks.
#[cfg(target_os = "linux")]
pub(super) fn window_bytes(
    slots: usize,
    frames: usize,
    peers: usize,
    ancillary: usize,
    physical: bool,
) -> Option<usize> {
    debug_assert!(physical);
    let per_slot = 4 * (size_of::<((SocketAddr, SocketAddr), FlowId)>() + 1)
        + size_of::<Option<Binding>>()
        + 3 * size_of::<FlowId>();
    checked_sum(&[
        slots.checked_mul(per_slot + 4 * (size_of::<(IpAddr, usize)>() + 1)),
        frames.checked_mul(size_of::<Returned>() + 4 * (size_of::<(IpAddr, usize)>() + 1)),
        peers.checked_mul(size_of::<usize>() + 4 * (size_of::<(IpAddr, usize)>() + 1)),
        ancillary.checked_mul(8 * (size_of::<IpAddr>() + 1)),
        ancillary.checked_mul(size_of::<honk_netstack::wire::icmp::Quote>()),
        Some(512),
    ])
}

#[cfg(test)]
#[derive(Default)]
struct TurnWake(AtomicBool);

#[cfg(test)]
impl Wake for TurnWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests;

#[cfg(target_os = "linux")]
struct SourceView {
    publishing: Option<IpAddr>,
    pending: HashSet<IpAddr>,
    outputs: HashMap<IpAddr, usize>,
    pending_flows: Vec<Quote>,
    // One counted reference per original scope frame, independent of NIC frame reuse.
    gateway_outputs: Box<[Option<Quote>]>,
}
#[cfg(target_os = "linux")]
impl SourceView {
    fn new(pending: usize, frames: usize, gateway_outputs: Box<[Option<Quote>]>) -> Self {
        Self {
            publishing: None,
            pending: HashSet::with_capacity(pending),
            outputs: HashMap::with_capacity(frames),
            pending_flows: Vec::with_capacity(pending),
            gateway_outputs,
        }
    }
    fn pin_output(&mut self, index: usize, address: IpAddr, obligation: Option<Quote>) {
        *self.outputs.entry(address.to_canonical()).or_default() += 1;
        self.gateway_outputs[index] = obligation;
    }
    fn unpin_output(&mut self, index: usize, address: IpAddr) -> bool {
        decrement(&mut self.outputs, address.to_canonical());
        self.gateway_outputs[index] = None;
        !self.contains(address)
    }
    fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.pending.contains(&address) || self.outputs.contains_key(&address)
    }
}

#[cfg(target_os = "linux")]
pub(super) struct LocalPeers {
    index: HashMap<IpAddr, usize>,
    free: Vec<usize>,
    tcp: HashMap<IpAddr, usize>,
    view: Arc<Mutex<SourceView>>,
    pending_scratch: HashSet<IpAddr>,
    pending_published: bool,
    #[cfg(test)]
    lookup_steps: AtomicUsize,
    #[cfg(test)]
    pending_visits: usize,
}
#[cfg(target_os = "linux")]
impl LocalPeers {
    pub(super) fn exchange_gateway_outputs(&self, other: &mut Box<[Option<Quote>]>) {
        std::mem::swap(&mut self.view.lock().gateway_outputs, other);
    }

    fn new(peers: usize, slots: usize, ancillary: usize, view: Arc<Mutex<SourceView>>) -> Self {
        Self {
            index: HashMap::with_capacity(peers),
            free: (0..peers).rev().collect(),
            tcp: HashMap::with_capacity(slots),
            view,
            pending_scratch: HashSet::with_capacity(ancillary),
            pending_published: false,
            #[cfg(test)]
            lookup_steps: AtomicUsize::new(0),
            #[cfg(test)]
            pending_visits: 0,
        }
    }
    fn existing(&self, address: IpAddr) -> Option<usize> {
        #[cfg(test)]
        self.lookup_steps.fetch_add(1, Ordering::Relaxed);
        self.index.get(&address).copied()
    }
    pub(super) fn install_peer(&mut self, address: IpAddr, index: usize) {
        if let std::collections::hash_map::Entry::Vacant(entry) = self.index.entry(address) {
            assert_eq!(self.free.pop(), Some(index));
            entry.insert(index);
        }
    }
    fn remove_peer(&mut self, peers: &mut [Option<PeerHold>], address: IpAddr) {
        if let Some(index) = self.index.remove(&address) {
            peers[index].take();
            self.free.push(index);
        }
    }
    pub(super) fn retains(&self, address: IpAddr) -> bool {
        self.tcp.contains_key(&address) || self.view.lock().contains(address)
    }
}

#[cfg(target_os = "linux")]
impl Inner {
    pub(super) fn output_peer(&mut self, target: OutputTarget) -> Option<&PeerHold> {
        let (Some(local), Some(index)) = (&self.local_peers, target.slot) else {
            return self.peer_hold_at(target.address);
        };
        let cell = &mut self.protocol.slots[index]
            .as_mut()
            .expect("original output slot")
            .peer_cell;
        let matching = |index: usize| {
            self.protocol
                .physical
                .tables
                .sources
                .get(index)?
                .as_ref()
                .filter(|p| p.learned() && p.address() == target.address)
        };
        if let Some(held) = cell.and_then(matching) {
            return Some(held);
        }
        *cell = local.existing(target.address);
        cell.and_then(matching)
    }

    pub(super) fn peer_hold_at(&self, address: IpAddr) -> Option<&PeerHold> {
        if let Some(local) = &self.local_peers {
            return self.physical.tables.sources[local.existing(address)?].as_ref();
        }
        self.physical.tables.sources[..self.physical.peer_end]
            .iter()
            .flatten()
            .find(|peer| peer.address() == address)
    }
    pub(super) fn peer_cell(&self, address: IpAddr) -> Option<usize> {
        if let Some(local) = &self.local_peers {
            return local
                .existing(address)
                .or_else(|| local.free.last().copied());
        }
        self.physical
            .tables
            .sources
            .iter()
            .position(|cell| cell.as_ref().is_some_and(|peer| peer.address() == address))
            .or_else(|| {
                self.physical
                    .tables
                    .sources
                    .iter()
                    .position(Option::is_none)
            })
    }
    pub(super) fn pin_local_tcp(&mut self, address: IpAddr) {
        if let Some(local) = &mut self.local_peers {
            *local.tcp.entry(address).or_default() += 1;
        }
    }
    fn unpin_local_tcp(&mut self, address: IpAddr) {
        if let Some(local) = self.local_peers.as_mut() {
            decrement(&mut local.tcp, address);
            self.release_unused_local_peer(address);
        }
    }
    pub(super) fn local_flow_accounts_output(&self, flow: Option<FlowId>) -> bool {
        self.local_peers.is_some() && flow.is_some_and(|id| self.slot_index.get(&id).is_some())
    }
    pub(super) fn pin_gateway_output(
        &mut self,
        index: usize,
        address: IpAddr,
        obligation: Option<Quote>,
    ) {
        if let Some(local) = &self.local_peers {
            local.view.lock().pin_output(index, address, obligation);
        } else {
            self.physical.tables.quotes[index] = obligation;
        }
    }
    pub(super) fn unpin_gateway_output(
        &mut self,
        index: usize,
        flow: Option<FlowId>,
        address: Option<IpAddr>,
    ) {
        if let Some(local) = &self.local_peers {
            if let Some(address) = address
                && !self.local_flow_accounts_output(flow)
                && local.view.lock().unpin_output(index, address)
            {
                self.release_output_peer(address);
            }
        } else {
            self.physical.tables.quotes[index] = None;
        }
    }
    fn release_output_peer(&mut self, address: IpAddr) {
        let local = self.local_peers.as_mut().expect("local peer index");
        if !local.tcp.contains_key(&address) {
            local.remove_peer(&mut self.protocol.physical.tables.sources, address);
        }
    }
    fn release_unused_local_peer(&mut self, address: IpAddr) {
        let Some(local) = &mut self.local_peers else {
            return;
        };
        release_peer(local, &mut self.protocol.physical.tables.sources, address);
    }
    pub(super) fn refresh_local_pending(&mut self) {
        let core = &mut self.protocol;
        let Some(local) = &mut self.local_peers else {
            return;
        };
        if !local.pending_published && !core.stack.as_ref().is_some_and(Stack::has_pending_sources)
        {
            return;
        }
        local.pending_scratch.clear();
        {
            let mut retained = local.view.lock();
            retained.pending_flows.clear();
            if let Some(stack) = &core.stack {
                for q in stack.pending_packet_obligations() {
                    local.pending_scratch.insert(q.source.to_canonical());
                    retained.pending_flows.push(q);
                    #[cfg(test)]
                    {
                        local.pending_visits += 1;
                    }
                }
            }
            local.pending_published = !local.pending_scratch.is_empty();
            std::mem::swap(&mut retained.pending, &mut local.pending_scratch);
        }
        // Only addresses that formerly had ancillary protocol work can lose a pin here.
        // Move the allocation out while releasing old holds, then reuse it next refresh.
        let old = std::mem::take(&mut local.pending_scratch);
        for &address in &old {
            release_peer(local, &mut core.physical.tables.sources, address);
        }
        local.pending_scratch = old;
    }
}

fn decrement<K: Eq + std::hash::Hash>(counts: &mut HashMap<K, usize>, key: K) {
    let std::collections::hash_map::Entry::Occupied(mut entry) = counts.entry(key) else {
        unreachable!("original source pin");
    };
    if *entry.get() == 1 {
        entry.remove();
    } else {
        *entry.get_mut() -= 1;
    }
}

#[cfg(target_os = "linux")]
fn release_peer(local: &mut LocalPeers, peers: &mut [Option<PeerHold>], address: IpAddr) {
    if local.index.contains_key(&address) && !local.retains(address) {
        local.remove_peer(peers, address);
    }
}

fn worker_failed() -> io::Error {
    io::Error::other("physical packet owner failed before proving retirement")
}

#[cfg(test)]
mod source_work_tests;

// Collector reads cannot confuse an obligation being created with a retired source. A panic
// leaves the exact source pinned along with the failed owner's other unproven obligations.
#[cfg(target_os = "linux")]
struct SourceUpdate<'a>(Option<&'a Mutex<SourceView>>);
#[cfg(target_os = "linux")]
impl Drop for SourceUpdate<'_> {
    fn drop(&mut self) {
        if let Some(view) = self.0
            && !std::thread::panicking()
        {
            view.lock().publishing = None;
        }
    }
}
