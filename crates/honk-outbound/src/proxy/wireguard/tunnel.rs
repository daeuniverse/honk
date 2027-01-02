//! One tunnel: a `Mutex<Inner { stack, tunn, .. }>` that application flows lock directly, plus a
//! single owner for the outer socket, decryption, transmit pulls and timers.
//!
//! Flows register their wakers under the same lock the owner uses to publish readiness, so a read
//! cannot miss data between "no data" and "waker stored". Lock holds are bounded to one batch.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::Waker;
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use futures_util::{FutureExt as _, future::BoxFuture};
use honk_config::datapath::TcpCongestionControl;
#[cfg(any(target_os = "linux", target_os = "android"))]
use honk_io::reactor::{Interest, Reactor, ReactorHandler, ReactorLease, ReactorWake};
use honk_netstack::{BurstStop, CongestionControl, FlowId, Ready, Rx, Stack};
use honk_quota::MemoryBudget;
use parking_lot::Mutex;
use rand::RngExt as _;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use tokio::sync::Notify as ReactorWake;
use tokio::sync::oneshot;
use tokio::sync::{Notify, watch};

use super::registry::{AllowedIps, Registry, TunnelConfig};
use super::socket::{
    FlushError, OuterUdp, PeerTarget, RX_MSGS, ReceiveBatch, RxBatch, SendCursor, SendOutcome,
};
use crate::SharedError;
use crate::proxy::{NodeFailure, PacketRejection};

/// boringtun's timers have second granularity; this only bounds how late a retry fires.
const TICK: Duration = Duration::from_millis(250);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Gaps before the first two initiation resends, each measured from the previous send.
const HANDSHAKE_RESENDS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];
/// boringtun's REKEY_TIMEOUT: the gap between attempts once the resends above are spent.
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// boringtun's REJECT_AFTER_TIME: past this a session no longer carries data.
const SESSION_LIFETIME: Duration = Duration::from_secs(180);
/// Packets per `Inner` lock hold across receive and transmit; keeps application flows responsive.
const BATCH: usize = 64;
const MAX_APP_OUT_PACKETS: usize = 256;
/// Reserved `OutBuf` slots for control packets (a retained handshake reply plus a timer/initiation)
/// so sustained application UDP sends cannot starve handshake progress or timers.
const CONTROL_RESERVE_SLOTS: usize = 2;
const MAX_OUT_PACKETS: usize = MAX_APP_OUT_PACKETS + CONTROL_RESERVE_SLOTS;
const MAX_ABORTED_RANGES: usize = 128;
/// A full-size batch at a jumbo MTU would pin megabytes per tunnel; a few packets suffice.
const OUT_BUF_CAP: usize = 256 * 1024;
/// Smallest destination boringtun accepts for a handshake message.
const MIN_REGION: usize = 148;
const CONTROL_RESERVE_BYTES: usize = CONTROL_RESERVE_SLOTS * MIN_REGION;
const WG_OVERHEAD: usize = 32;
/// WireGuard message type of a handshake response.
const HANDSHAKE_RESPONSE: u8 = 2;
/// WireGuard message type of a cookie reply.
const COOKIE_REPLY: u8 = 3;
/// WireGuard message type of an encrypted transport data packet.
const DATA_PACKET: u8 = 4;
const RX_ROUNDS: usize = 4;

/// Fast non-cryptographic hasher for internal `FlowId` slab keys (never attacker-controlled).
#[derive(Default)]
pub(super) struct FlowHasher(u64);

impl std::hash::Hasher for FlowHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = h
                .wrapping_mul(0x517cc1b727220a95)
                .wrapping_add(u64::from(b));
        }
        self.0 = h;
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517cc1b727220a95);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517cc1b727220a95);
    }
}

pub(super) type FlowMap = HashMap<FlowId, Slot, std::hash::BuildHasherDefault<FlowHasher>>;
const UDP_QUEUE_CAP: usize = 256;

/// The tunnel or runtime that carried the flow was closed by its owner: the runtime shut down, a
/// reload replaced the tunnel's settings, or the process is stopping. Never a node failure.
#[derive(Debug, thiserror::Error)]
#[error("WireGuard runtime closed")]
pub struct RuntimeClosed;

pub(super) fn node_failure(message: &str) -> SharedError {
    SharedError::fanout(anyhow::Error::new(NodeFailure(anyhow::anyhow!(
        "{message}"
    ))))
}

#[derive(Clone)]
pub(super) enum State {
    Connecting,
    Established,
    /// Torn down with no flow or warm owner left; nothing observed it fail.
    Idle,
    /// Closed by its owner (runtime close, replaced settings, shutdown): not the node's fault.
    Closed,
    Failed(SharedError),
}

pub(super) enum Failure {
    Node(SharedError),
    Idle,
    Closed,
}

#[derive(Clone)]
pub(super) enum Forced {
    Node(SharedError),
    Closed,
}

impl Forced {
    pub(super) fn io(&self) -> io::Error {
        match self {
            Forced::Node(error) => io::Error::new(io::ErrorKind::ConnectionAborted, error.clone()),
            Forced::Closed => io::Error::new(io::ErrorKind::ConnectionAborted, RuntimeClosed),
        }
    }
}

/// Why a tunnel cannot take the operation: retry on a fresh one, surface the failure, or report
/// that its owner closed it.
pub(crate) enum Gone {
    Idle,
    Closed,
    Failed(SharedError),
}

impl Gone {
    pub(crate) fn into_error(self) -> anyhow::Error {
        match self {
            Gone::Idle => anyhow::anyhow!("WireGuard tunnel was closed while idle"),
            Gone::Closed => io::Error::new(io::ErrorKind::ConnectionAborted, RuntimeClosed).into(),
            Gone::Failed(error) => anyhow::Error::new(error),
        }
    }
}

pub(super) struct UdpQueue {
    queue: VecDeque<(SocketAddr, Vec<u8>)>,
    free: Vec<Vec<u8>>,
}

impl UdpQueue {
    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    fn push(&mut self, src: SocketAddr, payload: &[u8]) -> bool {
        if self.queue.len() >= UDP_QUEUE_CAP {
            return false;
        }
        let mut buf = self.free.pop().unwrap_or_default();
        buf.clear();
        buf.extend_from_slice(payload);
        self.queue.push_back((src, buf));
        true
    }

    /// Copies the oldest datagram into `out` (truncating like a UDP socket) and recycles its buffer.
    pub(super) fn pop(&mut self, out: &mut [u8]) -> Option<(usize, SocketAddr)> {
        let (src, buf) = self.queue.pop_front()?;
        let n = buf.len().min(out.len());
        out[..n].copy_from_slice(&buf[..n]);
        if self.free.len() < UDP_QUEUE_CAP {
            self.free.push(buf);
        }
        Some((n, src))
    }
}

pub(super) struct Slot {
    pub(super) rx: Option<Waker>,
    pub(super) tx: Option<Waker>,
    forced_notify: Option<Arc<Notify>>,
    scope: u64,
    pub(super) forced: Option<Forced>,
    pub(super) udp: Option<UdpQueue>,
}

impl Slot {
    pub(super) fn new(scope: u64, udp: bool) -> Self {
        Self {
            rx: None,
            tx: None,
            forced_notify: None,
            scope,
            forced: None,
            udp: udp.then(|| UdpQueue {
                queue: VecDeque::new(),
                free: Vec::new(),
            }),
        }
    }

    fn wake(&mut self, rx: bool, tx: bool) {
        if rx && let Some(waker) = self.rx.take() {
            waker.wake();
        }
        if tx && let Some(waker) = self.tx.take() {
            waker.wake();
        }
        if let Some(notify) = self.forced_notify.take() {
            notify.notify_waiters();
        }
    }

    fn take_wakers(&mut self, rx: bool, tx: bool, out: &mut Vec<Waker>) {
        if rx && let Some(waker) = self.rx.take() {
            out.push(waker);
        }
        if tx && let Some(waker) = self.tx.take() {
            out.push(waker);
        }
    }
}

struct AbortedRange {
    from: u64,
    to: u64,
    error: FlushError,
}

#[derive(Default)]
struct AbortedLog {
    ranges: VecDeque<AbortedRange>,
    /// Sequences at or below this watermark fell off the bounded history and fail closed.
    evicted_through: u64,
    evicted_error: Option<FlushError>,
}

impl AbortedLog {
    fn record(&mut self, from: u64, to: u64, error: FlushError) {
        if let Some(last) = self.ranges.back_mut()
            && last.to.saturating_add(1) == from
            && last.error == error
        {
            last.to = to;
            return;
        }
        if self.ranges.len() == MAX_ABORTED_RANGES
            && let Some(oldest) = self.ranges.pop_front()
            && oldest.to >= self.evicted_through
        {
            self.evicted_through = oldest.to;
            self.evicted_error = Some(oldest.error);
        }
        self.ranges.push_back(AbortedRange { from, to, error });
    }

    fn find(&self, seq: u64) -> Option<FlushError> {
        if let Some(range) = self
            .ranges
            .iter()
            .rev()
            .find(|r| seq >= r.from && seq <= r.to)
        {
            return Some(range.error);
        }
        if seq != 0 && seq <= self.evicted_through {
            return Some(self.evicted_error.unwrap_or(FlushError::OTHER));
        }
        None
    }
}

/// Ciphertexts waiting for the owner's batched outer send, packed back to back.
pub(super) struct OutBuf {
    buf: Vec<u8>,
    lens: Vec<u32>,
    tail: usize,
    // Once the endpoint moves, this slab can only drain to its previous peer.
    pinned: Option<SocketAddr>,
    first_seq: u64,
    last_seq: u64,
}

impl OutBuf {
    fn new(mtu: u16) -> Self {
        let packet = usize::from(mtu) + WG_OVERHEAD + 16;
        Self {
            buf: vec![0; (BATCH * packet).min(OUT_BUF_CAP.max(4 * packet))],
            lens: Vec::with_capacity(MAX_OUT_PACKETS),
            tail: 0,
            pinned: None,
            first_seq: 0,
            last_seq: 0,
        }
    }

    fn retarget(&mut self, peer: &mut SocketAddr, next: SocketAddr, pending: &mut Option<Vec<u8>>) {
        if next != *peer {
            if !self.is_empty() {
                self.pinned.get_or_insert(*peer);
            }
            // Only the unsequenced reply can be superseded by a newer roam.
            *pending = None;
            *peer = next;
        }
    }

    fn has_room(&self, need: usize) -> bool {
        self.pinned.is_none()
            && self.lens.len() < MAX_OUT_PACKETS
            && self.buf.len() - self.tail >= need
    }

    fn has_app_room(&self, need: usize, extra_slots: usize, extra_bytes: usize) -> bool {
        self.pinned.is_none()
            && self.lens.len() + extra_slots < MAX_APP_OUT_PACKETS
            && self.buf.len().saturating_sub(self.tail)
                >= need + CONTROL_RESERVE_BYTES + extra_bytes
    }

    fn is_empty(&self) -> bool {
        self.lens.is_empty()
    }

    fn clear(&mut self) {
        self.lens.clear();
        self.pinned = None;
        self.tail = 0;
        self.first_seq = 0;
        self.last_seq = 0;
    }

    /// Writes bytes 1..4 of the message: WARP-style reserved bytes ride in the header's zero padding.
    fn commit(&mut self, n: usize, seq: u64, reserved: Option<[u8; 3]>) {
        if let Some(reserved) = reserved
            && n >= 4
        {
            self.buf[self.tail + 1..self.tail + 4].copy_from_slice(&reserved);
        }
        if self.lens.is_empty() {
            self.first_seq = seq;
        } else {
            debug_assert_eq!(seq, self.last_seq + 1);
        }
        self.last_seq = seq;
        self.lens.push(n as u32);
        self.tail += n;
    }
}

fn region_need(plaintext: usize) -> usize {
    (plaintext + WG_OVERHEAD).max(MIN_REGION)
}

fn congestion_control(cc: TcpCongestionControl) -> CongestionControl {
    match cc {
        TcpCongestionControl::Cubic => CongestionControl::Cubic,
        TcpCongestionControl::Bbr => CongestionControl::Bbr,
    }
}

pub(super) struct Inner {
    pub(super) stack: Stack,
    tunn: Tunn,
    pub(super) flows: FlowMap,
    /// Warm claims per runtime scope.
    warm: HashMap<u64, usize>,
    /// Runtimes whose slot caches this tunnel.
    users: HashSet<u64>,
    out: OutBuf,
    ip_scratch: Vec<u8>,
    rx_scratch: Vec<u8>,
    allowed: Arc<AllowedIps>,
    reserved: Option<[u8; 3]>,
    endpoint: SocketAddr,
    /// Resolved peer addresses, tried in turn while no session exists.
    candidates: Vec<SocketAddr>,
    candidate: usize,
    /// The outer socket is IPv6 and carries IPv4 peers as mapped addresses.
    dual: bool,
    pub(super) mtu: usize,
    out_seq: u64,
    want_handshake: bool,
    /// When the running initiation attempt started or last resent.
    handshake_at: Option<Instant>,
    resends: u8,
    established: bool,
    first_handshake: bool,
    dead: bool,
    /// A runtime has closed: retire as soon as nothing uses the tunnel.
    retire_when_unused: bool,
    /// Data went out and nothing authentic has come back since.
    tx_since_rx: bool,
    /// Authenticated inner packets delivered to the stack: proof the peer is alive and routing.
    pub(super) inner_rx: u64,
    /// With no flow and no warm owner this long, the tunnel retires itself.
    idle_timeout: Duration,
    /// A session older than this is no session: the next `ready` handshakes again.
    session_lifetime: Duration,
    /// True once the owner has drained `pump()` and is about to park; prevents stale wake
    /// permits and coalesces concurrent flow wakeups into a single notification.
    wake_armed: bool,
    /// True once any flow has a sticky `Slot::forced` error; skips map lookups on the fast path.
    has_forced: bool,
    /// Queued ciphertexts inside `boringtun` deferred until the next lock hold / output buffer pass.
    tunn_drain_pending: bool,
    /// Immediate authenticated handshake reply retained when `out` had no room during RX.
    pending_reply: Option<Vec<u8>>,
    #[cfg(test)]
    force_expired: bool,
}

pub(super) struct Shared {
    pub(super) epoch: crate::util::NetworkEpoch,
    pub(super) cfg: TunnelConfig,
    pub(super) inner: Mutex<Inner>,
    /// The per-packet outbound check needs no lock: it never changes.
    pub(super) allowed: Arc<AllowedIps>,
    wake: Arc<ReactorWake>,
    pub(super) state: watch::Sender<State>,
    flushed: watch::Sender<u64>,
    flushed_seq: AtomicU64,
    aborted_high: AtomicU64,
    aborted: Mutex<AbortedLog>,
    flushed_waiters: AtomicUsize,
    dead: AtomicBool,
    pub(super) created: Instant,
    #[cfg(test)]
    pub(super) memory_limit: usize,
    /// The failure waiters of the running handshake attempt report; cleared when a new attempt
    /// starts or the session is established.
    timeout_episode: Mutex<Option<SharedError>>,
    resolve_due: AtomicBool,
    #[cfg(test)]
    wait_forced_drop_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// A handle to a shared tunnel; cloning shares the same driver.
#[derive(Clone)]
pub(crate) struct Tunnel(pub(super) Arc<Shared>);

impl Tunnel {
    pub(crate) fn same(&self, other: &Tunnel) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Shared {
    pub(super) fn build(
        cfg: TunnelConfig,
        candidates: Vec<SocketAddr>,
        io: OuterUdp,
        epoch: crate::util::NetworkEpoch,
        budget: &Arc<MemoryBudget>,
        registry: Weak<Registry>,
    ) -> anyhow::Result<(Arc<Self>, Driver)> {
        // A flow's window may grow to the whole shared budget, so the queue that feeds the windows
        // is sized from it, up to the socket's own cap.
        let memory_limit = budget.limit();
        let dual = io.is_v6();
        let candidates: Vec<_> = candidates
            .into_iter()
            .filter(|addr| dual || addr.is_ipv4())
            .collect();
        let endpoint = *candidates
            .first()
            .ok_or_else(|| anyhow::anyhow!("no usable WireGuard endpoint address"))?;
        let wg = &cfg.wg;
        let mtu = wg.mtu;
        let mut secret = [0u8; 32];
        rand::rng().fill(&mut secret);
        let mut stack_cfg = honk_netstack::Config::new(secret);
        stack_cfg.congestion_control = congestion_control(wg.tcp_congestion_control);
        stack_cfg.mtu = mtu;
        stack_cfg.local_v4 = wg.local_v4;
        stack_cfg.local_v6 = wg.local_v6;
        stack_cfg.memory_limit = memory_limit;
        stack_cfg.shared_budget = Some(Arc::clone(budget));
        let tunn = Tunn::new(
            StaticSecret::from(*wg.private_key_bytes()),
            PublicKey::from(*wg.public_key_bytes()),
            wg.preshared_key_bytes().copied(),
            wg.persistent_keepalive,
            rand::rng().random::<u32>() >> 8,
            None,
        );
        let allowed = Arc::new(AllowedIps::new(&wg.allowed_ips));
        let inner = Inner {
            stack: Stack::new(stack_cfg, Instant::now()),
            tunn,
            flows: FlowMap::default(),
            warm: HashMap::new(),
            users: HashSet::new(),
            out: OutBuf::new(mtu),
            ip_scratch: vec![0; usize::from(mtu)],
            rx_scratch: vec![0; usize::from(u16::MAX) + WG_OVERHEAD],
            allowed: Arc::clone(&allowed),
            reserved: wg.reserved,
            endpoint,
            candidates,
            candidate: 0,
            dual,
            mtu: usize::from(mtu),
            out_seq: 0,
            want_handshake: false,
            handshake_at: None,
            resends: 0,
            established: false,
            dead: false,
            first_handshake: true,
            retire_when_unused: false,
            tx_since_rx: false,
            inner_rx: 0,
            idle_timeout: IDLE_TIMEOUT,
            session_lifetime: SESSION_LIFETIME,
            wake_armed: false,
            has_forced: false,
            tunn_drain_pending: false,
            pending_reply: None,
            #[cfg(test)]
            force_expired: false,
        };
        let shared = Arc::new(Self {
            epoch,
            cfg,
            inner: Mutex::new(inner),
            allowed,
            wake: Default::default(),
            state: watch::Sender::new(State::Connecting),
            flushed: watch::Sender::new(0),
            flushed_seq: AtomicU64::new(0),
            aborted_high: AtomicU64::new(0),
            aborted: Mutex::new(AbortedLog::default()),
            flushed_waiters: AtomicUsize::new(0),
            dead: AtomicBool::new(false),
            created: Instant::now(),
            #[cfg(test)]
            memory_limit,
            timeout_episode: Mutex::new(None),
            resolve_due: AtomicBool::new(false),
            #[cfg(test)]
            wait_forced_drop_hook: Mutex::new(None),
        });
        let driver = Driver::new(shared.clone(), io, registry);
        Ok((shared, driver))
    }

    pub(super) fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    /// Runs an application call under the lock, then wakes the owner if it produced something to send.
    pub(super) fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut guard = self.inner.lock();
        let result = f(&mut guard);
        let wake = guard.stack.take_tx_wakeup() && std::mem::replace(&mut guard.wake_armed, false);
        drop(guard);
        if wake {
            self.wake_owner();
        }
        result
    }

    pub(super) fn wake_owner(&self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.wake.wake();
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        self.wake.notify_one();
    }

    fn notify_flushed(&self, seq: u64) {
        self.flushed.send_if_modified(|flushed| {
            let advance = *flushed < seq;
            if advance {
                *flushed = seq;
            }
            advance
        });
    }

    fn record_flush(&self, first_seq: u64, last_seq: u64, outcome: SendOutcome) {
        match outcome {
            SendOutcome::Completed => {
                self.flushed_seq.fetch_max(last_seq, Ordering::SeqCst);
                if self.flushed_waiters.load(Ordering::SeqCst) > 0 {
                    self.notify_flushed(last_seq);
                }
            }
            SendOutcome::Partial { aborted } => {
                let count = (last_seq - first_seq + 1) as usize;
                let mut max_aborted_seq = 0u64;
                {
                    let mut log = self.aborted.lock();
                    for &(start, end, error) in &aborted {
                        debug_assert!(start < end && end <= count);
                        let from = first_seq + start as u64;
                        let to = first_seq + end as u64 - 1;
                        log.record(from, to, error);
                        max_aborted_seq = max_aborted_seq.max(to);
                    }
                }
                if max_aborted_seq > 0 {
                    self.aborted_high
                        .fetch_max(max_aborted_seq, Ordering::SeqCst);
                }
                let mut last_offered: Option<usize> = None;
                let mut cursor = count;
                for &(start, end, _) in aborted.iter().rev() {
                    if end < cursor {
                        last_offered = Some(cursor - 1);
                        break;
                    }
                    cursor = start;
                }
                if last_offered.is_none() && cursor > 0 {
                    last_offered = Some(cursor - 1);
                }
                if let Some(idx) = last_offered {
                    self.flushed_seq
                        .fetch_max(first_seq + idx as u64, Ordering::SeqCst);
                }
                if self.flushed_waiters.load(Ordering::SeqCst) > 0 {
                    self.notify_flushed(last_seq);
                }
            }
        }
    }

    fn flush_status(&self, seq: u64, ordering: Ordering) -> Option<io::Result<()>> {
        // Read `flushed_seq` before `aborted_high` (reverse of `record_flush`'s write order)
        // so a later batch advancing `flushed_seq` past an aborted hole cannot hide the hole.
        let flushed = self.flushed_seq.load(ordering);
        let aborted_high = self.aborted_high.load(ordering);
        if seq != 0
            && aborted_high >= seq
            && let Some(error) = self.aborted.lock().find(seq)
        {
            return Some(Err(error.to_io()));
        }
        if flushed >= seq {
            return Some(Ok(()));
        }
        None
    }

    pub(super) fn fail(&self, how: Failure) {
        let mut guard = self.inner.lock();
        self.fail_locked(&mut guard, how);
    }

    fn fail_locked(&self, inner: &mut Inner, how: Failure) {
        if inner.dead {
            return;
        }
        inner.dead = true;
        let state = match how {
            Failure::Node(error) => {
                tracing::warn!(node = %self.cfg.name, "WireGuard tunnel failed: {error}");
                if !inner.flows.is_empty() {
                    inner.has_forced = true;
                }
                for slot in inner.flows.values_mut() {
                    slot.forced.get_or_insert(Forced::Node(error.clone()));
                    slot.wake(true, true);
                }
                State::Failed(error)
            }
            Failure::Closed => {
                tracing::debug!(node = %self.cfg.name, "WireGuard tunnel closed");
                if !inner.flows.is_empty() {
                    inner.has_forced = true;
                }
                for slot in inner.flows.values_mut() {
                    slot.forced.get_or_insert(Forced::Closed);
                    slot.wake(true, true);
                }
                State::Closed
            }
            Failure::Idle => {
                tracing::debug!(node = %self.cfg.name, "WireGuard tunnel retired");
                State::Idle
            }
        };
        self.dead.store(true, Ordering::Release);
        self.state.send_replace(state);
        self.flushed_seq.store(u64::MAX, Ordering::SeqCst);
        self.flushed.send_replace(u64::MAX);
        self.wake_owner();
    }

    pub(super) fn close_scope(&self, scope: u64) {
        let mut guard = self.inner.lock();
        let mut touched = guard.users.remove(&scope);
        let mut forced_any = false;
        for slot in guard.flows.values_mut().filter(|slot| slot.scope == scope) {
            slot.forced.get_or_insert(Forced::Closed);
            slot.wake(true, true);
            touched = true;
            forced_any = true;
        }
        if forced_any {
            guard.has_forced = true;
        }
        if touched {
            guard.retire_when_unused = true;
            self.retire_if_unused(&mut guard);
        }
    }

    /// Retires the tunnel once a closing runtime has left it with nothing to serve.
    pub(super) fn retire_if_unused(&self, inner: &mut Inner) {
        if inner.retire_when_unused && inner.unused() {
            self.fail_locked(inner, Failure::Idle);
        }
    }

    pub(super) fn is_unused(&self) -> bool {
        self.inner.lock().unused()
    }

    /// The error a waiter reports when its own budget ran out before the handshake finished. The
    /// tunnel is not failed: boringtun keeps retrying for the other waiters.
    pub(super) fn handshake_timeout(&self) -> SharedError {
        self.resolve_due.store(true, Ordering::Release);
        self.timeout_episode
            .lock()
            .get_or_insert_with(|| node_failure("WireGuard handshake timed out"))
            .clone()
    }

    /// Whether a handshake attempt ran out of patience since the last check: the endpoint name
    /// may have moved and deserves a fresh lookup.
    pub(super) fn take_resolve_due(&self) -> bool {
        self.resolve_due.swap(false, Ordering::AcqRel)
    }

    fn promote_session(&self, guard: &mut Inner) {
        if !guard.established && guard.fresh_session() {
            guard.established = true;
            guard.handshake_at = None;
            guard.want_handshake = false;
            guard.resends = 0;
            self.timeout_episode.lock().take();
            self.state.send_replace(State::Established);
        }
    }

    // Re-resolution can finish at any RX yield, before the final pump.
    fn release_rx(&self, mut guard: parking_lot::MutexGuard<'_, Inner>, wakers: &mut Vec<Waker>) {
        self.promote_session(&mut guard);
        drop(guard);
        wake_all(wakers);
    }

    /// Replaces the endpoint candidates of a tunnel that has no session yet. An established tunnel
    /// keeps its endpoint; a roaming or failing peer is handled by the handshake itself.
    pub(super) fn set_candidates(&self, candidates: Vec<SocketAddr>) {
        let mut guard = self.inner.lock();
        if guard.established || guard.fresh_session() {
            return;
        }
        let candidates: Vec<_> = candidates
            .into_iter()
            .filter(|addr| guard.dual || addr.is_ipv4())
            .collect();
        if candidates.is_empty() || guard.candidates == candidates {
            return;
        }
        let Inner {
            out,
            endpoint,
            pending_reply,
            ..
        } = &mut *guard;
        out.retarget(endpoint, candidates[0], pending_reply);
        guard.candidate = 0;
        guard.candidates = candidates;
    }
}

impl Inner {
    pub(super) fn dead(&self) -> bool {
        self.dead
    }

    pub(super) fn request_handshake(&mut self) {
        if !self.established {
            self.want_handshake = true;
        }
    }

    /// No flow that can still carry data, no warm owner and no runtime caching the tunnel.
    fn unused(&self) -> bool {
        self.warm.is_empty()
            && self.users.is_empty()
            && self.flows.values().all(|slot| slot.forced.is_some())
    }

    pub(super) fn fresh_session(&self) -> bool {
        self.tunn
            .stats()
            .0
            .is_some_and(|age| age < self.session_lifetime)
    }

    pub(super) fn mark_session_connecting(&mut self, shared: &Shared) {
        if self.established {
            self.established = false;
            self.first_handshake = false;
            self.handshake_at = None;
            shared.state.send_replace(State::Connecting);
        }
        self.want_handshake = true;
    }

    fn rotate_endpoint(&mut self) {
        if self.candidates.len() > 1 {
            self.candidate = (self.candidate + 1) % self.candidates.len();
            self.endpoint = self.candidates[self.candidate];
        }
    }

    fn initiate(&mut self, force: bool) {
        if !self.out.has_room(MIN_REGION) {
            return;
        }
        let region = &mut self.out.buf[self.out.tail..];
        if let TunnResult::WriteToNetwork(packet) =
            self.tunn.format_handshake_initiation(region, force)
        {
            let n = packet.len();
            self.out_seq += 1;
            self.out.commit(n, self.out_seq, self.reserved);
            self.tx_since_rx = true;
        }
    }

    #[inline]
    pub(super) fn forced(&self, id: FlowId) -> Option<io::Error> {
        if !self.has_forced {
            return None;
        }
        self.flows
            .get(&id)
            .and_then(|slot| slot.forced.as_ref())
            .map(Forced::io)
    }

    /// Encrypts `ip_scratch[..n]` into the outbound batch; returns the ciphertext sequence only
    /// when a WireGuard transport data packet (`DATA_PACKET`) was actually emitted into `out`.
    fn seal(&mut self, n: usize) -> io::Result<Option<u64>> {
        self.tx_since_rx = true;
        seal(
            &mut self.tunn,
            &mut self.out,
            &mut self.out_seq,
            self.reserved,
            &self.ip_scratch[..n],
        )
    }

    /// Serializes one datagram from the association and queues it for the owner.
    pub(super) fn udp_send(
        &mut self,
        id: FlowId,
        dst: SocketAddr,
        data: &[u8],
    ) -> io::Result<Option<u64>> {
        if let Some(error) = self.forced(id) {
            return Err(error);
        }
        let need = region_need(self.mtu);
        let (extra_slots, extra_bytes) = if self.tunn_drain_pending {
            (1, need)
        } else {
            (0, 0)
        };
        if !self.out.has_app_room(need, extra_slots, extra_bytes) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = self
            .stack
            .udp_send(id, dst, data, &mut self.ip_scratch)
            .map_err(|error| match error {
                honk_netstack::UdpError::TooLarge => io::Error::from(PacketRejection::InvalidSize),
                honk_netstack::UdpError::NoLocalAddress => io::Error::from(PacketRejection::Policy),
                error => io::Error::new(io::ErrorKind::NotConnected, error),
            })?;
        self.seal(n)
    }

    fn rx_packet(
        &mut self,
        now: Instant,
        data: &mut [u8],
        src: SocketAddr,
        budget_left: &mut usize,
        wakers: &mut Vec<Waker>,
    ) {
        let src = SocketAddr::new(src.ip().to_canonical(), src.port());
        // The reserved bytes are not part of the Noise message; the peer's bind layer set them.
        if self.reserved.is_some() && data.len() > 3 {
            data[1..4].fill(0);
        }
        // Neither invalid traffic nor a cookie exchange authenticates a roam.
        let result = self
            .tunn
            .decapsulate(Some(src.ip()), data, &mut self.rx_scratch);
        match &result {
            TunnResult::Err(_) => return,
            TunnResult::Done if data.first() == Some(&COOKIE_REPLY) => return,
            TunnResult::WriteToNetwork(reply) if reply.first() == Some(&COOKIE_REPLY) => return,
            _ => {}
        }
        self.tx_since_rx = false;
        self.out
            .retarget(&mut self.endpoint, src, &mut self.pending_reply);
        let (packet, source) = match result {
            TunnResult::WriteToNetwork(reply) => {
                let Inner {
                    out,
                    out_seq,
                    reserved,
                    pending_reply,
                    ..
                } = self;
                debug_assert!(*budget_left >= 1);
                let had_budget = *budget_left > 0;
                *budget_left = budget_left.saturating_sub(1);
                if had_budget && push_raw(out, out_seq, *reserved, reply) {
                    if reply.first() == Some(&HANDSHAKE_RESPONSE)
                        && pending_reply.as_deref().and_then(|r| r.first())
                            == Some(&HANDSHAKE_RESPONSE)
                    {
                        *pending_reply = None;
                    }
                } else if pending_reply.is_none() || reply.first() == Some(&HANDSHAKE_RESPONSE) {
                    *pending_reply = Some(reply.to_vec());
                }
                let need = region_need(self.mtu);
                loop {
                    if *budget_left == 0 || !out.has_room(need) {
                        self.tunn_drain_pending = true;
                        break;
                    }
                    match self.tunn.decapsulate(None, &[], &mut self.rx_scratch) {
                        TunnResult::WriteToNetwork(queued) => {
                            let pushed = push_raw(out, out_seq, *reserved, queued);
                            debug_assert!(pushed);
                            *budget_left -= 1;
                        }
                        _ => break,
                    }
                }
                return;
            }
            TunnResult::WriteToTunnelV4(p, src) => (p, IpAddr::V4(src)),
            TunnResult::WriteToTunnelV6(p, src) => (p, IpAddr::V6(src)),
            _ => return,
        };
        // Cryptokey routing: the peer may only source addresses it is allowed to own.
        if !self.allowed.contains(source) {
            return;
        }
        self.inner_rx += 1;
        if let Rx::Datagram { flow, src, payload } = self.stack.receive(now, packet)
            && let Some(slot) = self.flows.get_mut(&flow)
            && let Some(queue) = slot.udp.as_mut()
            && queue.push(src, &packet[payload])
        {
            slot.take_wakers(true, false, wakers);
        }
    }

    /// One owner pass: timers, transmit pulls, readiness. Returns whether work remains.
    fn pump(
        &mut self,
        shared: &Shared,
        now: Instant,
        next_tick: &mut Instant,
        blocked: bool,
        tx_budget: usize,
        wakers: &mut Vec<Waker>,
    ) -> Pump {
        let mut pump = Pump::default();
        let out_before = self.out.lens.len();
        if let Some(reply) = self.pending_reply.as_deref() {
            if self.out.lens.len() - out_before < tx_budget && self.out.has_room(reply.len()) {
                let pushed = push_raw(&mut self.out, &mut self.out_seq, self.reserved, reply);
                debug_assert!(pushed);
                self.pending_reply = None;
            } else {
                pump.more = true;
            }
        }
        self.stack.handle_timeout(now);
        if now >= *next_tick && self.tick(shared, now, blocked, out_before, tx_budget, &mut pump) {
            *next_tick = now + TICK;
        }
        // A request inside the running attempt does not restart it: the schedule above and
        // boringtun's timers own the retries.
        if self.want_handshake
            && !self.established
            && self
                .handshake_at
                .is_none_or(|at| now.duration_since(at) >= REKEY_TIMEOUT)
        {
            if !blocked && self.out.is_empty() && tx_budget > 0 {
                self.want_handshake = false;
                self.handshake_at = Some(now);
                self.resends = 0;
                shared.timeout_episode.lock().take();
                self.initiate(false);
            } else if !blocked {
                pump.more = true;
            }
        } else {
            self.want_handshake = false;
        }
        let mut sent = self.out.lens.len() - out_before;
        let need = region_need(self.mtu);
        let mut room = self.out.has_room(need);
        while self.tunn_drain_pending && sent < tx_budget && room {
            match self.tunn.decapsulate(None, &[], &mut self.rx_scratch) {
                TunnResult::WriteToNetwork(queued) => {
                    let pushed = push_raw(&mut self.out, &mut self.out_seq, self.reserved, queued);
                    debug_assert!(pushed);
                    sent += 1;
                    room = self.out.has_room(need);
                }
                _ => {
                    self.tunn_drain_pending = false;
                    break;
                }
            }
        }
        while sent < tx_budget && room {
            let remaining = tx_budget - sent;
            let (n, stop) =
                self.stack
                    .poll_transmit_scratch(now, remaining, &mut self.ip_scratch, |pkt| {
                        self.tx_since_rx = true;
                        let _ = seal(
                            &mut self.tunn,
                            &mut self.out,
                            &mut self.out_seq,
                            self.reserved,
                            pkt,
                        );
                        room = self.out.has_room(need);
                        room
                    });
            sent += n;
            if n == 0 || !matches!(stop, BurstStop::Limit) {
                break;
            }
        }
        pump.more |=
            self.pending_reply.is_some() || self.tunn_drain_pending || sent >= tx_budget || !room;
        while let Some((id, ready)) = self.stack.poll_event() {
            if let Some(slot) = self.flows.get_mut(&id) {
                let wake_rx = ready.contains(Ready::READABLE)
                    || ready.contains(Ready::READ_CLOSED)
                    || ready.contains(Ready::ERROR);
                let wake_tx = ready.contains(Ready::WRITABLE)
                    || ready.contains(Ready::CONNECTED)
                    || ready.contains(Ready::ERROR);
                slot.take_wakers(wake_rx, wake_tx, wakers);
            }
        }
        pump
    }

    /// Runs initiation-resend and boringtun timer work within `tx_budget`.
    /// Returns `false` if output budget or buffer room deferred work to the next pass.
    fn tick(
        &mut self,
        shared: &Shared,
        now: Instant,
        blocked: bool,
        out_before: usize,
        tx_budget: usize,
        pump: &mut Pump,
    ) -> bool {
        // A slab has one destination. Leave an active retry overdue so the first
        // turn after the blocked send can rotate, not the turns while it waits.
        if !self.established && (blocked || !self.out.is_empty()) {
            return self.handshake_at.is_none() && !self.want_handshake && !self.tx_since_rx;
        }
        // Initiation retransmissions before establishment: 1 s and 2 s after the previous send, a
        // deliberate deviation from boringtun's first retry after REKEY_TIMEOUT (5 s) so one lost
        // datagram does not fail a 3 s dial. Later retries are boringtun's own, 5 s apart, and the
        // rate stays at most one initiation per second.
        if !self.established
            && let Some(at) = self.handshake_at
            && let Some(&wait) = HANDSHAKE_RESENDS.get(usize::from(self.resends))
            && now.duration_since(at) >= wait
        {
            if self.out.lens.len() - out_before >= tx_budget || !self.out.has_room(MIN_REGION) {
                pump.more = true;
                return false;
            }
            self.resends += 1;
            self.handshake_at = Some(now);
            self.rotate_endpoint();
            self.initiate(true);
            return true;
        }
        if self.out.lens.len() - out_before >= tx_budget || !self.out.has_room(MIN_REGION) {
            pump.more = true;
            return false;
        }
        let rotate = !self.established;
        let region = &mut self.out.buf[self.out.tail..];
        #[cfg(test)]
        let timer_result = if std::mem::take(&mut self.force_expired) {
            TunnResult::Err(WireGuardError::ConnectionExpired)
        } else {
            self.tunn.update_timers(region)
        };
        #[cfg(not(test))]
        let timer_result = self.tunn.update_timers(region);
        match timer_result {
            TunnResult::WriteToNetwork(packet) => {
                let n = packet.len();
                self.out_seq += 1;
                if rotate {
                    self.rotate_endpoint();
                }
                self.out.commit(n, self.out_seq, self.reserved);
            }
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                // An idle tunnel's session lapses after nine minutes without anything wrong; only a
                // peer that stayed silent after we sent data (boringtun retries the handshake for 90 s) failed.
                if !self.flows.is_empty() && self.tx_since_rx {
                    pump.fatal = Some("WireGuard session expired without a new handshake");
                } else if self.established {
                    self.established = false;
                    self.first_handshake = false;
                    self.handshake_at = None;
                    shared.state.send_replace(State::Connecting);
                }
            }
            _ => {}
        }
        true
    }
}

#[derive(Default)]
struct Pump {
    more: bool,
    fatal: Option<&'static str>,
}

fn seal(
    tunn: &mut Tunn,
    out: &mut OutBuf,
    seq: &mut u64,
    reserved: Option<[u8; 3]>,
    src: &[u8],
) -> io::Result<Option<u64>> {
    let region = &mut out.buf[out.tail..];
    match tunn.encapsulate(src, region) {
        TunnResult::WriteToNetwork(packet) => {
            let n = packet.len();
            let is_data = packet.first() == Some(&DATA_PACKET);
            *seq += 1;
            out.commit(n, *seq, reserved);
            Ok(is_data.then_some(*seq))
        }
        // Handshake in progress: boringtun queued the packet and already scheduled the initiation.
        TunnResult::Done => Ok(None),
        _ => Err(io::Error::other("WireGuard could not encrypt the packet")),
    }
}

fn push_raw(out: &mut OutBuf, seq: &mut u64, reserved: Option<[u8; 3]>, bytes: &[u8]) -> bool {
    if !out.has_room(bytes.len()) {
        return false;
    }
    out.buf[out.tail..out.tail + bytes.len()].copy_from_slice(bytes);
    *seq += 1;
    out.commit(bytes.len(), *seq, reserved);
    true
}

/// Fails the tunnel if the owner stops for any reason, including a panic or runtime shutdown.
struct Finalize(Arc<Shared>, Weak<Registry>);

impl Drop for Finalize {
    fn drop(&mut self) {
        self.0
            .fail(Failure::Node(node_failure("WireGuard driver stopped")));
        if let Some(registry) = self.1.upgrade() {
            registry.remove(&self.0);
        }
    }
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
    )
}

fn drain_rx_locked<'a>(
    shared: &'a Shared,
    mut guard: parking_lot::MutexGuard<'a, Inner>,
    now: &mut Instant,
    rx: &mut RxBatch<'_>,
    count: usize,
    wakers: &mut Vec<Waker>,
) -> Option<(parking_lot::MutexGuard<'a, Inner>, usize)> {
    let mut processed = 0usize;
    for i in 0..count {
        if let Some((peer, data)) = rx.single_segment_mut(i) {
            if !data.is_empty() {
                // Reserve room for this RX segment plus one immediate handshake reply.
                if processed + 2 > BATCH {
                    shared.release_rx(guard, wakers);
                    *now = Instant::now();
                    guard = shared.inner.lock();
                    if guard.dead {
                        return None;
                    }
                    processed = 0;
                }
                let mut budget_left = BATCH - processed - 1;
                guard.rx_packet(*now, data, peer, &mut budget_left, wakers);
                processed = BATCH - budget_left;
            }
        } else {
            let (peer, segs) = rx.buffer_segments_mut(i);
            for data in segs {
                if data.is_empty() {
                    continue;
                }
                // Reserve room for this RX segment plus one immediate handshake reply.
                if processed + 2 > BATCH {
                    shared.release_rx(guard, wakers);
                    *now = Instant::now();
                    guard = shared.inner.lock();
                    if guard.dead {
                        return None;
                    }
                    processed = 0;
                }
                let mut budget_left = BATCH - processed - 1;
                guard.rx_packet(*now, data, peer, &mut budget_left, wakers);
                processed = BATCH - budget_left;
            }
        }
    }
    Some((guard, processed))
}

fn wake_all(wakers: &mut Vec<Waker>) {
    for waker in wakers.drain(..) {
        waker.wake();
    }
}

fn drive_step(
    shared: &Shared,
    rx: &mut RxBatch<'_>,
    pending_rx: usize,
    next_tick: &mut Instant,
    idle_since: &mut Option<Instant>,
    spare: &mut OutBuf,
    wakers: &mut Vec<Waker>,
) -> Option<(Instant, bool, Instant, SocketAddr)> {
    let step = 'locked: {
        let mut now = Instant::now();
        let guard = shared.inner.lock();
        if guard.dead {
            break 'locked None;
        }
        let Some((mut guard, rx_in_hold)) =
            drain_rx_locked(shared, guard, &mut now, rx, pending_rx, wakers)
        else {
            break 'locked None;
        };
        let tx_budget = BATCH.saturating_sub(rx_in_hold);
        guard.wake_armed = false;
        // A response on the retry deadline wins before handoff or rotation.
        shared.promote_session(&mut guard);
        if now >= *next_tick && guard.established && !guard.fresh_session() {
            guard.established = false;
            guard.first_handshake = false;
            guard.handshake_at = None;
            shared.state.send_replace(State::Connecting);
        }
        // Hand off old data before a retry can rotate its destination. Pump into
        // the empty slab under this same lock, before UDP can refill it again.
        let blocked = !spare.is_empty();
        let handoff = !blocked
            && !guard.established
            && !guard.out.is_empty()
            && (guard.want_handshake || now >= *next_tick);
        let old_peer = guard.endpoint;
        if handoff {
            std::mem::swap(&mut guard.out, spare);
        }
        let pump = guard.pump(shared, now, next_tick, blocked, tx_budget, wakers);
        if let Some(message) = pump.fatal {
            shared.fail_locked(&mut guard, Failure::Node(node_failure(message)));
            break 'locked None;
        }
        let mut deadline = *next_tick;
        if let Some(next) = guard.stack.poll_timeout() {
            deadline = deadline.min(next);
        }
        // Timers which need an output slot may be overdue while both slabs are full.
        // Bound retries without pushing back an earlier idle or writable deadline.
        if blocked && deadline <= now {
            deadline = now + TICK;
        }
        if guard.flows.is_empty() && guard.warm.is_empty() {
            let expires = *idle_since.get_or_insert(now) + guard.idle_timeout;
            if now >= expires {
                shared.fail_locked(&mut guard, Failure::Idle);
                break 'locked None;
            }
            deadline = deadline.min(expires);
        } else {
            *idle_since = None;
        }
        let more = (handoff && !guard.out.is_empty())
            || (pump.more && (!blocked || guard.out.has_room(region_need(guard.mtu))));
        if !more {
            let _ = guard.stack.take_tx_wakeup();
            guard.wake_armed = true;
        }
        debug_assert!(guard.out.is_empty() || guard.out.last_seq == guard.out_seq);
        if spare.is_empty() {
            std::mem::swap(&mut guard.out, spare);
        }
        let peer = if handoff { old_peer } else { guard.endpoint };
        Some((now, more, deadline, spare.pinned.unwrap_or(peer)))
    };
    wake_all(wakers);
    step
}

pub(super) struct Driver {
    io: OuterUdp,
    peer: PeerTarget,
    spare: OutBuf,
    cursor: SendCursor,
    wakers: Vec<Waker>,
    next_tick: Instant,
    idle_since: Option<Instant>,
    finalize: Finalize,
    // Field order: the socket and Finalize must be gone before shutdown resumes.
    exited: Option<oneshot::Sender<()>>,
}

impl Driver {
    fn new(shared: Arc<Shared>, io: OuterUdp, registry: Weak<Registry>) -> Self {
        let endpoint = shared.inner.lock().endpoint;
        Self {
            peer: PeerTarget::new(endpoint, io.is_v6()),
            io,
            spare: OutBuf::new(shared.cfg.wg.mtu),
            cursor: SendCursor::default(),
            wakers: Vec::with_capacity(16),
            next_tick: Instant::now() + TICK,
            idle_since: None,
            finalize: Finalize(shared, registry),
            exited: None,
        }
    }

    fn flush(&mut self) {
        let spare = &self.spare;
        let Finalize(shared, registry) = &self.finalize;
        if let Some(outcome) = self.io.send_all_target(
            &self.peer,
            &spare.buf[..spare.tail],
            &spare.lens,
            &mut self.cursor,
            |fact| {
                if let Some(registry) = registry.upgrade() {
                    registry.socket_errors.report(fact);
                }
            },
        ) {
            shared.record_flush(spare.first_seq, spare.last_seq, outcome);
            self.spare.clear();
            self.cursor = SendCursor::default();
        }
    }

    fn turn(
        &mut self,
        readable: bool,
        writable: bool,
        batch: &mut ReceiveBatch,
    ) -> io::Result<Option<Interest>> {
        if self.finalize.0.is_dead() {
            return Ok(None);
        }
        if self
            .cursor
            .deadline
            .is_some_and(|at| writable || Instant::now() >= at)
        {
            self.flush();
            // A second roam may have sealed the waiting batch. Drain it before
            // pumping the latest reply, without reusing the in-flight cursor.
            if self.spare.is_empty() {
                let mut guard = self.finalize.0.inner.lock();
                if !guard.dead
                    && let Some(peer) = guard.out.pinned
                {
                    std::mem::swap(&mut self.spare, &mut guard.out);
                    drop(guard);
                    self.peer.update(peer, self.io.is_v6());
                    self.flush();
                }
            }
        }
        let shared = &self.finalize.0;
        let mut rx = RxBatch::new(batch);
        let mut pending = 0;
        if readable {
            for round in 0..RX_ROUNDS {
                let n = match rx.inner.receive(&self.io.socket) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if transient(&e) => continue,
                    Err(e) => return Err(e),
                };
                // Fuse the final receive with the pump. Level readiness schedules any tail.
                if n < RX_MSGS || round + 1 == RX_ROUNDS {
                    pending = n;
                    break;
                }
                let guard = shared.inner.lock();
                if guard.dead {
                    return Ok(None);
                }
                let Some((guard, _)) = drain_rx_locked(
                    shared,
                    guard,
                    &mut Instant::now(),
                    &mut rx,
                    n,
                    &mut self.wakers,
                ) else {
                    return Ok(None);
                };
                let flush = guard.pending_reply.is_some()
                    || guard.tunn_drain_pending
                    || !guard.out.has_room(region_need(guard.mtu));
                shared.release_rx(guard, &mut self.wakers);
                if flush {
                    break;
                }
            }
        }
        let fresh = self.spare.is_empty();
        let Some((now, more, mut deadline, endpoint)) = drive_step(
            shared,
            &mut rx,
            pending,
            &mut self.next_tick,
            &mut self.idle_since,
            &mut self.spare,
            &mut self.wakers,
        ) else {
            return Ok(None);
        };
        if fresh && !self.spare.is_empty() {
            self.peer.update(endpoint, self.io.is_v6());
            self.flush();
        }
        let writable = self.cursor.deadline.is_some();
        if more {
            deadline = now;
        } else if let Some(limit) = self.cursor.deadline {
            deadline = deadline.min(limit);
        }
        Ok(Some(Interest {
            writable,
            deadline: Some(deadline),
        }))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl ReactorHandler for Driver {
    fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.io.socket)
    }

    fn drive(&mut self, events: u32, batch: &mut ReceiveBatch) -> io::Result<Option<Interest>> {
        let read = events & (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) as u32 != 0;
        self.turn(read, events & libc::EPOLLOUT as u32 != 0, batch)
    }

    fn failed(&mut self, error: io::Error) {
        self.finalize.0.fail(Failure::Node(node_failure(&format!(
            "WireGuard outer I/O failed: {error}"
        ))));
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod owner {
    use super::*;
    use std::sync::mpsc;
    use tokio::sync::OnceCell;

    static IO: OnceCell<Reactor> = OnceCell::const_new();
    type Release = (ReactorLease, oneshot::Sender<()>);
    static RELEASE: std::sync::OnceLock<mpsc::Sender<Release>> = std::sync::OnceLock::new();

    pub(in super::super) async fn prepare() -> io::Result<()> {
        IO.get_or_try_init(|| async {
            let io = Reactor::spawn("honk-wg-io", 1 << 20, RX_MSGS)?;
            // Slot disconnects *after* dropping Driver. Even an awakened waiter
            // can race that disconnect. Cancellation can also run on the reactor
            // itself (last Registry reference). Never drop a lease inline.
            let (send, recv) = mpsc::channel::<Release>();
            std::thread::Builder::new()
                .name("honk-wg-drop".into())
                .spawn(move || {
                    for (lease, done) in recv {
                        drop(lease);
                        drop(done);
                    }
                })?;
            let _ = RELEASE.set(send);
            Ok::<_, io::Error>(io)
        })
        .await
        .map(|_| ())
    }

    pub(in super::super) struct Lease(Option<ReactorLease>);
    impl From<ReactorLease> for Lease {
        fn from(lease: ReactorLease) -> Self {
            Self(Some(lease))
        }
    }
    impl Lease {
        fn release(&mut self) -> oneshot::Receiver<()> {
            let (done, wait) = oneshot::channel();
            if let Some(lease) = self.0.take() {
                RELEASE.get().unwrap().send((lease, done)).unwrap();
            }
            wait
        }
    }
    impl Drop for Lease {
        fn drop(&mut self) {
            if self.0.is_some() {
                drop(self.release());
            }
        }
    }

    pub(in super::super) fn register(driver: Driver) -> io::Result<Lease> {
        let wake = driver.finalize.0.wake.clone();
        IO.get().unwrap().register(driver, wake).map(Lease::from)
    }
    pub(in super::super) async fn join(mut lease: Lease) {
        let _ = lease.release().await;
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
struct Interest {
    writable: bool,
    deadline: Option<Instant>,
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod owner {
    use super::*;
    pub(in super::super) type Lease = tokio::task::JoinHandle<()>;
    pub(in super::super) async fn prepare() -> io::Result<()> {
        Ok(())
    }
    pub(in super::super) async fn join(lease: Lease) {
        let _ = lease.await;
    }
    pub(in super::super) fn register(mut driver: Driver) -> io::Result<Lease> {
        Ok(tokio::spawn(async move {
            let mut rx = ReceiveBatch::new(RX_MSGS, 65535);
            let mut ready = (false, false);
            while let Ok(Some(next)) = driver.turn(ready.0, ready.1, &mut rx) {
                ready = tokio::select! {
                    Ok(()) = driver.io.socket.readable() => (true, false),
                    Ok(()) = driver.io.socket.writable(), if next.writable => (false, true),
                    _ = driver.finalize.0.wake.notified() => (false, false),
                    _ = tokio::time::sleep_until(next.deadline.unwrap().into()) => (false, false),
                };
            }
        }))
    }
}

pub(super) use owner::prepare;

// Keep one driver of all three barriers across Pending. Cancelling its waiter
// releases the mutex, not the future; the next waiter resumes the same stage.
#[derive(Clone)]
pub(super) struct Completion(Arc<tokio::sync::Mutex<Option<BoxFuture<'static, ()>>>>);

impl Completion {
    pub(super) async fn join(&self) {
        let mut pending = self.0.lock().await;
        if let Some(join) = pending.as_mut() {
            join.await;
            *pending = None;
        }
    }

    pub(super) fn finished(&self) -> bool {
        self.0.try_lock().is_ok_and(|pending| pending.is_none())
    }
}

impl Driver {
    pub(super) fn completion(&mut self) -> (Completion, oneshot::Sender<owner::Lease>) {
        let (done, exited) = oneshot::channel();
        self.exited = Some(done);
        let (registered, lease) = oneshot::channel();
        let join = async move {
            let _ = exited.await;
            if let Ok(lease) = lease.await {
                owner::join(lease).await;
            }
        };
        let pending = tokio::sync::Mutex::new(Some(join.boxed()));
        (Completion(Arc::new(pending)), registered)
    }
    pub(super) fn register(self, tx: oneshot::Sender<owner::Lease>) -> io::Result<()> {
        let _ = tx.send(owner::register(self)?);
        Ok(())
    }
}

/// An RAII claim that keeps a tunnel alive without a flow (warm retention). Claims are counted per
/// scope: re-installing a tunnel into the same slot overlaps the old and new claim.
pub(crate) struct WarmHold {
    tunnel: Arc<Shared>,
    scope: u64,
}

impl Drop for WarmHold {
    fn drop(&mut self) {
        let mut guard = self.tunnel.inner.lock();
        if let Some(count) = guard.warm.get_mut(&self.scope) {
            *count -= 1;
            if *count == 0 {
                guard.warm.remove(&self.scope);
            }
        }
        self.tunnel.retire_if_unused(&mut guard);
        drop(guard);
        self.tunnel.wake_owner();
    }
}

impl Tunnel {
    pub(crate) fn is_dead(&self) -> bool {
        self.0.is_dead() || !self.0.epoch.is_current()
    }

    /// Whether a live session exists right now, not merely that one once did.
    pub(crate) fn is_established(&self) -> bool {
        matches!(*self.0.state.borrow(), State::Established)
    }

    pub(crate) fn endpoint(&self) -> SocketAddr {
        self.0.inner.lock().endpoint
    }

    pub(crate) fn hold(&self, scope: u64) -> Option<WarmHold> {
        let mut guard = self.0.inner.lock();
        if guard.dead {
            return None;
        }
        *guard.warm.entry(scope).or_default() += 1;
        Some(WarmHold {
            tunnel: Arc::clone(&self.0),
            scope,
        })
    }

    /// Records that the runtime `scope` caches this tunnel, so closing another runtime does not
    /// retire it from under this one.
    pub(crate) fn attach(&self, scope: u64) {
        self.0.inner.lock().users.insert(scope);
    }

    pub(crate) fn detach(&self, scope: u64) {
        self.0.inner.lock().users.remove(&scope);
    }

    /// The runtime `scope` is closing and will not use this tunnel again: with no flow, warm owner
    /// or other runtime left, retire it now instead of waiting out the idle period.
    pub(crate) fn release(&self, scope: u64) {
        let mut guard = self.0.inner.lock();
        guard.users.remove(&scope);
        guard.retire_when_unused = true;
        self.0.retire_if_unused(&mut guard);
    }

    /// Completes the handshake. A wait that times out fails only that wait: the tunnel keeps
    /// retrying for the waiters with a longer budget. Concurrent timeouts of one handshake attempt
    /// share one node-failure episode.
    pub(crate) async fn ready(&self, timeout: Duration) -> Result<(), Gone> {
        let mut state = self.0.state.subscribe();
        let (peer, cold_wait) = self.0.with(|inner| {
            inner.request_handshake();
            (inner.endpoint, !inner.established)
        });
        let observer = crate::runtime::flow_observation::current();
        if let Some(observer) = &observer
            && !self.is_dead()
        {
            observer.attached(Some(peer));
        }
        self.0.wake_owner();
        let settled = tokio::time::timeout(timeout, async {
            state
                .wait_for(|state| !matches!(state, State::Connecting))
                .await
                .map(|state| state.clone())
        })
        .await;
        match settled {
            Ok(Ok(State::Established)) => {
                let first = cold_wait
                    && self
                        .0
                        .with(|inner| std::mem::take(&mut inner.first_handshake));
                if let Some(observer) = observer {
                    let authenticated = self.endpoint();
                    if authenticated != peer {
                        observer.attached(Some(authenticated));
                    }
                    if first {
                        observer.milestone_once(
                            crate::runtime::flow_observation::Milestone::TransportReady,
                        );
                    }
                }
                Ok(())
            }
            Ok(Ok(State::Idle)) => Err(Gone::Idle),
            Ok(Ok(State::Closed)) => Err(Gone::Closed),
            Ok(Ok(State::Failed(error))) => Err(Gone::Failed(error)),
            _ => Err(Gone::Failed(self.0.handshake_timeout())),
        }
    }

    /// Waits until the owner has handed ciphertext sequence `seq` to the socket, returning an
    /// error if the batch containing `seq` was abandoned before offering it.
    pub(super) async fn flushed(&self, seq: u64) -> io::Result<()> {
        if let Some(result) = self.0.flush_status(seq, Ordering::Acquire) {
            return result;
        }
        struct Waiter<'a>(&'a AtomicUsize);
        impl Drop for Waiter<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let mut flushed = self.0.flushed.subscribe();
        let _waiter = Waiter(&self.0.flushed_waiters);
        self.0.flushed_waiters.fetch_add(1, Ordering::SeqCst);
        if let Some(result) = self.0.flush_status(seq, Ordering::SeqCst) {
            return result;
        }
        flushed.wait_for(|done| *done >= seq).await.map_err(|_| {
            io::Error::new(io::ErrorKind::ConnectionAborted, "WireGuard tunnel closed")
        })?;
        self.0
            .flush_status(seq, Ordering::SeqCst)
            .unwrap_or_else(|| Err(io::Error::other("WireGuard outer send status unavailable")))
    }

    /// Resolves as soon as flow `id` receives a forced error (such as `close_scope` on a shared
    /// tunnel whose other scopes remain open) or disappears from `Inner::flows`.
    pub(super) async fn wait_forced(&self, id: FlowId) -> io::Error {
        #[cfg(test)]
        struct WaitForced<'a>(&'a Shared);
        #[cfg(test)]
        impl Drop for WaitForced<'_> {
            fn drop(&mut self) {
                if let Some(hook) = self.0.wait_forced_drop_hook.lock().take() {
                    hook();
                }
            }
        }

        loop {
            let notified = {
                let mut inner = self.0.inner.lock();
                let Some(slot) = inner.flows.get_mut(&id) else {
                    return io::ErrorKind::NotConnected.into();
                };
                if let Some(error) = &slot.forced {
                    return error.io();
                }
                // Capture the notify_waiters generation before releasing Inner. Each send
                // owns its registration even when two futures share a task waker.
                slot.forced_notify
                    .get_or_insert_default()
                    .clone()
                    .notified_owned()
            };
            #[cfg(test)]
            let _hook = WaitForced(&self.0);
            notified.await;
        }
    }
}

#[cfg(test)]
impl Tunnel {
    pub(super) fn parked(&self) -> bool {
        self.0.inner.lock().wake_armed
    }

    pub(super) fn set_idle_timeout(&self, timeout: Duration) {
        self.0.inner.lock().idle_timeout = timeout;
        self.0.wake_owner();
    }

    pub(super) fn set_session_lifetime(&self, lifetime: Duration) {
        self.0.inner.lock().session_lifetime = lifetime;
        self.0.wake_owner();
    }

    pub(super) fn flow_count(&self) -> usize {
        self.0.inner.lock().flows.len()
    }

    pub(super) fn memory_limit(&self) -> usize {
        self.0.memory_limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::proxy::wireguard::stream::FlowIo;
    use crate::proxy::wireguard::udp::WgUdpTransport;
    use crate::proxy::{PacketSend, PacketTransport, SendUdpFuture};
    use crate::runtime::flow_observation::{FlowContext, FlowEvent, FlowObserver, Milestone};
    use base64::Engine as _;
    use honk_config::node::{WireGuardConfig, WireGuardKey};
    use honk_netstack::wire::tcp::{self as tcp_wire, ACK, SYN};
    use std::net::{Ipv4Addr, UdpSocket};
    use std::pin::Pin;
    use std::task::{Context, Poll, Wake};
    use tokio::io::AsyncWrite;

    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn build_syn_ack(syn: &[u8]) -> Vec<u8> {
        let ip_len = usize::from(syn[0] & 0x0f) * 4;
        let src_ip = Ipv4Addr::new(syn[12], syn[13], syn[14], syn[15]);
        let dst_ip = Ipv4Addr::new(syn[16], syn[17], syn[18], syn[19]);
        let tcp = &syn[ip_len..];
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let syn_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);

        let hdr = tcp_wire::Header {
            src_port: dst_port,
            dst_port: src_port,
            seq: 1,
            ack: syn_seq.wrapping_add(1),
            flags: SYN | ACK,
            window: u16::MAX,
            urgent: 0,
            options: tcp_wire::Options::default(),
        };
        let mut pkt = vec![0u8; 64];
        let n = tcp_wire::emit_packet(
            &mut pkt,
            IpAddr::V4(dst_ip),
            IpAddr::V4(src_ip),
            &hdr,
            [&[], &[]],
        )
        .expect("emit SYN-ACK");
        pkt.truncate(n);
        pkt
    }

    fn tunn_pair(keepalive: Option<u16>) -> (Tunn, Tunn) {
        let client_priv = StaticSecret::from([11u8; 32]);
        let client_pub = PublicKey::from(&client_priv);
        let server_priv = StaticSecret::from([22u8; 32]);
        let server_pub = PublicKey::from(&server_priv);

        (
            Tunn::new(client_priv, server_pub, None, keepalive, 1, None),
            Tunn::new(server_priv, client_pub, None, None, 2, None),
        )
    }

    fn establish(client: &mut Tunn, server: &mut Tunn) {
        let mut buf_a = [0u8; 256];
        let mut buf_b = [0u8; 256];
        let init_len = match client.format_handshake_initiation(&mut buf_a, false) {
            TunnResult::WriteToNetwork(p) => p.len(),
            other => panic!("expected initiation, got {other:?}"),
        };
        let resp_len = match server.decapsulate(None, &buf_a[..init_len], &mut buf_b) {
            TunnResult::WriteToNetwork(p) => p.len(),
            other => panic!("expected response, got {other:?}"),
        };
        let ka_len = match client.decapsulate(None, &buf_b[..resp_len], &mut buf_a) {
            TunnResult::WriteToNetwork(p) => p.len(),
            other => panic!("expected keepalive, got {other:?}"),
        };
        assert!(matches!(
            server.decapsulate(None, &buf_a[..ka_len], &mut buf_b),
            TunnResult::Done
        ));
    }

    // No spawned owner: the test chooses each receive, lock hold and flush boundary.
    struct Link {
        shared: Arc<Shared>,
        io: OuterUdp,
        peer: Tunn,
    }

    impl Link {
        async fn new(budget: &Arc<MemoryBudget>, keepalive: Option<u16>) -> Self {
            let (tunn, peer) = tunn_pair(keepalive);
            let priv_bytes = [11u8; 32];
            let pub_bytes = PublicKey::from(&StaticSecret::from([22u8; 32])).to_bytes();
            let b64 = base64::engine::general_purpose::STANDARD;
            let wg = WireGuardConfig {
                private_key: Some(b64.encode(priv_bytes).parse::<WireGuardKey>().unwrap()),
                public_key: Some(b64.encode(pub_bytes).parse::<WireGuardKey>().unwrap()),
                preshared_key: None,
                local_v4: Some("10.0.0.2".parse().unwrap()),
                local_v6: None,
                mtu: 1420,
                reserved: None,
                persistent_keepalive: keepalive,
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                network: None,
                tcp_congestion_control: TcpCongestionControl::Bbr,
            };
            let io = OuterUdp::bind(&["127.0.0.1:51820".parse().unwrap()], 0)
                .await
                .unwrap();
            let endpoint = io.local_addr().unwrap();
            let cfg = TunnelConfig {
                host: endpoint.ip().to_string(),
                port: endpoint.port(),
                wg,
                name: "wg-test".to_string(),
            };
            let mut stack_cfg = honk_netstack::Config::new([9u8; 32]);
            stack_cfg.mtu = cfg.wg.mtu;
            stack_cfg.local_v4 = cfg.wg.local_v4;
            stack_cfg.memory_limit = budget.limit();
            stack_cfg.shared_budget = Some(Arc::clone(budget));
            let now = Instant::now();
            let stack = Stack::new(stack_cfg, now);
            let allowed = Arc::new(AllowedIps::new(&cfg.wg.allowed_ips));
            let inner = Inner {
                stack,
                tunn,
                flows: FlowMap::default(),
                warm: HashMap::new(),
                users: HashSet::new(),
                out: OutBuf::new(cfg.wg.mtu),
                ip_scratch: vec![0; usize::from(cfg.wg.mtu)],
                rx_scratch: vec![0; usize::from(u16::MAX) + WG_OVERHEAD],
                allowed: Arc::clone(&allowed),
                reserved: None,
                endpoint,
                candidates: vec![endpoint],
                candidate: 0,
                dual: io.is_v6(),
                mtu: usize::from(cfg.wg.mtu),
                out_seq: 0,
                want_handshake: false,
                handshake_at: None,
                resends: 0,
                established: false,
                dead: false,
                first_handshake: true,
                retire_when_unused: false,
                tx_since_rx: false,
                inner_rx: 0,
                idle_timeout: IDLE_TIMEOUT,
                session_lifetime: SESSION_LIFETIME,
                wake_armed: false,
                has_forced: false,
                tunn_drain_pending: false,
                pending_reply: None,
                force_expired: false,
            };
            let shared = Arc::new(Shared {
                epoch: crate::util::current_network_epoch(),
                cfg,
                inner: Mutex::new(inner),
                allowed,
                wake: Default::default(),
                state: watch::Sender::new(State::Connecting),
                flushed: watch::Sender::new(0),
                flushed_seq: AtomicU64::new(0),
                aborted_high: AtomicU64::new(0),
                aborted: Mutex::new(AbortedLog::default()),
                flushed_waiters: AtomicUsize::new(0),
                dead: AtomicBool::new(false),
                created: now,
                memory_limit: budget.limit(),
                timeout_episode: Mutex::new(None),
                resolve_due: AtomicBool::new(false),
                wait_forced_drop_hook: Mutex::new(None),
            });

            Self { shared, io, peer }
        }

        async fn connecting() -> Self {
            Self::new(&MemoryBudget::new(1 << 20), None).await
        }

        async fn established_with(bytes: usize, keepalive: Option<u16>) -> Self {
            let mut link = Self::new(&MemoryBudget::new(bytes), keepalive).await;
            {
                let mut inner = link.shared.inner.lock();
                establish(&mut inner.tunn, &mut link.peer);
                inner.established = true;
                inner.first_handshake = false;
            }
            link.shared.state.send_replace(State::Established);
            link
        }

        async fn established() -> Self {
            Self::established_with(1 << 20, None).await
        }

        fn tunnel(&self) -> Tunnel {
            Tunnel(Arc::clone(&self.shared))
        }

        fn udp(&self, observer: Option<FlowObserver>) -> WgUdpTransport {
            self.tunnel()
                .bind_udp(1, "10.0.0.1:53".parse().unwrap(), observer)
                .ok()
                .expect("tunnel alive")
                .expect("udp bind")
        }

        fn loopback(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.io.local_addr().unwrap().port()))
        }

        fn initiation(&mut self) -> Vec<u8> {
            let mut buf = [0; 256];
            match self.peer.format_handshake_initiation(&mut buf, true) {
                TunnResult::WriteToNetwork(p) => p.to_vec(),
                other => panic!("expected peer initiation, got {other:?}"),
            }
        }

        fn response(&mut self, init: &[u8]) -> Vec<u8> {
            let mut buf = [0; 256];
            match self.peer.decapsulate(None, init, &mut buf) {
                TunnResult::WriteToNetwork(p) => p.to_vec(),
                other => panic!("expected handshake response, got {other:?}"),
            }
        }

        fn respond_to_queued(&mut self) -> Vec<u8> {
            let init = {
                let mut inner = self.shared.inner.lock();
                let init = take_initiation(&inner.out);
                inner.out.clear();
                init
            };
            self.response(&init)
        }

        fn authenticate_reply(&mut self, reply: &[u8]) {
            assert_eq!(reply.len(), 92);
            assert_eq!(reply[0], HANDSHAKE_RESPONSE);
            assert!(matches!(
                self.peer.decapsulate(None, reply, &mut [0; 256]),
                TunnResult::WriteToNetwork(_)
            ));
        }
    }

    fn take_initiation(out: &OutBuf) -> Vec<u8> {
        assert_eq!(out.lens.len(), 1, "only handshake initiation emitted");
        assert_eq!(out.buf[0], 1, "expected Type-1 initiation");
        out.buf[..out.lens[0] as usize].to_vec()
    }

    fn packets(out: &OutBuf) -> impl Iterator<Item = &[u8]> {
        let mut bytes = &out.buf[..out.tail];
        out.lens
            .iter()
            .map(move |&len| bytes.split_off(..len as usize).unwrap())
    }

    struct Owner {
        rx: ReceiveBatch,
        spare: OutBuf,
        wakers: Vec<Waker>,
        next_tick: Instant,
        idle_since: Option<Instant>,
    }

    impl Owner {
        fn new(link: &Link) -> Self {
            Self {
                rx: ReceiveBatch::new(RX_MSGS, 65535),
                spare: OutBuf::new(link.shared.cfg.wg.mtu),
                wakers: Vec::new(),
                next_tick: Instant::now() + TICK,
                idle_since: None,
            }
        }

        fn step(
            &mut self,
            link: &Link,
            count: usize,
        ) -> Option<(Instant, bool, Instant, SocketAddr)> {
            drive_step(
                &link.shared,
                &mut RxBatch::new(&mut self.rx),
                count,
                &mut self.next_tick,
                &mut self.idle_since,
                &mut self.spare,
                &mut self.wakers,
            )
        }

        fn drive(&mut self, link: &Link, count: usize) -> (Instant, bool, Instant, SocketAddr) {
            self.step(link, count).expect("tunnel alive")
        }

        fn overdue(&mut self, link: &Link, age: Duration) {
            self.next_tick = Instant::now() - age;
            let (now, _, _, _) = self.drive(link, 0);
            assert!(self.next_tick > now);
        }

        async fn receive_batch(&mut self, link: &Link) -> usize {
            let socket = &link.io.socket;
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    match self.rx.receive(socket) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            #[cfg(not(any(target_os = "linux", target_os = "android")))]
                            socket.readable().await.unwrap();
                            #[cfg(any(target_os = "linux", target_os = "android"))]
                            tokio::task::yield_now().await;
                        }
                        result => return result.unwrap(),
                    }
                }
            })
            .await
            .unwrap()
        }

        async fn receive(&mut self, link: &Link, packet: &[u8]) -> SocketAddr {
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            sender.send_to(packet, link.loopback()).unwrap();
            assert_eq!(self.receive_batch(link).await, 1);
            sender.local_addr().unwrap()
        }

        fn complete(&mut self, link: &Link) {
            link.shared.record_flush(
                self.spare.first_seq,
                self.spare.last_seq,
                SendOutcome::Completed,
            );
            self.spare.clear();
        }
    }

    fn open_tcp(inner: &mut Inner, now: Instant, port: u16) -> FlowId {
        let stack = &mut inner.stack;
        let target = SocketAddr::from(([10, 0, 0, 1], port));
        let id = stack.tcp_connect(now, target).unwrap();
        let mut syn_buf = [0; 2048];
        let syn_len = stack.poll_transmit(now, &mut syn_buf).expect("SYN packet");
        let syn_ack = build_syn_ack(&syn_buf[..syn_len]);
        let _ = stack.receive(now, &syn_ack);
        while stack.poll_event().is_some() {}
        while stack.poll_transmit(now, &mut syn_buf).is_some() {}
        inner.flows.insert(id, Slot::new(1, false));
        id
    }

    fn backlog_tcp(link: &Link, first_port: u16, byte: u8) {
        let mut inner = link.shared.inner.lock();
        let now = Instant::now();
        // Open all 20 flows before queueing data so SYN handling can't consume the backlog.
        let ids: [FlowId; 20] =
            std::array::from_fn(|i| open_tcp(&mut inner, now, first_port + i as u16));
        let payload = [byte; 16 * 1024];
        for id in ids {
            let mut off = 0;
            while off < payload.len() {
                let n = inner.stack.tcp_write(id, &payload[off..]).unwrap();
                assert!(n > 0);
                off += n;
            }
        }
    }

    #[tokio::test]
    async fn fatal_expiry_in_same_turn_as_write_credit_recovery_wakes_tx_waker() {
        let budget = MemoryBudget::new(1 << 20);
        let link = Link::new(&budget, None).await;
        let shared = &link.shared;
        // Model an active but expired session without establishing a new one.
        let id = {
            let mut inner = shared.inner.lock();
            inner.established = true;
            inner.first_handshake = false;
            inner.tx_since_rx = true;
            open_tcp(&mut inner, shared.created, 443)
        };
        shared.state.send_replace(State::Established);
        let mut flow = FlowIo::from_parts(link.tunnel(), id);
        let wake_counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wake_counter));
        let mut cx = Context::from_waker(&waker);

        // Fill the flow's initial floor chunk, then exhaust the remaining shared budget so the
        // next poll_write parks solely on `slot.tx`.
        let chunk = vec![0x5a_u8; 16 * 1024];
        assert!(matches!(
            Pin::new(&mut flow).poll_write(&mut cx, &chunk),
            Poll::Ready(Ok(n)) if n > 0
        ));
        let held = budget
            .reserve(budget.limit().saturating_sub(budget.used()))
            .expect("reserve remaining shared budget");
        loop {
            match Pin::new(&mut flow).poll_write(&mut cx, &chunk) {
                Poll::Ready(Ok(n)) if n > 0 => continue,
                Poll::Pending => break,
                other => panic!("expected Pending on exhausted budget, got {other:?}"),
            }
        }
        {
            let guard = shared.inner.lock();
            let slot = guard.flows.get(&id).unwrap();
            assert!(slot.tx.is_some(), "tx waker must be registered");
            assert!(slot.rx.is_none(), "only tx waker should be registered");
        }
        assert_eq!(wake_counter.0.load(Ordering::SeqCst), 0);

        // Return shared budget credit and arm fatal ConnectionExpired for the same drive_step turn.
        drop(held);
        shared.inner.lock().force_expired = true;

        let mut owner = Owner::new(&link);
        owner.next_tick = Instant::now() - Duration::from_secs(1);
        let res = owner.step(&link, 0);
        assert!(res.is_none());
        assert!(owner.wakers.is_empty());
        assert_eq!(wake_counter.0.load(Ordering::SeqCst), 1);

        let err = match Pin::new(&mut flow).poll_write(&mut cx, &[1]) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected fatal error on re-poll, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(
            err.to_string().contains("WireGuard session expired"),
            "unexpected error: {err}"
        );
    }

    fn observed_udp(link: &Link) -> (WgUdpTransport, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_cb = Arc::clone(&hits);
        let observer = FlowObserver::new(
            FlowContext {
                flow_id: uuid::Uuid::new_v4(),
                generation: 1,
                attempt_id: None,
                lookup_id: None,
                dns_purpose: "proxy_server",
            },
            Arc::new(move |_, event| {
                if matches!(
                    event,
                    FlowEvent::Milestone {
                        milestone: Milestone::TargetRequestSent
                    }
                ) {
                    hits_cb.fetch_add(1, Ordering::SeqCst);
                }
            }),
        );
        (link.udp(Some(observer)), hits)
    }

    fn confirmed<'a>(
        udp: &'a WgUdpTransport,
        data: &'a [u8],
        admitted: Option<&'a AtomicBool>,
    ) -> Pin<Box<SendUdpFuture<'a>>> {
        Box::pin(udp.start_send(PacketSend {
            data,
            destination: None,
            current: None,
            confirmed: true,
            admitted,
        }))
    }

    fn assert_pending(mut send: Pin<&mut SendUdpFuture<'_>>) {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
    }

    fn assert_unadmitted(admitted: &AtomicBool, hits: &AtomicUsize) {
        assert!(!admitted.load(Ordering::Acquire));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    // Fill one complete sendmmsg prefix. Polling the confirmed 68-byte payload queues
    // a 128-byte ciphertext (#33) and registers a waiter before the buffer handoff.
    fn park_after_prefix<'a>(
        link: &Link,
        udp: &'a WgUdpTransport,
        admitted: &'a AtomicBool,
    ) -> (Pin<Box<SendUdpFuture<'a>>>, OutBuf) {
        {
            let Inner { out, out_seq, .. } = &mut *link.shared.inner.lock();
            for _ in 0..32 {
                assert!(push_raw(out, out_seq, None, &[0x42; 96]));
            }
        }

        let mut send = confirmed(udp, &[0xab; 68], Some(admitted));
        assert_pending(send.as_mut());
        let mut spare = OutBuf::new(1420);
        std::mem::swap(&mut link.shared.inner.lock().out, &mut spare);
        assert_eq!(spare.lens.len(), 33);
        assert_eq!(&spare.lens[..32], &[96u32; 32]);
        assert_eq!(spare.lens[32], 128);
        assert_eq!((spare.first_seq, spare.last_seq), (1, 33));
        (send, spare)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn blocked(driver: &mut Driver, prefix: usize) {
        let mut accepted = Some(prefix).filter(|&n| n > 0);
        let before = Instant::now();
        let result = driver.io.send_batches(
            &driver.spare.buf,
            &driver.spare.lens,
            &mut driver.cursor,
            |_| {
                accepted
                    .take()
                    .ok_or_else(|| io::ErrorKind::WouldBlock.into())
            },
        );
        assert!(result.is_none());
        let wait = Duration::from_secs(5);
        assert!((before + wait..=Instant::now() + wait).contains(&driver.cursor.deadline.unwrap()));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn reactor_congested_initiations_reach_both_candidates() {
        let [a, b, _] = peers();
        let peers = [a, b];
        let link = Link::connecting().await;
        link.shared
            .set_candidates(peers.iter().map(|p| p.local_addr().unwrap()).collect());
        link.shared.inner.lock().request_handshake();
        let mut first = Owner::new(&link);
        first.drive(&link, 0);
        let mut driver = Driver::new(link.shared.clone(), link.io, Weak::new());
        driver.spare = first.spare;
        blocked(&mut driver, 0);
        for delay in HANDSHAKE_RESENDS {
            link.shared.inner.lock().handshake_at = Some(Instant::now() - delay);
            driver.next_tick = Instant::now();
            assert!(driver.drive(0, &mut first.rx).unwrap().unwrap().writable);
        }
        driver.drive(libc::EPOLLOUT as u32, &mut first.rx).unwrap();
        link.shared.inner.lock().handshake_at = Some(Instant::now() - HANDSHAKE_RESENDS[1]);
        driver.next_tick = Instant::now();
        driver.drive(0, &mut first.rx).unwrap();
        let counts = peers.map(|p| {
            let mut buf = [0; 256];
            let mut count = 0;
            while let Ok(n) = p.recv(&mut buf) {
                assert_eq!((n, buf[0]), (148, 1));
                count += 1;
            }
            count
        });
        assert_eq!(counts, [2, 1], "candidate B must receive its retry");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn peers() -> [UdpSocket; 3] {
        let mut port = 0;
        [1, 2, 3].map(|n| {
            let s = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, n), port)).unwrap();
            port = s.local_addr().unwrap().port();
            s.set_nonblocking(true).unwrap();
            s
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn reactor_rx_and_timer_progress_while_first_slab_is_blocked() {
        let mut link = Link::connecting().await;
        let [a, b, c] = peers();
        let local = link.loopback();
        let udp = link.udp(None);
        let init = [link.initiation(), link.initiation()];
        assert_ne!(init[0][4..8], init[1][4..8]);
        link.shared.inner.lock().endpoint = a.local_addr().unwrap();
        let mut d = Driver::new(link.shared.clone(), link.io, Weak::new());
        let mut seq = 0;
        for _ in 0..2 {
            assert!(push_raw(&mut d.spare, &mut seq, None, b"queued"));
        }
        link.shared.inner.lock().out_seq = seq;
        blocked(&mut d, 1);
        let mut rx = ReceiveBatch::new(RX_MSGS, 65535);
        let now = Instant::now();
        d.next_tick = now;
        for (src, packet) in [(&b, &init[0]), (&c, &init[1])] {
            src.send_to(packet, local).unwrap();
            let next = d.drive(libc::EPOLLIN as u32, &mut rx).unwrap().unwrap();
            assert!(next.writable && d.next_tick > now);
            assert_eq!(d.spare.lens, [6, 6]);
            let inner = link.shared.inner.lock();
            assert_eq!(inner.endpoint, src.local_addr().unwrap());
            assert_eq!(inner.out.first_seq, 3);
            assert_eq!(inner.out.buf[0], HANDSHAKE_RESPONSE);
        }
        let result = udp.send_packet(b"new peer").await;
        d.drive(libc::EPOLLOUT as u32, &mut rx).unwrap();
        let mut buf = [0; 148];
        assert_eq!(a.recv(&mut buf).unwrap(), 6);
        for (src, packet) in [(&c, &init[1]), (&b, &init[0])] {
            assert_eq!(
                (src.recv(&mut buf).unwrap(), buf[0]),
                (92, HANDSHAKE_RESPONSE)
            );
            assert_eq!(buf[8..12], packet[4..8], "reply crossed roam boundary");
            assert_eq!(
                src.recv(&mut buf).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn reactor_failed_registration_wakes_waiter_and_unpublishes() {
        prepare().await.unwrap();
        let link = Link::established().await;
        let (udp, hits) = observed_udp(&link);
        let admitted = AtomicBool::new(false);
        let mut send = confirmed(&udp, b"pending", Some(&admitted));
        assert_pending(send.as_mut());
        let registry = Registry::new();
        let mut driver = Driver::new(link.shared.clone(), link.io, Arc::downgrade(&registry));
        let (owner, registered) = driver.completion();
        registry.stage(link.shared.clone(), owner);
        let mut state = link.shared.state.subscribe();
        let reactor = Reactor::spawn("wg-test-full", 0, RX_MSGS).unwrap();
        let lease = reactor.register(driver, link.shared.wake.clone()).unwrap();
        assert!(registered.send(lease.into()).is_ok());
        tokio::time::timeout(Duration::from_secs(2), state.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(&*state.borrow(), State::Failed(e) if e.to_string().contains("outer I/O"))
        );
        assert!(send.await.is_err());
        assert_unadmitted(&admitted, &hits);
        assert_eq!(registry.shutdown().await, 0);
        assert!(!registry.contains(&link.shared.cfg));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn concurrent_shutdown_cannot_steal_join_wakeup() {
        prepare().await.unwrap();
        let link = Link::connecting().await;
        let registry = Registry::new();
        let mut driver = Driver::new(link.shared.clone(), link.io, Arc::downgrade(&registry));
        let (owner, registered) = driver.completion();
        registry.stage(link.shared.clone(), owner.clone());
        assert!(registry.shutdown().now_or_never().is_none());
        let plane = registry.clone();
        let (polling, ready) = oneshot::channel();
        let waiter = tokio::spawn(async move {
            let mut shutdown = std::pin::pin!(plane.shutdown());
            assert!(futures_util::poll!(&mut shutdown).is_pending());
            polling.send(()).unwrap();
            shutdown.await
        });
        ready.await.unwrap();
        assert!(registry.contains(&link.shared.cfg));
        assert!(registry.shutdown().now_or_never().is_none());
        assert!(owner.join().now_or_never().is_none()); // install sweep
        let lease = owner::register(driver).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while registry.contains(&link.shared.cfg) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!waiter.is_finished() && !owner.finished());
        assert!(registered.send(lease).is_ok());
        let count = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("transient poll stole shutdown wake")
            .unwrap();
        assert_eq!(count, 0);
        assert!(owner.finished());
        assert!(!registry.contains(&link.shared.cfg));
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_flush_fails_confirmed_udp_without_setting_admitted_or_milestone() {
        // First submission's accepted count or rejection; only EMSGSIZE continues.
        for (prefix, cause) in [
            (0, libc::EMFILE),
            (0, libc::ETIMEDOUT),
            (10, libc::EMFILE),
            (0, libc::EMSGSIZE),
        ] {
            let ordinary = cause == libc::EMSGSIZE;
            let link = Link::established().await;
            let shared = &link.shared;
            let tunnel = link.tunnel();
            let (udp, milestones) = observed_udp(&link);
            let admitted = AtomicBool::new(false);
            let (send_fut, spare) = park_after_prefix(&link, &udp, &admitted);

            let mut saw_128 = false;
            let mut first = true;
            let mut cursor = SendCursor::default();
            let submit = |batch: &[&[u8]]| {
                saw_128 |= batch.iter().any(|s| s.len() == 128);
                match (ordinary, std::mem::take(&mut first)) {
                    (false, true) if prefix > 0 => Ok(prefix),
                    (true, true) => Err(io::Error::from_raw_os_error(cause)),
                    (true, false) => Ok(batch.len()),
                    _ => Err(io::ErrorKind::WouldBlock.into()),
                }
            };
            let outcome = link
                .io
                .send_batches(&spare.buf, &spare.lens, &mut cursor, submit);
            let outcome = match outcome {
                Some(done) => done,
                None if cause == libc::ETIMEDOUT => {
                    cursor.deadline = Some(Instant::now());
                    link.io
                        .send_batches(&spare.buf, &spare.lens, &mut cursor, |_| unreachable!())
                        .unwrap()
                }
                None => cursor.abandon(
                    spare.lens.len(),
                    &io::Error::from_raw_os_error(libc::EMFILE),
                ),
            };
            shared.record_flush(spare.first_seq, spare.last_seq, outcome);

            let result = send_fut.await;
            let flushed = shared.flushed_seq.load(Ordering::SeqCst);
            if ordinary {
                assert!(saw_128, "#33 must be offered after ordinary EMSGSIZE");
                assert_eq!(flushed, 33);
                result.expect("confirmed send after suffix offered");
                assert!(admitted.load(Ordering::Acquire));
                assert_eq!(milestones.load(Ordering::SeqCst), 1);
                continue;
            }
            assert!(!saw_128, "#33 must not be offered after abandonment");
            assert_unadmitted(&admitted, &milestones);
            let error = result.expect_err("confirmed send #33 must fail");
            assert_eq!(flushed, prefix as u64);
            if prefix > 0 {
                tunnel.flushed(flushed).await.unwrap();
            }
            if cause == libc::ETIMEDOUT {
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            } else {
                assert_eq!(error.raw_os_error(), Some(cause));
            }
            // A later successful batch must not cover a hole.
            shared.record_flush(34, 34, SendOutcome::Completed);
            let late = tunnel.flushed(33).await.unwrap_err();
            assert_eq!(
                (late.kind(), late.raw_os_error()),
                (error.kind(), error.raw_os_error())
            );
            tunnel.flushed(34).await.unwrap();
        }

        // Tunnel shutdown wakes waiting confirmed send promptly with RuntimeClosed.
        let link = Link::established().await;
        let (udp, milestones) = observed_udp(&link);
        let admitted = AtomicBool::new(false);
        let mut send_fut = confirmed(&udp, &[0x55; 68], Some(&admitted));
        assert_pending(send_fut.as_mut());
        link.shared.fail(Failure::Closed);
        let err = send_fut
            .await
            .expect_err("shutdown must fail waiting confirmed send");
        assert!(
            err.to_string().contains("WireGuard runtime closed"),
            "unexpected shutdown error: {err}"
        );
        assert_unadmitted(&admitted, &milestones);
    }

    #[tokio::test(start_paused = true)]
    async fn aborted_log_eviction_fails_closed_for_delayed_and_unsubscribed_waiters() {
        let link = Link::established().await;
        let shared = &link.shared;
        let tunnel = link.tunnel();
        let (udp, hits) = observed_udp(&link);
        let admitted = AtomicBool::new(false);
        let (send_fut, spare) = park_after_prefix(&link, &udp, &admitted);

        let emfile = io::Error::from_raw_os_error(libc::EMFILE);
        let abort = |count| SendCursor::default().abandon(count, &emfile);
        shared.record_flush(spare.first_seq, spare.last_seq, abort(33));
        // Evict the original hole before either a delayed or a fresh lookup.
        for n in 1..=MAX_ABORTED_RANGES as u64 {
            let ok = 32 + 2 * n;
            shared.record_flush(ok, ok, SendOutcome::Completed);
            shared.record_flush(ok + 1, ok + 1, abort(1));
        }
        assert_eq!(
            send_fut.await.unwrap_err().raw_os_error(),
            Some(libc::EMFILE)
        );
        assert_unadmitted(&admitted, &hits);
        let errno = tunnel.flushed(33).await.unwrap_err().raw_os_error();
        assert_eq!(errno, Some(libc::EMFILE));
    }

    #[tokio::test]
    async fn drive_step_enforces_64_packet_lock_hold_bound_for_tx_and_fused_rx_tx() {
        let link = Link::established_with(16 << 20, None).await;
        backlog_tcp(&link, 4000, 0x7a);
        let mut owner = Owner::new(&link);
        let (_, more, _, _) = owner.drive(&link, 0);
        assert_eq!(owner.spare.lens.len(), BATCH, "TX-only lock hold");
        assert!(more, "more work remains after hitting BATCH");
        owner.spare.clear();

        // Charge actual socket input against the same budget as TCP output.
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..16 {
            sender.send_to(&[0; 32], link.loopback()).unwrap();
        }
        let rx_count = owner.receive_batch(&link).await;
        assert!(rx_count > 0 && rx_count <= 16);
        let (_, more, _, _) = owner.drive(&link, rx_count);
        assert!(rx_count + owner.spare.lens.len() <= BATCH);
        assert_eq!(owner.spare.lens.len(), BATCH - rx_count);
        assert!(more, "more TX work remains after hitting remaining budget");
    }

    #[tokio::test]
    async fn drive_step_bounds_timer_keepalive_plus_active_flows_to_64_packets() {
        let link = Link::established_with(16 << 20, Some(1)).await;
        backlog_tcp(&link, 9100, 0x7b);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let mut owner = Owner::new(&link);
        owner.next_tick = Instant::now() - Duration::from_secs(1);
        let (_, more, _, _) = owner.drive(&link, 0);
        assert_eq!(owner.spare.lens.len(), BATCH, "keepalive + stack pulls");
        assert_eq!(owner.spare.buf[0], DATA_PACKET);
        assert_eq!(owner.spare.lens[0], 32, "first output must be keepalive");
        assert!(more, "remaining TCP segments must set more=true");
    }

    #[tokio::test(start_paused = true)]
    async fn confirmed_udp_send_without_fresh_session_never_borrows_initiation_seq() {
        let mut link = Link::connecting().await;
        let (udp, hits) = observed_udp(&link);
        let admitted = AtomicBool::new(false);
        let mut send = confirmed(&udp, &[0xcd; 68], Some(&admitted));
        assert_pending(send.as_mut());
        assert_unadmitted(&admitted, &hits);

        // Neither the initiation (#1) nor the keepalive (#2) can confirm the send.
        let mut owner = Owner::new(&link);
        owner.drive(&link, 0);
        let init = take_initiation(&owner.spare);
        owner.complete(&link);
        assert_pending(send.as_mut());
        assert_unadmitted(&admitted, &hits);

        let response = link.response(&init);
        owner.receive(&link, &response).await;
        owner.drive(&link, 1);
        assert_eq!(owner.spare.lens.len(), 1, "only keepalive before sealing");
        owner.complete(&link);
        assert_pending(send.as_mut());
        assert_unadmitted(&admitted, &hits);

        // The real Type-4 packet is sealed but not yet flushed.
        owner.drive(&link, 0);
        assert_eq!(owner.spare.lens.len(), 1);
        assert_eq!(owner.spare.buf[0], DATA_PACKET);
        assert_eq!((owner.spare.first_seq, owner.spare.last_seq), (3, 3));
        assert_pending(send.as_mut());
        assert_unadmitted(&admitted, &hits);

        owner.complete(&link);
        send.await
            .expect("confirmed send after Type-4 ciphertext flush");
        assert!(admitted.load(Ordering::Acquire));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_pre_send_renewal_does_not_turn_idle_expiry_into_node_failure() {
        let link = Link::connecting().await;
        let shared = &link.shared;
        let tunnel = link.tunnel();
        tunnel.attach(1);
        tunnel.attach(2);
        let udp = link.udp(None);
        {
            let mut send = confirmed(&udp, &[0xab; 64], None);
            assert_pending(send.as_mut());
            // Cancel before anything is sealed or sent.
        }

        {
            let mut inner = shared.inner.lock();
            assert_eq!(inner.out_seq, 0, "cancelled pre-send wait emitted nothing");
            assert!(!inner.tx_since_rx);
            assert!(inner.want_handshake);
            inner.force_expired = true;
        }

        let mut owner = Owner::new(&link);
        owner.next_tick = Instant::now() - Duration::from_secs(1);
        let step = owner.step(&link, 0);
        assert!(step.is_some(), "idle expiry must not stop the tunnel");
        assert!(!shared.is_dead());
        assert!(!matches!(*shared.state.borrow(), State::Failed(_)));
        assert_eq!(owner.spare.lens.len(), 1, "fresh initiation must be queued");
        assert_eq!(owner.spare.buf[0], 1);
        assert!(
            shared.inner.lock().tx_since_rx,
            "actually sent initiation marks an active unanswered attempt"
        );
        owner.spare.clear();

        // Control: once an active attempt/traffic actually went out (`tx_since_rx == true`),
        // a subsequent ConnectionExpired with an active flow must still fail the tunnel.
        shared.inner.lock().force_expired = true;
        owner.next_tick = Instant::now() - Duration::from_secs(1);
        let fatal_step = owner.step(&link, 0);
        assert!(
            fatal_step.is_none(),
            "expiry after an actually sent attempt must fail the tunnel"
        );
        assert!(shared.is_dead());
        assert!(matches!(*shared.state.borrow(), State::Failed(_)));
        assert!(owner.spare.is_empty());
    }

    fn assert_runtime_closed(result: Poll<io::Result<()>>) {
        let err = match result {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected RuntimeClosed error, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<RuntimeClosed>())
                .is_some(),
            "expected RuntimeClosed source, got {err:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn close_scope_wakes_confirmed_udp_sender_in_renewal_and_flush_waits() {
        fn check_close(link: Link, sealed: u64) {
            let shared = &link.shared;
            let tunnel = link.tunnel();
            tunnel.attach(1);
            tunnel.attach(2);
            let udp = link.udp(None);
            let wake_counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&wake_counter));
            let mut cx = Context::from_waker(&waker);
            let admitted = AtomicBool::new(false);
            let mut send = confirmed(&udp, &[0x55; 48], Some(&admitted));

            assert!(send.as_mut().poll(&mut cx).is_pending());
            assert_eq!(shared.inner.lock().out_seq, sealed);
            assert_eq!(
                shared.flushed_waiters.load(Ordering::SeqCst),
                sealed as usize
            );
            assert_eq!(wake_counter.0.load(Ordering::SeqCst), 0);
            assert!(!admitted.load(Ordering::Acquire));
            shared.close_scope(1);
            assert!(wake_counter.0.load(Ordering::SeqCst) >= 1);
            assert!(!shared.is_dead(), "scope 2 must keep shared tunnel alive");
            assert_runtime_closed(send.as_mut().poll(&mut cx));
            assert!(!admitted.load(Ordering::Acquire));
            assert!(!shared.is_dead());
            assert_eq!(shared.flushed_waiters.load(Ordering::SeqCst), 0);
        }

        check_close(Link::connecting().await, 0); // waiting for renewal
        check_close(Link::established().await, 1); // sealed, waiting for flush
    }

    fn check_concurrent_close(link: Link, sealed: usize, cancel: Option<usize>, same_waker: bool) {
        let shared = &link.shared;
        link.tunnel().attach(1);
        link.tunnel().attach(2);
        let (udp, hits) = observed_udp(&link);
        let admitted = [AtomicBool::new(false), AtomicBool::new(false)];
        let mut sends = admitted
            .each_ref()
            .map(|flag| Some(confirmed(&udp, &[0x55; 48], Some(flag))));
        let mut wakes = [(); 2].map(|_| Arc::new(CountingWaker(AtomicUsize::new(0))));
        if same_waker {
            wakes[1] = Arc::clone(&wakes[0]);
        }
        let wakers = wakes.each_ref().map(|wake| Waker::from(Arc::clone(wake)));
        let old = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let old_waker = Waker::from(Arc::clone(&old));
        let first = sends[0].as_mut().unwrap();
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&old_waker))
                .is_pending()
        );
        for (send, waker) in sends.iter_mut().zip(&wakers) {
            let mut cx = Context::from_waker(waker);
            assert!(send.as_mut().unwrap().as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(shared.inner.lock().out_seq, sealed as u64);
        assert_eq!(shared.flushed_waiters.load(Ordering::SeqCst), sealed);
        if let Some(index) = cancel {
            drop(sends[index].take());
        }
        assert!(wakes.iter().all(|wake| wake.0.load(Ordering::SeqCst) == 0));
        shared.close_scope(1);
        assert!(!shared.is_dead(), "scope 2 must keep the tunnel alive");
        assert_eq!(old.0.load(Ordering::SeqCst), 0, "stale waker");
        let counts = wakes.each_ref().map(|wake| wake.0.load(Ordering::SeqCst));
        for (i, send) in sends.iter_mut().enumerate() {
            if let Some(send) = send {
                assert!(counts[i] > 0, "sender {i} missed close: wakes={counts:?}");
                assert_runtime_closed(send.as_mut().poll(&mut Context::from_waker(&wakers[i])));
            } else if !same_waker {
                assert_eq!(counts[i], 0, "cancelled sender was woken");
            }
            assert_unadmitted(&admitted[i], &hits);
        }
        assert_eq!(shared.flushed_waiters.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_confirmed_close_during_renewal_and_flush() {
        for (cancel, shared) in [
            (None, false),
            (Some(1), false),
            (Some(0), false),
            (Some(1), true),
            (Some(0), true),
        ] {
            check_concurrent_close(Link::connecting().await, 0, cancel, shared);
            check_concurrent_close(Link::established().await, 2, cancel, shared);
        }
    }

    #[tokio::test]
    async fn renewal_select_and_concurrent_fail_closed_do_not_deadlock() {
        use std::sync::Barrier;

        let link = Link::connecting().await;
        let shared = &link.shared;
        link.tunnel().attach(1);
        let udp = link.udp(None);

        let wake_counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wake_counter));
        let admitted = Arc::new(AtomicBool::new(false));
        let admitted_poller = Arc::clone(&admitted);
        let (parked_tx, parked_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        let (poll_tx, poll_rx) = std::sync::mpsc::channel();

        let poller = std::thread::spawn(move || {
            let payload = [0x66u8; 48];
            let mut cx = Context::from_waker(&waker);
            let mut send_fut = confirmed(&udp, &payload, Some(&admitted_poller));
            // Park the confirmed sender inside the renewal `tokio::select!`.
            assert!(matches!(send_fut.as_mut().poll(&mut cx), Poll::Pending));
            parked_tx.send(()).unwrap();
            go_rx.recv().unwrap();
            let res = send_fut.as_mut().poll(&mut cx);
            let _ = poll_tx.send(res);
        });

        parked_rx.recv().unwrap();

        // Synchronize the losing `WaitForced::drop` against a concurrent `fail_locked(Closed)`
        // that holds `Inner` while taking the `state` watch write lock.
        let entered_drop = Arc::new(Barrier::new(2));
        let writer_holds_inner = Arc::new(Barrier::new(2));
        {
            let entered = Arc::clone(&entered_drop);
            let holds = Arc::clone(&writer_holds_inner);
            *shared.wait_forced_drop_hook.lock() = Some(Box::new(move || {
                entered.wait();
                holds.wait();
            }));
        }

        // Make `state.wait_for(...)` win while the flow is not yet forced.
        shared.state.send_replace(State::Established);

        let writer_shared = Arc::clone(shared);
        let (writer_done_tx, writer_done_rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            entered_drop.wait();
            let mut guard = writer_shared.inner.lock();
            writer_holds_inner.wait();
            writer_shared.fail_locked(&mut guard, Failure::Closed);
            drop(guard);
            let _ = writer_done_tx.send(());
        });

        go_tx.send(()).unwrap();

        writer_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("fail_locked deadlocked against watch::Ref held across WaitForced::drop");
        let poll_result = poll_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("send_confirmed poll deadlocked against fail_locked");
        writer.join().unwrap();
        poller.join().unwrap();

        assert_runtime_closed(poll_result);
        assert!(!admitted.load(Ordering::Acquire));
    }

    fn queue_ipv4(link: &Link, count: u8) {
        let mut packet = [0u8; 96];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&96u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        let mut inner = link.shared.inner.lock();
        for tag in 0..count {
            packet[28] = tag;
            inner.ip_scratch[..packet.len()].copy_from_slice(&packet);
            let seq = inner.seal(packet.len()).expect("seal before renewal");
            assert_eq!(seq, None, "queued packet #{tag} must not return a data seq");
        }
    }

    async fn renew_queued(link: &mut Link) -> Owner {
        let response = link.respond_to_queued();
        let mut owner = Owner::new(link);
        owner.receive(link, &response).await;
        let (_, more, _, _) = owner.drive(link, 1);
        let sent = owner.spare.lens.len();
        assert!(sent <= BATCH);
        assert_eq!(sent, BATCH - 1, "1 RX + 1 keepalive + 62 queued");
        assert!(more, "deferred queued packets must set more=true");
        assert!(link.shared.inner.lock().tunn_drain_pending);
        owner
    }

    fn decrypt(peer: &mut Tunn, out: &mut OutBuf, mut inspect: impl FnMut(&[u8])) {
        let mut buf = [0; 2048];
        for packet in packets(out) {
            match peer.decapsulate(None, packet, &mut buf) {
                TunnResult::Done => {} // keepalive
                TunnResult::WriteToTunnelV4(plain, _) => inspect(plain),
                other => panic!("unexpected peer result: {other:?}"),
            }
        }
        out.clear();
    }

    #[tokio::test]
    async fn session_renewal_queued_drain_respects_64_packet_lock_bound_without_drops() {
        let mut link = Link::connecting().await;
        queue_ipv4(&link, 65);
        let mut owner = renew_queued(&mut link).await;
        let mut tags = Vec::new();
        let mut collect = |plain: &[u8]| {
            assert_eq!(plain.len(), 96);
            tags.push(plain[28]);
        };
        decrypt(&mut link.peer, &mut owner.spare, &mut collect);

        let (_, more, _, _) = owner.drive(&link, 0);
        assert_eq!(owner.spare.lens.len(), 3);
        assert!(!more);
        assert!(!link.shared.inner.lock().tunn_drain_pending);
        decrypt(&mut link.peer, &mut owner.spare, collect);
        assert_eq!(tags, (0..65u8).collect::<Vec<_>>());
    }

    // Saturate both the application and control portions of the buffer. A new
    // authenticated reply now has to survive the buffer swap.
    async fn fill_output(link: &Link, payload: &[u8]) -> WgUdpTransport {
        let udp = link.udp(None);
        for _ in 0..MAX_APP_OUT_PACKETS {
            udp.send_packet(payload).await.unwrap();
        }
        let err = udp
            .send_packet(payload)
            .await
            .expect_err("257th app UDP send");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        let mut inner = link.shared.inner.lock();
        let Inner {
            out,
            out_seq,
            reserved,
            ..
        } = &mut *inner;
        assert_eq!(out.lens.len(), MAX_APP_OUT_PACKETS);
        assert!(out.has_room(MIN_REGION), "control reserve");
        for _ in 0..CONTROL_RESERVE_SLOTS {
            assert!(push_raw(out, out_seq, *reserved, &[0; 32]));
        }
        assert_eq!(out.lens.len(), MAX_OUT_PACKETS);
        assert!(!out.has_room(1));
        udp
    }

    async fn defer_peer_reply(link: &mut Link, payload: &[u8]) -> (Owner, WgUdpTransport) {
        let udp = fill_output(link, payload).await;
        let init = link.initiation();
        let mut owner = Owner::new(link);
        let sender = owner.receive(link, &init).await;
        let old = link.tunnel().endpoint();
        let (_, more, _, endpoint) = owner.drive(link, 1);
        assert_eq!(endpoint, old, "existing data keeps its destination");
        assert_eq!(link.tunnel().endpoint(), sender);
        assert_eq!(owner.spare.lens.len(), MAX_OUT_PACKETS);
        let responses = packets(&owner.spare)
            .filter(|p| p.len() == 92 && p[0] == HANDSHAKE_RESPONSE)
            .count();
        assert_eq!(responses, 0);
        assert!(more, "retained handshake reply must set more=true");
        assert!(link.shared.inner.lock().pending_reply.is_some());
        owner.spare.clear();
        (owner, udp)
    }

    fn assert_drained(link: &Link) {
        let inner = link.shared.inner.lock();
        assert!(inner.pending_reply.is_none());
        assert!(!inner.tunn_drain_pending);
    }

    #[tokio::test]
    async fn authenticated_handshake_reply_is_preserved_when_out_buf_is_full() {
        let mut link = Link::established().await;
        let (mut owner, _udp) = defer_peer_reply(&mut link, &[7; 20]).await;
        let (_, more, _, _) = owner.drive(&link, 0);
        let actual = owner.spare.lens.len();
        assert_eq!(actual, 1, "retained Type-2 response must flush");
        assert!(!more);
        assert_drained(&link);
        link.authenticate_reply(packets(&owner.spare).next().unwrap());
    }

    async fn refill(udp: &WgUdpTransport, payload: &[u8], expected: usize) {
        for _ in 0..expected {
            udp.send_packet(payload).await.unwrap();
        }
        let kind = udp.send_packet(payload).await.unwrap_err().kind();
        assert_eq!(kind, io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn pending_reply_and_tick_advance_under_sustained_app_udp_refill() {
        let mut link = Link::established().await;
        let payload = [0x33; 20];
        let (mut owner, udp) = defer_peer_reply(&mut link, &payload).await;
        for round in 1..=8 {
            // The first refill reserves an extra slot for the queued-drain probe.
            let expected = if round == 1 {
                MAX_APP_OUT_PACKETS - 1
            } else {
                MAX_APP_OUT_PACKETS
            };
            refill(&udp, &payload, expected).await;
            owner.overdue(&link, Duration::from_secs(1));
            if round == 1 {
                assert_eq!(owner.spare.lens.len(), expected + 1);
                assert_drained(&link);
                link.authenticate_reply(packets(&owner.spare).nth(expected).unwrap());
            } else {
                assert_eq!(owner.spare.lens.len(), MAX_APP_OUT_PACKETS);
            }
            owner.spare.clear();
        }
    }

    #[tokio::test]
    async fn pending_reply_takes_priority_over_due_keepalive_and_both_fit_in_reserved_slots() {
        let mut link = Link::established_with(1 << 20, Some(1)).await;
        let payload = [0x44; 20];
        let (mut owner, udp) = defer_peer_reply(&mut link, &payload).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let expected = MAX_APP_OUT_PACKETS - 1;
        refill(&udp, &payload, expected).await;
        owner.overdue(&link, Duration::from_secs(1));
        assert_eq!(owner.spare.lens.len(), expected + CONTROL_RESERVE_SLOTS);
        assert_drained(&link);

        // The retained Type-2 must precede the due persistent keepalive.
        let mut control = packets(&owner.spare).skip(expected);
        let reply = control.next().unwrap();
        let keepalive = control.next().unwrap();
        assert_eq!(keepalive.len(), 32);
        assert_eq!(keepalive[0], DATA_PACKET);
        link.authenticate_reply(reply);
    }

    #[tokio::test]
    async fn deferred_renewal_drain_progresses_under_sustained_full_mtu_udp_refill() {
        async fn run_case(queued_payload_len: usize, expected_drain_rounds: usize) {
            let mut link = Link::connecting().await;
            let udp = link.udp(None);
            assert_eq!(udp.max_payload_size(), 1392);
            let mut queued = vec![0x5a; queued_payload_len];
            queued[1] = 0xaa;
            for tag in 0..65u8 {
                queued[0] = tag;
                udp.send_packet(&queued).await.unwrap();
            }

            let mut owner = renew_queued(&mut link).await;
            let mut tags = Vec::new();
            let mut full_refill_seen = 0;
            let mut collect = |peer: &mut Tunn, out: &mut OutBuf| {
                let before = tags.len();
                decrypt(peer, out, |plain| {
                    if plain.len() == 28 + queued_payload_len && plain[29] == 0xaa {
                        tags.push(plain[28]);
                    } else {
                        assert_eq!(plain.len(), 1420);
                        assert_eq!(plain[28], 0xee);
                        assert_eq!(plain[29], 0x55);
                        full_refill_seen += 1;
                    }
                });
                tags.len() - before
            };
            assert_eq!(collect(&mut link.peer, &mut owner.spare), 62);

            let mut payload = [0xee; 1392];
            payload[1] = 0x55;
            let mut deferred_delivered = 0;
            let mut drain_finished_round = None;
            for round in 1..=8 {
                let pending_before = link.shared.inner.lock().tunn_drain_pending;
                refill(&udp, &payload, if pending_before { 63 } else { 64 }).await;
                owner.overdue(&link, TICK);
                let drained = collect(&mut link.peer, &mut owner.spare);
                deferred_delivered += drained;
                let pending_after = link.shared.inner.lock().tunn_drain_pending;
                if pending_before && !pending_after {
                    drain_finished_round = Some(round);
                }
            }
            assert_eq!(deferred_delivered, 3, "no quiet turn needed");
            assert_eq!(drain_finished_round, Some(expected_drain_rounds));
            assert!(!link.shared.inner.lock().tunn_drain_pending);
            assert_eq!(tags, (0..65u8).collect::<Vec<_>>());
            assert!(full_refill_seen >= 8 * 63);
        }

        // Three short packets fit immediately. Full-sized ones need three rounds
        // plus a fourth to observe the empty queue and release the reservation.
        run_case(68, 1).await;
        run_case(1392, 4).await;
    }

    // Receive each real handshake independently. Present one known segmented
    // prefix and those plain packets to production drain_rx_locked as one batch.
    async fn drain_after_fillers<const N: usize>(
        link: &Link,
        fillers: usize,
        handshakes: [Vec<u8>; N],
    ) -> usize {
        let mut owner = Owner::new(link);
        let mut plain = Vec::with_capacity(N);
        for mut packet in handshakes {
            let peer = owner.receive(link, &packet).await;
            let (src, data) = owner.rx.single_segment_mut(0).expect("plain handshake");
            assert_eq!(src, peer);
            packet.copy_from_slice(data);
            plain.push((src, packet));
        }
        let count = 1 + N;
        let mut rx = RxBatch::new(&mut owner.rx);
        rx.stage(fillers, plain);
        let segments: usize = (0..count)
            .map(|i| {
                if rx.single_segment_mut(i).is_some() {
                    1
                } else {
                    rx.buffer_segments_mut(i).1.count()
                }
            })
            .sum();
        assert_eq!(segments, fillers + N);

        // A relock refreshes the timestamp; an unsplit hold must retain it.
        let before = Instant::now() - Duration::from_secs(1);
        let mut now = before;
        let shared = &link.shared;
        let (guard, units) = drain_rx_locked(
            shared,
            shared.inner.lock(),
            &mut now,
            &mut rx,
            count,
            &mut owner.wakers,
        )
        .expect("tunnel alive");
        drop(guard);
        wake_all(&mut owner.wakers);
        assert_eq!(now > before, matches!(fillers, 63 | 61));
        units
    }

    #[tokio::test]
    async fn drain_rx_locked_relocks_before_64th_segment_so_reply_never_exceeds_64_in_one_hold() {
        for fillers in [63, 62] {
            let mut link = Link::connecting().await;
            queue_ipv4(&link, 1);
            let response = link.respond_to_queued();
            let units = drain_after_fillers(&link, fillers, [response]).await;
            let inner = link.shared.inner.lock();
            assert!(units <= BATCH);
            assert_eq!(inner.out.lens.first(), Some(&32), "keepalive first");
            if fillers == 63 {
                assert_eq!(units, 3);
                assert_eq!(inner.out.lens.len(), 2);
                assert!(!inner.tunn_drain_pending);
            } else {
                assert_eq!(units, BATCH, "62 fillers + response + keepalive");
                assert_eq!(inner.out.lens.len(), 1);
                assert!(inner.tunn_drain_pending, "queued data must defer");
            }
        }
    }

    #[tokio::test]
    async fn deferred_reply_charges_budget_and_relocks_before_exceeding_64() {
        for fillers in [61, 60] {
            let mut link = Link::established().await;
            let _udp = fill_output(&link, &[9; 20]).await;
            let first = link.initiation();
            let second = link.initiation();
            let index: [u8; 4] = second[4..8].try_into().unwrap();
            assert_ne!(first[4..8], index);
            let units = drain_after_fillers(&link, fillers, [first, second]).await;
            if fillers == 61 {
                assert_eq!(units, 2);
            } else {
                assert_eq!(units, BATCH);
            }
            let inner = link.shared.inner.lock();
            assert_eq!(inner.out.lens.len(), MAX_OUT_PACKETS);
            let reply = inner.pending_reply.as_ref().expect("retained reply");
            assert_eq!(reply.len(), 92);
            assert_eq!(reply[0], HANDSHAKE_RESPONSE);
            assert_eq!(reply[8..12], index);
        }
    }
}
