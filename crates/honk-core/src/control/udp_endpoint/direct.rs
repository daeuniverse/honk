//! The device owner drives UDP sockets; producers only register and enqueue.

#[cfg(target_os = "linux")]
mod ring;

#[cfg(target_os = "linux")]
pub(super) use ring::Native;

use super::*;
use crate::control::netstack::{DirectRelayFence, DirectRelayLease, PacketScope};
use driver::{DirectUdpFlow, DriverLaunch};
use futures::future::Abortable;
use futures::task::AtomicWaker;
use honk_io::epoll::{EpollFd, WATCH_BYTES};
use honk_io::udp::{BatchGrant, Buffer, MAX_RECEIVE as BUFFERS, MAX_SEND as TURN};
use honk_io::{BackendKind, OwnerKind};
use honk_outbound::proxy::direct::DirectUdpCandidate;
use honk_quota::{MemoryBudget, MemoryReservation};
use std::collections::VecDeque;
use std::os::fd::AsRawFd;
use std::sync::Weak;
use std::sync::atomic::AtomicU8;
use std::task::{Context, Wake, Waker};

pub(crate) const UDP_INDEX_BIT: u64 = 1 << 31;
const UDP_CTRL_BIT: u64 = 1 << 29;
pub(super) const CTRL: u8 = 4;
const ERROR: u8 = 8;
const TURN_BYTES: usize = 256 << 10;
pub(super) const READ: u8 = 1;
pub(super) const WRITE: u8 = 2;

pub(super) struct Turn {
    pub now: Instant,
    pub ns: i64,
    pub packets: usize,
    pub bytes: usize,
}

#[derive(Default)]
pub(super) struct Buffers {
    pub free: Vec<Buffer>,
    pub waiting: Vec<Waker>,
}

impl Buffers {
    fn reserve(
        budget: &Arc<MemoryBudget>,
        cap: Option<&Arc<MemoryBudget>>,
        slots: usize,
        bare: bool,
    ) -> Option<BatchGrant> {
        let waiters = slots.checked_mul(size_of::<Waker>())?;
        let tiers: &[usize] = if bare { &[4, 1] } else { &[BUFFERS, 8, 4, 1] };
        tiers.iter().copied().find_map(|count| {
            BatchGrant::reserve(
                |n| reserve_with_cap(budget, cap, n),
                count,
                budget::RECEIVE_BYTES,
                waiters,
            )
        })
    }

    pub fn recycle(&mut self, buffer: Buffer) {
        self.free.push(buffer);
        for waker in self.waiting.drain(..) {
            waker.wake();
        }
    }
}

use honk_io::reactor::ReactorWake;
struct Doorbells([Option<Arc<ReactorWake>>; TURN]);
impl Drop for Doorbells {
    fn drop(&mut self) {
        let _kicks = ReactorWake::wake_batch(&self.0);
        #[cfg(all(test, target_os = "linux"))]
        tests::turns::record_bells(&self.0, _kicks);
    }
}
pub(super) trait ReactorFlow {
    fn dirty(&mut self) -> Option<Arc<ReactorWake>> {
        None
    }
    fn service(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> bool;
    fn deadline(&self) -> Option<Instant>;
    fn recycle(&mut self, buffers: &mut Buffers);
    fn cancel(&mut self);
    #[cfg(target_os = "linux")]
    fn direct_mut(&mut self) -> &mut DirectUdpFlow {
        unreachable!("only Direct flows use the ring")
    }
}

#[derive(Default)]
struct Slot {
    generation: u32,
    signal: Weak<Signal>,
    // Keep the transitive endpoint/pool graph out of callers' Send proofs.
    flow: Option<Box<dyn ReactorFlow + Send>>,
    deadline: Option<Instant>,
    queued: bool,
}

struct Table {
    slots: Box<[Slot]>,
    free: Vec<usize>,
    ready: VecDeque<usize>,
    closed: bool,
    buffer_credit: Option<Arc<MemoryCharge>>,
    buffers: Option<Buffers>,
}

pub(crate) struct Queue {
    epoll: Arc<EpollFd>,
    backend: BackendKind,
    #[cfg(all(test, target_os = "linux"))]
    probe_errno: Option<i32>,
    rx_buffers: u8,
    tag: u64,
    fence: Arc<DirectRelayFence>,
    budget: Arc<MemoryBudget>,
    wake: AtomicWaker,
    table: Mutex<Table>,
    occupied: AtomicUsize,
    _memory: MemoryCharge,
}

/// Driver totals count prefixes accepted by the socket, not pending SQEs or remote deliveries.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirectUdpCounters {
    pub send_batches: u64,
    pub submitted_packets: u64,
    pub gso_batches: u64,
    pub gso_packets: u64,
    pub retry_1ms_eagain: u64,
    pub retry_1ms_ebusy: u64,
    pub retry_skipped: u64,
}

impl DirectUdpCounters {
    pub(super) fn submitted(&mut self, n: usize, segmented: bool) {
        self.send_batches = self.send_batches.saturating_add(1);
        self.submitted_packets = self.submitted_packets.saturating_add(n as u64);
        if segmented && n > 1 {
            self.gso_batches = self.gso_batches.saturating_add(1);
            self.gso_packets = self.gso_packets.saturating_add(n as u64);
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn merge(&mut self, other: Self) {
        self.send_batches = self.send_batches.saturating_add(other.send_batches);
        self.submitted_packets = self
            .submitted_packets
            .saturating_add(other.submitted_packets);
        self.gso_batches = self.gso_batches.saturating_add(other.gso_batches);
        self.gso_packets = self.gso_packets.saturating_add(other.gso_packets);
        self.retry_1ms_eagain = self.retry_1ms_eagain.saturating_add(other.retry_1ms_eagain);
        self.retry_1ms_ebusy = self.retry_1ms_ebusy.saturating_add(other.retry_1ms_ebusy);
        self.retry_skipped = self.retry_skipped.saturating_add(other.retry_skipped);
    }
}

pub(super) struct Drive<'a> {
    pub sent_established: bool,
    pub counts: &'a mut DirectUdpCounters,
    pub buffers: &'a mut Buffers,
    #[cfg(target_os = "linux")]
    pub native: Option<&'a mut Native>,
    pub tun_reply: Option<crate::control::netstack::TunReplyCtx<'a>>,
}

pub(crate) struct DirectUdpReactor {
    #[cfg(target_os = "linux")]
    native: Option<ring::Owner>,
    queue: Arc<Queue>,
    buffers: Option<Buffers>,
    deadline: Option<Instant>,
}

pub(super) struct Signal {
    queue: Weak<Queue>,
    index: usize,
    generation: u32,
    interest: AtomicU8,
    stopped: AtomicBool,
    aborted: AtomicBool,
    // Bulk credit can retain a Waker after the watch and its slot are recycled.
    _memory: MemoryCharge,
}

impl Signal {
    pub(super) fn install(
        &self,
        flow: impl FnOnce() -> Box<dyn ReactorFlow + Send>,
    ) -> io::Result<()> {
        let queue = self.queue.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
        let mut table = queue.table.lock();
        if table.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        table.slots[self.index].flow = Some(flow());
        drop(table);
        self.schedule();
        Ok(())
    }
    fn schedule(&self) {
        let Some(q) = self.queue.upgrade() else {
            return;
        };
        let mut table = q.table.lock();
        let slot = &mut table.slots[self.index];
        if slot.generation == self.generation
            && slot.signal.strong_count() != 0
            && !std::mem::replace(&mut slot.queued, true)
        {
            let wake = table.ready.is_empty();
            table.ready.push_back(self.index);
            if wake && let Some(w) = q.wake.take() {
                drop(table);
                honk_outbound::proxy::notify_local(w);
            }
        }
    }
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.schedule();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.schedule();
    }
}

pub(super) struct Watch {
    queue: Arc<Queue>,
    pub(super) signal: Arc<Signal>,
    _memory: MemoryCharge,
}

impl Watch {
    pub(super) fn start(&self, lease: DirectRelayLease, tasks: &mut TaskRegistry) -> Option<Start> {
        self.queue
            .supervise(&self.signal, lease, tasks, None, || Ok(()))
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        let mut table = self.queue.table.lock();
        let i = self.signal.index;
        let slot = &mut table.slots[i];
        slot.signal = Weak::new();
        slot.deadline = None;
        if std::mem::take(&mut slot.queued) {
            table.ready.retain(|&v| v != i);
        }
        if self.signal.generation < 0xff_ffff {
            table.free.push(i);
        }
        self.queue.occupied.fetch_sub(1, Ordering::Release);
    }
}

pub(super) struct Start {
    _fence: DirectRelayLease,
    _joined: oneshot::Sender<()>,
}

pub(in crate::control) struct Socket {
    // Last close removes the kernel watch before its slot is released. The socket is never dup'd.
    candidate: DirectUdpCandidate,
    destination: socket2::SockAddr,
    start: Mutex<Option<Start>>,
    pub(super) watch: Watch,
}

impl Queue {
    pub(in crate::control) fn register(
        self: &Arc<Self>,
        candidate: DirectUdpCandidate,
        pool: &UdpEndpointPool,
        terminal: Option<&observation::SharedTerminal>,
    ) -> Result<Arc<Socket>, DirectUdpCandidate> {
        #[cfg(all(test, feature = "embedded", target_os = "linux"))]
        if crate::control::packet_endpoint::tests::udp::unreachable::reject_registration(&candidate)
        {
            return Err(candidate);
        }
        let mut drivers = pool.drivers.lock();
        while let Some(result) = drivers.try_join_next() {
            if let Err(error) = result {
                tracing::debug!(%error, "UDP driver join failed");
            }
        }
        let bytes = DirectUdpFlow::memory_bytes(usize::from(self.rx_buffers)) + size_of::<Socket>();
        let udp = candidate.socket();
        let registered = self.watch(udp, None, pool, &mut drivers, bytes, terminal);
        let Some((watch, start)) = registered else {
            return Err(candidate);
        };
        Ok(Arc::new(Socket {
            destination: candidate.target().into(),
            candidate,
            start: Mutex::new(Some(start)),
            watch,
        }))
    }
    fn source_bytes(&self) -> Option<usize> {
        (self.backend == BackendKind::Epoll)
            .then(driver::proxy_source::LocalProxySource::memory_bytes)
    }
    pub(super) fn register_source(
        self: &Arc<Self>,
        candidate: &honk_outbound::proxy::NativeUdpSource,
        pool: &UdpEndpointPool,
        tasks: &mut TaskRegistry,
    ) -> Option<(Watch, Start)> {
        let bytes = self.source_bytes()?;
        let (udp, tcp) = (candidate.socket(), candidate.control());
        self.watch(udp, tcp, pool, tasks, bytes, None)
    }
    pub(super) fn register_local(
        self: &Arc<Self>,
        pool: &UdpEndpointPool,
    ) -> Option<(Watch, DirectRelayLease)> {
        self.reserve(pool, self.source_bytes()?, 0, |_, lease| Some(lease))
    }
    fn reserve<T>(
        self: &Arc<Self>,
        pool: &UdpEndpointPool,
        bytes: usize,
        watches: usize,
        install: impl FnOnce(&Arc<Signal>, DirectRelayLease) -> Option<T>,
    ) -> Option<(Watch, T)> {
        let fence = self.fence.try_join_lease()?;
        let reserve = |n| reserve_with_cap(&self.budget, pool.live_cap.as_ref(), n);
        let memory = reserve(bytes + watches * WATCH_BYTES + size_of::<[usize; 6]>())?;
        let signal_memory = reserve(size_of::<Signal>() + size_of::<[usize; 2]>())?;
        let mut table = self.table.lock();
        let &index = table.free.last().filter(|_| !table.closed)?;
        let buffer_credit = if watches != 0 && table.buffer_credit.is_none() {
            Some(Buffers::reserve(
                &self.budget,
                pool.live_cap.as_ref(),
                table.slots.len(),
                pool.bare_idle.is_some(),
            )?)
        } else {
            None
        };
        let generation = table.slots[index].generation + 1;
        let signal = Arc::new(Signal {
            _memory: signal_memory,
            queue: Arc::downgrade(self),
            index,
            generation,
            interest: AtomicU8::new(READ | WRITE),
            stopped: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
        });
        let start = install(&signal, fence)?;
        if let Some(grant) = buffer_credit {
            let (free, credit) = grant.allocate();
            table.buffer_credit = Some(credit);
            table.buffers = Some(Buffers {
                free,
                waiting: Vec::with_capacity(table.slots.len()),
            });
        }
        table.free.pop();
        table.slots[index].generation = generation;
        table.slots[index].signal = Arc::downgrade(&signal);
        self.occupied.fetch_add(1, Ordering::Release);
        drop(table);
        let watch = Watch {
            queue: self.clone(),
            signal,
            _memory: memory,
        };
        Some((watch, start))
    }
    fn watch(
        self: &Arc<Self>,
        socket: &std::net::UdpSocket,
        ctrl: Option<&std::net::TcpStream>,
        pool: &UdpEndpointPool,
        drivers: &mut TaskRegistry,
        bytes: usize,
        terminal: Option<&observation::SharedTerminal>,
    ) -> Option<(Watch, Start)> {
        let watches = usize::from(self.backend == BackendKind::Epoll) + usize::from(ctrl.is_some());
        self.reserve(pool, bytes, watches, |signal, fence| {
            let token = self.tag
                | (u64::from(signal.generation) << 32)
                | UDP_INDEX_BIT
                | signal.index as u64;
            let attach = || {
                if self.backend == BackendKind::Epoll {
                    let events = (libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLET) as u32;
                    self.epoll.add(socket.as_raw_fd(), events, token)?;
                    let mask = (libc::EPOLLIN | libc::EPOLLRDHUP | libc::EPOLLET) as u32;
                    if let Some(tcp) = ctrl
                        && let Err(e) = self.epoll.add(tcp.as_raw_fd(), mask, token | UDP_CTRL_BIT)
                    {
                        let _ = self.epoll.delete(socket);
                        return Err(e);
                    }
                }
                Ok(())
            };
            self.supervise(signal, fence, drivers, terminal, attach)
        })
        .inspect(|_| pool.foreign_replies.janitor_work.notify_one())
    }
    fn supervise(
        &self,
        signal: &Arc<Signal>,
        fence: DirectRelayLease,
        drivers: &mut TaskRegistry,
        terminal: Option<&observation::SharedTerminal>,
        attach: impl FnOnce() -> io::Result<()>,
    ) -> Option<Start> {
        let (joined, wait) = oneshot::channel();
        let control = signal.clone();
        let stop = self.fence.clone();
        drivers
            .try_spawn_scoped_with(
                |registration| {
                    attach()?;
                    let terminal = terminal.cloned();
                    Ok(async move {
                        let completed = async {
                            super::observation::observe_packet_drops(terminal.as_ref(), std::pin::pin!(async { let _ = wait.await; })).await;
                        };
                        let mut completed = std::pin::pin!(completed);
                        let joined = Abortable::new(async { tokio::select! { () = &mut completed => true, () = stop.wait_closed() => false } }, registration).await;
                        if !matches!(joined, Ok(true)) {
                            control.aborted.store(joined.is_err(), Ordering::Release);
                            control.stopped.store(true, Ordering::Release);
                            control.schedule();
                            completed.await;
                        }
                    })
                },
                128,
            )
            .ok()?;
        Some(Start {
            _joined: joined,
            _fence: fence,
        })
    }
}

impl Socket {
    pub(super) fn target(&self) -> SocketAddr {
        source::normalize_socket_addr(self.candidate.target())
    }

    pub(super) fn send_batch(
        &self,
        payloads: &[&[u8]],
        gso: &mut bool,
    ) -> io::Result<(usize, bool)> {
        #[cfg(all(test, feature = "embedded", target_os = "linux"))]
        if let Some(error) = crate::control::packet_endpoint::tests::udp::unreachable::send_error(
            self.target(),
            "queue_direct",
            payloads,
        ) {
            return Err(error);
        }
        self.watch.queue.backend.send_reported(
            self.candidate.socket(),
            &self.destination,
            payloads,
            gso,
        )
    }

    pub(super) fn receive_batch(&self, buffers: &mut [Buffer]) -> io::Result<usize> {
        self.watch
            .queue
            .backend
            .receive(self.candidate.socket(), buffers)
    }
}
impl Watch {
    pub(super) fn waker(&self) -> Waker {
        Waker::from(self.signal.clone())
    }
    pub(super) fn prefetch(
        &self,
        buffers: &mut Buffers,
        turn: &mut Turn,
        retry: &mut Option<Instant>,
        rx: &mut VecDeque<Buffer>,
        receive: impl FnOnce(&mut [Buffer]) -> io::Result<usize>,
    ) -> io::Result<()> {
        let count = buffers.free.len().min(turn.packets);
        if count == 0 {
            let waker = self.waker();
            if !buffers.waiting.iter().any(|w| w.will_wake(&waker)) {
                buffers.waiting.push(waker);
            }
            return Ok(());
        }
        let at = buffers.free.len() - count;
        let n = match receive(&mut buffers.free[at..]) {
            Ok(n) => n,
            Err(e) => {
                turn.packets -= 1;
                *retry = self.retry(e, READ, turn.now)?;
                return Ok(());
            }
        };
        rx.extend(buffers.free.drain(at..at + n));
        if n > 0 && n < count && !self.interested(ERROR) {
            self.signal.interest.fetch_and(!READ, Ordering::Relaxed);
        }
        Ok(())
    }

    pub(super) fn interested(&self, mask: u8) -> bool {
        self.signal.interest.load(Ordering::Relaxed) & mask != 0
    }

    pub(super) fn stopped(&self) -> bool {
        self.signal.stopped.load(Ordering::Acquire)
    }

    pub(super) fn aborted(&self) -> bool {
        self.signal.aborted.load(Ordering::Acquire)
    }

    pub(super) fn wake(&self) {
        self.signal.schedule();
    }

    pub(super) fn retry(
        &self,
        error: io::Error,
        mask: u8,
        now: Instant,
    ) -> io::Result<Option<Instant>> {
        match error.kind() {
            #[cfg(target_os = "linux")]
            io::ErrorKind::WouldBlock if self.queue.backend == BackendKind::IoUring => {
                // No per-socket writable edge exists for this owner.
                Ok(Some(now + Duration::from_millis(1)))
            }
            io::ErrorKind::WouldBlock => {
                self.signal.interest.fetch_and(
                    !(if mask == READ { mask | ERROR } else { mask }),
                    Ordering::Relaxed,
                );
                Ok(None)
            }
            io::ErrorKind::Interrupted => {
                self.wake();
                Ok(None)
            }
            _ if error.raw_os_error() == Some(libc::ENOBUFS) => {
                Ok(Some(now + Duration::from_millis(1)))
            }
            _ => Err(error),
        }
    }
}
impl Socket {
    pub(super) fn launch(self: &Arc<Self>, launch: DriverLaunch) -> io::Result<()> {
        let start = self
            .start
            .lock()
            .take()
            .ok_or(io::ErrorKind::AlreadyExists)?;
        // A rejected registration may still hand its FD to a recv_from-only driver.
        let _ = self.watch.queue.backend.enable_gro(self.candidate.socket());
        let signal = &self.watch.signal;
        let buffers = usize::from(self.watch.queue.rx_buffers);
        let flow = DirectUdpFlow::new(launch, self.clone(), start, signal.index, buffers)?;
        signal.install(|| Box::new(flow))
    }
}

#[cfg(all(test, target_os = "linux"))]
impl PacketScope {
    pub(crate) fn bound_native_udp_buffers(&self) -> Option<Result<usize, Option<i32>>> {
        self.direct_udp_queue().map(|queue| {
            (queue.backend == BackendKind::IoUring)
                .then_some(usize::from(queue.rx_buffers))
                .ok_or(queue.probe_errno)
        })
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct UdpRingBudget {
    #[cfg(target_os = "linux")]
    pub(crate) budget_denied: bool,
    pub(crate) allow_uring: bool,
    pub(crate) max_buffers: usize,
}

impl DirectUdpReactor {
    fn table_bytes(n: usize) -> usize {
        // Sharing the pool credit must not relax the original queue admission boundary.
        let saved_handle_bytes =
            size_of::<Option<MemoryReservation>>() - size_of::<Option<Arc<MemoryReservation>>>();
        n * (size_of::<Slot>() + 2 * size_of::<usize>())
            + size_of::<Queue>()
            + 2 * size_of::<usize>()
            + saved_handle_bytes
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn ring_bytes(slots: usize, buffers: usize) -> usize {
        let n = slots.min(256);
        Self::table_bytes(n) + ring::ring_bytes(n, buffers)
    }

    pub(crate) fn new(
        scope: &PacketScope,
        epoll: Arc<EpollFd>,
        tag: u64,
        ring: UdpRingBudget,
        slots: usize,
        fence: Arc<DirectRelayFence>,
        live_cap: Option<&Arc<MemoryBudget>>,
    ) -> Option<Self> {
        #[cfg(not(target_os = "linux"))]
        let _ = (ring.allow_uring, ring.max_buffers);
        let owner = OwnerKind::NativeThread;
        let budget = scope.budget();
        let n = slots.min(256);
        let memory = reserve_with_cap(&budget, live_cap, Self::table_bytes(n))?;
        #[cfg(all(test, target_os = "linux"))]
        let mut probe_errno = None;
        #[cfg(target_os = "linux")]
        let open_owner = if ring.allow_uring {
            owner
        } else {
            OwnerKind::MigratableTask
        };
        #[cfg(target_os = "linux")]
        let native = if ring.budget_denied {
            None
        } else {
            BackendKind::open_native(open_owner, || {
                let result = ring::Owner::open(&budget, live_cap, &epoll, tag, n, ring.max_buffers);
                #[cfg(test)]
                if let Err(error) = &result {
                    probe_errno = error.raw_os_error();
                }
                result
            })
            .unwrap_or_else(|error| {
                tracing::warn!(?owner,%error,"UDP I/O backend request unavailable; using epoll");
                None
            })
        };
        #[cfg(target_os = "linux")]
        let backend = if native.is_some() {
            BackendKind::IoUring
        } else {
            BackendKind::Epoll
        };
        #[cfg(not(target_os = "linux"))]
        let backend = BackendKind::from_env(owner).unwrap_or_else(|error| {
            tracing::warn!(?owner, %error, "UDP I/O backend preference unavailable; using epoll");
            BackendKind::Epoll
        });
        #[cfg(target_os = "linux")]
        let rx_buffers = native.as_ref().map_or(BUFFERS, ring::Owner::buffer_count);
        #[cfg(not(target_os = "linux"))]
        let rx_buffers = BUFFERS;
        let queue = Arc::new(Queue {
            epoll,
            backend,
            #[cfg(all(test, target_os = "linux"))]
            probe_errno,
            rx_buffers: rx_buffers as u8,
            tag,
            budget,
            fence,
            table: Mutex::new(Table {
                slots: (0..n).map(|_| Slot::default()).collect(),
                free: (0..n).rev().collect(),
                ready: VecDeque::with_capacity(n),
                closed: false,
                buffer_credit: None,
                buffers: None,
            }),
            wake: AtomicWaker::new(),
            occupied: 0.into(),
            _memory: memory,
        });
        scope.install_udp_queue(&queue).then(|| Self {
            buffers: (backend != BackendKind::Epoll).then(|| Buffers {
                free: Vec::with_capacity(rx_buffers),
                waiting: Vec::new(),
            }),
            queue,
            #[cfg(target_os = "linux")]
            native,
            deadline: None,
        })
    }

    pub(crate) fn occupied(&self) -> bool {
        self.queue.occupied.load(Ordering::Acquire) != 0
    }

    pub(crate) fn backend(&self) -> BackendKind {
        self.queue.backend
    }

    pub(crate) fn socket_ready(&self, token: u64, events: u32) {
        #[cfg(target_os = "linux")]
        if token == self.queue.tag | ring::TOKEN
            && let Some(n) = &self.native
        {
            n.0.with(|r| r.readable = true);
            return;
        }
        let ctrl = token & UDP_CTRL_BIT != 0;
        let token = token & !UDP_CTRL_BIT;
        let index = (token as u32 & !(UDP_INDEX_BIT as u32)) as usize;
        let signal = {
            let table = self.queue.table.lock();
            table.slots.get(index).and_then(|slot| {
                (token
                    == self.queue.tag
                        | (u64::from(slot.generation) << 32)
                        | UDP_INDEX_BIT
                        | index as u64)
                    .then(|| slot.signal.upgrade())
                    .flatten()
            })
        };
        if let Some(signal) = signal {
            let error = (libc::EPOLLERR | libc::EPOLLHUP) as u32;
            let mask = if ctrl {
                CTRL
            } else if events & error != 0 {
                READ | WRITE | ERROR
            } else {
                (u8::from(events & libc::EPOLLIN as u32 != 0) * READ)
                    | (u8::from(events & libc::EPOLLOUT as u32 != 0) * WRITE)
            };
            signal.interest.fetch_or(mask, Ordering::Relaxed);
            signal.schedule();
        }
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub(in crate::control) fn service(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        counts: &mut DirectUdpCounters,
        tun_reply: Option<crate::control::netstack::TunReplyCtx<'_>>,
    ) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(n) = &self.native {
            return n.0.with(|r| {
                r.prepare(now, counts);
                r.harvest(&self.queue, tun_reply.is_some());
                let more = self.service_ready(cx, now, counts, Some(r), tun_reply);
                r.flush(self.buffers.as_mut(), now, &mut self.deadline, counts) || more
            });
        }
        self.service_ready(
            cx,
            now,
            counts,
            #[cfg(target_os = "linux")]
            None,
            tun_reply,
        )
    }

    fn service_ready(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        counts: &mut DirectUdpCounters,
        #[cfg(target_os = "linux")] mut native: Option<&mut Native>,
        mut tun_reply: Option<crate::control::netstack::TunReplyCtx<'_>>,
    ) -> bool {
        let mut bells = Doorbells([const { None }; TURN]);
        let q = &self.queue;
        let mut table = q.table.lock();
        q.wake.take();
        if !self.occupied() {
            self.deadline = None;
        }
        if self.buffers.is_none() {
            self.buffers = table.buffers.take();
        }
        if self.deadline.is_some_and(|due| due <= now) {
            self.deadline = None;
            for i in 0..table.slots.len() {
                let slot = &mut table.slots[i];
                if let Some(at) = slot.deadline {
                    if at <= now {
                        slot.deadline = None;
                        if !std::mem::replace(&mut slot.queued, true) {
                            table.ready.push_back(i);
                        }
                    } else {
                        self.deadline = Some(self.deadline.map_or(at, |d| d.min(at)));
                    }
                }
            }
        }
        // Leave a FIFO suffix for longer GSO runs only on busy turns. Splitting a
        // light burst would repeat the whole worker turn, including the RX kick.
        let (min_senders, tail) = (table.ready.len().div_ceil(8).max(2), TURN / 4);
        // Keep room for a full mixed RX/TX prefix on the next TUN ring turn.
        #[cfg(target_os = "linux")]
        let (min_senders, tail) = if native.is_some() && tun_reply.is_some() {
            (1, TURN / 2 - 1)
        } else {
            (min_senders, tail)
        };
        let mut senders = 0;
        let count = table.ready.len().min(TURN);
        if count == 0 {
            q.wake.register(cx.waker());
            return false;
        }
        let mut empty = Buffers::default();
        let buffers = self.buffers.as_mut().unwrap_or(&mut empty);
        let mut turn = Turn {
            now,
            ns: monotonic_nanos(),
            packets: TURN,
            bytes: TURN_BYTES,
        };
        for bell in &mut bells.0[..count] {
            // A first real socket registered while a soft flow ran. Pick up its pool next turn.
            if turn.packets == 0 || table.buffers.is_some() {
                break;
            }
            // Keep the next epoll slot at the front if either half-turn cannot fit a slab.
            let defer = (turn.packets <= tail && senders >= min_senders)
                || (q.backend == BackendKind::Epoll
                    && (turn.packets < 2 || turn.bytes < 2 * budget::RECEIVE_BYTES));
            // Settlement would discard replies that borrowed the resident reserve.
            #[cfg(target_os = "linux")]
            let defer = defer && native.as_deref().is_none_or(|r| r.rx_excess(buffers) == 0);
            if defer {
                break;
            }
            let Some(i) = table.ready.pop_front() else {
                break;
            };
            let slot = &mut table.slots[i];
            slot.queued = false;
            let Some(mut flow) = slot.flow.take() else {
                continue;
            };
            drop(table);
            let state = flow.as_mut();
            let mut drive = Drive {
                sent_established: false,
                counts,
                buffers,
                #[cfg(target_os = "linux")]
                native: native.as_deref_mut(),
                tun_reply: tun_reply
                    .as_mut()
                    .map(crate::control::netstack::TunReplyCtx::reborrow),
            };
            let running = state.service(&mut drive, &mut turn);
            *bell = state.dirty();
            #[cfg(all(test, target_os = "linux"))]
            tests::turns::WORK.set((turn.packets, turn.bytes));
            senders += usize::from(drive.sent_established);
            if !running {
                state.recycle(buffers);
            }
            #[cfg(target_os = "linux")]
            if running && let Some(r) = native.as_deref_mut() {
                r.settle_rx(i, state.direct_mut(), buffers);
            }
            #[cfg(target_os = "linux")]
            let retained = !running && native.as_deref_mut().is_some_and(|r| r.retain(i));
            #[cfg(not(target_os = "linux"))]
            let retained = false;
            if running || retained {
                #[cfg(target_os = "linux")]
                let waiting =
                    retained || native.as_deref().is_some_and(|r| r.cancelling_timeout(i));
                #[cfg(not(target_os = "linux"))]
                let waiting = retained;
                let at = if waiting { None } else { state.deadline() };
                if let Some(at) = at {
                    self.deadline = Some(self.deadline.map_or(at, |d| d.min(at)));
                }
                table = q.table.lock();
                table.slots[i].deadline = at;
                table.slots[i].flow = Some(flow);
            } else {
                drop(flow);
                table = q.table.lock();
            }
        }
        let more = !table.ready.is_empty();
        #[cfg(target_os = "linux")]
        if more && let Some(r) = native {
            r.settle_unserviced(&mut table, buffers);
        }
        if !more {
            // Publish the waiter under the same lock as the next empty-to-ready transition.
            q.wake.register(cx.waker());
        }
        more
    }
}

impl Drop for DirectUdpReactor {
    fn drop(&mut self) {
        self.queue.fence.close();
        let q = &self.queue;
        q.table.lock().closed = true;
        #[cfg(target_os = "linux")]
        if let Some(n) = &self.native {
            n.0.with(|r| r.drain(q));
        }
        let slots = q.table.lock().slots.len();
        for i in 0..slots {
            let flow = q.table.lock().slots[i].flow.take();
            if let Some(mut flow) = flow {
                flow.cancel();
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(in crate::control) mod tests;
