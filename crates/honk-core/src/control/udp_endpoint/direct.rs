//! The device owner drives private Direct UDP; producers only register and enqueue.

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
use honk_io::{BackendKind, BufferCharge, OwnerKind};
use honk_netstack::{MemoryBudget, MemoryReservation};
use honk_outbound::proxy::direct::DirectUdpCandidate;
use std::borrow::BorrowMut;
use std::collections::VecDeque;
use std::os::fd::AsRawFd;
use std::sync::Weak;
use std::sync::atomic::AtomicU8;
use std::task::{Context, Wake, Waker};

pub(crate) const UDP_INDEX_BIT: u64 = 1 << 31;
const TURN_BYTES: usize = 256 << 10;
pub(super) const READ: u8 = 1;
pub(super) const WRITE: u8 = 2;

pub(super) struct Turn {
    pub now: Instant,
    pub ns: i64,
    pub packets: usize,
    pub bytes: usize,
}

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

#[derive(Default)]
struct Slot {
    generation: u32,
    signal: Weak<Signal>,
    // Keep the transitive endpoint/pool graph out of callers' Send proofs.
    // The queue borrows the concrete state once per turn, not once per datagram.
    flow: Option<Box<dyn BorrowMut<DirectUdpFlow> + Send>>,
    deadline: Option<Instant>,
    queued: bool,
}

struct Table {
    slots: Box<[Slot]>,
    free: Vec<usize>,
    ready: VecDeque<usize>,
    closed: bool,
    buffer_credit: Option<Arc<BufferCharge>>,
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
    _memory: BufferCharge,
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

struct Signal {
    queue: Weak<Queue>,
    index: usize,
    generation: u32,
    interest: AtomicU8,
    stopped: AtomicBool,
    aborted: AtomicBool,
}

impl Signal {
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
            drop(table);
            if wake {
                q.wake.wake();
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

struct Watch {
    queue: Arc<Queue>,
    signal: Arc<Signal>,
    _memory: BufferCharge,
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
    watch: Watch,
}

impl Queue {
    pub(in crate::control) fn register(
        self: &Arc<Self>,
        candidate: DirectUdpCandidate,
        pool: &UdpEndpointPool,
        _terminal: Option<&observation::SharedTerminal>,
    ) -> Result<Arc<Socket>, DirectUdpCandidate> {
        #[cfg(all(test, feature = "embedded", target_os = "linux"))]
        if crate::control::packet_endpoint::tests::udp::unreachable::reject_registration(&candidate)
        {
            return Err(candidate);
        }
        let Some(fence) = self.fence.try_join_lease() else {
            return Err(candidate);
        };
        let Some(memory) = reserve_with_cap(
            &self.budget,
            pool.live_cap.as_ref(),
            DirectUdpFlow::memory_bytes(usize::from(self.rx_buffers))
                + size_of::<Socket>()
                + size_of::<Signal>()
                + if self.backend == BackendKind::Epoll {
                    WATCH_BYTES
                } else {
                    0
                }
                + size_of::<[usize; 8]>(),
        ) else {
            return Err(candidate);
        };
        let (joined, wait) = oneshot::channel();
        let mut drivers = pool.drivers.lock();
        while let Some(result) = drivers.try_join_next() {
            if let Err(error) = result {
                tracing::debug!(%error, "UDP driver join failed");
            }
        }
        let mut table = self.table.lock();
        let Some(&index) = table.free.last().filter(|_| !table.closed) else {
            return Err(candidate);
        };
        let buffer_credit = if self.backend == BackendKind::Epoll && table.buffer_credit.is_none() {
            let Some(grant) = Buffers::reserve(
                &self.budget,
                pool.live_cap.as_ref(),
                table.slots.len(),
                pool.bare_idle.is_some(),
            ) else {
                return Err(candidate);
            };
            Some(grant)
        } else {
            None
        };
        let generation = table.slots[index].generation + 1;
        let token = self.tag | (u64::from(generation) << 32) | UDP_INDEX_BIT | index as u64;
        let events = (libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLET) as u32;
        let signal = Arc::new(Signal {
            queue: Arc::downgrade(self),
            index,
            generation,
            interest: AtomicU8::new(READ | WRITE),
            stopped: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
        });
        let control = signal.clone();
        let stop = self.fence.clone();
        if drivers
            .try_spawn_scoped_with(
                |registration| {
                    if self.backend == BackendKind::Epoll {
                        self.epoll.add(candidate.socket().as_raw_fd(), events, token)?;
                    }
                    let terminal = _terminal.cloned();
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
            .is_err()
        {
            return Err(candidate);
        }
        drop(drivers);
        pool.foreign_replies.janitor_work.notify_one();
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
        Ok(Arc::new(Socket {
            destination: candidate.target().into(),
            candidate,
            start: Mutex::new(Some(Start {
                _joined: joined,
                _fence: fence,
            })),
            watch: Watch {
                queue: self.clone(),
                signal,
                _memory: memory,
            },
        }))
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

    pub(super) fn interested(&self, mask: u8) -> bool {
        self.watch.signal.interest.load(Ordering::Relaxed) & mask != 0
    }

    pub(super) fn stopped(&self) -> bool {
        self.watch.signal.stopped.load(Ordering::Acquire)
    }

    pub(super) fn aborted(&self) -> bool {
        self.watch.signal.aborted.load(Ordering::Acquire)
    }

    pub(super) fn wake(&self) {
        self.watch.signal.schedule();
    }

    pub(super) fn retry(
        &self,
        error: io::Error,
        mask: u8,
        now: Instant,
    ) -> io::Result<Option<Instant>> {
        match error.kind() {
            #[cfg(target_os = "linux")]
            io::ErrorKind::WouldBlock if self.watch.queue.backend == BackendKind::IoUring => {
                // No per-socket writable edge exists for this owner.
                Ok(Some(now + Duration::from_millis(1)))
            }
            io::ErrorKind::WouldBlock => {
                self.watch
                    .signal
                    .interest
                    .fetch_and(!mask, Ordering::Relaxed);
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

    pub(super) fn launch(self: &Arc<Self>, launch: DriverLaunch) -> io::Result<()> {
        let start = self
            .start
            .lock()
            .take()
            .ok_or(io::ErrorKind::AlreadyExists)?;
        // A rejected registration may still hand its FD to a recv_from-only driver.
        let _ = self.watch.queue.backend.enable_gro(self.candidate.socket());
        let signal = &self.watch.signal;
        let flow = Box::new(DirectUdpFlow::new(
            launch,
            self.clone(),
            start,
            signal.index,
            Waker::from(signal.clone()),
            usize::from(self.watch.queue.rx_buffers),
        )?);
        let mut table = self.watch.queue.table.lock();
        if table.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        table.slots[signal.index].flow = Some(flow);
        drop(table);
        signal.schedule();
        Ok(())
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
            let mask = if events & (libc::EPOLLIN as u32 | error) != 0 {
                READ
            } else {
                0
            } | if events & (libc::EPOLLOUT as u32 | error) != 0 {
                WRITE
            } else {
                0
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
        // Registration funds the buffers before a slot can enter the ready queue.
        let buffers = self.buffers.as_mut().expect("ready Direct UDP buffers");
        let mut turn = Turn {
            now,
            ns: monotonic_nanos(),
            packets: TURN,
            bytes: TURN_BYTES,
        };
        for _ in 0..count {
            if turn.packets == 0 {
                break;
            }
            let defer = turn.packets <= tail && senders >= min_senders;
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
            let state = flow.as_mut().borrow_mut();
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
            senders += usize::from(drive.sent_established);
            if !running {
                state.recycle(buffers);
            }
            #[cfg(target_os = "linux")]
            if running && let Some(r) = native.as_deref_mut() {
                r.settle_rx(i, state, buffers);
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
                flow.as_mut().borrow_mut().cancel();
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(in crate::control) mod tests;
