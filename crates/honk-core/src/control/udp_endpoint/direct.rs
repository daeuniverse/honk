//! One bounded set of scalar UDP jobs on the device queue's existing epoll descriptor.
use super::*;
use crate::control::netstack::{DirectRelayFence, DirectRelayLease, PacketScope};
use crate::xdp::worker::epoll::{BudgetedEpollFd, WATCH_BYTES};
use futures::future::{AbortRegistration, Abortable};
use futures::task::AtomicWaker;
use honk_netstack::{MemoryBudget, MemoryReservation};
use honk_outbound::proxy::direct::DirectUdpCandidate;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::AtomicU8;
use std::sync::{OnceLock, Weak};
use std::task::{Context, Poll, Wake, Waker};

pub(crate) const UDP_INDEX_BIT: u64 = 1 << 31;
const TURN: usize = 32;
const TURN_BYTES: usize = 256 << 10;
const BUFFERS: usize = 4;
const READ: u8 = 1;
const WRITE: u8 = 2;

type Job = Pin<Box<dyn Future<Output = ()> + Send>>;
#[derive(Default)]
struct Slot {
    generation: u32,
    signal: Weak<Signal>,
    job: Option<Job>,
    queued: bool,
}
struct Table {
    slots: Box<[Slot]>,
    free: Vec<usize>,
    ready: VecDeque<usize>,
    closed: bool,
    buffer_credit: Option<MemoryReservation>,
}

pub(crate) struct Queue {
    epoll: Arc<BudgetedEpollFd>,
    tag: u64,
    fence: Arc<DirectRelayFence>,
    budget: Arc<MemoryBudget>,
    wake: AtomicWaker,
    stopping: Notify,
    runtime: OnceLock<tokio::runtime::Handle>,
    buffers: Mutex<Vec<Box<[u8]>>>,
    table: Mutex<Table>,
    buffer_slots: Semaphore,
    occupied: AtomicUsize,
    attempts: AtomicUsize,
    bytes: AtomicUsize,
    _memory: MemoryReservation,
}

pub(crate) struct DirectUdpReactor(Arc<Queue>);
struct Signal {
    queue: Weak<Queue>,
    index: usize,
    generation: u32,
    interest: AtomicU8,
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
    _memory: MemoryReservation,
}
impl Drop for Watch {
    fn drop(&mut self) {
        let mut table = self.queue.table.lock();
        let i = self.signal.index;
        let slot = &mut table.slots[i];
        slot.signal = Weak::new();
        if std::mem::take(&mut slot.queued) {
            table.ready.retain(|&v| v != i);
        }
        if self.signal.generation < 0xff_ffff {
            table.free.push(i);
        }
        self.queue.occupied.fetch_sub(1, Ordering::Release);
    }
}
struct Start {
    joined: oneshot::Sender<()>,
    abort: AbortRegistration,
    _fence: DirectRelayLease,
}

pub(in crate::control) struct Socket {
    // Last close removes the kernel watch before its slot is released. The socket is never dup'd.
    candidate: DirectUdpCandidate,
    start: Mutex<Option<Start>>,
    watch: Watch,
}
async fn tracked<F: Future<Output = ()>>(future: F, start: Start) {
    let _ = Abortable::new(future, start.abort).await;
    drop(start._fence);
    drop(start.joined);
}

pub(super) fn job_bytes<A, F: Future<Output = ()>>(_: fn(A) -> F) -> usize {
    fn size<F, T>(_: fn(F, Start) -> T) -> usize {
        size_of::<T>()
    }
    size(tracked::<F>)
}

impl Queue {
    pub(in crate::control) fn register(
        self: &Arc<Self>,
        candidate: DirectUdpCandidate,
        pool: &UdpEndpointPool,
    ) -> Result<Arc<Socket>, DirectUdpCandidate> {
        let Some(fence) = self.fence.try_join_lease() else {
            return Err(candidate);
        };
        let Some(memory) = self.budget.reserve(
            driver::direct_job_bytes()
                + size_of::<Socket>()
                + size_of::<Signal>()
                + WATCH_BYTES
                + size_of::<[usize; 8]>(),
        ) else {
            return Err(candidate);
        };
        let (joined, wait) = oneshot::channel();
        let mut abort = None;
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
        let buffer_credit = if table.buffer_credit.is_none() {
            let Some(credit) = self.budget.reserve(BUFFERS * budget::RECEIVE_BYTES) else {
                return Err(candidate);
            };
            Some(credit)
        } else {
            None
        };
        let generation = table.slots[index].generation + 1;
        let token = self.tag | (u64::from(generation) << 32) | UDP_INDEX_BIT | index as u64;
        let events = (libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLET) as u32;
        if drivers
            .try_spawn_scoped_with(
                |registration| {
                    self.epoll
                        .add(candidate.socket().as_raw_fd(), events, token)?;
                    abort = Some(registration);
                    Ok(async move {
                        let _ = wait.await;
                    })
                },
                128,
            )
            .is_err()
        {
            return Err(candidate);
        }
        drop(drivers);
        if let Some(credit) = buffer_credit {
            table.buffer_credit = Some(credit);
            self.buffers
                .lock()
                .extend((0..BUFFERS).map(|_| vec![0; budget::RECEIVE_BYTES].into_boxed_slice()));
        }
        let signal = Arc::new(Signal {
            queue: Arc::downgrade(self),
            index,
            generation,
            interest: AtomicU8::new(READ | WRITE),
        });
        table.free.pop();
        table.slots[index].generation = generation;
        table.slots[index].signal = Arc::downgrade(&signal);
        self.runtime.get_or_init(tokio::runtime::Handle::current);
        self.occupied.fetch_add(1, Ordering::Release);
        drop(table);
        Ok(Arc::new(Socket {
            candidate,
            start: Mutex::new(Some(Start {
                joined,
                abort: abort.expect("admitted join"),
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
    pub(super) async fn closed(&self) {
        let queue = &self.watch.queue;
        let stop = queue.stopping.notified();
        if queue.table.lock().closed {
            return;
        }
        tokio::select! { _ = stop => {}, _ = queue.fence.wait_closed() => {} }
    }

    pub(super) fn launch<F: Future<Output = ()> + Send + 'static>(
        &self,
        create: impl FnOnce() -> F,
    ) -> io::Result<()> {
        let start = self
            .start
            .lock()
            .take()
            .ok_or(io::ErrorKind::AlreadyExists)?;
        let signal = &self.watch.signal;
        let mut table = self.watch.queue.table.lock();
        if table.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        table.slots[signal.index].job = Some(Box::pin(tracked(create(), start)));
        drop(table);
        signal.schedule();
        Ok(())
    }

    async fn ready(&self, mask: u8, minimum_bytes: usize) {
        poll_fn(|cx| {
            let q = &self.watch.queue;
            if self.watch.signal.interest.load(Ordering::Relaxed) & mask == 0 {
                return Poll::Pending;
            }
            let attempts = q.attempts.load(Ordering::Relaxed);
            if attempts == 0 || q.bytes.load(Ordering::Relaxed) < minimum_bytes {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            q.attempts.store(attempts - 1, Ordering::Relaxed);
            Poll::Ready(())
        })
        .await
    }
    async fn retry(&self, error: io::Error, mask: u8) -> io::Result<()> {
        match error.kind() {
            io::ErrorKind::WouldBlock => {
                self.watch
                    .signal
                    .interest
                    .fetch_and(!mask, Ordering::Relaxed);
            }
            io::ErrorKind::Interrupted => {}
            _ if error.raw_os_error() == Some(libc::ENOBUFS) => {
                tokio::time::sleep(Duration::from_millis(1)).await
            }
            _ => return Err(error),
        }
        Ok(())
    }
    pub(super) async fn send(&self, data: &[u8], dead: &AtomicBool) -> io::Result<()> {
        loop {
            self.ready(WRITE, data.len()).await;
            if dead.load(Ordering::Acquire) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            match self
                .candidate
                .socket()
                .send_to(data, self.candidate.target())
            {
                Ok(n) if n == data.len() => {
                    self.watch.queue.bytes.fetch_sub(n, Ordering::Relaxed);
                    return Ok(());
                }
                Ok(_) => return Err(io::Error::other("short Direct UDP send")),
                Err(error) => self.retry(error, WRITE).await?,
            }
        }
    }
    pub(super) async fn recv(&self) -> io::Result<(Received<'_>, SocketAddr)> {
        let queue = self.watch.queue.as_ref();
        loop {
            self.ready(READ, budget::RECEIVE_BYTES).await;
            let permit = queue
                .buffer_slots
                .acquire()
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            let mut buffer = Received {
                bytes: queue.buffers.lock().pop(),
                len: 0,
                queue,
                _permit: permit,
            };
            match self
                .candidate
                .socket()
                .recv_from(buffer.bytes.as_mut().expect("funded receive buffer"))
            {
                Ok((n, peer)) => {
                    buffer.len = n;
                    queue.bytes.store(
                        queue.bytes.load(Ordering::Relaxed).saturating_sub(n),
                        Ordering::Relaxed,
                    );
                    return Ok((buffer, source::normalize_socket_addr(peer)));
                }
                Err(error) => {
                    drop(buffer);
                    self.retry(error, READ).await?;
                }
            }
        }
    }
}
pub(super) struct Received<'a> {
    bytes: Option<Box<[u8]>>,
    len: usize,
    queue: &'a Queue,
    _permit: tokio::sync::SemaphorePermit<'a>,
}
impl AsRef<[u8]> for Received<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes.as_ref().expect("live receive buffer")[..self.len]
    }
}
impl Drop for Received<'_> {
    fn drop(&mut self) {
        self.queue
            .buffers
            .lock()
            .push(self.bytes.take().expect("live receive buffer"));
    }
}

impl DirectUdpReactor {
    pub(crate) fn new(
        scope: &PacketScope,
        epoll: Arc<BudgetedEpollFd>,
        tag: u64,
        slots: usize,
        fence: Arc<DirectRelayFence>,
    ) -> Option<Self> {
        let budget = scope.budget();
        let n = slots.min(256);
        let bytes = n
            .checked_mul(size_of::<Slot>() + 2 * size_of::<usize>())?
            .checked_add(
                BUFFERS * size_of::<Box<[u8]>>() + size_of::<Queue>() + 2 * size_of::<usize>(),
            )?;
        let memory = budget.reserve(bytes)?;
        let queue = Arc::new(Queue {
            epoll,
            tag,
            budget,
            fence,
            table: Mutex::new(Table {
                slots: (0..n).map(|_| Slot::default()).collect(),
                free: (0..n).rev().collect(),
                ready: VecDeque::with_capacity(n),
                closed: false,
                buffer_credit: None,
            }),
            wake: AtomicWaker::new(),
            stopping: Notify::new(),
            runtime: OnceLock::new(),
            buffers: Mutex::new(Vec::with_capacity(BUFFERS)),
            buffer_slots: Semaphore::new(BUFFERS),
            occupied: 0.into(),
            attempts: 0.into(),
            bytes: 0.into(),
            _memory: memory,
        });
        scope.install_udp_queue(&queue).then(|| Self(queue))
    }
    pub(crate) fn occupied(&self) -> bool {
        self.0.occupied.load(Ordering::Acquire) != 0
    }
    pub(crate) fn socket_ready(&self, token: u64, events: u32) {
        let index = (token as u32 & !(UDP_INDEX_BIT as u32)) as usize;
        let signal = {
            let table = self.0.table.lock();
            table.slots.get(index).and_then(|slot| {
                (token
                    == self.0.tag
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
    pub(crate) fn service(&mut self, cx: &mut Context<'_>) -> bool {
        let q = &self.0;
        q.wake.register(cx.waker());
        if !self.occupied() {
            return false;
        }
        let Some(runtime) = q.runtime.get() else {
            return false;
        };
        let _enter = runtime.enter();
        q.attempts.store(TURN, Ordering::Relaxed);
        q.bytes.store(TURN_BYTES, Ordering::Relaxed);
        let count = q.table.lock().ready.len().min(TURN);
        for _ in 0..count {
            let (i, mut job, signal) = {
                let mut t = q.table.lock();
                let Some(i) = t.ready.pop_front() else { break };
                let slot = &mut t.slots[i];
                slot.queued = false;
                let Some(job) = slot.job.take() else { continue };
                (i, job, slot.signal.upgrade().expect("job owns socket"))
            };
            let waker = Waker::from(signal);
            if job
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
            {
                q.table.lock().slots[i].job = Some(job);
            }
        }
        !q.table.lock().ready.is_empty()
    }
}
impl Drop for DirectUdpReactor {
    fn drop(&mut self) {
        let q = &self.0;
        q.table.lock().closed = true;
        q.stopping.notify_waiters();
        let _enter = q.runtime.get().map(|r| r.enter());
        let slots = q.table.lock().slots.len();
        for i in 0..slots {
            let job = q.table.lock().slots[i].job.take();
            if let Some(mut job) = job {
                let _ = job.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            }
        }
    }
}

#[cfg(test)]
mod tests;
