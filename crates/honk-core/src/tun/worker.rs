//! One native issuer per queue owns its Stack, Direct sockets and ring through teardown.
#[cfg(target_os = "linux")]
use super::{multiqueue::Handoffs, pump::RX_BYTES};
#[cfg(target_os = "linux")]
use crate::control::netstack::DirectRelayFence;
use crate::control::{
    netstack::{PacketDriver, TunOutput},
    packet_endpoint::PacketEndpoints,
};
#[cfg(target_os = "linux")]
use crate::stats::{TunDiagnostics, read::TunQueue};
use anyhow::{Context as _, ensure};
use honk_datapath::buffer::TxClass;
use honk_io::epoll::{Poller, TOKEN_WAKE, WaitEdges, earliest};
use honk_netstack::{RxMeta, Transmit, TxCsum};
#[cfg(target_os = "linux")]
use honk_quota::{MemoryBudget, MemoryReservation};
use std::{
    io,
    os::fd::{AsFd, AsRawFd, RawFd},
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Waker},
    time::{Duration, Instant},
};
#[cfg(target_os = "linux")]
use std::{
    sync::{Arc, atomic::AtomicU8},
    thread::JoinHandle,
};
#[cfg(target_os = "linux")]
use tokio::sync::{Notify, oneshot};

#[cfg(target_os = "linux")]
pub(crate) const TUN_WORKER_STACK: usize = 512 << 10;
pub(crate) const TUN: u64 = 1 << 62;
pub(crate) const READ: u32 = (libc::EPOLLIN | libc::EPOLLET) as u32;
const WRITE: u32 = libc::EPOLLOUT as u32;
const STARTING: u8 = 0;
const ACTIVE: u8 = 1;
const DRAINING: u8 = 2;
const JOINED: u8 = 3;

#[cfg(target_os = "linux")]
struct Gate {
    admission: Arc<AtomicBool>,
    phase: AtomicU8,
    fence: Arc<DirectRelayFence>,
    handoffs: Handoffs,
    stopped: Notify,
    diagnostics: Arc<TunDiagnostics>,
}

#[cfg(target_os = "linux")]
impl Gate {
    fn advance(&self, phase: u8) {
        self.phase.fetch_max(phase, Ordering::Release);
        self.handoffs.wake_all();
    }

    fn close(&self) {
        self.admission.store(false, Ordering::Release);
        self.fence.close();
        self.advance(DRAINING);
        self.stopped.notify_one();
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct TunWorkers<D> {
    // Closing a middle queue renumbers the remaining Linux queues. Keep every
    // file through route withdrawal, worker joins and final Direct retirement.
    pub(super) devices: Vec<Arc<D>>,
    gate: Arc<Gate>,
    threads: Vec<JoinHandle<anyhow::Result<()>>>,
    _memory: MemoryReservation,
}

#[cfg(target_os = "linux")]
impl<D> Drop for TunWorkers<D> {
    fn drop(&mut self) {
        if !self.threads.is_empty() {
            // A cancelled supervisor cannot subsequently signal Joined.
            self.gate.close();
            self.gate.advance(JOINED);
        }
    }
}

#[cfg(target_os = "linux")]
impl<D: AsFd + AsRawFd + Send + Sync + 'static> TunWorkers<D> {
    pub(crate) fn new(
        devices: Vec<Arc<D>>,
        admission: Arc<AtomicBool>,
        budget: &Arc<MemoryBudget>,
    ) -> anyhow::Result<Self> {
        let count = devices.len();
        ensure!(
            (1..=usize::from(honk_config::datapath::MAX_TUN_QUEUES)).contains(&count),
            "invalid TUN queue count"
        );
        let per_queue = TUN_WORKER_STACK
            + RX_BYTES
            + size_of::<D>()
            + size_of::<Arc<D>>()
            + size_of::<JoinHandle<anyhow::Result<()>>>()
            + size_of::<TunQueue>()
            + 1024;
        let memory = budget
            .reserve(count * per_queue + size_of::<Self>() + size_of::<Gate>())
            .context("TUN worker memory")?;
        let gate = Arc::new(Gate {
            admission,
            phase: AtomicU8::new(STARTING),
            fence: DirectRelayFence::new(budget)?,
            handoffs: Handoffs::prepare(count, budget)?,
            stopped: Notify::new(),
            diagnostics: Arc::new(TunDiagnostics::new(vec![TunQueue::default(); count])),
        });
        Ok(Self {
            devices,
            gate,
            threads: Vec::with_capacity(count),
            _memory: memory,
        })
    }

    pub(crate) async fn start(
        &mut self,
        mut drivers: Vec<PacketDriver>,
        endpoints: &PacketEndpoints,
        uso: bool,
    ) -> anyhow::Result<()> {
        let count = self.devices.len();
        ensure!(drivers.len() == count, "incomplete TUN queue set");
        let scope = drivers[0].scope();
        let budget = drivers[0].owner_scope().budget();
        let mut tcp_floor = budget.reserve(0).unwrap();
        for (index, driver) in drivers.iter_mut().enumerate() {
            ensure!(
                driver.worker() == index && driver.scope() == scope,
                "TUN queue owner mismatch"
            );
            tcp_floor.absorb(driver.make_local_tun(count).with_context(|| {
                format!(
                    "TUN queue {index} local owner and TCP floor ({}/{} bytes used)",
                    budget.used(),
                    budget.limit()
                )
            })?);
        }
        let ring = drivers[0].tun_ring_budget(count);
        let mut backend = None;
        for (index, mut driver) in drivers.into_iter().enumerate() {
            let (tx, ready) = oneshot::channel();
            let fd = self.devices[index].clone();
            let shared = self.gate.clone();
            let endpoints = endpoints.clone();
            let budget = budget.clone();
            let thread = std::thread::Builder::new()
                .name(format!("honk-tun-q{index}"))
                .stack_size(TUN_WORKER_STACK)
                .spawn(move || {
                    let mut poller = None;
                    let mut sample = TunQueue {
                        queue_id: index,
                        ..Default::default()
                    };
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let poller = poller.insert(Poller::new(&budget, 1)?);
                        poller.add_fd(fd.as_raw_fd(), READ, TUN)?;
                        driver.bind_worker_epoll(
                            poller.fd.clone(),
                            0,
                            Some((shared.fence.clone(), ring)),
                        )?;
                        let backend = driver.udp_backend().context("TUN Direct UDP capacity")?;
                        shared.handoffs.register(index, poller.wake.clone());
                        sample.backend = Some(backend);
                        sample.direct_udp = driver.direct_udp_counters();
                        shared.diagnostics.lock()[index] = sample;
                        let mut rx = ReceiveBuffer::new(RX_BYTES, uso);
                        tx.send(backend)
                            .map_err(|_| anyhow::anyhow!("TUN supervisor gone"))?;
                        let admission = &shared.admission;
                        run_queue::<true>(
                            QueueRun {
                                device: &*fd,
                                poller,
                                driver: &mut driver,
                                endpoints: &endpoints,
                                admission,
                            },
                            |_| Ok(shared.phase.load(Ordering::Acquire)),
                            |driver, input, now| {
                                shared
                                    .handoffs
                                    .receive(input, &mut rx, driver, &endpoints, admission, now)
                            },
                            Some((&shared, &mut sample)),
                        )
                    }))
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("native TUN worker panicked")));
                    if result.is_err() {
                        shared.close();
                        driver.fail_local_applications();
                    }
                    sample.direct_udp = driver.direct_udp_counters();
                    shared.diagnostics.lock()[index] = sample;
                    // Never move an attached ring back to the coordinator, even on unwind.
                    drop(driver);
                    drop(poller);
                    result
                })?;
            self.threads.push(thread);
            let actual = ready.await.context("TUN worker failed during setup")?;
            ensure!(
                *backend.get_or_insert(actual) == actual,
                "inconsistent TUN Direct UDP setup"
            );
        }
        drop(tcp_floor);
        Ok(())
    }

    pub(super) fn starting(&self) -> bool {
        self.gate.phase.load(Ordering::Acquire) == STARTING
    }

    pub fn activate(&self, stats: &crate::stats::StatsManager) -> anyhow::Result<()> {
        ensure!(
            self.gate
                .phase
                .compare_exchange(STARTING, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "TUN stopped before activation"
        );
        stats.install_tun(&self.gate.diagnostics);
        self.gate.handoffs.wake_all();
        Ok(())
    }

    pub async fn stopped(&self) {
        self.gate.stopped.notified().await;
    }

    pub fn drain(&self) {
        self.gate.close();
    }

    pub async fn join(mut self) -> anyhow::Result<()> {
        self.gate.advance(JOINED);
        let threads = std::mem::take(&mut self.threads);
        let result = tokio::task::spawn_blocking(move || {
            let mut outcome = Ok(());
            for thread in threads {
                let joined = thread
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("TUN owner cleanup panicked")));
                outcome = outcome.and(joined);
            }
            outcome
        })
        .await;
        self.gate.fence.join_closed().await;
        result?
    }
}

// EPOLLOUT and pressure retries both defer TX, never RX. Preserve the
// pending transmit hint until either the writable edge or the retry deadline.
#[derive(Default)]
pub(super) struct Output {
    first: usize,
    pub(super) retry: Option<Instant>,
    pressure_streak: u8,
    blocked: bool,
}

impl Output {
    pub(super) fn turn<const VNET: bool>(
        &mut self,
        driver: &mut PacketDriver,
        cx: &mut Context<'_>,
        now: Instant,
        open: impl Fn() -> bool,
        write: impl FnMut(&[u8], &[&[u8]], honk_netstack::Transmit) -> io::Result<()>,
    ) -> anyhow::Result<bool> {
        let mut more = false;
        if !self.blocked && self.retry.is_none_or(|at| now >= at) && open() {
            self.retry = None;
            match write_output_turn::<VNET>(
                std::slice::from_mut(driver),
                &mut self.first,
                Some((&mut self.retry, &mut self.pressure_streak)),
                now,
                open,
                write,
            ) {
                Ok(again) => more = again,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => self.blocked = true,
                Err(error) => return Err(error).context(PumpError::Write),
            }
        }
        let _ = driver.finish_tun_turn(
            cx,
            Instant::now(),
            false,
            self.blocked || self.retry.is_some(),
        );
        Ok(more)
    }
}

struct QueueRun<'a, D> {
    device: &'a D,
    poller: &'a Poller,
    driver: &'a mut PacketDriver,
    endpoints: &'a PacketEndpoints,
    admission: &'a AtomicBool,
}

#[cfg(feature = "embedded")]
pub(crate) fn run_bare_tun(
    fd: &std::os::fd::OwnedFd,
    poller: &Poller,
    driver: &mut PacketDriver,
    endpoints: &PacketEndpoints,
    gate: &AtomicBool,
    rx: &mut ReceiveBuffer,
    mut active: impl FnMut(&mut Context<'_>) -> anyhow::Result<Option<bool>>,
) -> anyhow::Result<()> {
    run_queue::<false>(
        QueueRun {
            device: fd,
            poller,
            driver,
            endpoints,
            admission: gate,
        },
        |cx| {
            Ok(match active(cx)? {
                None => JOINED,
                Some(true) => ACTIVE,
                Some(false) => STARTING,
            })
        },
        |driver, input, now| {
            let open = || gate.load(Ordering::Acquire) && !endpoints.is_closing();
            input.read::<false>(rx, now, open, |packet, meta| {
                let result = endpoints.receive_local_tun_on(driver, packet, meta, now);
                admit_result(result, endpoints)
            })
        },
        #[cfg(target_os = "linux")]
        None,
    )
}

fn run_queue<const VNET: bool>(
    queue: QueueRun<'_, impl AsFd + AsRawFd>,
    mut phase: impl FnMut(&mut Context<'_>) -> anyhow::Result<u8>,
    mut receive: impl FnMut(&mut PacketDriver, &mut DeviceRx, Instant) -> anyhow::Result<bool>,
    #[cfg(target_os = "linux")] mut native: Option<(&Gate, &mut TunQueue)>,
) -> anyhow::Result<()> {
    let driver = queue.driver;
    let poller = queue.poller;
    let mut edges = Default::default();
    let fd = queue.device.as_raw_fd();
    let mut input = DeviceRx { fd, rx_due: true };
    let wake = Waker::from(poller.wake.clone());
    let mut cx = Context::from_waker(&wake);
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
    let mut ready = 0;
    let mut turns = 0;
    let mut output = Output::default();
    let mut registered = true;
    #[cfg(target_os = "linux")]
    let mut sampled = Instant::now();
    let open = || queue.admission.load(Ordering::Acquire) && !queue.endpoints.is_closing();
    loop {
        for event in &events[..ready] {
            match event.u64 {
                TOKEN_WAKE => (),
                TUN => {
                    input.rx_due |= event.events
                        & (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) as u32
                        != 0;
                    if output.blocked && event.events & WRITE != 0 {
                        poller.fd.modify(fd, READ, TUN)?;
                        output.blocked = false;
                    }
                }
                token => driver.direct_socket_ready(token, event.events),
            }
        }
        if poller.wake.is_pending() {
            poller.wake.drain()?;
        }
        let phase = phase(&mut cx)?;
        if phase == JOINED {
            break;
        }
        let draining = phase == DRAINING || (VNET && queue.endpoints.is_closing());
        if draining && registered {
            #[cfg(target_os = "linux")]
            if let Some((gate, _)) = &native {
                gate.close();
            }
            poller.del_fd(queue.device)?;
            registered = false;
            output.retry = None;
        }
        let active = phase == ACTIVE && !draining && open();
        let now = Instant::now();
        driver.begin_local_turn(&cx, now);
        let mut more = active && receive(driver, &mut input, now)?;
        more |= driver.poll_local_io_sync(&mut cx, Instant::now())?;
        if draining {
            more |= driver.service_closing(&mut cx, Instant::now());
        } else {
            more |= output.turn::<VNET>(
                driver,
                &mut cx,
                Instant::now(),
                || active && open(),
                |header, parts, tx| {
                    let write = || write_packet_iov::<VNET>(fd, header, parts, tx);
                    match write() {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            // Subscribe before rechecking the very same uncommitted lease.
                            poller.fd.modify(fd, READ | WRITE, TUN)?;
                            let result = if open() { write() } else { Err(e) };
                            if !result
                                .as_ref()
                                .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
                            {
                                poller.fd.modify(fd, READ, TUN)?;
                            }
                            result
                        }
                        result => result,
                    }
                },
            )?;
        }
        let now = Instant::now();
        #[cfg(target_os = "linux")]
        if VNET
            && now.duration_since(sampled) >= Duration::from_secs(1)
            && let Some((gate, sample)) = &mut native
        {
            sampled = now;
            sample.epoll = edges;
            sample.direct_udp = driver.direct_udp_counters();
            gate.diagnostics.lock()[sample.queue_id] = **sample;
        }
        if more || poller.wake.is_pending() {
            // A packet can arrive between a nonblocking poll and the next RX turn.
            input.rx_due = true;
            turns += 1;
            if !driver.tun_poll_due(turns) {
                ready = 0;
                continue;
            }
            ready = poller.poll_nonblocking(&mut events)?;
        } else {
            let deadline = earliest(driver.deadline(), output.retry, None, None);
            let before = edges;
            ready = poller.wait(deadline, now, &mut events, &mut edges)?;
            input.after_wait(before, edges);
            input.rx_due |= ready == events.len();
        }
        turns = 0;
    }
    Ok(())
}

pub(crate) const BATCH: usize = 32;
pub(super) const VNET_BYTES: usize = 10;
pub(super) const TUN_IOVECS: usize = 20;
pub(super) const TURN_BYTES: usize = 1 << 20;
const VNET_BULK_TURN_BYTES: usize = 512_000;
pub(super) const TURN_TIME: Duration = Duration::from_millis(1);
pub(super) const ENOBUFS_STREAK_LIMIT: u8 = 4;
pub(super) const PRESSURE_RETRY_DELAY: Duration = Duration::from_millis(1);

pub(super) const fn record_bytes<const VNET: bool>(len: usize) -> usize {
    if VNET { VNET_BYTES + len } else { len }
}

/// Typed context preserves the original io::Error for TUN workers and the HostFacts pump.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PumpError {
    #[error("TUN packet read")]
    Read,
    #[error("TUN packet write")]
    Write,
    #[error("TUN packet reader reached EOF")]
    Eof,
    #[error("TUN record exceeds {0} IP representation")]
    Oversized(&'static str),
}

pub(super) struct DeviceRx {
    pub(super) fd: RawFd,
    pub(super) rx_due: bool,
}

impl DeviceRx {
    fn after_wait(&mut self, before: WaitEdges, edges: WaitEdges) {
        let interrupted = |old, new| new == u64::MAX || new != old;
        self.rx_due |= interrupted(before.sleep_aborted, edges.sleep_aborted)
            || interrupted(before.eintr, edges.eintr);
    }

    pub(super) fn read<const VNET: bool>(
        &mut self,
        rx: &mut ReceiveBuffer,
        now: Instant,
        open: impl Fn() -> bool,
        mut deliver: impl FnMut(&[u8], RxMeta) -> anyhow::Result<()>,
    ) -> anyhow::Result<bool> {
        if !self.rx_due {
            return Ok(false);
        }
        let (more, _) = rx.receive::<VNET, _>(
            now,
            open,
            |buf| read_packet(self.fd, buf).map(|n| Some((n, ()))),
            || {
                self.rx_due = false;
                Ok(false)
            },
            |(), packet, meta| deliver(packet, meta),
        )?;
        Ok(more)
    }
}

pub(crate) struct ReceiveBuffer {
    pub(super) bytes: Box<[u8]>,
    #[cfg(target_os = "linux")]
    uso: bool,
    pub(super) malformed: u64,
}
impl ReceiveBuffer {
    pub(crate) fn new(size: usize, _uso: bool) -> Self {
        Self {
            bytes: vec![0; size].into_boxed_slice(),
            #[cfg(target_os = "linux")]
            uso: _uso,
            malformed: 0,
        }
    }
    pub(super) fn decode<const VNET: bool>(
        &self,
        length: usize,
    ) -> anyhow::Result<Option<(&[u8], RxMeta)>> {
        ensure!(length != 0, PumpError::Eof);
        ensure!(
            length < self.bytes.len(),
            PumpError::Oversized(if VNET { "vnet and ordinary" } else { "bare" })
        );
        let record = &self.bytes[..length];
        Ok(if VNET {
            #[cfg(target_os = "linux")]
            {
                super::pump::decode_record_with_uso(record, self.uso)
            }
            #[cfg(not(target_os = "linux"))]
            unreachable!()
        } else {
            exact_record(record).then_some((record, RxMeta::VERIFY))
        })
    }
    pub(super) fn receive<const VNET: bool, M>(
        &mut self,
        started: Instant,
        open: impl Fn() -> bool,
        mut read: impl FnMut(&mut [u8]) -> io::Result<Option<(usize, M)>>,
        rearm: impl FnOnce() -> io::Result<bool>,
        mut deliver: impl FnMut(M, &[u8], RxMeta) -> anyhow::Result<()>,
    ) -> anyhow::Result<(bool, bool)> {
        let mut service_at = started;
        let mut bytes = 0;
        for attempt in 0..BATCH {
            if !open() {
                return Ok((false, bytes > 0));
            }
            if turn_limit_at(
                attempt,
                bytes,
                started,
                BATCH,
                &mut service_at,
                Instant::now,
            ) {
                return Ok((true, bytes > 0));
            }
            let (len, meta) = match read(&mut self.bytes) {
                Ok(Some(record)) => record,
                Ok(None) => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Ok((rearm().context(PumpError::Read)?, bytes != 0));
                }
                Err(e) => return Err(e).context(PumpError::Read),
            };
            bytes += len;
            match self.decode::<VNET>(len)? {
                Some((packet, rx)) => deliver(meta, packet, rx)?,
                None => self.malformed = self.malformed.saturating_add(1),
            }
        }
        Ok((true, bytes > 0))
    }
}

pub(super) fn admit_result<T>(
    result: io::Result<T>,
    endpoints: &PacketEndpoints,
) -> anyhow::Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(error)
            if endpoints.is_closing()
                || matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
                ) =>
        {
            Ok(())
        }
        Err(error) => Err(error).context("TUN Endpoint admission"),
    }
}
#[cfg(target_os = "linux")]
pub(crate) fn turn_limit(attempts: usize, bytes: usize, started: Instant, maximum: usize) -> bool {
    let mut sample = started;
    turn_limit_at(attempts, bytes, started, maximum, &mut sample, Instant::now)
}

pub(super) fn turn_limit_at(
    attempts: usize,
    bytes: usize,
    started: Instant,
    maximum: usize,
    service_at: &mut Instant,
    now: impl Fn() -> Instant,
) -> bool {
    if attempts >= maximum || bytes >= TURN_BYTES {
        return true;
    }
    if attempts != 0 && attempts.is_multiple_of(8) {
        *service_at = now().max(*service_at);
        return service_at.duration_since(started) >= TURN_TIME;
    }
    false
}

/// A device write either accepted the record (true) or consumed it as a local
/// drop (false). Only classify the write itself, never a failed reservation.
pub(crate) fn consume_write(result: io::Result<()>) -> io::Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOBUFS | libc::ENOMEM)) => {
            crate::stats::record_tun_write_pressure_drop();
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn write_output_turn<const VNET: bool>(
    drivers: &mut [PacketDriver],
    first_group: &mut usize,
    pressure_retry: Option<(&mut Option<Instant>, &mut u8)>,
    now: Instant,
    open: impl Fn() -> bool,
    mut write: impl FnMut(&[u8], &[&[u8]], Transmit) -> io::Result<()>,
) -> io::Result<bool> {
    let mut service_at = now;
    let mut attempts = 0;
    let mut bytes = 0;
    let mut more = false;
    let mut local_streak = 0u8;
    let (mut retry, pressure_streak) = match pressure_retry {
        Some((retry, streak)) => (Some(retry), streak),
        None => (None, &mut local_streak),
    };
    let groups = drivers.len() * 2;
    let first = *first_group;
    *first_group = (first + 1) % groups;
    'groups: for offset in 0..groups {
        let group = (first + offset) % groups;
        let mut driver = drivers[group / 2].tun_writer();
        let class = [TxClass::Control, TxClass::Bulk][group % 2];
        let byte_limit = if VNET && class == TxClass::Bulk {
            VNET_BULK_TURN_BYTES
        } else {
            TURN_BYTES
        };
        for _ in 0..BATCH {
            if !open()
                || turn_limit_at(
                    attempts,
                    bytes,
                    now,
                    BATCH * 2,
                    &mut service_at,
                    Instant::now,
                )
            {
                return Ok(true);
            }
            if bytes >= byte_limit {
                more = true;
                continue 'groups;
            }
            // Bound failed syscalls and maintenance even on turns with no accepted bytes.
            attempts += 1;
            match driver.write_tun(service_at, class, |header, parts, tx| {
                if !open() {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                // Consume inside the callback: both the queued head and a borrowed
                // scatter transmit must advance and return their credit exactly once.
                consume_write(write(header, parts, tx))
            }) {
                Ok(TunOutput::Packet(len)) => {
                    *pressure_streak = 0;
                    bytes += record_bytes::<VNET>(len);
                    // Every eighth attempt already refreshes at the budget check.
                    if attempts % 8 == 4 {
                        service_at = Instant::now().max(service_at);
                    }
                }
                Ok(TunOutput::Dropped) => {
                    *pressure_streak = pressure_streak.saturating_add(1);
                    if *pressure_streak >= ENOBUFS_STREAK_LIMIT {
                        *pressure_streak = 0;
                        if let Some(retry) = retry.as_deref_mut() {
                            *retry = Some(Instant::now().max(service_at) + PRESSURE_RETRY_DELAY);
                            return Ok(false);
                        }
                        return Ok(true);
                    }
                }
                Ok(TunOutput::Progress) => service_at = Instant::now().max(service_at),
                Ok(TunOutput::Idle) => continue 'groups,
                Ok(TunOutput::Closed) if !open() => return Ok(true),
                Ok(TunOutput::Closed) => {
                    return Err(io::Error::other(
                        "TUN packet scope ended before endpoint close",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        more = true;
    }
    Ok(more)
}

pub(super) fn exact_record(packet: &[u8]) -> bool {
    exact_record_len(packet, packet.len())
}

pub(super) fn exact_record_len(packet: &[u8], len: usize) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            usize::from(u16::from_be_bytes([packet[2], packet[3]])) == len
        }
        Some(6) if packet.len() >= 40 => {
            usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40 == len
        }
        _ => false,
    }
}

pub(super) fn invalid_transmit() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid TUN transmit metadata")
}

pub(crate) fn read_packet(fd: RawFd, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buffer is a unique writable slice and fd remains owned across this call.
    let count = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
    if count < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(count as usize)
    }
}

pub(crate) fn write_packet_iov<const VNET: bool>(
    fd: RawFd,
    header: &[u8],
    parts: &[&[u8]],
    transmit: Transmit,
) -> io::Result<()> {
    let prefix = usize::from(VNET);
    if parts.len() > TUN_IOVECS - 1 - prefix {
        return Err(invalid_transmit());
    }
    let mut buffers = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; TUN_IOVECS];
    buffers[prefix] = io_vector(header);
    let mut used = 1 + prefix;
    let mut len = header.len();
    for &part in parts.iter().filter(|part| !part.is_empty()) {
        len = len.checked_add(part.len()).ok_or_else(invalid_transmit)?;
        buffers[used] = io_vector(part);
        used += 1;
    }
    #[cfg(target_os = "linux")]
    let vnet;
    if VNET {
        #[cfg(target_os = "linux")]
        {
            vnet = super::pump::scatter_vnet_header(header, len, transmit)?;
            buffers[0] = io_vector(&vnet);
        }
        #[cfg(not(target_os = "linux"))]
        unreachable!();
    } else if transmit.csum != TxCsum::Full
        || transmit.gso.is_some()
        || transmit.len != len
        || !exact_record_len(header, len)
    {
        return Err(invalid_transmit());
    }
    // SAFETY: each populated vector borrows a slice still live across this one call.
    let count = unsafe { write_vectors(fd, &buffers[..used]) }?;
    require_complete_write(count, record_bytes::<VNET>(len))
}

pub(super) fn io_vector(bytes: &[u8]) -> libc::iovec {
    libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    }
}

// The vectors must point to readable bytes valid until the syscall returns.
pub(super) unsafe fn write_vectors(fd: RawFd, buffers: &[libc::iovec]) -> io::Result<usize> {
    // SAFETY: the caller guarantees the borrowed byte extents.
    let count = unsafe { libc::writev(fd, buffers.as_ptr(), buffers.len() as libc::c_int) };
    if count < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(count as usize)
    }
}

pub(super) fn require_complete_write(count: usize, length: usize) -> io::Result<()> {
    if count == length {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::WriteZero,
        format!("TUN packet boundary violation: accepted {count} of {length} bytes; no replay"),
    ))
}

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/native.rs"]
mod tests;
