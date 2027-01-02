//! Each worker owns its sockets and dispatches their readiness by slot and generation.

mod observation;
mod pump;

use observation::WorkerScratch;
pub(crate) use observation::{DirectAttach, DirectObserver, DirectOutcome, DirectSnapshot};
use pump::Pump;

use crate::control::udp_endpoint::direct::{
    DirectUdpCounters, DirectUdpReactor, UDP_INDEX_BIT, UdpRingBudget,
};
use crate::relay::{RelayStats, splice::DRAIN_DEADLINE};
use honk_io::epoll::{EpollFd, WATCH_BYTES};
use honk_netstack::{FlowId, Stack};
use honk_quota::MemoryReservation;
use std::collections::VecDeque;
use std::io;
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

pub(crate) const TOKEN_DIRECT_BIT: u64 = 1 << 63;
const BATCH: usize = 64;
const TUN_TARGET_INFLIGHT: usize = 1 << 20;
const TUN_WAVE_BYTES: usize = 500_000;

#[derive(Clone, Copy)]
pub(super) struct DirectService {
    pub(super) caps: honk_netstack::TxCaps,
    pub(super) target_total: usize,
    pub(super) competing: usize,
}
const READ_INTEREST: u32 = (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
const POISONED_WATCH_GENERATION: u32 = 0x00ff_ffff;
const DRAIN: usize = 0;
const REPORT: usize = 1;
const REPORT_INTERVAL: Duration = Duration::from_millis(100);

/// Identifies one socket within its original Direct reactor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirectHandle {
    index: usize,
    generation: u64,
}

#[derive(Default)]
struct Slot {
    generation: u64,
    watch_generation: u32,
    pump: Option<Pump>,
    // A ready entry can be reused by the next occupant of this slot.
    queued: bool,
    waiting_epoll: bool,
    epoll_out_armed: bool,
    epoll_et: bool,
    timers: [Timer; 2],
}

impl Slot {
    fn rearm(
        &mut self,
        epoll: &SharedEpoll,
        index: usize,
        short_write: bool,
    ) -> anyhow::Result<()> {
        let pump = self.pump.as_ref().expect("active Direct socket");
        // A positive short write did not observe EAGAIN. MOD re-polls for
        // an ACK racing the write even when ET was already armed.
        let arm_write = short_write || (pump.wants_write_epoll() && !self.epoll_out_armed);
        // Level triggering rechecks ordinary short reads. Use edge triggering for
        // terminal and credit-blocked sockets, or when adding writable interest.
        if arm_write || (!self.epoll_et && !pump.done() && pump.needs_edge_epoll()) {
            self.modify_watch(epoll, index, arm_write)
                .map_err(|error| {
                    anyhow::Error::new(error).context("updating Direct socket interest")
                })?;
        }
        Ok(())
    }

    fn modify_watch(
        &mut self,
        epoll: &SharedEpoll,
        index: usize,
        arm_write: bool,
    ) -> io::Result<()> {
        let pump = self.pump.as_ref().expect("active Direct socket");
        let out_armed = self.epoll_out_armed || arm_write;
        let events = READ_INTEREST
            | libc::EPOLLET as u32
            | if out_armed { libc::EPOLLOUT as u32 } else { 0 };
        epoll.fd.modify(
            pump.socket.as_raw_fd(),
            events,
            epoll.token(self.watch_generation, index),
        )?;
        #[cfg(test)]
        if self.epoll_out_armed && arm_write {
            tests::REARMS.update(|n| n + 1);
        }
        self.epoll_et = true;
        self.epoll_out_armed = out_armed;
        Ok(())
    }
}

#[derive(Default)]
struct Timer {
    deadline: Option<Instant>,
    previous: Option<usize>,
    next: Option<usize>,
}

struct SharedEpoll {
    fd: Arc<EpollFd>,
    realm_tag: u64,
}

impl SharedEpoll {
    fn token(&self, generation: u32, index: usize) -> u64 {
        self.realm_tag | (u64::from(generation) << 32) | index as u64
    }
}

pub(crate) enum DirectStep {
    Idle,
    More(Option<std::task::Waker>),
    Finished(FlowId, Completion),
}

impl DirectStep {
    pub(crate) fn publish(self) -> bool {
        match self {
            Self::Idle => return false,
            Self::More(Some(wake)) => wake.wake(),
            Self::More(None) => (),
            Self::Finished(_, terminal) => terminal.publish(),
        }
        true
    }
}

pub(crate) struct Completion(observation::Progress, DirectOutcome);

impl Completion {
    pub(crate) fn publish(self) {
        self.0.finish(self.1);
    }
}

pub(crate) struct ServiceTurn {
    ready: usize,
    timers: usize,
    pub(crate) worked: bool,
    active_bulk: usize,
    download_budget: usize,
    downloaded: usize,
    budget_hit: bool,
    service: DirectService,
}

pub(crate) struct DirectReactor {
    epoll: Option<SharedEpoll>,
    udp: Option<DirectUdpReactor>,
    // Keep the last owner totals available after the reactor has been closed.
    pub(in crate::control) udp_counts: Option<DirectUdpCounters>,
    epoll_waiters: usize,
    slots: Box<[Slot]>,
    tcp_cap: std::sync::Weak<observation::TcpCap>,
    scratch: Option<Box<WorkerScratch>>,
    free: Vec<usize>,
    ready: VecDeque<usize>,
    first: [Option<usize>; 2],
    last: [Option<usize>; 2],
    pub(in crate::control) standalone_tun: bool,
    // Bounded by max_slots (at most UDP_INDEX_BIT).
    last_bulk_active: u32,
    closed: bool,
    _credit: MemoryReservation,
    watch_credit: Option<MemoryReservation>,
}

impl DirectReactor {
    pub(crate) fn new_unbound(
        max_slots: usize,
        mut reserve: impl FnMut(usize) -> Option<MemoryReservation>,
    ) -> io::Result<Self> {
        // Both the free list and ready queue hold at most one index per slot.
        let per = size_of::<Slot>() + 2 * size_of::<usize>();
        let bytes = max_slots
            .checked_mul(per)
            .and_then(|bytes| bytes.checked_add(size_of::<Self>()));
        let credit = bytes
            .filter(|_| max_slots != 0 && max_slots <= UDP_INDEX_BIT as usize)
            .and_then(&mut reserve)
            .ok_or(io::ErrorKind::OutOfMemory)?;
        let watch_credit = max_slots
            .checked_mul(WATCH_BYTES)
            .and_then(&mut reserve)
            .ok_or(io::ErrorKind::OutOfMemory)?;
        Ok(Self {
            epoll: None,
            udp: None,
            udp_counts: None,
            epoll_waiters: 0,
            tcp_cap: Default::default(),
            scratch: None,
            slots: (0..max_slots).map(|_| Slot::default()).collect(),
            free: (0..max_slots).rev().collect(),
            ready: VecDeque::with_capacity(max_slots),
            first: [None; 2],
            last: [None; 2],
            standalone_tun: false,
            last_bulk_active: 0,
            closed: false,
            _credit: credit,
            watch_credit: Some(watch_credit),
        })
    }

    pub(crate) fn enable_udp_budgeted(
        &mut self,
        scope: &crate::control::netstack::PacketScope,
        fence: Arc<crate::control::netstack::DirectRelayFence>,
        live_cap: Option<&Arc<honk_quota::MemoryBudget>>,
        ring: UdpRingBudget,
    ) {
        let Some(epoll) = &self.epoll else { return };
        if let Some(reactor) = DirectUdpReactor::new(
            scope,
            epoll.fd.clone(),
            epoll.realm_tag,
            ring,
            self.slots.len(),
            fence,
            live_cap,
        ) {
            self.udp = Some(reactor);
            self.udp_counts = Some(DirectUdpCounters::default());
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn has_udp(&self) -> bool {
        self.udp.is_some()
    }

    pub(crate) fn udp_backend(&self) -> Option<honk_io::udp::BackendKind> {
        self.udp.as_ref().map(DirectUdpReactor::backend)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(in crate::control) fn udp_for_test(&mut self) -> &mut DirectUdpReactor {
        self.udp.as_mut().expect("bound Direct UDP reactor")
    }

    pub(in crate::control) fn service_udp(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        tun: Option<crate::control::netstack::TunReplyCtx<'_>>,
    ) -> bool {
        self.udp
            .as_mut()
            .is_some_and(|udp| udp.service(cx, now, self.udp_counts.get_or_insert_default(), tun))
    }

    pub(crate) fn bind_worker_epoll(
        &mut self,
        epoll: Arc<EpollFd>,
        realm_index: usize,
    ) -> io::Result<()> {
        if realm_index >= 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Direct realm index exceeds epoll token",
            ));
        }
        if self.closed
            || self.epoll.is_some()
            || self.udp.is_some()
            || self.slots.iter().any(|slot| slot.generation != 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot bind a used Direct reactor",
            ));
        }
        self.epoll = Some(SharedEpoll {
            fd: epoll,
            realm_tag: TOKEN_DIRECT_BIT | ((realm_index as u64) << 56),
        });
        Ok(())
    }

    pub(in crate::control) fn tcp_waiting(&self) -> bool {
        self.epoll_waiters != 0
    }

    pub(crate) fn epoll_waiters(&self) -> usize {
        self.epoll_waiters + usize::from(self.udp.as_ref().is_some_and(DirectUdpReactor::occupied))
    }

    #[cfg(test)]
    pub(crate) fn attach(
        &mut self,
        id: FlowId,
        attach: DirectAttach,
        now: Instant,
    ) -> Result<DirectHandle, DirectAttach> {
        let (handle, wake) = self.attach_deferred(id, attach, now)?;
        if let Some(wake) = wake {
            wake.wake();
        }
        Ok(handle)
    }

    /// Only the returned notification may run an external waker.
    pub(crate) fn attach_deferred(
        &mut self,
        id: FlowId,
        mut attach: DirectAttach,
        now: Instant,
    ) -> Result<(DirectHandle, Option<std::task::Waker>), DirectAttach> {
        if self.closed {
            return Err(attach);
        }
        let Some(&index) = self.free.last() else {
            return Err(attach);
        };
        let slot = &mut self.slots[index];
        let Some(generation) = slot.generation.checked_add(1) else {
            return Err(attach);
        };
        // DEL clears pending events, and each batch is dispatched before a slot is reused.
        // The software handle may outlive those batches and uses a separate generation.
        let watch_generation = if slot.watch_generation == POISONED_WATCH_GENERATION - 1 {
            1
        } else {
            slot.watch_generation + 1
        };
        let Some(epoll) = &self.epoll else {
            return Err(attach);
        };
        let token = epoll.token(watch_generation, index);
        let registered = match &mut attach.socket {
            observation::Pending::Proxy(p) => {
                p.register(&mut self.tcp_cap, &mut self.scratch, epoll, token)
            }
            observation::Pending::Raw(s, _) => epoll.fd.add(s.as_raw_fd(), READ_INTEREST, token),
        };
        if let Err(error) = registered {
            tracing::debug!(%error, "Direct socket registration refused");
            return Err(attach);
        }
        self.free.pop();
        slot.generation = generation;
        slot.watch_generation = watch_generation;
        slot.epoll_et = false;
        let (pump, wake) = Pump::new(id, attach, now);
        slot.pump = Some(pump);
        self.sync_epoll_waiter(index);
        self.enqueue(index);
        Ok((DirectHandle { index, generation }, wake))
    }

    fn sync_epoll_waiter(&mut self, index: usize) {
        let slot = &mut self.slots[index];
        let waiting = slot.pump.as_ref().is_some_and(Pump::needs_epoll);
        if slot.waiting_epoll == waiting {
            return;
        }
        slot.waiting_epoll = waiting;
        if waiting {
            self.epoll_waiters += 1;
        } else {
            self.epoll_waiters -= 1;
        }
    }

    fn enqueue(&mut self, index: usize) {
        if !std::mem::replace(&mut self.slots[index].queued, true) {
            self.ready.push_back(index);
        }
    }

    fn live_index(&self, handle: DirectHandle) -> Option<usize> {
        let slot = self.slots.get(handle.index)?;
        (slot.generation == handle.generation && slot.pump.is_some()).then_some(handle.index)
    }

    pub(crate) fn mark_ready(&mut self, handle: DirectHandle) {
        if let Some(index) = self.live_index(handle) {
            self.enqueue(index);
        }
    }

    fn watched_pump(&mut self, token: u64) -> Option<(usize, &mut Pump)> {
        let index = token as u32 as usize;
        let slot = self.slots.get_mut(index)?;
        if token != self.epoll.as_ref()?.token(slot.watch_generation, index) {
            return None;
        }
        Some((index, slot.pump.as_mut()?))
    }

    pub(crate) fn socket_ready(&mut self, token: u64, events: u32) {
        if token & UDP_INDEX_BIT != 0 {
            if let Some(udp) = &self.udp {
                udp.socket_ready(token, events);
            }
            return;
        }
        if let Some((index, pump)) = self.watched_pump(token) {
            pump.socket_ready(events);
            self.sync_epoll_waiter(index);
            self.enqueue(index);
        }
    }

    pub(crate) fn has_pending_work(&self) -> bool {
        !self.ready.is_empty()
    }
    pub(crate) fn deadline(&self) -> Option<Instant> {
        [DRAIN, REPORT]
            .into_iter()
            .filter_map(|kind| self.head(kind).map(|(_, at)| at))
            .chain(self.udp.as_ref().and_then(DirectUdpReactor::deadline))
            .min()
    }

    fn head(&self, kind: usize) -> Option<(usize, Instant)> {
        let index = self.first[kind]?;
        Some((
            index,
            self.slots[index].timers[kind]
                .deadline
                .expect("linked Direct timer"),
        ))
    }

    // Each queue has a fixed interval. Appending renewals in service-time order keeps
    // the earliest deadline at its head without a scan or timer allocation.
    fn remove_deadline(&mut self, index: usize, kind: usize) {
        let timer = &mut self.slots[index].timers[kind];
        if timer.deadline.take().is_none() {
            return;
        }
        let (previous, next) = (timer.previous.take(), timer.next.take());
        if let Some(previous) = previous {
            self.slots[previous].timers[kind].next = next;
        } else {
            self.first[kind] = next;
        }
        if let Some(next) = next {
            self.slots[next].timers[kind].previous = previous;
        } else {
            self.last[kind] = previous;
        }
    }

    fn schedule(&mut self, index: usize, kind: usize, interval: Duration, now: Instant) {
        self.remove_deadline(index, kind);
        if let Some(last) = self.last[kind] {
            self.slots[last].timers[kind].next = Some(index);
        } else {
            self.first[kind] = Some(index);
        }
        let timer = &mut self.slots[index].timers[kind];
        timer.previous = self.last[kind].replace(index);
        timer.deadline = Some(now + interval);
    }

    fn reap_tcp_cap(&mut self) {
        if self.tcp_cap.strong_count() == 0 {
            self.tcp_cap = std::sync::Weak::new();
        }
    }

    fn detach(&mut self, index: usize) -> (FlowId, observation::Progress) {
        self.remove_deadline(index, DRAIN);
        self.remove_deadline(index, REPORT);
        let slot = &mut self.slots[index];
        let mut pump = slot.pump.take().expect("active Direct socket");
        if pump
            .progress
            .proxy
            .as_mut()
            .is_some_and(|p| p.ss().is_some())
        {
            let batch = self.scratch.as_mut().unwrap();
            batch.users -= 1;
            if batch.users == 0 {
                self.scratch = None;
            }
        }
        // Explicitly deregister even if another subsystem kept a duplicate of the open file.
        let epoll = &self.epoll.as_ref().expect("registered socket").fd;
        if let Err(error) = epoll.delete(&pump.socket)
            && error.raw_os_error() != Some(libc::ENOENT)
        {
            slot.watch_generation = POISONED_WATCH_GENERATION;
            if let Some(credit) = self.watch_credit.take() {
                epoll.retain_watch_credit(credit);
            }
            tracing::error!(%error, "failed to remove Direct socket watch");
        }
        drop(pump.socket);
        slot.epoll_out_armed = false;
        if slot.generation != u64::MAX && slot.watch_generation != POISONED_WATCH_GENERATION {
            self.free.push(index);
        }
        self.sync_epoll_waiter(index);
        self.reap_tcp_cap();
        (pump.id, pump.progress)
    }

    fn finish(
        &mut self,
        stack: &mut Stack,
        index: usize,
        result: anyhow::Result<RelayStats>,
    ) -> DirectStep {
        let pump = self.slots[index].pump.as_ref().unwrap();
        let abort = pump.progress.proxy.is_some() && (result.is_err() || !pump.done());

        if abort {
            // A zero window can keep unsent data and FIN alive after tcp_close.
            stack.tcp_abort(pump.id);
        }
        let tun_eof = self.standalone_tun && pump.done();
        let outcome = match result {
            Ok(_) if abort => DirectOutcome::Cancelled,
            Ok(stats) if tun_eof => DirectOutcome::TunEof(stats),
            other => DirectOutcome::Finished(other),
        };
        let (id, progress) = self.detach(index);
        DirectStep::Finished(id, Completion(progress, outcome))
    }

    pub(crate) fn abort(&mut self, handle: DirectHandle) {
        if let Some(index) = self.live_index(handle) {
            self.detach(index).1.finish(DirectOutcome::Cancelled);
        }
    }

    pub(crate) fn close(&mut self) {
        self.tcp_cap = std::sync::Weak::new();
        if !std::mem::replace(&mut self.closed, true) {
            self.udp.take();
            self.close_pumps(true);
        }
    }

    fn close_pumps(&mut self, publish_cancelled: bool) {
        self.ready.clear();
        for index in 0..self.slots.len() {
            let slot = &mut self.slots[index];
            slot.queued = false;
            if slot.pump.is_some() {
                let (_, progress) = self.detach(index);
                if publish_cancelled {
                    progress.finish(DirectOutcome::Cancelled);
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn service(&mut self, stack: &mut Stack, now: Instant) -> io::Result<bool> {
        self.service_with_finish(stack, now, |_, _| {})
    }

    #[cfg(test)]
    pub(crate) fn service_with_finish(
        &mut self,
        stack: &mut Stack,
        now: Instant,
        mut on_finish: impl FnMut(&mut Stack, FlowId),
    ) -> io::Result<bool> {
        let mut turn = self.begin_service()?;
        while let Some((id, publish)) = self.next_finished(stack, now, &mut turn) {
            on_finish(stack, id);
            publish();
        }
        Ok(turn.worked)
    }

    #[cfg(test)]
    pub(crate) fn begin_service(&mut self) -> io::Result<ServiceTurn> {
        self.begin_service_with_caps(honk_netstack::TxCaps::NONE)
    }

    pub(crate) fn begin_service_with_caps(
        &mut self,
        caps: honk_netstack::TxCaps,
    ) -> io::Result<ServiceTurn> {
        self.reap_tcp_cap();
        self.epoll.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let ready_len = self.ready.len();
        let ready = ready_len.min(BATCH);
        let competing = ready_len.max(self.last_bulk_active as usize);
        let tso = self.standalone_tun && competing >= 2 && (caps.tso4 || caps.tso6);
        Ok(ServiceTurn {
            ready,
            timers: BATCH,
            worked: ready != 0,
            active_bulk: 0,
            download_budget: if tso { TUN_WAVE_BYTES } else { usize::MAX },
            downloaded: 0,
            budget_hit: false,
            service: DirectService {
                caps: if tso {
                    caps
                } else {
                    honk_netstack::TxCaps::NONE
                },
                target_total: TUN_TARGET_INFLIGHT,
                competing,
            },
        })
    }

    pub(crate) fn finish_service(&mut self, turn: &ServiceTurn) {
        self.last_bulk_active = if turn.budget_hit {
            self.ready.len()
        } else {
            turn.active_bulk
        } as u32;
    }

    /// The caller closes and reaps the original flow before waking its completion task.
    pub(crate) fn next_finished(
        &mut self,
        stack: &mut Stack,
        now: Instant,
        turn: &mut ServiceTurn,
    ) -> Option<(FlowId, impl FnOnce() + use<>)> {
        loop {
            let step = self.step(stack, now, turn);
            if let DirectStep::Finished(id, _) = &step {
                return Some((*id, move || {
                    step.publish();
                }));
            }
            if !step.publish() {
                return None;
            }
        }
    }

    /// One pump quota or timer per call. A shared Stack owner releases its lock
    /// before delivering the returned wake or terminal outcome.
    pub(crate) fn step(
        &mut self,
        stack: &mut Stack,
        now: Instant,
        turn: &mut ServiceTurn,
    ) -> DirectStep {
        if turn.ready != 0 {
            turn.ready -= 1;
            let index = self.ready.pop_front().expect("counted Direct work");
            let slot = &mut self.slots[index];
            slot.queued = false;
            let Some(pump) = &mut slot.pump else {
                return DirectStep::More(None);
            };
            let before = (
                pump.progress.snapshot.upload,
                pump.progress.snapshot.download,
            );
            // A later pump or watch error cannot undo a successful carrier write.
            let mut writes = pump::WriteProgress::default();
            let result = pump
                .drive(
                    stack,
                    now,
                    slot.epoll_et,
                    turn.service,
                    self.scratch.as_deref_mut(),
                    &mut writes,
                )
                .and_then(|more| {
                    let epoll = self.epoll.as_ref().expect("registered socket");
                    slot.rearm(epoll, index, writes.rearm)?;
                    Ok(more)
                });
            let pump = slot.pump.as_mut().expect("active Direct socket");
            if pump.progress.proxy.is_some()
                && (pump.report
                    || writes.tail_flushed
                    || before
                        != (
                            pump.progress.snapshot.upload,
                            pump.progress.snapshot.download,
                        ))
            {
                pump.report |= pump.progress.pressure(&pump.socket, Instant::now());
            }
            let outcome = match result {
                Err(error) => {
                    let _ = stack.tcp_shutdown(pump.id);
                    Err(error)
                }
                Ok(_) if pump.done() => Ok(pump.stats(now)),
                Ok(more) => {
                    let after = (
                        pump.progress.snapshot.upload,
                        pump.progress.snapshot.download,
                    );
                    let downloaded = after.1.saturating_sub(before.1) as usize;
                    if downloaded != 0 || (more && pump.is_bulk_download()) {
                        turn.active_bulk += 1;
                    }
                    if downloaded != 0 {
                        turn.downloaded = turn.downloaded.saturating_add(downloaded);
                        if turn.downloaded >= turn.download_budget {
                            turn.ready = 0;
                            turn.budget_hit = true;
                        }
                    }
                    let progressed = before != after;
                    let renew = pump.draining()
                        && (progressed
                            || writes.tail_flushed
                            || slot.timers[DRAIN].deadline.is_none());
                    let mut wake = None;
                    if (pump.progress.live() && progressed) || pump.report {
                        if std::mem::take(&mut pump.report)
                            || (before.0 == 0 && after.0 != 0)
                            || (before.1 == 0 && after.1 != 0)
                        {
                            wake = pump.progress.publish();
                            self.remove_deadline(index, REPORT);
                        } else if slot.timers[REPORT].deadline.is_none() {
                            self.schedule(index, REPORT, REPORT_INTERVAL, now);
                        }
                    }
                    if renew {
                        // A stalled turn still owes the surviving half a full idle interval.
                        let drain_now = now.max(Instant::now());
                        self.schedule(index, DRAIN, DRAIN_DEADLINE, drain_now);
                    }
                    self.sync_epoll_waiter(index);
                    if more {
                        self.enqueue(index);
                    }
                    return DirectStep::More(wake);
                }
            };
            return self.finish(stack, index, outcome);
        }
        if turn.timers != 0
            && let Some((index, at)) = self.head(DRAIN)
            && at <= now
        {
            let pump = self.slots[index]
                .pump
                .as_mut()
                .expect("draining Direct socket");
            let result = pump.finish_drain(stack, now);
            turn.timers -= 1;
            turn.worked = true;
            return self.finish(stack, index, result);
        }
        if turn.timers != 0
            && let Some((index, at)) = self.head(REPORT)
            && at <= now
        {
            self.remove_deadline(index, REPORT);
            let wake = self.slots[index]
                .pump
                .as_ref()
                .expect("pending Direct progress")
                .progress
                .publish();
            turn.timers -= 1;
            turn.worked = true;
            return DirectStep::More(wake);
        }
        DirectStep::Idle
    }
}

impl Drop for DirectReactor {
    fn drop(&mut self) {
        if self.epoll.is_some() && !self.closed {
            self.close_pumps(false);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
