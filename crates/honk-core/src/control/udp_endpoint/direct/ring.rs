//! PacketDriver can travel before binding. Only its native issuer has access to the
//! non-Send ring; the producer queue carries neither an SQ pointer nor a ring handle.

use super::*;
use honk_io::udp::{RingEvent, SocketHandle, UdpRing, UdpTxMeta};
use std::{
    cell::RefCell,
    os::fd::{AsFd, BorrowedFd},
    thread::ThreadId,
};

const MIN_SLABS: usize = 8;
pub(super) const TOKEN: u64 = UDP_INDEX_BIT | (1 << 30);

// The worker token has seven realm bits. Separate registry entries also support two
// independent dispatchers sharing a thread without confusing their realm zero.
thread_local! {static RINGS:RefCell<[Option<Box<Native>>;128]>=const{RefCell::new([const{None};128])};}

#[derive(Clone, Copy)]
pub(super) struct Place {
    thread: ThreadId,
    index: usize,
}

impl Place {
    pub fn with<T>(self, f: impl FnOnce(&mut Native) -> T) -> T {
        assert_eq!(self.thread, std::thread::current().id());
        RINGS.with_borrow_mut(|slots| f(slots[self.index].as_deref_mut().expect("live issuer")))
    }
}

pub(super) struct Owner(pub Place);

fn owner_bytes(slots: usize, buffers: usize) -> usize {
    size_of::<Native>()
        + size_of::<Option<Box<Native>>>()
        + slots * size_of::<Entry>()
        + WATCH_BYTES
        + buffers * size_of::<Buffer>()
}

// Ask honk-io for its private State/SendMsg and kernel mapping charges. Deny
// the mapping reservation: no io_uring_setup, TLS issuer or slab allocation.
fn ring_charges(slots: usize, buffers: usize) -> (usize, usize) {
    use std::cell::Cell;
    let state = Cell::new(0);
    let mappings = Cell::new(0);
    let _ = UdpRing::<Arc<Socket>, QueuedDatagram>::new(
        |bytes| {
            if state.get() == 0 {
                state.set(bytes);
                Some((MemoryBudget::new(bytes).reserve(bytes)?, None))
            } else {
                mappings.set(bytes);
                None
            }
        },
        slots,
        buffers,
        budget::RECEIVE_BYTES,
    );
    (state.get(), mappings.get())
}

pub(super) fn ring_bytes(slots: usize, buffers: usize) -> usize {
    let (state, kernel) = ring_charges(slots, buffers);
    // A minimal SQ probes five OS pages. Up to 64 provided-buffer descriptors
    // fit in one additional page.
    let page = ring_charges(1, MIN_SLABS).1 / 5;
    // buffers::Pool: recvmsg_out, name, full control, payload and cell handle.
    let slab = 16
        + size_of::<libc::sockaddr_storage>()
        + 128
        + budget::RECEIVE_BYTES
        + size_of::<Option<Buffer>>();
    owner_bytes(slots, buffers)
        + state
        + kernel
        + page
        + buffers * slab
        + size_of::<BufferCharge>()
        + 2 * size_of::<usize>()
}

impl Owner {
    pub(super) fn open(
        budget: &Arc<MemoryBudget>,
        live_cap: Option<&Arc<MemoryBudget>>,
        epoll: &Arc<EpollFd>,
        tag: u64,
        slots: usize,
        max_buffers: usize,
    ) -> io::Result<Self> {
        RINGS.with_borrow_mut(|rings| {
            let index = rings
                .iter()
                .position(Option::is_none)
                .ok_or(io::ErrorKind::OutOfMemory)?;
            debug_assert!(max_buffers.is_power_of_two());
            let mut buffers = slots.next_power_of_two().clamp(MIN_SLABS, max_buffers);
            let (credit, io) = loop {
                let reserve = |bytes| reserve_with_cap(budget, live_cap, bytes);
                let attempt = reserve(owner_bytes(slots, buffers))
                    .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))
                    .and_then(|credit| {
                        Ok((
                            credit,
                            UdpRing::new(reserve, slots, buffers, budget::RECEIVE_BYTES)?,
                        ))
                    });
                match attempt {
                    Ok(owner) => break owner,
                    Err(error)
                        if error.kind() == io::ErrorKind::OutOfMemory && buffers > MIN_SLABS =>
                    {
                        buffers /= 2
                    }
                    Err(error) => return Err(error),
                }
            };
            let entries = (0..slots).map(|_| Entry::default()).collect();
            epoll.add(io.ring_fd(), libc::EPOLLIN as u32, tag | TOKEN)?;
            rings[index] = Some(Box::new(Native {
                io,
                buffers,
                entries,
                epoll: epoll.clone(),
                tag,
                readable: false,
                failed: false,
                drive_status: DriveStatus::Idle,
                _credit: credit,
            }));
            Ok(Self(Place {
                thread: std::thread::current().id(),
                index,
            }))
        })
    }

    pub(super) fn buffer_count(&self) -> usize {
        self.0.with(|r| r.buffers)
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        assert_eq!(self.0.thread, std::thread::current().id());
        let native = RINGS.with_borrow_mut(|rings| rings[self.0.index].take());
        drop(native);
    }
}

impl AsFd for Socket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.candidate.socket().as_fd()
    }
}

impl AsRef<[u8]> for QueuedDatagram {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

#[derive(Default)]
pub(in crate::control::udp_endpoint) struct Entry {
    handle: Option<SocketHandle>,
    pub offered: usize,
    pub received: usize,
    pub carrying_rx: bool,
    pub rx_error: Option<io::Error>,
    pub finished: bool,
    pub timed_out: bool,
}

enum DriveStatus {
    Idle,
    Progress,
    RetryAt(Instant),
}

impl DriveStatus {
    fn run(
        &mut self,
        now: Instant,
        counts: &mut DirectUdpCounters,
        drive: impl FnOnce() -> io::Result<bool>,
    ) -> io::Result<()> {
        if matches!(self, Self::RetryAt(at) if now < *at) {
            counts.retry_skipped = counts.retry_skipped.saturating_add(1);
            return Ok(());
        }
        *self = match drive() {
            Ok(true) => Self::Progress,
            Ok(false) => Self::Idle,
            Err(e) if matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EBUSY)) => {
                let retries = if e.raw_os_error() == Some(libc::EBUSY) {
                    &mut counts.retry_1ms_ebusy
                } else {
                    &mut counts.retry_1ms_eagain
                };
                *retries = retries.saturating_add(1);
                Self::RetryAt(now + Duration::from_millis(1))
            }
            Err(e) => return Err(e),
        };
        Ok(())
    }

    fn schedule(&self, deadline: &mut Option<Instant>) -> bool {
        if let Self::RetryAt(at) = *self {
            *deadline = Some(deadline.map_or(at, |d| d.min(at)));
        }
        matches!(self, Self::Progress)
    }
}

pub(in crate::control::udp_endpoint) struct Native {
    io: UdpRing<Arc<Socket>, QueuedDatagram>,
    buffers: usize,
    entries: Box<[Entry]>,
    epoll: Arc<EpollFd>,
    tag: u64,
    pub(super) readable: bool,
    failed: bool,
    drive_status: DriveStatus,
    _credit: BufferCharge,
}

impl Native {
    pub fn entry(&mut self, s: &Socket) -> &mut Entry {
        &mut self.entries[s.watch.signal.index]
    }

    pub fn attach(&mut self, s: &Arc<Socket>, rx_capacity: usize) -> io::Result<()> {
        let i = s.watch.signal.index;
        if self.entries[i].handle.is_none() {
            debug_assert!(rx_capacity >= self.buffers);
            self.entries[i].handle = Some(self.io.register(i, s.clone(), false)?);
        }
        Ok(())
    }

    pub fn submit(
        &mut self,
        s: &Socket,
        q: &mut VecDeque<QueuedDatagram>,
        limit: usize,
    ) -> io::Result<(usize, usize)> {
        let e = &mut self.entries[s.watch.signal.index];
        let (n, bytes) = self.io.send(
            e.handle.unwrap(),
            UdpTxMeta::new(s.destination.clone()),
            q,
            limit,
        )?;
        e.offered = n;
        Ok((n, bytes))
    }

    pub fn collect(
        &mut self,
        s: &Socket,
        q: &mut VecDeque<QueuedDatagram>,
    ) -> Option<(usize, io::Result<usize>)> {
        let e = &mut self.entries[s.watch.signal.index];
        if e.offered == 0 {
            return None;
        }
        let result = self.io.take_send(e.handle?, q)?;
        Some((std::mem::take(&mut e.offered), result))
    }

    pub fn cancel_send(&mut self, s: &Socket) {
        if let Some(h) = self.entry(s).handle {
            self.io.cancel_send(h);
        }
    }

    pub fn send_drained(&self, s: &Socket) -> bool {
        self.entries[s.watch.signal.index]
            .handle
            .is_none_or(|h| self.io.send_drained(h))
    }

    #[cfg(test)]
    pub(super) fn test_link_cancelled_send(&mut self) {
        self.io.test_link_cancelled_send();
    }

    #[cfg(test)]
    pub(super) fn test_tx_receipt(&mut self, s: &Socket, receipt_first: bool) -> i32 {
        let h = self.entry(s).handle.unwrap();
        self.io.test_tx_receipt(h, receipt_first)
    }

    pub fn retire(&mut self, s: &Socket) {
        if let Some(h) = self.entry(s).handle {
            self.io.retire(h)
        }
    }

    pub(super) fn cancelling_timeout(&self, i: usize) -> bool {
        self.entries[i].timed_out
    }

    pub(super) fn retain(&mut self, i: usize) -> bool {
        let e = &mut self.entries[i];
        e.finished = true;
        e.carrying_rx = false;
        e.received = 0;
        if let Some(h) = e.handle {
            self.io.retire(h);
            if self.io.retained(h) {
                return true;
            }
        }
        *e = Entry::default();
        false
    }

    fn fail(&mut self, error: io::Error) -> ! {
        self.failed = true;
        self.io.abandon();
        panic!("active UDP issuer failed; no replay on another backend: {error}");
    }

    #[cfg(test)]
    pub(super) fn inject_drive_error(&mut self, now: Instant, errno: i32) {
        self.drive_with(now, &mut Default::default(), |_, _| {
            Err(io::Error::from_raw_os_error(errno))
        });
    }

    fn drive(&mut self, now: Instant, counts: &mut DirectUdpCounters) {
        self.drive_with(now, counts, UdpRing::drive);
    }

    fn drive_with(
        &mut self,
        now: Instant,
        counts: &mut DirectUdpCounters,
        drive: impl FnOnce(&mut UdpRing<Arc<Socket>, QueuedDatagram>, bool) -> io::Result<bool>,
    ) {
        let was_masked = matches!(self.drive_status, DriveStatus::RetryAt(_));
        if let Err(error) = self
            .drive_status
            .run(now, counts, || drive(&mut self.io, self.readable))
        {
            self.fail(error);
        }
        let masked = matches!(self.drive_status, DriveStatus::RetryAt(_));
        if was_masked != masked {
            let events = if masked { 0 } else { libc::EPOLLIN as u32 };
            if let Err(error) = self
                .epoll
                .modify(self.io.ring_fd(), events, self.tag | TOKEN)
            {
                self.fail(error);
            }
        }
        if !masked {
            self.readable = false;
        }
    }

    pub(super) fn prepare(&mut self, now: Instant, counts: &mut DirectUdpCounters) {
        if self.readable || matches!(self.drive_status, DriveStatus::RetryAt(at) if now >= at) {
            self.drive(now, counts);
        }
    }

    pub(super) fn harvest(&mut self, q: &Queue, local_tun: bool) {
        let cap = DirectUdpFlow::flow_rx_cap(self.buffers);
        let reserve = DirectUdpFlow::resident_rx_reserve(self.buffers);
        // A TUN turn spends one packet quota on both directions. Don't prefetch
        // another full batch over unserved replies and then trim the reserve.
        // Always let the CQ advance: a send or cancellation can follow this RX.
        let limit = if local_tun {
            let held = self.buffers - self.io.available_buffers();
            cap.saturating_sub(held).max(1)
        } else {
            cap
        };
        // Retained flows pin the socket through its terminal CQE. No service,
        // wakes or flow destruction under this bounded batch lock.
        let mut batch = None;
        let mut accepted = 0;
        for _ in 0..self.buffers {
            if accepted == limit {
                break;
            }
            let Some(event) = self.io.next_event() else {
                break;
            };
            let h = match &event {
                RingEvent::Received(h, ..)
                | RingEvent::ReceiveError(h, _)
                | RingEvent::Ready(h) => *h,
            };
            let i = h.slot as usize;
            let e = &mut self.entries[i];
            assert_eq!(e.handle, Some(h));
            let table = batch.get_or_insert_with(|| q.table.lock());
            let slot = &mut table.slots[i];
            if let Some(flow) = slot.flow.as_deref_mut() {
                match event {
                    RingEvent::Received(_, b, _) => {
                        let limit = if e.carrying_rx && self.io.available_buffers() < reserve {
                            0
                        } else {
                            cap
                        };
                        if let Err(cell) = flow.borrow_mut().try_queue_selected(b, limit) {
                            self.io.recycle(cell);
                            continue;
                        }
                        e.received += 1;
                        accepted += 1;
                    }
                    RingEvent::ReceiveError(_, err) => e.rx_error = Some(err),
                    RingEvent::Ready(_) => {}
                }
                if !std::mem::replace(&mut slot.queued, true) {
                    table.ready.push_back(i);
                }
            } else if let RingEvent::Received(_, b, _) = event {
                self.io.recycle(b);
            }
        }
    }

    pub(super) fn rx_excess(&self, buffers: &Buffers) -> usize {
        let available = self.io.available_buffers() + buffers.free.len();
        DirectUdpFlow::resident_rx_reserve(self.buffers).saturating_sub(available)
    }

    pub(super) fn settle_rx(&mut self, i: usize, flow: &mut DirectUdpFlow, buffers: &mut Buffers) {
        if !self.entries[i].carrying_rx && flow.selected_count() != 0 {
            let dropped = flow.trim_resident_rx(self.rx_excess(buffers), buffers);
            // A pending sink can leave the newest slabs unchecked by read_batch.
            let entry = &mut self.entries[i];
            entry.received = entry.received.saturating_sub(dropped);
        }
        self.entries[i].carrying_rx = flow.selected_count() != 0;
    }

    pub(super) fn settle_unserviced(&mut self, table: &mut Table, buffers: &mut Buffers) {
        if self.io.available_buffers() + buffers.free.len() == self.buffers {
            return;
        }
        // An earlier slot may have spent the whole turn before a new borrower ran.
        for &i in &table.ready {
            let e = &self.entries[i];
            if !e.carrying_rx && e.received != 0 {
                let flow = table.slots[i].flow.as_deref_mut().expect("queued RX owner");
                self.settle_rx(i, flow.borrow_mut(), buffers);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn ring_fd(&self) -> std::os::fd::RawFd {
        self.io.ring_fd()
    }

    pub(super) fn flush(
        &mut self,
        buffers: Option<&mut Buffers>,
        now: Instant,
        deadline: &mut Option<Instant>,
        counts: &mut DirectUdpCounters,
    ) -> bool {
        if let Some(b) = buffers {
            for cell in b.free.drain(..) {
                self.io.recycle(cell);
            }
        }
        self.drive(now, counts);
        self.drive_status.schedule(deadline)
    }

    fn collect_closing(&mut self, q: &Queue, i: usize, turn: &Turn) {
        if self.entries[i].offered != 0 {
            let flow = q.table.lock().slots[i].flow.take();
            if let Some(mut f) = flow {
                // Drop drains the ring after the driver's last sample.
                f.as_mut()
                    .borrow_mut()
                    .settle_closing(self, turn, &mut Default::default());
                q.table.lock().slots[i].flow = Some(f);
            }
        }
    }

    pub(super) fn drain(&mut self, q: &Queue) {
        // fail() already abandoned kernel storage before unwinding.
        if self.failed {
            return;
        }
        if std::thread::panicking() {
            self.io.abandon();
            return;
        }
        let turn = Turn {
            now: Instant::now(),
            ns: monotonic_nanos(),
            packets: 0,
            bytes: 0,
        };
        for i in 0..self.entries.len() {
            if let Some(h) = self.entries[i].handle {
                self.io.retire(h);
                self.collect_closing(q, i, &turn);
            }
        }
        let mut retries = 0;
        while self
            .entries
            .iter()
            .filter_map(|s| s.handle)
            .any(|h| self.io.retained(h))
        {
            let event = match self.io.wait_event() {
                Ok(event) => {
                    retries = 0;
                    event
                }
                Err(e)
                    if retries < 8
                        && matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EBUSY)) =>
                {
                    retries += 1;
                    std::thread::yield_now();
                    continue;
                }
                Err(e) => self.fail(e),
            };
            let h = match event {
                RingEvent::Received(h, b, _) => {
                    self.io.recycle(b);
                    h
                }
                RingEvent::ReceiveError(h, _) | RingEvent::Ready(h) => h,
            };
            self.collect_closing(q, h.slot as usize, &turn);
        }
    }
}

impl Drop for Native {
    fn drop(&mut self) {
        if let Err(error) = self.epoll.delete(&self.io) {
            tracing::error!(%error,"failed to remove Direct UDP ring watch");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_cq_backpressure_retries_at_deadline_without_spinning() {
        let now = Instant::now();
        let retry = now + Duration::from_millis(1);
        for errno in [libc::EAGAIN, libc::EBUSY] {
            let mut status = DriveStatus::Idle;
            let mut counts = DirectUdpCounters::default();
            status
                .run(now, &mut counts, || {
                    Err(io::Error::from_raw_os_error(errno))
                })
                .unwrap();
            let mut deadline = None;
            assert!(!status.schedule(&mut deadline));
            assert_eq!(deadline, Some(retry));
            let earlier = retry - Duration::from_micros(1);
            status
                .run(earlier, &mut counts, || panic!("retried before deadline"))
                .unwrap();
            let mut flow_deadline = Some(earlier);
            assert!(!status.schedule(&mut flow_deadline));
            assert_eq!(flow_deadline, Some(earlier));
            status.run(retry, &mut counts, || Ok(true)).unwrap();
            assert_eq!(counts.retry_skipped, 1);
            assert_eq!(counts.retry_1ms_ebusy, u64::from(errno == libc::EBUSY));
            assert_eq!(counts.retry_1ms_eagain, u64::from(errno == libc::EAGAIN));
            let mut deadline = None;
            assert!(status.schedule(&mut deadline));
            assert_eq!(deadline, None);
        }
    }

    #[tokio::test]
    async fn ring_fatal_abandons_without_epoll_replay() {
        let name =
            "control::udp_endpoint::direct::ring::tests::ring_fatal_abandons_without_epoll_replay";
        if super::super::tests::run_exact_in_child_with_udp_backend(
            "HONK_UDP_FAILED_RING_CHILD",
            name,
            Some(std::ffi::OsStr::new("io_uring")),
        ) {
            return;
        }
        let budget = MemoryBudget::new(64 << 20);
        let (realm, mut owners) = crate::control::netstack::capture_tun_realm(
            1500,
            1,
            honk_netstack::TxCaps::NONE,
            honk_netstack::CongestionControl::Cubic,
            &budget,
        )
        .unwrap();
        let owner = owners.pop().unwrap();
        let mut driver = owner.hand_off();
        let floor = driver.make_local_tun(1).unwrap();
        let poller = honk_io::epoll::Poller::new(&budget, 1).unwrap();
        driver
            .bind_worker_epoll(poller.fd.clone(), 0, None)
            .unwrap();
        drop(floor);
        if !super::super::tests::native_available(driver.owner_scope()) {
            driver.owner_scope().shutdown(true);
            driver.service_closing(&mut Context::from_waker(Waker::noop()), Instant::now());
            owner.run().await;
            return;
        }
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            driver
                .direct_udp_for_test()
                .native
                .as_ref()
                .unwrap()
                .0
                .with(|n| {
                    n.drive_with(Instant::now(), &mut Default::default(), |_, _| {
                        Err(io::Error::from_raw_os_error(libc::EBADF))
                    })
                });
        }))
        .unwrap_err();
        assert!(
            panic
                .downcast_ref::<String>()
                .unwrap()
                .contains("active UDP issuer failed")
        );
        assert_eq!(
            driver.udp_backend(),
            Some(BackendKind::IoUring),
            "midflight epoll fallback"
        );
        driver.fail_local_applications();
        drop((driver, poller, realm));
        owner.run().await;
        assert!(
            budget.used() > 0,
            "failed issuer storage was released after catch_unwind"
        );
    }
}
