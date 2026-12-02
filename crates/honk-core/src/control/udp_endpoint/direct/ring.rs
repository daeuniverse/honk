//! PacketDriver can travel before binding. Only its native issuer has access to the
//! non-Send ring; the producer queue carries neither an SQ pointer nor a ring handle.
use super::*;
use honk_io::udp::{RingEvent, SocketHandle, UdpRing, UdpTxMeta};
use std::{
    cell::RefCell,
    os::fd::{AsFd, BorrowedFd},
    thread::ThreadId,
};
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
impl Owner {
    pub fn open(
        budget: &Arc<MemoryBudget>,
        epoll: &Arc<BudgetedEpollFd>,
        tag: u64,
        slots: usize,
    ) -> io::Result<Self> {
        RINGS.with_borrow_mut(|rings| {
            let index = rings
                .iter()
                .position(Option::is_none)
                .ok_or(io::ErrorKind::OutOfMemory)?;
            let mut buffers = slots.next_power_of_two().clamp(BUFFERS, 64);
            let fixed = size_of::<Native>()
                + size_of::<Option<Box<Native>>>()
                + slots * size_of::<Entry>()
                + WATCH_BYTES;
            let (credit, io) = loop {
                let attempt = budget
                    .reserve(fixed + buffers * size_of::<Buffer>())
                    .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))
                    .and_then(|credit| {
                        Ok((
                            credit,
                            UdpRing::new(budget, slots, buffers, budget::RECEIVE_BYTES)?,
                        ))
                    });
                match attempt {
                    Ok(owner) => break owner,
                    Err(error)
                        if error.kind() == io::ErrorKind::OutOfMemory && buffers > BUFFERS =>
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
                readable: false,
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
    pub rx_error: Option<io::Error>,
    pub finished: bool,
    pub timed_out: bool,
}
pub(in crate::control::udp_endpoint) struct Native {
    io: UdpRing<Arc<Socket>, QueuedDatagram>,
    buffers: usize,
    entries: Box<[Entry]>,
    epoll: Arc<BudgetedEpollFd>,
    pub(super) readable: bool,
    _credit: MemoryReservation,
}
impl Native {
    pub fn entry(&mut self, s: &Socket) -> &mut Entry {
        &mut self.entries[s.watch.signal.index]
    }
    pub fn attach(&mut self, s: &Arc<Socket>, rx: &mut VecDeque<Buffer>) -> io::Result<()> {
        let i = s.watch.signal.index;
        if self.entries[i].handle.is_none() {
            if self.buffers > rx.capacity() {
                // Registration funded these handles. Release the empty epoll allocation before
                // allocating its replacement so the peak never exceeds the flow's reservation.
                debug_assert!(rx.is_empty());
                *rx = VecDeque::new();
                rx.reserve_exact(self.buffers);
            }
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
        if let Some(h) = e.handle {
            self.io.retire(h);
            if self.io.retained(h) {
                return true;
            }
        }
        *e = Entry::default();
        false
    }
    pub(super) fn prepare(&mut self) {
        // Flush overflow or an empty-CQ wake before harvesting visible completions.
        if std::mem::take(&mut self.readable) {
            self.io
                .drive(true)
                .expect("active UDP issuer failed; no replay on another backend");
        }
    }
    pub(super) fn harvest(&mut self, q: &Queue) {
        while let Some(event) = self.io.next_event() {
            let h = match &event {
                RingEvent::Received(h, ..)
                | RingEvent::ReceiveError(h, _)
                | RingEvent::Ready(h) => *h,
            };
            let i = h.slot as usize;
            let e = &mut self.entries[i];
            assert_eq!(e.handle, Some(h));
            let mut table = q.table.lock();
            let slot = &mut table.slots[i];
            if let Some(flow) = slot.flow.as_deref_mut() {
                match event {
                    RingEvent::Received(_, b, _) => {
                        flow.borrow_mut().queue_selected(b, self.buffers);
                        e.received += 1;
                    }
                    RingEvent::ReceiveError(_, err) => e.rx_error = Some(err),
                    RingEvent::Ready(_) => {}
                }
                if !std::mem::replace(&mut slot.queued, true) {
                    table.ready.push_back(i);
                }
            } else if let RingEvent::Received(_, b, _) = event {
                drop(table);
                self.io.recycle(b);
            }
        }
    }
    pub(super) fn flush(&mut self, buffers: Option<&mut Buffers>) -> bool {
        if let Some(b) = buffers {
            for cell in b.free.drain(..) {
                self.io.recycle(cell);
            }
        }
        self.io
            .drive(false)
            .expect("active UDP issuer failed; no replay on another backend")
    }
    fn collect_closing(&mut self, q: &Queue, i: usize, turn: &Turn) {
        if self.entries[i].offered != 0 {
            let flow = q.table.lock().slots[i].flow.take();
            if let Some(mut f) = flow {
                f.as_mut().borrow_mut().settle_closing(self, turn);
                q.table.lock().slots[i].flow = Some(f);
            }
        }
    }
    pub(super) fn drain(&mut self, q: &Queue) {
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
        while self
            .entries
            .iter()
            .filter_map(|s| s.handle)
            .any(|h| self.io.retained(h))
        {
            let event = self
                .io
                .wait_event()
                .expect("cannot substitute a cancel receipt for an unfinished UDP request");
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
