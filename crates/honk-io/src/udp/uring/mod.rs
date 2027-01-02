//! The ring is not Send. Generation-bound socket owners and moved TX payloads stay here
//! until their target completions, never just an ASYNC_CANCEL receipt.

mod buffers;
mod send;
#[cfg(feature = "uring-test-support")]
mod test_support;

use super::{Buffer, MAX_SEND, UdpRxMeta, UdpTxMeta};
use crate::uring::{CANCEL, Cqe, Kernel, Operation, Sqe, cancel, entry};
use buffers::Pool;
use honk_quota::MemoryCharge;
use linux_raw_sys::io_uring as u;
use send::SendMsg;
use std::{
    collections::VecDeque,
    io,
    mem::ManuallyDrop,
    num::NonZeroI32,
    os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd},
    ptr,
};

thread_local! { static ISSUER: NonZeroI32 = rustix::thread::gettid().as_raw_nonzero(); }

const GROUP: u16 = 1;
const RX: u64 = 0;
const TX: u64 = 1;

fn recvmsg(fd: RawFd, msg: &libc::msghdr, id: u64) -> Sqe {
    let mut e = entry(u::io_uring_op::IORING_OP_RECVMSG, fd, id);
    e.__bindgen_anon_2.addr = ptr::from_ref(msg) as u64;
    e.len = 1;
    e.flags = 1 << u::io_uring_sqe_flags_bit::IOSQE_BUFFER_SELECT_BIT as u8;
    e.ioprio = u::IORING_RECV_MULTISHOT as u16;
    e.__bindgen_anon_4.buf_group = GROUP;
    e
}

fn sendmsg(fd: RawFd, msg: &libc::msghdr, id: u64) -> Sqe {
    let mut e = entry(u::io_uring_op::IORING_OP_SENDMSG, fd, id);
    e.__bindgen_anon_2.addr = ptr::from_ref(msg) as u64;
    e.len = 1;
    e.__bindgen_anon_3.msg_flags = libc::MSG_NOSIGNAL as u32;
    e
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct SocketHandle {
    pub slot: u32,
    pub generation: u32,
}

impl SocketHandle {
    fn id(self, kind: u64) -> u64 {
        (u64::from(self.generation) << 32) | (u64::from(self.slot) << 2) | kind
    }

    fn from_id(id: u64) -> Self {
        Self {
            slot: (id as u32) >> 2,
            generation: (id >> 32) as u32,
        }
    }
}

pub enum RingEvent {
    Received(SocketHandle, Buffer, UdpRxMeta),
    /// A non-transient negative completion without `MORE` ends automatic receive rearming;
    /// the caller retires the handle. A missing selected buffer also reports this event,
    /// but does not override `MORE` or release any outstanding cancellation or target receipt.
    ReceiveError(SocketHandle, io::Error),
    Ready(SocketHandle),
}

struct Slot<S, P> {
    handle: SocketHandle,
    socket: Option<S>,
    full: bool,
    closing: bool,
    gso: bool,
    rx: Operation,
    tx: Operation,
    send: Box<SendMsg<P>>,
}

struct State<S, P> {
    slots: Box<[Slot<S, P>]>,
    starved: Vec<SocketHandle>,
    templates: Box<[libc::msghdr; 2]>,
    pool: Pool,
    k: Kernel,
    _credit: MemoryCharge,
}

/// A single OS thread owns the entire ring. `drive` submits staged operations across all
/// sockets. `next_event` consumes completions; `recycle` returns a selected receive slab.
pub struct UdpRing<S: AsFd + 'static, P: AsRef<[u8]> + 'static> {
    issuer: NonZeroI32,
    abandoned: bool,
    #[cfg(feature = "uring-test-support")]
    test_tail: Option<Cqe>,
    state: Option<Box<State<S, P>>>,
}

impl<S: AsFd + 'static, P: AsRef<[u8]> + 'static> UdpRing<S, P> {
    fn validate_params(slots: usize, buffers: usize, capacity: usize) -> io::Result<()> {
        if !(1..=256).contains(&slots)
            || !buffers.is_power_of_two()
            || buffers > 256
            || !(1..=65536).contains(&capacity)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    fn state_bytes(slots: usize) -> io::Result<usize> {
        let slot_bytes = size_of::<P>()
            .checked_mul(MAX_SEND)
            .and_then(|n| {
                n.checked_add(
                    size_of::<Slot<S, P>>() + size_of::<SendMsg<P>>() + size_of::<SocketHandle>(),
                )
            })
            .ok_or(io::ErrorKind::OutOfMemory)?;
        slots
            .checked_mul(slot_bytes)
            .and_then(|n| n.checked_add(size_of::<State<S, P>>() + 2 * size_of::<libc::msghdr>()))
            .ok_or_else(|| io::ErrorKind::OutOfMemory.into())
    }

    fn sq_entries(slots: usize, buffers: usize) -> u32 {
        (4 * slots + buffers + 4).next_power_of_two() as u32
    }

    /// Peak initial budget bytes required to construct this ring without side effects.
    pub fn required_bytes(slots: usize, buffers: usize, capacity: usize) -> io::Result<usize> {
        Self::validate_params(slots, buffers, capacity)?;
        let state = Self::state_bytes(slots)?;
        let kernel = Kernel::upper_bytes(Self::sq_entries(slots, buffers));
        let pool = Pool::required_bytes(buffers, capacity);
        state
            .checked_add(kernel)
            .and_then(|n| n.checked_add(pool))
            .ok_or_else(|| io::ErrorKind::OutOfMemory.into())
    }

    pub fn new(
        reserve: impl Fn(usize) -> Option<MemoryCharge>,
        slots: usize,
        buffers: usize,
        capacity: usize,
    ) -> io::Result<Self> {
        Self::validate_params(slots, buffers, capacity)?;
        let bytes = Self::state_bytes(slots)?;
        let credit = reserve(bytes).ok_or(io::ErrorKind::OutOfMemory)?;
        let k = Kernel::new(Self::sq_entries(slots, buffers), &reserve)?;
        let templates = Box::new([buffers::template(false), buffers::template(true)]);
        let starved = Vec::with_capacity(slots);
        let slots = (0..slots)
            .map(|i| Slot {
                handle: SocketHandle {
                    slot: i as u32,
                    generation: 0,
                },
                socket: None,
                full: false,
                closing: false,
                gso: true,
                rx: Default::default(),
                tx: Default::default(),
                send: Box::new(SendMsg::new()),
            })
            .collect();
        let pool = Pool::new(&k, buffers, capacity, &reserve)?;
        Ok(Self {
            issuer: rustix::thread::gettid().as_raw_nonzero(),
            abandoned: false,
            #[cfg(feature = "uring-test-support")]
            test_tail: None,
            state: Some(Box::new(State {
                slots,
                starved,
                templates,
                pool,
                k,
                _credit: credit,
            })),
        })
    }

    fn state(&mut self) -> &mut State<S, P> {
        assert_eq!(self.issuer, ISSUER.with(|id| *id));
        self.state.as_deref_mut().unwrap()
    }

    pub fn ring_fd(&self) -> RawFd {
        self.as_fd().as_raw_fd()
    }

    /// The caller supplies its bounded slot. The old generation must have drained on this issuer.
    pub fn register(
        &mut self,
        index: usize,
        socket: S,
        full_metadata: bool,
    ) -> io::Result<SocketHandle> {
        let st = self.state();
        let s = st.slots.get_mut(index).ok_or(io::ErrorKind::InvalidInput)?;
        if s.socket.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        s.handle.generation = s
            .handle
            .generation
            .checked_add(1)
            .ok_or(io::ErrorKind::OutOfMemory)?;
        s.socket = Some(socket);
        s.full = full_metadata;
        s.closing = false;
        s.gso = true;
        let h = s.handle;
        st.arm(h);
        Ok(h)
    }

    /// Moves only the prefix actually offered. A zero-byte datagram is one send, not EOF.
    pub fn send(
        &mut self,
        h: SocketHandle,
        meta: UdpTxMeta,
        queue: &mut VecDeque<P>,
        limit: usize,
    ) -> io::Result<(usize, usize)> {
        let st = self.state();
        let s = st.live(h)?;
        if !s.tx.drained() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if s.closing {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let n = s.send.stage(meta, queue, limit, s.gso)?;
        s.tx.start();
        let sqe = sendmsg(
            s.socket.as_ref().unwrap().as_fd().as_raw_fd(),
            &s.send.msg,
            h.id(TX),
        );
        let bytes = s.send.bytes;
        st.k.push(sqe);
        Ok((n, bytes))
    }

    /// On the target CQE, restore ownership in FIFO order and report the committed logical prefix.
    /// A positive short send is an error, never an instruction to replay the group.
    pub fn take_send(
        &mut self,
        h: SocketHandle,
        queue: &mut VecDeque<P>,
    ) -> Option<io::Result<usize>> {
        let st = self.state();
        let s = st.live(h).ok()?;
        if !s.tx.terminal() {
            return None;
        }
        let r = s.send.collect(queue);
        st.release(h);
        r
    }

    /// Request cancellation of this send only. Its target CQE still decides what was sent.
    pub fn cancel_send(&mut self, h: SocketHandle) {
        let st = self.state();
        if let Ok(s) = st.live(h)
            && !s.closing
            && s.tx.cancel()
        {
            st.k.push(cancel(h.id(TX), h.id(TX | CANCEL)));
        }
    }

    /// Both the send and any cancellation have completed, or this generation is no longer live.
    pub fn send_drained(&self, h: SocketHandle) -> bool {
        self.slot(h).is_none_or(|s| s.tx.drained())
    }

    fn slot(&self, h: SocketHandle) -> Option<&Slot<S, P>> {
        self.state
            .as_ref()?
            .slots
            .get(h.slot as usize)
            .filter(|s| s.handle == h && s.socket.is_some())
    }

    /// Stop receiving and cancel outstanding operations. If a send was staged, call
    /// [`Self::take_send`] before waiting and after completions until it restores the payloads
    /// to the queue and returns the result. Retirement never discards an uncollected send.
    pub fn retire(&mut self, h: SocketHandle) {
        self.state().retire(h);
    }

    /// A retiring slot stays live until all target and cancel CQEs arrive and the caller
    /// collects any completed send. In the latter case there may be no further CQE to wait for.
    pub fn retained(&self, h: SocketHandle) -> bool {
        self.slot(h).is_some()
    }

    /// Retain all kernel-referenced storage on drop after an unrecoverable issuer failure.
    pub fn abandon(&mut self) {
        self.abandoned = true;
    }

    pub fn recycle(&mut self, b: Buffer) {
        self.state().pool.recycle(b);
    }

    /// Provided slabs not yet taken by `next_event`, or returned by `recycle`.
    /// Includes slabs selected by CQEs not yet popped; this is not a datagram count.
    pub fn available_buffers(&self) -> usize {
        self.state.as_ref().unwrap().pool.available
    }

    /// A visible CQE needs no syscall. Flush overflow or an empty-CQ ring notification.
    pub fn drive(&mut self, readable: bool) -> io::Result<bool> {
        let st = self.state();
        if st.pool.available != 0 {
            while let Some(h) = st.starved.pop() {
                st.arm(h)
            }
        }
        if st.k.pending() != 0 || st.k.overflow() || (readable && !st.k.ready()) {
            match st.k.enter(0) {
                Err(e)
                    if matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EBUSY))
                        && st.k.ready() =>
                {
                    return Ok(true);
                }
                result => result?,
            }
        }
        Ok(st.k.ready() || st.k.pending() != 0 || st.k.overflow())
    }

    /// Block on the issuer for a real completion during teardown, submitting staged cancellations.
    /// This does not rearm starved sockets after recycling a buffer. Normal event loops use
    /// [`Self::drive`] to rearm them and [`Self::next_event`] to drain visible completions.
    pub fn wait_event(&mut self) -> io::Result<RingEvent> {
        loop {
            if let Some(event) = self.next_event() {
                return Ok(event);
            }
            self.state().k.enter(1)?;
        }
    }

    pub fn next_event(&mut self) -> Option<RingEvent> {
        let st = self.state();
        let c = st.k.pop()?;
        Some(st.complete(c))
    }
}

impl<S: AsFd + 'static, P: AsRef<[u8]> + 'static> AsFd for UdpRing<S, P> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.state.as_ref().unwrap().k.fd.as_fd()
    }
}

fn transient_rx_error(result: i32) -> bool {
    result == -libc::ENOBUFS || result == -libc::EAGAIN || result == -libc::EINTR
}

impl<S: AsFd, P: AsRef<[u8]>> State<S, P> {
    fn live(&mut self, h: SocketHandle) -> io::Result<&mut Slot<S, P>> {
        self.slots
            .get_mut(h.slot as usize)
            .filter(|s| s.handle == h && s.socket.is_some())
            .ok_or(io::ErrorKind::NotConnected.into())
    }

    fn arm(&mut self, h: SocketHandle) {
        let s = &mut self.slots[h.slot as usize];
        if self.pool.available == 0 {
            self.starved.push(h);
            return;
        }
        s.rx.start();
        self.k.push(recvmsg(
            s.socket.as_ref().unwrap().as_fd().as_raw_fd(),
            &self.templates[usize::from(s.full)],
            h.id(RX),
        ));
    }

    fn retire(&mut self, h: SocketHandle) {
        let Ok(s) = self.live(h) else { return };
        if s.closing {
            return;
        }
        s.closing = true;
        let rx = s.rx.cancel();
        let tx = s.tx.cancel();
        for (need, kind) in [(rx, RX), (tx, TX)] {
            if need {
                self.k.push(cancel(h.id(kind), h.id(kind | CANCEL)))
            }
        }
        self.starved.retain(|x| *x != h);
        self.release(h);
    }

    fn release(&mut self, h: SocketHandle) {
        let s = &mut self.slots[h.slot as usize];
        if s.closing && s.rx.drained() && s.tx.drained() && !s.send.busy() {
            s.socket.take();
        }
    }

    fn complete(&mut self, c: Cqe) -> RingEvent {
        let h = SocketHandle::from_id(c.id);
        let kind = c.id & 3;
        let s = &mut self.slots[h.slot as usize];
        assert!(s.handle == h && s.socket.is_some());
        let tx = kind & 1 == TX;
        let receipt = c.receipt();
        let cancelling = s.tx.cancelling();
        let op = if tx { &mut s.tx } else { &mut s.rx };
        op.observe(c);
        let mut event = RingEvent::Ready(h);
        if !receipt && tx {
            if !s.closing
                && !cancelling
                && s.send.count > 1
                && matches!(
                    -c.result,
                    libc::EINVAL | libc::EIO | libc::ENOPROTOOPT | libc::EMSGSIZE
                )
            {
                s.gso = false;
                s.send.plain();
                s.tx.start();
                self.k.push(sendmsg(
                    s.socket.as_ref().unwrap().as_fd().as_raw_fd(),
                    &s.send.msg,
                    h.id(TX),
                ));
            } else {
                s.send.done(c.result);
            }
        } else if !receipt {
            if c.flags & u::IORING_CQE_F_BUFFER != 0 {
                let (b, m) = self.pool.take(c, s.full);
                if !s.closing && c.result >= 0 {
                    event = RingEvent::Received(h, b, m);
                } else {
                    self.pool.recycle(b);
                }
            } else if c.result >= 0 {
                event = RingEvent::ReceiveError(
                    h,
                    io::Error::other("multishot receive without selected buffer"),
                );
            }
            if !s.closing && c.result < 0 && !transient_rx_error(c.result) {
                event = RingEvent::ReceiveError(h, io::Error::from_raw_os_error(-c.result));
            }
            if !s.closing && !c.more() && !matches!(&event, RingEvent::ReceiveError(..)) {
                self.starved.push(h);
            }
        }
        self.release(h);
        event
    }

    fn shutdown(&mut self) -> io::Result<()> {
        for i in 0..self.slots.len() {
            let h = self.slots[i].handle;
            if self.slots[i].tx.terminal() {
                self.slots[i].send.discard_completed();
            }
            self.retire(h);
            self.release(h);
        }
        let mut retries = 0;
        while self.slots.iter().any(|s| s.socket.is_some()) {
            while let Some(c) = self.k.pop() {
                retries = 0;
                let h = SocketHandle::from_id(c.id);
                if let RingEvent::Received(_, b, _) = self.complete(c) {
                    self.pool.recycle(b)
                }
                let slot = &mut self.slots[h.slot as usize];
                if slot.tx.terminal() {
                    slot.send.discard_completed();
                }
                self.release(h);
            }
            if self.slots.iter().any(|s| s.socket.is_some()) {
                let pending = self.k.pending();
                match self.k.enter(1) {
                    Ok(()) if self.k.pending() < pending => retries = 0,
                    Ok(()) => (),
                    Err(e)
                        if retries < 8
                            && matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EBUSY)) =>
                    {
                        retries += 1;
                        std::thread::yield_now();
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        self.pool.unregister(&self.k)
    }
}

impl<S: AsFd + 'static, P: AsRef<[u8]> + 'static> Drop for UdpRing<S, P> {
    fn drop(&mut self) {
        // An unexpected permanent enter/unregister error or panic is not evidence that the
        // kernel released memory. Keep the complete graph rather than unwinding its buffers.
        let mut state = ManuallyDrop::new(self.state.take().unwrap());
        if self.abandoned || std::thread::panicking() {
            return;
        }
        assert_eq!(self.issuer, rustix::thread::gettid().as_raw_nonzero());
        if let Err(e) = state.shutdown() {
            panic!("UDP ring teardown failed; retaining all referenced storage: {e}")
        }
        drop(ManuallyDrop::into_inner(state));
    }
}

#[cfg(test)]
mod tests;
