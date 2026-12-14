//! Single-issuer SQ/CQ mappings. Pointers never leave the owning thread.

use super::ledger::Cqe;
use crate::udp::BufferCharge;
use linux_raw_sys::io_uring as u;
use rustix::io_uring as r;
use std::{
    io,
    os::fd::{AsRawFd, OwnedFd, RawFd},
    ptr::{self, NonNull},
    sync::atomic::{
        AtomicU32,
        Ordering::{Acquire, Relaxed, Release},
    },
};

pub(super) type Sqe = u::io_uring_sqe;

pub(super) const GROUP: u16 = 1;
const _: () = assert!(size_of::<Sqe>() == 64 && size_of::<u::io_uring_cqe>() == 16);

pub(super) fn page(n: usize) -> usize {
    // SAFETY: this constant sysconf selector takes no pointer. Linux supplies a positive page size.
    n.next_multiple_of(unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize)
}

pub(super) struct Map {
    base: NonNull<u8>,
    len: usize,
}

impl Map {
    pub(super) fn new(fd: RawFd, len: usize, offset: u32) -> io::Result<Self> {
        let flags = if fd < 0 {
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS
        } else {
            libc::MAP_SHARED
        };
        let offset =
            libc::off_t::try_from(u64::from(offset)).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: len is a positive funded page extent. No fixed address or executable mapping is used.
        let p = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                fd,
                offset,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let base = NonNull::new(p.cast()).expect("non-fixed Linux mapping at address zero");
        Ok(Self { base, len })
    }

    pub(super) fn at<T>(&self, off: usize) -> *mut T {
        assert!(
            off.checked_add(size_of::<T>())
                .is_some_and(|end| end <= self.len)
        );
        // SAFETY: the entire T fits the mapping; callers initialize or load it under the ring protocol.
        let p = unsafe { self.base.as_ptr().add(off).cast::<T>() };
        assert!(p.is_aligned());
        p
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        // SAFETY: this object uniquely owns the original mmap extent.
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) };
    }
}

fn entry(op: u::io_uring_op, fd: RawFd, id: u64) -> Sqe {
    // SAFETY: zero is the empty Linux SQE; fill the fields selected by its opcode.
    let mut e: Sqe = unsafe { std::mem::zeroed() };
    e.opcode = op as u8;
    e.fd = fd;
    e.user_data = id;
    e
}

pub(super) fn rx(fd: RawFd, msg: &libc::msghdr, id: u64) -> Sqe {
    let mut e = entry(u::io_uring_op::IORING_OP_RECVMSG, fd, id);
    e.__bindgen_anon_2.addr = ptr::from_ref(msg) as u64;
    e.len = 1;
    e.flags = 1 << u::io_uring_sqe_flags_bit::IOSQE_BUFFER_SELECT_BIT as u8;
    e.ioprio = u::IORING_RECV_MULTISHOT as u16;
    e.__bindgen_anon_4.buf_group = GROUP;
    e
}

pub(super) fn tx(fd: RawFd, msg: &libc::msghdr, id: u64) -> Sqe {
    let mut e = entry(u::io_uring_op::IORING_OP_SENDMSG, fd, id);
    e.__bindgen_anon_2.addr = ptr::from_ref(msg) as u64;
    e.len = 1;
    e.__bindgen_anon_3.msg_flags = libc::MSG_NOSIGNAL as u32;
    e
}

pub(super) fn cancel(target: u64, id: u64) -> Sqe {
    let mut e = entry(u::io_uring_op::IORING_OP_ASYNC_CANCEL, -1, id);
    e.__bindgen_anon_2.addr = target;
    e
}

pub(super) struct Kernel {
    entries: Map,
    cq: Option<Map>,
    sq: Map,
    p: r::io_uring_params,
    pending: u32,
    #[cfg(test)]
    pub successful_enters: usize,
    #[cfg(test)]
    pub(super) enter_errors: std::collections::VecDeque<rustix::io::Errno>,
    pub fd: OwnedFd,
    _memory: BufferCharge,
}

impl Kernel {
    pub fn new(n: u32, reserve: impl Fn(usize) -> Option<BufferCharge>) -> io::Result<Self> {
        let nbytes = n as usize;
        let entries = page(nbytes * 64);
        let upper = entries + page(4 * nbytes) + page(32 * nbytes) + 2 * page(1);
        let mut credit = reserve(upper).ok_or(io::ErrorKind::OutOfMemory)?;
        let mut p = r::io_uring_params::default();
        // External epoll needs normal task work to publish RX completions and wake the ring FD.
        p.flags = r::IoringSetupFlags::SINGLE_ISSUER;
        // SAFETY: params is initialized and writable; owned fd and actual offsets are used only on success.
        let fd = unsafe { r::io_uring_setup(n, &mut p) }?;
        if p.sq_entries != n
            || p.cq_entries < n
            || !p.cq_entries.is_power_of_two()
            || p.features.bits() & u::IORING_FEAT_NODROP == 0
        {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let s = page(p.sq_off.array as usize + 4 * p.sq_entries as usize);
        let q = page(p.cq_off.cqes as usize + 16 * p.cq_entries as usize);
        let one = p.features.bits() & u::IORING_FEAT_SINGLE_MMAP != 0;
        let actual = entries + if one { s.max(q) } else { s + q };
        let extra = actual.saturating_sub(upper);
        if !credit.0.try_grow(extra) || credit.1.as_mut().is_some_and(|cap| !cap.try_grow(extra)) {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        credit.0.shrink_to(actual);
        if let Some(cap) = &mut credit.1 {
            cap.shrink_to(actual);
        }
        let sq = Map::new(
            fd.as_raw_fd(),
            if one { s.max(q) } else { s },
            u::IORING_OFF_SQ_RING,
        )?;
        let cq = if one {
            None
        } else {
            Some(Map::new(fd.as_raw_fd(), q, u::IORING_OFF_CQ_RING)?)
        };
        let entries = Map::new(fd.as_raw_fd(), entries, u::IORING_OFF_SQES)?;
        let mut k = Self {
            entries,
            cq,
            sq,
            p,
            pending: 0,
            #[cfg(test)]
            successful_enters: 0,
            #[cfg(test)]
            enter_errors: Default::default(),
            fd,
            _memory: credit,
        };
        k.enter(0)?;
        Ok(k)
    }

    pub fn push(&mut self, e: Sqe) {
        let o = &self.p.sq_off;
        // SAFETY: setup fixed the layout. Only this issuer writes SQEs/array/tail. Acquire checks
        // kernel consumption before reusing a slot; Release publishes the completed descriptor.
        unsafe {
            let t = &*self.sq.at::<AtomicU32>(o.tail as usize);
            let tail = t.load(Relaxed);
            let head = (*self.sq.at::<AtomicU32>(o.head as usize)).load(Acquire);
            assert!(tail.wrapping_sub(head) < self.p.sq_entries);
            let i = (tail & (self.p.sq_entries - 1)) as usize;
            self.entries.at::<Sqe>(64 * i).write(e);
            self.sq.at::<u32>(o.array as usize + 4 * i).write(i as u32);
            t.store(tail.wrapping_add(1), Release);
        }
        self.pending += 1;
    }

    pub fn pending(&self) -> u32 {
        self.pending
    }

    pub fn overflow(&self) -> bool {
        // SAFETY: setup supplies the aligned shared SQ flags; the kernel publishes its overflow bit.
        let flags = unsafe { &*self.sq.at::<AtomicU32>(self.p.sq_off.flags as usize) };
        flags.load(Acquire) & u::IORING_SQ_CQ_OVERFLOW != 0
    }

    fn enter_once(&mut self, min: u32) -> rustix::io::Result<u32> {
        #[cfg(test)]
        if let Some(error) = self.enter_errors.pop_front() {
            return Err(error);
        }
        // SAFETY: SQEs were release-published. All referenced storage is retained until its target CQE.
        unsafe { r::io_uring_enter(&self.fd, self.pending, min, r::IoringEnterFlags::GETEVENTS) }
    }

    pub fn enter(&mut self, min: u32) -> io::Result<()> {
        loop {
            match self.enter_once(min) {
                Ok(n) => {
                    #[cfg(test)]
                    {
                        self.successful_enters += 1;
                    }
                    self.pending -= n;
                    return Ok(());
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn cq(&self) -> &Map {
        self.cq.as_ref().unwrap_or(&self.sq)
    }

    pub fn ready(&self) -> bool {
        let m = self.cq();
        let o = &self.p.cq_off;
        // SAFETY: the sole consumer owns head. Acquire pairs with the kernel's publication of tail.
        unsafe {
            (*m.at::<AtomicU32>(o.head as usize)).load(Relaxed)
                != (*m.at::<AtomicU32>(o.tail as usize)).load(Acquire)
        }
    }

    pub fn pop(&mut self) -> Option<Cqe> {
        let m = self.cq();
        let o = &self.p.cq_off;
        // SAFETY: read the initialized slot only after acquire. Release head after copying all fields.
        unsafe {
            let h = &*m.at::<AtomicU32>(o.head as usize);
            let head = h.load(Relaxed);
            if head == (*m.at::<AtomicU32>(o.tail as usize)).load(Acquire) {
                return None;
            }
            let v = m.at::<u::io_uring_cqe>(
                o.cqes as usize + 16 * (head & (self.p.cq_entries - 1)) as usize,
            );
            let c = Cqe {
                id: ptr::read_volatile(&raw const (*v).user_data),
                result: ptr::read_volatile(&raw const (*v).res),
                flags: ptr::read_volatile(&raw const (*v).flags),
            };
            h.store(head.wrapping_add(1), Release);
            Some(c)
        }
    }
}
