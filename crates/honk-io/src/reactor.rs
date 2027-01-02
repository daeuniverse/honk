//! Single-owner, level-triggered socket dispatch. Handlers never wait for their callers.
use crate::epoll::{Poller, WakeFd, earliest};
use crate::udp::ReceiveBatch;
use honk_quota::MemoryBudget;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak, mpsc};
use std::{collections::HashMap, io, task::Wake, thread, time::Instant};

#[derive(Default)]
pub struct Interest {
    pub deadline: Option<Instant>,
    pub writable: bool,
}

/// The same live descriptor must be returned until removal. A turn runs on
/// registration, readiness, wake or deadline; returning None retires the handler.
pub trait ReactorHandler: Send + 'static {
    fn fd(&self) -> BorrowedFd<'_>;
    fn drive(&mut self, events: u32, rx: &mut ReceiveBatch) -> io::Result<Option<Interest>>;
    fn failed(&mut self, error: io::Error);
}

const READY: u8 = 1;
const REMOVE: u8 = 2;
const CLAIMED: u8 = 4;
#[derive(Default)]
pub struct ReactorWake {
    flags: AtomicU8,
    owner: OnceLock<Weak<WakeFd>>,
}
impl ReactorWake {
    pub fn wake(&self) {
        self.signal(READY);
    }
    /// Publish every slot before notifying any owner. Returns the number of owners notified.
    pub fn wake_batch<const N: usize>(batch: &[Option<Arc<Self>>; N]) -> usize {
        let mut owners = [const { None }; N];
        let mut n = 0;
        for wake in batch.iter().flatten() {
            if let Some(fd) = wake.mark(READY)
                && !owners[..n].iter().flatten().any(|o| Arc::ptr_eq(o, &fd))
            {
                owners[n] = Some(fd);
                n += 1;
            }
        }
        for fd in owners.into_iter().flatten() {
            fd.wake_by_ref();
        }
        n
    }
    fn signal(&self, flag: u8) {
        if let Some(fd) = self.mark(flag) {
            fd.wake_by_ref()
        }
    }
    fn mark(&self, flag: u8) -> Option<Arc<WakeFd>> {
        let prev = self.flags.fetch_or(flag, Ordering::AcqRel);
        (prev & (READY | REMOVE) == 0).then(|| self.owner.get()?.upgrade())?
    }
}

/// Drop outside the owner thread, holding no locks needed by the handler.
pub struct ReactorLease(Arc<ReactorWake>, mpsc::Receiver<()>);
impl Drop for ReactorLease {
    fn drop(&mut self) {
        if self.1.try_recv() == Err(mpsc::TryRecvError::Empty) {
            self.0.signal(REMOVE);
            let _ = self.1.recv();
        }
    }
}

struct Slot {
    handler: Box<dyn ReactorHandler>,
    // Disconnect only after the handler and all its resources have dropped.
    _released: mpsc::Sender<()>,
    wake: Arc<ReactorWake>,
    events: u32,
    failed: bool,
    interest: Interest,
}

pub struct Reactor {
    tx: mpsc::Sender<Option<Slot>>,
    current: Arc<Mutex<Weak<WakeFd>>>,
}
impl Reactor {
    pub fn spawn(name: &str, watches: usize, n: usize) -> io::Result<Self> {
        if !(1..=64).contains(&n) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (tx, queue) = mpsc::channel::<Option<Slot>>();
        let current = Arc::new(Mutex::new(Weak::new()));
        let active = current.clone();
        thread::Builder::new().name(name.into()).spawn(move || {
            let mut rx = ReceiveBatch::new(n, 65535);
            let budget = MemoryBudget::new(usize::MAX);
            while let Ok(Some(mut first)) = queue.recv() {
                let p = match Poller::new(&budget, watches) {
                    Ok(p) => p,
                    Err(e) => {
                        first.handler.failed(e);
                        continue;
                    }
                };
                *active.lock().unwrap() = Arc::downgrade(&p.wake);
                let mut slots = HashMap::new();
                // dispatch owns the poller. Even failed DEL is fenced by epoll close
                // before any affected lease can disconnect. Never replay a slot.
                let result = dispatch(p, &queue, first, &mut rx, &mut slots);
                let Err(e) = result else { break };
                for mut slot in slots.into_values().filter(|slot| !slot.failed) {
                    let code = e.raw_os_error();
                    let cause = code.map_or_else(|| e.kind().into(), io::Error::from_raw_os_error);
                    slot.handler.failed(cause);
                }
            }
        })?;
        Ok(Self { tx, current })
    }
    fn kick(&self) {
        if let Some(fd) = self.current.lock().unwrap().upgrade() {
            fd.wake_by_ref();
        }
    }
    pub fn register<H>(&self, mut handler: H, wake: Arc<ReactorWake>) -> io::Result<ReactorLease>
    where
        H: ReactorHandler,
    {
        if wake.flags.fetch_or(CLAIMED, Ordering::AcqRel) & CLAIMED != 0 {
            handler.failed(io::ErrorKind::AlreadyExists.into());
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        wake.wake();
        let (_released, wait) = mpsc::channel();
        let slot = Slot {
            handler: Box::new(handler),
            _released,
            wake: wake.clone(),
            events: 0,
            failed: false,
            interest: Default::default(),
        };
        if let Err(mpsc::SendError(Some(mut slot))) = self.tx.send(Some(slot)) {
            slot.handler.failed(io::ErrorKind::BrokenPipe.into());
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.kick();
        Ok(ReactorLease(wake, wait))
    }
}
impl Drop for Reactor {
    fn drop(&mut self) {
        let _ = self.tx.send(None);
        self.kick();
    }
}

fn dispatch(
    p: Poller,
    queue: &mpsc::Receiver<Option<Slot>>,
    first: Slot,
    rx: &mut ReceiveBatch,
    slots: &mut HashMap<u64, Slot>,
) -> io::Result<()> {
    let mut first = Some(first);
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
    let mut counts = Default::default();
    loop {
        p.wake.drain()?;
        for add in first.take().map(Some).into_iter().chain(queue.try_iter()) {
            let Some(mut slot) = add else { return Ok(()) };
            let _ = slot.wake.owner.set(Arc::downgrade(&p.wake));
            if slot.wake.flags.load(Ordering::Acquire) & REMOVE != 0 {
                continue;
            }
            let fd = slot.handler.fd().as_raw_fd();
            let token = fd as u64 + 1;
            if let Err(e) = p.add_fd(fd, libc::EPOLLIN as u32, token) {
                slot.handler.failed(e);
            } else {
                slots.insert(token, slot);
            }
        }
        let now = Instant::now();
        let mut next = None;
        let mut status = Ok(());
        slots.retain(|_, slot| {
            if status.is_err() {
                return true;
            }
            let result = slot.turn(&p, rx, now);
            if matches!(result, Ok(true)) {
                next = next.into_iter().chain(slot.interest.deadline).min();
                return true;
            }
            status = p.del_fd(slot.handler.fd());
            // A failed DEL must not replace the turn error when the generation retires.
            if let Err(e) = result {
                slot.handler.failed(e);
                slot.failed = true;
            }
            status.is_err()
        });
        status?;
        // Continuous producers must not starve socket readiness by aborting every sleep.
        let now = Instant::now();
        let n = if p.wake.is_pending() || next.is_some_and(|due| due <= now) {
            p.poll_nonblocking(&mut events)
        } else {
            let deadline = earliest(next, None, None, None);
            p.wait(deadline, now, &mut events, &mut counts)
        }?;
        for ev in &events[..n] {
            if let Some(slot) = slots.get_mut(&{ ev.u64 }) {
                slot.events |= ev.events;
            }
        }
    }
}

impl Slot {
    fn turn(&mut self, p: &Poller, rx: &mut ReceiveBatch, now: Instant) -> io::Result<bool> {
        let flags = self.wake.flags.swap(CLAIMED, Ordering::AcqRel) & !CLAIMED;
        let events = std::mem::take(&mut self.events);
        let idle = flags == 0 && events == 0 && self.interest.deadline.is_none_or(|at| at > now);
        if idle || flags & REMOVE != 0 {
            return Ok(idle);
        }
        let Some(next) = self.handler.drive(events, rx)? else {
            return Ok(false);
        };
        if self.interest.writable != next.writable {
            let mask = libc::EPOLLIN | if next.writable { libc::EPOLLOUT } else { 0 };
            let fd = self.handler.fd().as_raw_fd();
            p.fd.modify(fd, mask as u32, fd as u64 + 1)?;
        }
        self.interest = next;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, os::fd::AsFd, time::Duration};
    #[test]
    fn qb2_turn_wake() {
        let budget = MemoryBudget::new(usize::MAX);
        let owners = [(); 4].map(|_| Poller::new(&budget, 1).unwrap());
        let batch: [_; 16] = std::array::from_fn(|i| {
            let slot = Arc::new(ReactorWake::default());
            slot.owner.set(Arc::downgrade(&owners[i % 4].wake)).unwrap();
            Some(slot)
        });
        assert_eq!(ReactorWake::wake_batch(&batch), 4);
        assert!(owners.iter().all(|p| p.wake.is_pending()));
        assert_eq!(ReactorWake::wake_batch(&batch), 0);
        assert!(
            batch
                .iter()
                .flatten()
                .all(|s| s.flags.load(Ordering::Acquire) == READY)
        );
    }
    const DELAY: Duration = Duration::from_millis(2);
    type Event = io::Result<(u32, Instant)>;
    struct Probe(Arc<UdpSocket>, Arc<ReactorWake>, mpsc::Sender<Event>, u8);
    impl ReactorHandler for Probe {
        fn fd(&self) -> BorrowedFd<'_> {
            self.0.as_fd()
        }
        fn failed(&mut self, e: io::Error) {
            self.2.send(Err(e)).unwrap();
        }
        fn drive(&mut self, events: u32, _: &mut ReceiveBatch) -> io::Result<Option<Interest>> {
            let now = Instant::now();
            self.3 += 1;
            if self.3 == 1 {
                self.1.wake();
                self.1.wake();
            }
            self.2.send(Ok((events, now))).unwrap();
            let writable = self.3 == 2;
            let deadline = (self.3 == 3).then_some(now + DELAY);
            Ok(Some(Interest { writable, deadline }))
        }
    }
    #[test]
    fn coalesced_wake_writable_deadline_and_synchronous_reuse() {
        let owner = Reactor::spawn("reactor-test", 1, 1).unwrap();
        let fd = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        for _ in 0..2 {
            let (tx, rx) = mpsc::channel();
            let wake = Arc::new(ReactorWake::default());
            let probe = Probe(fd.clone(), wake.clone(), tx, 0);
            let lease = owner.register(probe, wake).unwrap();
            let recv = || rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
            assert_eq!((recv().0, recv().0), (0, 0));
            let (out, at) = recv();
            assert_ne!(out & libc::EPOLLOUT as u32, 0);
            let (events, timeout) = recv();
            assert!(events == 0 && timeout >= at + DELAY);
            drop(lease);
            assert_eq!(Arc::strong_count(&fd), 1);
        }
    }
}
