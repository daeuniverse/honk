//! A single-threaded wait set with independently owned registration and wake handles.

use honk_netstack::{MemoryBudget, MemoryReservation};
use std::cell::Cell;
use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Wake;
use std::time::{Duration, Instant};

pub const TOKEN_WAKE: u64 = 0;
pub const WATCH_BYTES: usize = 256;
pub const FD_BYTES: usize = 1024;

fn checked(n: i32) -> io::Result<i32> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

/// Share registrations, not the wait loop. The last descriptor owner refunds the credit.
pub struct EpollFd {
    fd: OwnedFd,
    credit: Mutex<MemoryReservation>,
}

impl EpollFd {
    pub fn create(credit: MemoryReservation) -> io::Result<Self> {
        // SAFETY: epoll_create1 takes only flags and returns a fresh descriptor on success.
        let fd = checked(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        Ok(Self {
            // SAFETY: the successful epoll_create1 result has no other owner.
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            credit: Mutex::new(credit),
        })
    }

    pub fn add(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_ADD, fd, events, token)
    }

    pub fn modify(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_MOD, fd, events, token)
    }

    pub fn delete(&self, fd: impl AsFd) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_DEL, fd.as_fd().as_raw_fd(), 0, 0)
    }

    fn ctl(&self, op: i32, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        let mut event = libc::epoll_event { events, u64: token };
        // SAFETY: epoll_ctl copies the initialized event before returning; DEL ignores it.
        checked(unsafe { libc::epoll_ctl(self.as_raw_fd(), op, fd, &mut event) })?;
        Ok(())
    }

    /// `credit` must belong to the same `MemoryBudget` as this epoll descriptor.
    pub fn retain_watch_credit(&self, credit: MemoryReservation) {
        self.credit.lock().unwrap().absorb(credit);
    }

    pub fn wait_nonblocking(&self, events: &mut [libc::epoll_event]) -> io::Result<usize> {
        loop {
            match self.wait_ms(events, 0) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }

    fn wait_ms(&self, events: &mut [libc::epoll_event], millis: i32) -> io::Result<usize> {
        let count = event_count(events)?;
        // SAFETY: count is the length of the writable event slice, checked to fit i32.
        checked(unsafe { libc::epoll_wait(self.as_raw_fd(), events.as_mut_ptr(), count, millis) })
            .map(|n| n as usize)
    }
}

impl AsRawFd for EpollFd {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

const RUNNING: u8 = 0;
const WOKEN: u8 = 1;
const SLEEPING: u8 = 2;
const NOTIFIED: u8 = SLEEPING | WOKEN;

pub struct WakeFd {
    fd: OwnedFd,
    state: AtomicU8,
    _credit: MemoryReservation,
}

impl WakeFd {
    fn new(budget: &Arc<MemoryBudget>) -> io::Result<Self> {
        let credit = budget.reserve(FD_BYTES).ok_or(io::ErrorKind::OutOfMemory)?;
        // SAFETY: eventfd takes an initial counter and flags and returns a fresh owned fd.
        let fd = checked(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })?;
        Ok(Self {
            // SAFETY: the successful eventfd result has no other owner.
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            state: AtomicU8::new(RUNNING),
            _credit: credit,
        })
    }

    pub fn is_pending(&self) -> bool {
        self.state.load(Ordering::Acquire) != RUNNING
    }

    /// Owner only, outside `Poller::wait`. Concurrent draining can clear the
    /// sleeping state before a producer notifies the poller and lose the wake.
    pub fn drain(&self) -> io::Result<()> {
        if self.state.swap(RUNNING, Ordering::SeqCst) == NOTIFIED {
            self.read_counter()?;
        }
        Ok(())
    }

    fn drain_eventfd(&self) -> io::Result<()> {
        // A delayed sleeping producer may write after the owner has already resumed.
        // Clear the state before reading so a new running wake survives the next work pass.
        self.state.swap(RUNNING, Ordering::SeqCst);
        self.read_counter()
    }

    fn try_sleep(&self) -> bool {
        self.state
            .compare_exchange(RUNNING, SLEEPING, Ordering::SeqCst, Ordering::Acquire)
            .is_ok()
    }

    fn finish_wait(&self, wake_event: bool) -> io::Result<bool> {
        let notified = self.state.swap(RUNNING, Ordering::SeqCst) == NOTIFIED;
        // A write from an earlier sleep can arrive after its state was acknowledged.
        if notified || wake_event {
            self.read_counter()?;
        }
        Ok(notified)
    }

    fn notify(&self) -> bool {
        // Even a coalesced wake must publish the producer's work. The owner's reset
        // either acquires this RMW or precedes it, leaving a new wake pending.
        self.state.fetch_or(WOKEN, Ordering::SeqCst) == SLEEPING
    }

    fn write_counter(&self) {
        let bytes = 1u64.to_ne_bytes();
        // SAFETY: the live eventfd consumes one native u64 from this initialized array.
        eventfd_io(|| unsafe {
            libc::write(self.fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len())
        })
        .expect("write to owned eventfd");
    }

    fn read_counter(&self) -> io::Result<()> {
        let mut bytes = [0u8; 8];
        // SAFETY: the writable array holds the full eventfd counter and outlives the read.
        eventfd_io(|| unsafe {
            libc::read(self.fd.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len())
        })
    }
}

impl Wake for WakeFd {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if self.notify() {
            self.write_counter();
        }
    }
}

fn eventfd_io(mut call: impl FnMut() -> isize) -> io::Result<()> {
    loop {
        match call() {
            8 => return Ok(()),
            -1 => match io::Error::last_os_error() {
                // Already empty on read, already readable on write.
                e if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                e if e.kind() == io::ErrorKind::Interrupted => continue,
                e => return Err(e),
            },
            _ => return Err(io::Error::other("short eventfd transfer")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitCause {
    Driver,
    Retry,
    Pressure,
    Drain,
}

pub type Deadline = Option<(Instant, WaitCause)>;

// Preserve the original minimum and tie order, including the independent drain cap.
pub fn earliest(
    driver: Option<Instant>,
    retry: Option<Instant>,
    pressure: Option<Instant>,
    drain: Option<Instant>,
) -> Deadline {
    [
        (driver, WaitCause::Driver),
        (retry, WaitCause::Retry),
        (pressure, WaitCause::Pressure),
        (drain, WaitCause::Drain),
    ]
    .into_iter()
    .filter_map(|(at, reason)| Some((at?, reason)))
    .min_by_key(|v| v.0)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct WaitEdges {
    pub sleep_aborted: u64,
    pub service_retry_1ms: u64,
    pub driver_due: u64,
    pub driver_deadline_sub_ms: u64,
    pub driver_deadline_ms_or_more: u64,
    pub pressure_1s: u64,
    pub drain_deadline: u64,
    pub idle_infinite: u64,
    pub timeout: u64,
    pub wake_eventfd: u64,
    pub fd_events: u64,
    pub eintr: u64,
}

impl WaitEdges {
    fn entering(&mut self, cause: Option<WaitCause>, left: Option<Duration>) {
        let counter = match cause {
            None => &mut self.idle_infinite,
            Some(WaitCause::Retry) => &mut self.service_retry_1ms,
            Some(WaitCause::Driver) if left == Some(Duration::ZERO) => &mut self.driver_due,
            Some(WaitCause::Driver) if left.is_some_and(|d| d < Duration::from_millis(1)) => {
                &mut self.driver_deadline_sub_ms
            }
            Some(WaitCause::Driver) => &mut self.driver_deadline_ms_or_more,
            Some(WaitCause::Pressure) => &mut self.pressure_1s,
            Some(WaitCause::Drain) => &mut self.drain_deadline,
        };
        *counter = counter.saturating_add(1);
    }

    fn returned(&mut self, result: &io::Result<usize>, wake_event: bool) {
        let counter = match result {
            Ok(0) => &mut self.timeout,
            Ok(_) if wake_event => &mut self.wake_eventfd,
            Ok(_) => &mut self.fd_events,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => &mut self.eintr,
            Err(_) => return,
        };
        *counter = counter.saturating_add(1);
    }
}

/// The dispatch loop stays on its creator thread; other threads may clone either handle.
/// ```compile_fail
/// fn send<T: Send>() {}
/// send::<honk_io::epoll::Poller>();
/// ```
pub struct Poller {
    /// Separately funded watches must use nonzero tokens and pair `add` with `delete`.
    pub fd: Arc<EpollFd>,
    pub wake: Arc<WakeFd>,
    watch_limit: usize,
    free_watches: Cell<usize>,
    #[cfg(target_os = "linux")]
    pwait2_unavailable: Cell<bool>,
    _owner: PhantomData<*mut ()>,
}

impl Poller {
    pub fn new(budget: &Arc<MemoryBudget>, max_external_watches: usize) -> io::Result<Self> {
        let credit = max_external_watches
            .checked_mul(WATCH_BYTES)
            .and_then(|bytes| bytes.checked_add(FD_BYTES + WATCH_BYTES))
            .and_then(|bytes| budget.reserve(bytes))
            .ok_or(io::ErrorKind::OutOfMemory)?;
        let fd = EpollFd::create(credit)?;
        let wake = WakeFd::new(budget)?;
        fd.add(wake.fd.as_raw_fd(), libc::EPOLLIN as u32, TOKEN_WAKE)?;
        Ok(Self {
            fd: Arc::new(fd),
            wake: Arc::new(wake),
            watch_limit: max_external_watches,
            free_watches: Cell::new(max_external_watches),
            #[cfg(target_os = "linux")]
            pwait2_unavailable: Cell::new(false),
            _owner: PhantomData,
        })
    }

    /// Add a fixed watch. Token zero is reserved for the wake descriptor.
    pub fn add_fd(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        if token == TOKEN_WAKE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let remaining = self
            .free_watches
            .get()
            .checked_sub(1)
            .ok_or(io::ErrorKind::OutOfMemory)?;
        self.fd.add(fd, events, token)?;
        self.free_watches.set(remaining);
        Ok(())
    }

    /// Removes a fixed watch previously registered through add_fd.
    pub fn del_fd(&self, fd: impl AsFd) -> io::Result<()> {
        self.fd.delete(fd)?;
        self.free_watches
            .set((self.free_watches.get() + 1).min(self.watch_limit));
        Ok(())
    }

    /// A returned wake event has already been drained. Dispatch only the other descriptors.
    pub fn wait(
        &self,
        deadline: Deadline,
        mut now: Instant,
        events: &mut [libc::epoll_event],
        counts: &mut WaitEdges,
    ) -> io::Result<usize> {
        event_count(events)?;
        loop {
            let left = deadline.map(|(due, _)| due.saturating_duration_since(now));
            if !self.wake.try_sleep() {
                counts.sleep_aborted = counts.sleep_aborted.saturating_add(1);
                return Ok(0);
            }
            counts.entering(deadline.map(|(_, reason)| reason), left);
            let result = self.wait_once(events, left);
            let wake_event = result.as_ref().is_ok_and(|&n| has_wake(&events[..n]));
            let notified = self.wake.finish_wait(wake_event)?;
            counts.returned(&result, wake_event);
            match result {
                // A capped timeout can expire before the absolute deadline.
                Ok(0) if ceil_millis(left) == i32::MAX && !notified => {}
                Ok(n) => return Ok(n),
                Err(error) if error.kind() != io::ErrorKind::Interrupted => return Err(error),
                Err(_) if notified => return Ok(0),
                Err(_) => {}
            }
            now = Instant::now();
            if deadline.is_some_and(|(due, _)| now >= due) {
                return Ok(0);
            }
        }
    }

    /// Poll without arming sleep. A returned `TOKEN_WAKE` drains the eventfd and resets
    /// the wake state to `RUNNING`; recheck work even if `is_pending()` is now false.
    pub fn poll_nonblocking(&self, events: &mut [libc::epoll_event]) -> io::Result<usize> {
        let n = self.fd.wait_nonblocking(events)?;
        if has_wake(&events[..n]) {
            self.wake.drain_eventfd()?;
        }
        Ok(n)
    }

    fn wait_once(
        &self,
        events: &mut [libc::epoll_event],
        left: Option<Duration>,
    ) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if !self.pwait2_unavailable.get() {
            use std::ptr;
            let count = event_count(events)?;
            let timeout = kernel_timeout(left);
            // SAFETY: count fits this writable slice. The optional __kernel_timespec stays
            // live through the syscall; a null signal mask leaves the mask unchanged.
            let result = checked(unsafe {
                libc::syscall(
                    libc::SYS_epoll_pwait2,
                    self.fd.as_raw_fd(),
                    events.as_mut_ptr(),
                    count,
                    timeout.as_ref().map_or(ptr::null(), |ts| ts.as_ptr()),
                    ptr::null::<libc::sigset_t>(),
                    size_of::<u64>(),
                ) as i32
            });
            match result {
                Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                    self.pwait2_unavailable.set(true)
                }
                other => return other.map(|n| n as usize),
            }
        }
        self.fd.wait_ms(events, ceil_millis(left))
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        // Both the registration handle and task wakers can outlive the dispatch loop.
        let _ = self.fd.delete(&self.wake.fd);
    }
}

fn has_wake(events: &[libc::epoll_event]) -> bool {
    events.iter().any(|event| event.u64 == TOKEN_WAKE)
}

fn event_count(events: &[libc::epoll_event]) -> io::Result<i32> {
    if events.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    i32::try_from(events.len()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

// The raw Linux ABI uses two signed 64-bit fields regardless of libc's time_t.
#[cfg(target_os = "linux")]
fn kernel_timeout(left: Option<Duration>) -> Option<[i64; 2]> {
    left.map(|d| {
        let d = d.min(Duration::from_millis(i32::MAX as u64));
        [d.as_secs() as i64, i64::from(d.subsec_nanos())]
    })
}

fn ceil_millis(timeout: Option<Duration>) -> i32 {
    timeout.map_or(-1, |d| {
        i32::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX)
    })
}

#[cfg(test)]
mod tests;
