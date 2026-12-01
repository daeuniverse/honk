use honk_netstack::MemoryReservation;
use nix::errno::Errno;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

pub(crate) const TOKEN_DIRECT_BIT: u64 = 1 << 63;
// Charge the same epitem allowance to Direct sockets and fixed device watches.
pub(crate) const WATCH_BYTES: usize = 256;

pub(crate) struct BudgetedEpollFd {
    fd: OwnedFd,
    credit: parking_lot::Mutex<MemoryReservation>,
}

impl BudgetedEpollFd {
    pub(crate) fn new(fd: OwnedFd, credit: MemoryReservation) -> Self {
        Self {
            fd,
            credit: parking_lot::Mutex::new(credit),
        }
    }

    pub(super) fn notification_fd(&self) -> io::Result<OwnedFd> {
        self.fd.try_clone()
    }

    pub(crate) fn add(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        let mut event = libc::epoll_event { events, u64: token };
        // SAFETY: epoll_ctl copies the initialized event before returning.
        Errno::result(unsafe {
            libc::epoll_ctl(self.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut event)
        })?;
        Ok(())
    }

    pub(crate) fn retain_watch_credit(&self, credit: MemoryReservation) {
        self.credit.lock().absorb(credit);
    }
}

impl AsRawFd for BudgetedEpollFd {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}
