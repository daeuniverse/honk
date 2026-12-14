use honk_netstack::MemoryReservation;
use nix::{errno::Errno, sys::epoll::Epoll};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

pub(crate) const TOKEN_DIRECT_BIT: u64 = 1 << 63;
// Charge the same epitem allowance to Direct sockets and fixed device watches.
pub(crate) const WATCH_BYTES: usize = 256;

pub(crate) fn register_readable(fd: OwnedFd) -> io::Result<tokio::io::unix::AsyncFd<OwnedFd>> {
    // SAFETY: the owned duplicate has a stable fd until this registration ends.
    unsafe { tokio::io::unix::AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE) }
        .map_err(|error| error.into_parts().1)
}

pub(crate) struct BudgetedEpollFd {
    fd: Epoll,
    credit: parking_lot::Mutex<MemoryReservation>,
}

impl BudgetedEpollFd {
    pub(crate) fn new(fd: OwnedFd, credit: MemoryReservation) -> Self {
        Self {
            fd: Epoll(fd),
            credit: parking_lot::Mutex::new(credit),
        }
    }

    pub(super) fn notification_fd(&self) -> io::Result<OwnedFd> {
        self.fd.0.try_clone()
    }

    pub(crate) fn add(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_ADD, fd, events, token)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn modify(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_MOD, fd, events, token)
    }

    fn ctl(&self, op: libc::c_int, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        let mut event = libc::epoll_event { events, u64: token };
        // SAFETY: epoll_ctl copies the initialized event before returning.
        Errno::result(unsafe { libc::epoll_ctl(self.as_raw_fd(), op, fd, &mut event) })?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn delete(&self, fd: impl std::os::fd::AsFd) -> io::Result<()> {
        self.fd.delete(fd)?;
        Ok(())
    }

    pub(crate) fn retain_watch_credit(&self, credit: MemoryReservation) {
        self.credit.lock().absorb(credit);
    }
}

impl AsRawFd for BudgetedEpollFd {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.0.as_raw_fd()
    }
}
