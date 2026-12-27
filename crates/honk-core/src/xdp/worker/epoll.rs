//! Bound busy turns and Direct readiness latency for the native queue owner.

use honk_io::epoll::Poller;
use std::io;

#[cfg(test)]
const TEST_TOKEN: u64 = 1;
pub(crate) const TOKEN_XSK_BASE: u64 = 1 << 62;
pub(crate) const MAX_CONSECUTIVE_TURNS: usize = 16;
const DIRECT_EPOLL_TURNS: usize = 4;

pub(in crate::xdp) struct TurnBudget(usize);

impl TurnBudget {
    pub(in crate::xdp) fn native() -> Self {
        Self(0)
    }
    pub(in crate::xdp) fn charge(&mut self) {
        self.0 += 1;
    }
    pub(in crate::xdp) fn exhausted(&self) -> bool {
        self.0 == MAX_CONSECUTIVE_TURNS
    }
    pub(in crate::xdp) fn poll_due(&self, realms: &[crate::xdp::Realm]) -> bool {
        self.exhausted() || direct_epoll_due(self.0, realms)
    }
    pub(in crate::xdp) fn poll_events(
        &self,
        poll: &Poller,
        realms: &[crate::xdp::Realm],
        events: &mut [libc::epoll_event],
    ) -> io::Result<usize> {
        if self.poll_due(realms) {
            poll.poll_nonblocking(events)
        } else {
            Ok(0)
        }
    }
}

// Bound Direct readiness latency separately from the general busy-turn budget.
pub(in crate::xdp) fn direct_epoll_due(turns: usize, realms: &[crate::xdp::Realm]) -> bool {
    turns.is_multiple_of(DIRECT_EPOLL_TURNS)
        && realms
            .iter()
            .any(|realm| realm.driver.direct_epoll_waiters() != 0)
}

#[cfg(test)]
mod shared_direct;

#[cfg(test)]
#[test]
fn native_probes_yield_at_the_epoll_turn_limit() {
    use honk_netstack::MemoryBudget;
    use std::io::Write as _;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    let (read, mut write) = UnixStream::pair().unwrap();
    let poll = Poller::new(&MemoryBudget::new(1 << 20), 1).unwrap();
    poll.add_fd(read.as_raw_fd(), crate::xdp::READ_EDGE, TEST_TOKEN)
        .unwrap();
    write.write_all(&[1]).unwrap();
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];
    let mut turns = TurnBudget::native();
    for _ in 1..MAX_CONSECUTIVE_TURNS {
        turns.charge();
        assert_eq!(turns.poll_events(&poll, &[], &mut events).unwrap(), 0);
    }
    turns.charge();
    assert!(turns.exhausted());
    assert_eq!(turns.poll_events(&poll, &[], &mut events).unwrap(), 1);
    let token = events[0].u64;
    assert_eq!(token, TEST_TOKEN);
}
