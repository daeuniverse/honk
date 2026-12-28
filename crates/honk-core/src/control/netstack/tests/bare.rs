use super::*;
use honk_io::epoll::Poller;
impl PacketDriver {
    pub(in crate::control) fn tun_replies(&mut self) -> TunReplyCtx<'_> {
        let owner = self.local.as_mut().unwrap();
        assert!(!owner.physical);
        TunReplyCtx {
            inner: &mut owner.inner,
            scope: &self.scope,
            waiters: &mut owner.local_udp_credit_waiters,
        }
    }
    pub(crate) fn poll_worker(&mut self, poll: &Poller, cx: &mut Context<'_>, now: Instant) {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        let count = poll.poll_nonblocking(&mut events).unwrap();
        for event in &events[..count] {
            self.direct_socket_ready(event.u64, event.events);
        }
        self.poll_local_io_sync(cx, now).unwrap();
        self.service(cx, now);
    }
    pub(crate) fn take_output(&mut self, cx: &mut Context<'_>) -> Option<OutputLease> {
        for class in [TxClass::Control, TxClass::Bulk] {
            let mut batch = [None];
            if let Poll::Ready(Some(1)) = self.poll_outputs_class(cx, class, &mut batch) {
                return batch[0].take();
            }
        }
        None
    }
    #[cfg(feature = "embedded")]
    pub(crate) fn bind_bare(&mut self, budget: &Arc<MemoryBudget>) -> Poller {
        let poll = Poller::new(budget, 1).unwrap();
        self.bind_bare_epoll(&poll, DirectRelayFence::new(budget).unwrap())
            .unwrap();
        assert_eq!(self.udp_backend(), Some(honk_io::BackendKind::Epoll));
        poll
    }
}
#[cfg(feature = "embedded")]
impl PacketScope {
    pub(crate) fn bare_fixture() -> (PacketScope, PacketOwner, PacketDriver, Poller) {
        let budget = MemoryBudget::new(24 << 20);
        let (scope, owner) = PacketScope::bare_tun(65535, &budget).unwrap();
        let mut driver = owner.hand_off();
        let poll = driver.bind_bare(&budget);
        assert!(driver.local.as_ref().unwrap().inner.tun_payload.is_none());
        (scope, owner, driver, poll)
    }
}
