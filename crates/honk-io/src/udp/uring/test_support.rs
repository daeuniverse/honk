//! Exact kernel outcomes for downstream issuer tests, without fabricating send or cancel CQEs.
use super::*;

const PREDECESSOR: u64 = u64::MAX;

impl<S: AsFd + 'static, P: AsRef<[u8]> + 'static> UdpRing<S, P> {
    /// Link the next SENDMSG to a failing cancel of a nonexistent request. The kernel
    /// cancels that SENDMSG without putting bytes on the wire, even on fast loopback.
    pub fn test_link_cancelled_send(&mut self) {
        let mut e = kernel::cancel(PREDECESSOR - 1, PREDECESSOR);
        e.flags = 1 << u::io_uring_sqe_flags_bit::IOSQE_IO_LINK_BIT as u8;
        self.state().k.push(e);
    }

    /// Dispatch the two actual CQEs for a TX-only cancellation in a chosen order. The
    /// other CQE stays on this issuer; the test owns all sockets and sends no RX meanwhile.
    pub fn test_tx_receipt(&mut self, h: SocketHandle, receipt_first: bool) -> i32 {
        let c = if let Some(tail) = self.test_tail.take() {
            tail
        } else {
            let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let (mut target, mut receipt) = (None, None);
            loop {
                self.drive(true).unwrap();
                if let Some(c) = self.state().k.pop() {
                    if c.id == PREDECESSOR {
                        assert_eq!(c.result, -libc::ENOENT);
                    } else if c.id == h.id(TX) {
                        assert!(target.replace(c).is_none());
                    } else {
                        assert_eq!(c.id, h.id(TX | CANCEL));
                        assert!(receipt.replace(c).is_none());
                    }
                    if let (Some(t), Some(r)) = (target, receipt) {
                        let (first, last) = if receipt_first { (r, t) } else { (t, r) };
                        self.test_tail = Some(last);
                        break first;
                    }
                }
                assert!(
                    std::time::Instant::now() < end,
                    "missing real TX/cancel CQE"
                );
                std::thread::yield_now();
            }
        };
        assert!(matches!(self.state().complete(c), RingEvent::Ready(owner) if owner == h));
        c.result
    }
}
