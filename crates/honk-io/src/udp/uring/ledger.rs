use linux_raw_sys::io_uring as u;

pub(super) const CANCEL: u64 = 2;

#[derive(Clone, Copy)]
pub(super) struct Cqe {
    pub id: u64,
    pub result: i32,
    pub flags: u32,
}

impl Cqe {
    pub fn receipt(self) -> bool {
        self.id & CANCEL != 0
    }

    pub fn more(self) -> bool {
        self.flags & u::IORING_CQE_F_MORE != 0
    }
}

#[derive(Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Terminal,
    Active,
    Cancelling,
}

#[derive(Default)]
pub(super) struct Operation {
    phase: Phase,
    cancel_receipt_due: bool,
}

impl Operation {
    pub fn start(&mut self) {
        assert!(self.drained());
        self.phase = Phase::Active;
    }

    pub fn cancel(&mut self) -> bool {
        if self.phase != Phase::Active {
            return false;
        }
        self.phase = Phase::Cancelling;
        self.cancel_receipt_due = true;
        true
    }

    pub fn observe(&mut self, c: Cqe) {
        let more = c.more();
        if c.receipt() {
            assert!(self.cancel_receipt_due && !more);
            self.cancel_receipt_due = false;
        } else {
            assert!(self.phase != Phase::Terminal);
            if !more {
                self.phase = Phase::Terminal;
            }
        }
    }

    pub fn cancelling(&self) -> bool {
        self.phase == Phase::Cancelling
    }

    pub fn terminal(&self) -> bool {
        self.phase == Phase::Terminal
    }

    pub fn drained(&self) -> bool {
        self.terminal() && !self.cancel_receipt_due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_receipt_never_releases_original_operation() {
        for errno in [0, -libc::ENOENT, -libc::EALREADY] {
            for receipt_first in [true, false] {
                let mut op = Operation::default();
                op.start();
                assert!(!op.cancelling());
                assert!(op.cancel());
                assert!(op.cancelling());
                assert!(!op.cancel());
                let target = Cqe {
                    id: 12,
                    result: -libc::ECANCELED,
                    flags: 0,
                };
                let receipt = Cqe {
                    id: 12 | CANCEL,
                    result: errno,
                    flags: 0,
                };
                op.observe(Cqe {
                    result: 4,
                    flags: u::IORING_CQE_F_MORE,
                    ..target
                });
                if receipt_first {
                    op.observe(receipt);
                    assert!(op.cancelling());
                    assert!(
                        !op.terminal(),
                        "cancel receipt {errno} cannot release target storage"
                    );
                    op.observe(target);
                } else {
                    op.observe(target);
                    assert!(!op.cancelling());
                    assert!(op.terminal());
                    assert!(!op.drained());
                    op.observe(receipt);
                }
                assert!(!op.cancelling());
                assert!(op.drained());
                op.start();
                op.observe(target);
                assert!(!op.cancel());
            }
        }
    }
}
