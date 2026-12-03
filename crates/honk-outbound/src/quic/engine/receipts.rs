use std::{collections::BTreeMap, ops::Range};

use tokio::sync::oneshot;

pub(crate) type StreamRange = (u64, Range<u64>);
pub(crate) type SendReceipt = oneshot::Receiver<bool>;

struct Pending {
    next: u64,
    result: oneshot::Sender<bool>,
}

#[derive(Default)]
pub(crate) struct SendReceipts {
    // Each accepted write has a distinct, immutable end offset on its stream.
    pending: BTreeMap<(u64, u64), Pending>,
}

#[must_use = "deliver after releasing the connection lock"]
#[derive(Default)]
pub(crate) struct ReceiptNotifications(Vec<(oneshot::Sender<bool>, bool)>);

impl ReceiptNotifications {
    pub(crate) fn notify(self) {
        for (sender, confirmed) in self.0 {
            let _ = sender.send(confirmed);
        }
    }
}

impl SendReceipts {
    pub(super) fn register(&mut self, id: u64, range: Range<u64>) -> SendReceipt {
        let (result, receipt) = oneshot::channel();
        let old = self.pending.insert(
            (id, range.end),
            Pending {
                next: range.start,
                result,
            },
        );
        debug_assert!(old.is_none());
        receipt
    }

    pub(crate) fn confirm_committed<'a>(
        &mut self,
        ranges: impl IntoIterator<Item = &'a StreamRange>,
        confirmed: bool,
    ) -> ReceiptNotifications {
        let mut notifications = ReceiptNotifications::default();
        for (id, range) in ranges {
            let mut after = range.start;
            while let Some((&key, pending)) = self
                .pending
                .range_mut((*id, after + 1)..=(*id, u64::MAX))
                .next()
            {
                if pending.next >= range.end {
                    break;
                }
                let end = key.1.min(range.end);
                if confirmed && range.start <= pending.next {
                    pending.next = end;
                }
                if !confirmed || pending.next == key.1 || pending.result.is_closed() {
                    let complete = confirmed && pending.next == key.1;
                    notifications
                        .0
                        .push((self.pending.remove(&key).unwrap().result, complete));
                }
                after = key.1;
                if after >= range.end {
                    break;
                }
            }
        }
        notifications
    }

    pub(crate) fn fail_all_receipts(&mut self) -> ReceiptNotifications {
        ReceiptNotifications(
            std::mem::take(&mut self.pending)
                .into_values()
                .map(|p| (p.result, false))
                .collect(),
        )
    }
}
