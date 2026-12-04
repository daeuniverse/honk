use std::{collections::BTreeMap, ops::Range};

use tokio::sync::oneshot;

pub(crate) type StreamRange = (u64, Range<u64>);

pub(crate) type SendReceipt = oneshot::Receiver<bool>;

pub(crate) enum ReceiptSink {
    Oneshot(oneshot::Sender<bool>),
    #[cfg(feature = "flow-observation")]
    Observer(crate::runtime::flow_observation::Submission),
}
impl ReceiptSink {
    fn pending(&self) -> bool {
        match *self {
            Self::Oneshot(ref tx) => !tx.is_closed(),
            #[cfg(feature = "flow-observation")]
            Self::Observer(ref submission) => submission.pending(),
        }
    }
    fn notify(self, confirmed: bool) {
        match self {
            Self::Oneshot(tx) => {
                let _ = tx.send(confirmed);
            }
            #[cfg(feature = "flow-observation")]
            Self::Observer(s) => s.notify(confirmed),
        }
    }
}

struct Pending {
    next: u64,
    result: ReceiptSink,
}

#[derive(Default)]
pub(crate) struct SendReceipts {
    // Each accepted write has a distinct, immutable end offset on its stream.
    pending: BTreeMap<(u64, u64), Pending>,
}

#[must_use = "deliver after releasing the connection lock"]
#[derive(Default)]
pub(crate) struct ReceiptNotifications(Vec<(ReceiptSink, bool)>);

impl ReceiptNotifications {
    pub(crate) fn notify(self) {
        for (sender, confirmed) in self.0 {
            sender.notify(confirmed);
        }
    }
}

impl SendReceipts {
    pub(super) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    #[cfg(test)]
    pub(super) fn register(&mut self, id: u64, range: Range<u64>) -> SendReceipt {
        let (tx, rx) = oneshot::channel();
        self.insert(id, range, ReceiptSink::Oneshot(tx));
        rx
    }
    pub(super) fn insert(&mut self, id: u64, range: Range<u64>, result: ReceiptSink) {
        let old = self.pending.insert(
            (id, range.end),
            Pending {
                next: range.start,
                result,
            },
        );
        debug_assert!(old.is_none());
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
                if !confirmed || pending.next == key.1 || !pending.result.pending() {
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

    #[cfg(all(test, feature = "flow-observation"))]
    pub(super) fn intersects(&self, id: u64, range: &Range<u64>) -> bool {
        self.pending
            .range((id, range.start + 1)..=(id, u64::MAX))
            .next()
            .is_some_and(|(_, p)| p.next < range.end && p.result.pending())
    }
    pub(super) fn fail_matching_streams(
        &mut self,
        mut failed: impl FnMut(u64) -> bool,
    ) -> ReceiptNotifications {
        let mut last = None;
        let removed = self.pending.extract_if(.., |&(id, _), _| {
            if last.is_none_or(|(previous, _)| previous != id) {
                last = Some((id, failed(id)));
            }
            last.is_some_and(|(_, failed)| failed)
        });
        ReceiptNotifications(removed.map(|(_, p)| (p.result, false)).collect())
    }

    pub(super) fn fail_stream(&mut self, id: u64) -> ReceiptNotifications {
        let mut out = ReceiptNotifications::default();
        while let Some((&key, _)) = self.pending.range((id, 0)..=(id, u64::MAX)).next() {
            out.0
                .push((self.pending.remove(&key).unwrap().result, false));
        }
        out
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
