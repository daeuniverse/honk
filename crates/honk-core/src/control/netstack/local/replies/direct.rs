use super::*;
use crate::control::netstack::direct_reply::ReplyProgress;
use honk_netstack::MAX_TX_BURST as BATCH;

pub(in crate::control::netstack) struct PhysicalReceipts<const CAP: usize = BATCH> {
    ids: [Option<ReplyId>; CAP],
    count: usize,
    room_index: Option<usize>,
}
impl<const CAP: usize> PhysicalReceipts<CAP> {
    pub(in crate::control::netstack) fn new(index: usize) -> Self {
        Self {
            room_index: Some(index),
            ..Self::new_unindexed()
        }
    }

    pub(in crate::control::netstack) fn new_unindexed() -> Self {
        Self {
            ids: [None; CAP],
            count: 0,
            room_index: None,
        }
    }

    pub(in crate::control::netstack) fn len(&self) -> usize {
        self.count
    }
    pub(in crate::control::netstack) fn available(&self) -> usize {
        CAP - self.len()
    }
    pub(in crate::control::netstack) fn pending(&self) -> bool {
        self.len() != 0
    }

    fn submit_with(
        &mut self,
        replies: &mut Replies,
        shared: &LocalShared,
        sender: &DatagramSender,
        client: SocketAddr,
        packets: &[&[u8]],
        cx: Option<&Context<'_>>,
    ) -> (ReplyProgress, bool) {
        let mut result = ReplyProgress::default();
        let mut wake = false;
        for &data in packets.iter().take(self.available()) {
            if !replies.closed
                && (replies.free.is_empty() || data.len() > UDP_BYTES - replies.live_bytes)
            {
                if let (Some(index), Some(cx)) = (self.room_index, cx) {
                    replies.wait_for_room(index, cx.waker());
                    break;
                }
                if self.pending() {
                    break;
                }
            }
            match replies.enqueue(shared, sender, data, client) {
                Ok((id, notify)) => {
                    replies.slots[usize::from(id.index)].follows =
                        self.room_index.is_none() && result.consumed != 0;
                    wake |= notify;
                    self.ids[self.count] = Some(id);
                    self.count += 1;
                    result.consumed += 1;
                }
                Err(e)
                    if self.room_index.is_none()
                        && self.pending()
                        && e.kind() == io::ErrorKind::OutOfMemory =>
                {
                    break;
                }
                Err(error) => {
                    result.error = Some(error);
                    break;
                }
            }
        }
        (result, wake)
    }

    pub(in crate::control::netstack) fn submit(
        &mut self,
        shared: &LocalShared,
        sender: &DatagramSender,
        client: SocketAddr,
        packets: &[&[u8]],
        cx: &mut Context<'_>,
    ) -> ReplyProgress {
        let mut q = shared.replies.lock();
        let (result, wake) = self.submit_with(&mut q, shared, sender, client, packets, Some(cx));
        if let Some(id) = self.ids[0] {
            register(&mut q.slots[usize::from(id.index)].waiter, cx.waker());
        }
        drop(q);
        if wake {
            shared.wake.wake();
        }
        result
    }

    // on_ok only accumulates lengths; consumer callbacks and wakes run outside the FIFO lock.
    fn collect_locked(
        &mut self,
        q: &mut Replies,
        shared: &LocalShared,
        cx: Option<&Context<'_>>,
        mut on_ok: impl FnMut(usize),
    ) -> ReplyProgress {
        let mut result = ReplyProgress::default();
        let mut retired = 0;
        for &id in self.ids[..self.count].iter().flatten() {
            let Poll::Ready(outcome) = q.poll_receipt(shared, id, cx) else {
                break;
            };
            retired += 1;
            result.last_failed = outcome.is_err();
            match outcome {
                Ok(n) => {
                    on_ok(n);
                    result.accepted += 1;
                    result.bytes += n;
                }
                Err(e) => {
                    result.error.get_or_insert(e);
                }
            }
        }
        if retired != 0 {
            result.consumed = retired;
            self.ids.copy_within(retired..self.count, 0);
            self.count -= retired;
            self.ids[self.count..self.count + retired].fill(None);
        }
        result
    }

    pub(in crate::control::netstack) fn collect_with(
        &mut self,
        shared: &LocalShared,
        cx: Option<&Context<'_>>,
        on_ok: impl FnMut(usize),
    ) -> ReplyProgress {
        if !self.pending() {
            return ReplyProgress::default();
        }
        let mut q = shared.replies.lock();
        let before = self.count;
        let result = self.collect_locked(&mut q, shared, cx, on_ok);
        let room = self.count != before && !q.room.is_empty();
        drop(q);
        if room {
            shared.wake_room();
        }
        result
    }

    pub(in crate::control::netstack) fn collect_and_submit(
        &mut self,
        shared: &LocalShared,
        sender: &DatagramSender,
        client: SocketAddr,
        packets: &[&[u8]],
    ) -> (ReplyProgress, ReplyProgress) {
        let mut q = shared.replies.lock();
        let before = self.count;
        let collected = self.collect_locked(&mut q, shared, None, |_| {});
        let room = self.count != before && !q.room.is_empty();
        let (submitted, wake) = self.submit_with(&mut q, shared, sender, client, packets, None);
        drop(q);
        if room {
            shared.wake_room();
        }
        if wake {
            shared.wake.wake();
        }
        (collected, submitted)
    }

    pub(in crate::control::netstack) fn poll_ready(
        &self,
        shared: &LocalShared,
        cx: &Context<'_>,
    ) -> Poll<()> {
        let Some(id) = self.ids[0] else {
            return Poll::Pending;
        };
        shared.replies.lock().poll_ready(id, Some(cx))
    }

    pub(in crate::control::netstack) fn cancel_and_collect(
        &mut self,
        shared: &LocalShared,
        on_ok: impl FnMut(usize),
        delivery: Option<&Arc<dyn ReplyDelivery>>,
    ) -> ReplyProgress {
        let mut q = shared.replies.lock();
        if let Some(index) = self.room_index {
            q.room.retain(|(i, _)| *i != index);
        }
        let result = self.collect_locked(&mut q, shared, None, on_ok);
        let mut wake = false;
        for id in &mut self.ids[..self.count] {
            let id = id.take().expect("enrolled receipt");
            let slot = &mut q.slots[usize::from(id.index)];
            if slot.generation == id.generation && matches!(slot.phase, Phase::Emitting) {
                slot.waiter = None;
                slot.phase = Phase::Detached(delivery.cloned());
            } else {
                wake |= q.cancel(shared, id);
            }
        }
        self.count = 0;
        let room = !q.room.is_empty();
        drop(q);
        if room {
            shared.wake_room();
        }
        if wake {
            shared.wake.wake();
        }
        result
    }
}
