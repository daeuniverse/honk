use super::*;
use crate::control::netstack::direct_reply::ReplyProgress;
use honk_netstack::MAX_TX_BURST as BATCH;

pub(in crate::control::netstack) struct PhysicalReceipts {
    ids: [Option<ReplyId>; BATCH],
    count: usize,
    index: usize,
}
impl PhysicalReceipts {
    pub(in crate::control::netstack) fn new(index: usize) -> Self {
        Self {
            ids: [None; BATCH],
            count: 0,
            index,
        }
    }
    pub(in crate::control::netstack) fn pending(&self) -> bool {
        self.count != 0
    }
    pub(in crate::control::netstack) fn submit(
        &mut self,
        shared: &LocalShared,
        sender: &DatagramSender,
        client: SocketAddr,
        packets: &[&[u8]],
        cx: &mut Context<'_>,
    ) -> ReplyProgress {
        let mut progress = ReplyProgress::default();
        let mut replies = shared.replies.lock();
        let mut wake = false;
        for &data in packets.iter().take(BATCH - self.count) {
            if !replies.closed
                && (replies.free.is_empty() || data.len() > UDP_BYTES - replies.live_bytes)
            {
                replies.wait_for_room(self.index, cx.waker());
                break;
            }
            match replies.enqueue(shared, sender, data, client) {
                Ok((id, notify)) => {
                    wake |= notify;
                    self.ids[self.count] = Some(id);
                    self.count += 1;
                    progress.consumed += 1;
                }
                Err(error) => {
                    progress.error = Some(error);
                    break;
                }
            }
        }
        if let Some(id) = self.ids[0] {
            register(&mut replies.slots[usize::from(id.index)].waiter, cx.waker());
        }
        drop(replies);
        if wake {
            shared.wake.wake();
        }

        progress
    }
    pub(in crate::control::netstack) fn collect(
        &mut self,
        shared: &LocalShared,
        cx: &mut Context<'_>,
        lengths: &mut [usize; BATCH],
    ) -> ReplyProgress {
        let mut result = ReplyProgress::default();
        if self.count == 0 {
            return result;
        }
        let mut replies = shared.replies.lock();
        let mut retired = 0;
        for id in self.ids[..self.count].iter().flatten().copied() {
            match replies.poll_receipt(shared, id, cx) {
                Poll::Pending => break,
                Poll::Ready(outcome) => {
                    retired += 1;
                    match outcome {
                        Ok(n) => {
                            lengths[result.accepted] = n;
                            result.accepted += 1;
                        }
                        Err(e) => {
                            result.error.get_or_insert(e);
                        }
                    }
                }
            }
        }
        self.ids[..self.count].rotate_left(retired);
        self.count -= retired;
        self.ids[self.count..self.count + retired].fill(None);
        let room = retired != 0 && !replies.room.is_empty();
        drop(replies);
        if room {
            shared.wake_room();
        }
        result
    }
    pub(in crate::control::netstack) fn cancel(&mut self, shared: &LocalShared) {
        let mut replies = shared.replies.lock();
        replies.room.retain(|(i, _)| *i != self.index);
        let mut wake = false;
        for id in self.ids[..self.count].iter().flatten().copied() {
            wake |= replies.cancel(shared, id);
        }
        let room = !replies.room.is_empty();
        drop(replies);
        if room {
            shared.wake_room();
        }
        if wake {
            shared.wake.wake();
        }
    }
}
