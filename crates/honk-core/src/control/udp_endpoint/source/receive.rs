use super::reply::ReplyNotifications;
use super::*;
use honk_netstack::{MemoryBudget, MemoryReservation};
use honk_outbound::proxy::MAX_NATIVE_DATAGRAMS;

pub(super) struct ReceiveSlots {
    slots: Vec<DatagramSlot>,
    // Drop wire storage before refunding either tier's grant.
    grants: [Option<MemoryReservation>; 2],
}
impl ReceiveSlots {
    pub(super) fn new() -> Self {
        Self {
            slots: vec![DatagramSlot::new(budget::RECEIVE_BYTES)],
            grants: [None, None],
        }
    }
    pub(super) fn buffers(&mut self) -> &mut [DatagramSlot] {
        &mut self.slots
    }
    pub(super) fn grow(
        &mut self,
        count: usize,
        backlog: impl FnOnce() -> bool,
        budget: Option<&Arc<MemoryBudget>>,
    ) {
        let old = self.slots.len();
        let (next, tier) = match old {
            1 => (4, 0),
            4 => (MAX_NATIVE_DATAGRAMS, 1),
            _ => return,
        };
        let Some(budget) = budget else {
            return;
        };
        // One DNS reply always fills a single slot. Prove backlog before retaining more memory.
        if count != old || !backlog() {
            return;
        }
        let Some(credit) =
            budget.reserve((next - old) * (budget::RECEIVE_BYTES + size_of::<DatagramSlot>()))
        else {
            return;
        };
        self.slots.reserve_exact(next - old);
        self.slots
            .resize_with(next, || DatagramSlot::new(budget::RECEIVE_BYTES));
        self.grants[tier] = Some(credit);
    }
}

pub(super) async fn deliver(
    pool: &UdpEndpointPool,
    owner: &SourceOwner,
    mut slots: &mut [DatagramSlot],
    last_reply: &mut tokio::time::Instant,
) -> io::Result<()> {
    let mut notices = ReplyNotifications::default();
    while let Some((slot, tail)) = slots.split_first_mut() {
        slots = tail;
        if !owner.is_ready() {
            break;
        }
        let Some((payload, peer)) = slot.take_packet()? else {
            notices.flush();
            continue;
        };
        let target = pool.classify_source_reply(owner, peer);
        let mut run = [&[][..]; MAX_NATIVE_DATAGRAMS];
        run[0] = payload;
        let followers = if matches!(target, reply::SourceReplyTarget::Flow { .. }) {
            slots.iter().take(run.len()-1).take_while(|slot| matches!(&slot.packet, Ok(Some((range, next))) if *next == peer && slot.wire.get(range.clone()).is_some())).count()
        } else {
            0
        };
        let (same, tail) = slots.split_at_mut(followers);
        slots = tail;
        for (out, slot) in run[1..].iter_mut().zip(same) {
            *out = slot.take_packet()?.expect("checked same-peer reply").0;
        }
        let result =
            deliver_source_reply_batch(pool, owner, peer, target, &run[..=followers], &mut notices)
                .await;
        match result {
            SourceReplyDisposition::Delivered if owner.is_ready() => {
                owner.report_available();
                *last_reply = tokio::time::Instant::now();
            }
            SourceReplyDisposition::Observed if owner.is_ready() => {
                notices.flush();
                owner.note_reply();
                *last_reply = tokio::time::Instant::now();
            }
            _ => notices.flush(),
        }
    }
    Ok(())
}
