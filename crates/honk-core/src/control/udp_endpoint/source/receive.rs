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
        native: Option<&dyn NativeDatagrams>,
        budget: Option<&Arc<MemoryBudget>>,
    ) {
        let old = self.slots.len();
        let (next, tier) = match old {
            1 => (4, 0),
            4 => (MAX_NATIVE_DATAGRAMS, 1),
            _ => return,
        };
        let Some((io, budget)) = native.zip(budget) else {
            return;
        };
        // One DNS reply always fills a single slot. Prove backlog before retaining more memory.
        if count != old || !io.receive_backlog() {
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
    slots: &mut [DatagramSlot],
    last_reply: &mut tokio::time::Instant,
) -> io::Result<()> {
    let mut notices = ReplyNotifications::default();
    for slot in slots {
        if !owner.is_ready() {
            break;
        }
        let Some((payload, peer)) = slot.take_packet()? else {
            notices.flush();
            continue;
        };
        let result = deliver_source_reply(pool, owner, peer, payload, &mut notices).await;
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
