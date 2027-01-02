//! Bounded transfer to the canonical Stack owner. Queue zero alone reassembles fragments.
mod queue;

use crate::control::{
    netstack::{PacketDriver, PacketRealm},
    packet_endpoint::PacketEndpoints,
};
use crate::tun::pump::{BATCH, MAX_IP_BYTES, admit_result, turn_limit};
use anyhow::Context as _;
use honk_io::epoll::WakeFd;
use honk_netstack::{OwnedPacket, RxMeta, wire};
use honk_quota::{MemoryBudget, MemoryReservation};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::Wake,
    time::Instant,
};

const CELLS: usize = 64;
const PER_QUEUE: usize = 32;

#[derive(Clone, Copy)]
enum Dispatch {
    Tcp,
    Udp,
    FragmentToOwner0,
    ReassembledToOwner,
    Other,
}

const KINDS: usize = Dispatch::Other as usize + 1;

struct Record {
    // A raw record owns its bytes. A completion moves its original funded packet and uses
    // the empty cell solely as one of the 64 global handoff credits.
    cell: Vec<u8>,
    complete: Option<OwnedPacket>,
    meta: RxMeta,
    ingress_at: Instant,
    is_fragment: bool,
}

struct Inbox {
    records: Mutex<VecDeque<Record>>,
    wake: OnceLock<Arc<WakeFd>>,
    pending: AtomicBool,
    capacity_drops: AtomicU64,
    local: [AtomicU64; KINDS],
    cross: [AtomicU64; KINDS],
    inbox_full: AtomicU64,
    pool_empty: AtomicU64,
    max_inbox_depth: AtomicUsize,
}

pub(super) struct Handoffs {
    free: Mutex<Vec<Vec<u8>>>,
    inboxes: Vec<Inbox>,
    max_pool_in_use: AtomicUsize,
    _memory: MemoryReservation,
}

// Writers hold the same pool or inbox lock that supplied this depth.
fn record_peak(peak: &AtomicUsize, depth: usize) {
    if depth > peak.load(Ordering::Relaxed) {
        peak.store(depth, Ordering::Relaxed);
    }
}

impl Handoffs {
    fn send(
        &self,
        target: usize,
        kind: Dispatch,
        raw: &[u8],
        complete: Option<OwnedPacket>,
        meta: RxMeta,
        ingress_at: Instant,
    ) {
        let inbox = &self.inboxes[target];
        let mut records = inbox.records.lock();
        let refused = if records.len() >= PER_QUEUE {
            &inbox.inbox_full
        } else if let Some(mut cell) = {
            let mut free = self.free.lock();
            let cell = free.pop();
            record_peak(&self.max_pool_in_use, CELLS - free.len());
            cell
        } {
            cell.clear();
            cell.extend_from_slice(raw);
            let wake = records.is_empty();
            records.push_back(Record {
                cell,
                complete,
                meta,
                ingress_at,
                is_fragment: matches!(kind, Dispatch::FragmentToOwner0),
            });
            inbox.cross[kind as usize].fetch_add(1, Ordering::Relaxed);
            record_peak(&inbox.max_inbox_depth, records.len());
            if wake {
                inbox.pending.store(true, Ordering::Release);
            }
            drop(records);
            if wake {
                inbox.wake.get().expect("ready queue").wake_by_ref();
            }
            return;
        } else {
            &inbox.pool_empty
        };
        refused.fetch_add(1, Ordering::Relaxed);
        drop(records);
        let count = inbox
            .capacity_drops
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if count == 1 {
            tracing::warn!(
                queue = target,
                capacity_drops = count,
                "TUN handoff reached capacity"
            );
        }
    }
}

impl Drop for Handoffs {
    fn drop(&mut self) {
        if self.inboxes.len() == 1 {
            return;
        }
        let mut total_local = [0u64; KINDS];
        let mut total_cross = [0u64; KINDS];
        let mut full = 0u64;
        let mut empty = 0u64;
        let mut peak = 0;
        let pool_peak = *self.max_pool_in_use.get_mut();
        for (queue, inbox) in self.inboxes.iter_mut().enumerate() {
            let local = std::array::from_fn(|k| *inbox.local[k].get_mut());
            let cross = std::array::from_fn(|k| *inbox.cross[k].get_mut());
            let inbox_full = *inbox.inbox_full.get_mut();
            let pool_empty = *inbox.pool_empty.get_mut();
            let depth = *inbox.max_inbox_depth.get_mut();
            log_counts(
                Some(queue),
                local,
                cross,
                inbox_full,
                pool_empty,
                depth,
                pool_peak,
            );
            for k in 0..KINDS {
                total_local[k] = total_local[k].saturating_add(local[k]);
                total_cross[k] = total_cross[k].saturating_add(cross[k]);
            }
            full = full.saturating_add(inbox_full);
            empty = empty.saturating_add(pool_empty);
            peak = peak.max(depth);
        }
        log_counts(None, total_local, total_cross, full, empty, peak, pool_peak);
    }
}

fn log_counts(
    queue: Option<usize>,
    local: [u64; KINDS],
    cross: [u64; KINDS],
    inbox_full: u64,
    pool_empty: u64,
    max_inbox_depth: usize,
    max_pool_in_use: usize,
) {
    let [
        local_tcp,
        local_udp,
        local_fragment_to_owner0,
        local_reassembled_to_owner,
        local_other,
    ] = local;
    let [
        cross_tcp,
        cross_udp,
        cross_fragment_to_owner0,
        cross_reassembled_to_owner,
        cross_other,
    ] = cross;
    tracing::info!(
        scope = if queue.is_some() { "queue" } else { "total" },
        queue,
        local_tcp,
        local_udp,
        local_fragment_to_owner0,
        local_reassembled_to_owner,
        local_other,
        cross_tcp,
        cross_udp,
        cross_fragment_to_owner0,
        cross_reassembled_to_owner,
        cross_other,
        inbox_full,
        pool_empty,
        capacity_drops = inbox_full.saturating_add(pool_empty),
        max_inbox_depth,
        max_pool_in_use,
        "TUN handoff stopped"
    );
}

impl Handoffs {
    pub(super) fn prepare(count: usize, budget: &Arc<MemoryBudget>) -> anyhow::Result<Self> {
        // One wake per owner. A single owner needs neither cells nor FIFO storage.
        let (cells, depth) = if count > 1 {
            (CELLS, PER_QUEUE)
        } else {
            (0, 0)
        };
        let bytes = count * (size_of::<Inbox>() + depth * size_of::<Record>())
            + cells * (MAX_IP_BYTES + size_of::<Vec<u8>>());
        let memory = budget
            .reserve(bytes)
            .context("TUN multiqueue buffer budget")?;
        let mut free = Vec::new();
        free.try_reserve_exact(cells)?;
        for _ in 0..cells {
            let mut cell = Vec::new();
            cell.try_reserve_exact(MAX_IP_BYTES)?;
            free.push(cell);
        }
        let mut inboxes = Vec::new();
        inboxes.try_reserve_exact(count)?;
        for _ in 0..count {
            let mut records = VecDeque::new();
            records.try_reserve_exact(depth)?;
            inboxes.push(Inbox {
                records: Mutex::new(records),
                wake: OnceLock::new(),
                pending: AtomicBool::new(false),
                capacity_drops: Default::default(),
                local: Default::default(),
                cross: Default::default(),
                inbox_full: Default::default(),
                pool_empty: Default::default(),
                max_inbox_depth: Default::default(),
            });
        }
        Ok(Self {
            free: Mutex::new(free),
            inboxes,
            max_pool_in_use: Default::default(),
            _memory: memory,
        })
    }

    pub(super) fn register(&self, index: usize, wake: Arc<WakeFd>) {
        assert!(self.inboxes[index].wake.set(wake).is_ok());
    }

    pub(super) fn wake_all(&self) {
        for inbox in &self.inboxes {
            if let Some(wake) = inbox.wake.get() {
                wake.wake_by_ref();
            }
        }
    }
}

#[cfg(test)]
#[path = "multiqueue/queue/tests.rs"]
mod tests;
