use super::admission::{InitializingEndpoint, ReadyEndpoint};
use super::*;
use crate::control::task_registry::capacity_error;
use honk_netstack::{MemoryBudget, MemoryReservation};
use honk_outbound::proxy::{DatagramSlot, MAX_NATIVE_DATAGRAMS};

pub(super) const fn map_shards(capacity: usize) -> usize {
    if capacity <= 256 { 2 } else { 8 }
}
pub(super) const RECEIVE_BYTES: usize = 65_536;

pub(super) const SLOT_BYTES: usize = RECEIVE_BYTES + size_of::<DatagramSlot>();
const BARE_GROW_STREAK: u8 = 2;
const BARE_SHRINK_IDLE: Duration = Duration::from_secs(10);

pub(super) struct ReceiveSlots {
    slots: Vec<DatagramSlot>,
    // Drop wire storage before refunding either tier's grant.
    grants: [Option<Arc<MemoryCharge>>; 2],
    grow_streak: u8,
    last_full_backlog: Option<tokio::time::Instant>,
}
impl ReceiveSlots {
    pub(super) fn new() -> Self {
        Self {
            slots: vec![DatagramSlot::new(RECEIVE_BYTES)],
            grants: [None, None],
            grow_streak: 0,
            last_full_backlog: None,
        }
    }
    pub(super) fn buffers(&mut self) -> &mut [DatagramSlot] {
        &mut self.slots
    }
    pub(super) fn full_tier(&self) -> bool {
        self.grants[1].is_some()
    }
    pub(super) fn funded_slots(&self) -> usize {
        match &self.grants {
            [None, _] => 1,
            [Some(_), None] => 4,
            [Some(_), Some(_)] => MAX_NATIVE_DATAGRAMS,
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn grow(
        &mut self,
        _transport: Option<&dyn honk_outbound::PacketTransport>,
        count: usize,
        backlog: impl FnOnce() -> bool,
        budget: Option<&Arc<MemoryBudget>>,
        live_cap: Option<&Arc<MemoryBudget>>,
        bare: bool,
        now: Option<tokio::time::Instant>,
    ) -> usize {
        let (old, next, tier) = match &self.grants {
            [None, _] => (1, 4, 0),
            [Some(_), None] if !bare => (4, MAX_NATIVE_DATAGRAMS, 1),
            _ => return self.funded_slots(),
        };
        let Some(budget) = budget else {
            return self.funded_slots();
        };
        // One DNS reply always fills a single slot. Prove backlog before retaining more memory.
        if count != self.slots.len() || !backlog() {
            self.grow_streak = 0;
            return self.funded_slots();
        }
        if bare {
            self.grow_streak = self.grow_streak.saturating_add(1);
            if self.grow_streak < BARE_GROW_STREAK {
                return self.funded_slots();
            }
        }
        let Some(credit) = reserve_with_cap(budget, live_cap, (next - old) * SLOT_BYTES) else {
            return self.funded_slots();
        };
        let credit = Arc::new(credit);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let next = _transport.map_or(next, |t| {
            t.receive_batch_width(next, &credit)
                .clamp(self.slots.len(), next)
        });
        self.slots.reserve_exact(next - self.slots.len());
        self.slots
            .resize_with(next, || DatagramSlot::new(RECEIVE_BYTES));
        self.grants[tier] = Some(credit);
        self.grow_streak = 0;
        if bare {
            self.last_full_backlog = Some(now.unwrap_or_else(tokio::time::Instant::now));
        }
        self.funded_slots()
    }

    pub(super) fn poll_shrink(
        &mut self,
        transport: Option<&dyn honk_outbound::PacketTransport>,
        received: usize,
        backlog: impl FnOnce() -> bool,
        now: tokio::time::Instant,
    ) -> usize {
        if self.grants[0].is_none() && self.grants[1].is_none() {
            return 1;
        }
        if received == self.slots.len() && backlog() {
            self.last_full_backlog = Some(now);
            return self.funded_slots();
        }
        if self
            .last_full_backlog
            .is_some_and(|at| now.saturating_duration_since(at) >= BARE_SHRINK_IDLE)
            && transport.is_none_or(honk_outbound::PacketTransport::release_receive_batch)
        {
            // Drop wire storage strictly before refunding grants.
            self.slots.truncate(1);
            self.slots.shrink_to(1);
            self.grants = [None, None];
            self.last_full_backlog = None;
            self.grow_streak = 0;
        }
        self.funded_slots()
    }

    pub(super) fn after_receive(
        &mut self,
        pool: &UdpEndpointPool,
        transport: &dyn honk_outbound::PacketTransport,
        received: usize,
        bare: bool,
        backlog: impl FnOnce() -> bool,
    ) -> Option<u8> {
        let before = self.funded_slots();
        let after = if bare && before > 1 {
            self.poll_shrink(
                Some(transport),
                received,
                backlog,
                tokio::time::Instant::now(),
            )
        } else {
            self.grow(
                Some(transport),
                received,
                backlog,
                pool.memory_budget.as_ref(),
                pool.live_cap.as_ref(),
                bare,
                None,
            )
        };
        (after != before).then_some(after as u8)
    }
}

pub(in crate::control) struct PoolMemory {
    pub(super) budget: Arc<MemoryBudget>,
    pub(super) live_cap: Arc<MemoryBudget>,
    pub(super) slots: Arc<Semaphore>,
    pub(super) completed_tasks: Arc<AtomicUsize>,
    pub(super) source_tasks: TaskRegistry,
    pub(super) drivers: TaskRegistry,
    pub(super) slow_tasks: TaskRegistry,
    pub(super) maps: MemoryReservation,
}

fn hashbrown_churn_buckets(max_entries: usize) -> Option<usize> {
    let mut buckets: usize = 4;
    loop {
        let full = if buckets < 8 {
            buckets - 1
        } else {
            (buckets / 8).checked_mul(7)?
        };
        if max_entries <= full / 2 {
            return Some(buckets);
        }
        buckets = buckets.checked_mul(2)?;
    }
}

fn hashbrown_table_bytes(buckets: usize, elem_size: usize, elem_align: usize) -> Option<usize> {
    buckets
        .checked_mul(elem_size)?
        .checked_next_multiple_of(elem_align.max(16))?
        .checked_add(buckets)?
        .checked_add(16)
}

fn table_peak<T>(entries: usize) -> Option<usize> {
    let table = |b| hashbrown_table_bytes(b, size_of::<T>(), align_of::<T>());
    let buckets = hashbrown_churn_buckets(entries)?;
    table(buckets)?.checked_add(table((buckets / 2).max(4))?)
}

impl PoolMemory {
    fn registries(capacity: usize) -> Option<usize> {
        TaskRegistry::fixed_bytes(capacity, true)?
            .checked_mul(2)?
            .checked_add(TaskRegistry::fixed_bytes(capacity.checked_add(512)?, true)?)
    }

    pub(in crate::control) fn static_bytes_for(capacity: usize) -> Option<usize> {
        let map_shards = map_shards(capacity);
        // DashMap entry reserves one insertion even for an occupied key or a discarded vacancy.
        let probe = capacity.checked_add(1)?;
        let shards = table_peak::<(EndpointKey, EndpointEntry)>(probe)?
            .checked_add(table_peak::<(SourceScope, Arc<SourceOwner>)>(probe)?)?
            .checked_mul(map_shards)?;
        let replies = capacity.checked_mul(MAX_REPLY_SOCKETS_PER_ENDPOINT - 1)?;
        type Node = (
            foreign_reply::ReplyKey,
            Arc<ReplySocket>,
            tokio::time::Instant,
            [usize; 2],
        );
        let cached = replies
            .checked_add(2)?
            .checked_mul(size_of::<Node>())?
            .checked_add(replies.checked_mul(size_of::<ReplySocket>() + 2 * size_of::<usize>())?)?;
        shards
            .checked_add(cached)?
            .checked_add(table_peak::<[usize; 2]>(replies)?)?
            .checked_add(table_peak::<EndpointRemoval>(capacity)?)?
            .checked_add(Self::registries(capacity)?)?
            .checked_add(
                2 * map_shards * 256
                    + size_of::<UdpEndpointPool>()
                    + size_of::<ForeignReplySockets>()
                    + size_of::<MemoryBudget>()
                    + 5 * size_of::<Semaphore>()
                    + 32 * size_of::<usize>(),
            )
    }

    pub(in crate::control) fn capacity_for_budget(bytes: usize) -> usize {
        // Keep the original admission ceiling through the default map allowance.
        let mut high = if bytes <= crate::control::resource_budget::CAPTURE_MEMORY / 16 {
            1024
        } else {
            MAX_ENDPOINTS
        };
        let mut low = 0;
        while low < high {
            let mid = (low + high).div_ceil(2);
            if Self::static_bytes_for(mid).is_some_and(|price| price <= bytes) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    }

    pub(super) fn new(capacity: usize, budget: Arc<MemoryBudget>) -> io::Result<Self> {
        if capacity == 0 || capacity > MAX_ENDPOINTS {
            return Err(capacity_error());
        }
        let bytes = Self::static_bytes_for(capacity)
            .and_then(|total| total.checked_sub(Self::registries(capacity)?))
            .ok_or_else(capacity_error)?;
        tracing::debug!(
            bytes,
            capacity,
            used = budget.used(),
            limit = budget.limit(),
            "UDP pool map reservation"
        );
        let maps = budget.reserve(bytes).ok_or_else(capacity_error)?;
        let completed_tasks = Arc::new(AtomicUsize::new(0));
        let live_cap = MemoryBudget::new(budget.limit() / 4);
        let registry = |slots| {
            TaskRegistry::with_completions(
                slots,
                &budget,
                Some(Arc::clone(&completed_tasks)),
                Some(&live_cap),
            )
        };
        let source_tasks = registry(capacity)?;
        let drivers = registry(capacity)?;
        let slow_tasks = registry(capacity + 512)?;
        Ok(Self {
            slots: Arc::new(Semaphore::new(capacity)),
            budget,
            live_cap,
            completed_tasks,
            source_tasks,
            drivers,
            slow_tasks,
            maps,
        })
    }
}

pub(super) struct EntryMemory {
    // Shared by the exact initializer, ready entry and removal tombstone.
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(super) app: std::sync::OnceLock<crate::control::uid::app::AppFlow>,
    _slot: OwnedSemaphorePermit,
    _bytes: MemoryCharge,
}

impl UdpEndpointPool {
    pub(super) fn entry_bytes(&self, name_bytes: usize) -> Option<usize> {
        let bytes = size_of::<InitializingEndpoint>()
            + size_of::<ReadyEndpoint>()
            + size_of::<UdpEndpoint>()
            + size_of::<RetirementIo>()
            + (FLOW_QUEUE_CAPACITY + 32) * size_of::<QueuedDatagram>()
            + 8 * (size_of::<EndpointRemoval>() + 64)
            + 16 * size_of::<Semaphore>();
        #[cfg(all(feature = "embedded", packet_datapath))]
        let bytes = if self.bare_idle.is_some() {
            bytes.checked_add(crate::control::uid::app::FLOW_BYTES + size_of::<BareDirect>())?
        } else {
            bytes
        };
        bytes.checked_add(name_bytes.checked_mul(8)?)
    }

    pub(super) fn reserve_entry_memory(
        &self,
        name_bytes: usize,
    ) -> io::Result<Option<Arc<EntryMemory>>> {
        let Some(budget) = &self.memory_budget else {
            return Ok(None);
        };
        let slot = Arc::clone(self.metadata_slots.as_ref().expect("accounted entry slots"))
            .try_acquire_owned()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let bytes = self.entry_bytes(name_bytes).ok_or_else(capacity_error)?;
        let reservation =
            reserve_with_cap(budget, self.live_cap.as_ref(), bytes).ok_or_else(capacity_error)?;
        Ok(Some(Arc::new(EntryMemory {
            #[cfg(all(feature = "embedded", packet_datapath))]
            app: Default::default(),
            _slot: slot,
            _bytes: reservation,
        })))
    }

    pub(in crate::control) fn has_completed_tasks(&self) -> bool {
        self.completed_tasks
            .as_ref()
            .is_some_and(|count| count.load(Ordering::Acquire) != 0)
    }

    pub(in crate::control) fn reap_tasks(&self) {
        if !self.has_completed_tasks() {
            return;
        }
        self.reap_registered_tasks();
    }

    pub(super) fn reap_registered_tasks(&self) {
        for registry in [&self.slow_tasks, &self.drivers, &self.source_tasks] {
            let mut registry = registry.lock();
            while let Some(result) = registry.try_join_next() {
                if let Err(error) = result
                    && !error.is_cancelled()
                {
                    debug!(%error, "UDP owned task failed");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
