use super::*;

impl PacketRealm {
    /// Try the wider window while the physical capture fence is still closed.
    pub(crate) fn widen_startup_output(&self, base_bulk_frames: usize) -> bool {
        if !self.single_member() || base_bulk_frames != CAPTURE_WIDE_BULK_FRAMES {
            return false;
        }
        let [first, second] = self.owners() else {
            return false;
        };
        let reserve =
            |scope: &PacketScope| OutputWindowGrowth::reserve(scope, &*scope.0.protocol()?);
        let Some((a, b)) = reserve(first).and_then(|a| Some((a, reserve(second)?))) else {
            return false;
        };
        for (scope, window) in [(first, a), (second, b)] {
            let frames = window.layout.allocate(window.retained_frames);
            let mut inner = scope.0.protocol().expect("startup protocol");
            window.install(&mut inner, frames);
        }
        true
    }
}

impl PacketDriver {
    #[cfg(test)]
    pub(crate) fn local_output_window(&self) -> (usize, usize) {
        let credits = self.local.as_ref().unwrap().inner.ledger.drain_state();
        (credits.control_free, credits.bulk_free)
    }

    pub(crate) fn widen_local_group(drivers: &mut [&mut Self], base_bulk_frames: usize) -> bool {
        const MAX: usize = honk_config::datapath::MAX_XDP_WORKERS as usize;
        let workers = drivers.len();
        if base_bulk_frames != CAPTURE_WIDE_BULK_FRAMES || !(2..=MAX).contains(&workers) {
            return false;
        }
        let first = &drivers[0];
        let Some(resources) = first
            .local
            .as_ref()
            .and_then(|o| o.inner.custody.resources.clone())
        else {
            return false;
        };
        let Some(dir) = &resources.directory else {
            return false;
        };
        if !drivers.iter().enumerate().all(|(i, d)| {
            d.scope.scope() == first.scope.scope()
                && d.scope.0.workers == workers
                && d.scope.worker() == i
                && d.local
                    .as_ref()
                    .filter(|o| o.udp_ready_for_growth())
                    .and_then(|o| o.inner.custody.resources.as_ref())
                    .is_some_and(|r| Arc::ptr_eq(r, &resources))
        }) {
            return false;
        }
        let budget = Arc::clone(&first.scope.0.budget);
        // Keep every parked SourceWork table and shutdown fenced through group commit.
        let mut members = drivers.iter_mut().map(|d| {
            let scope = &d.scope;
            (scope, d.local.as_deref_mut().unwrap(), scope.0.inner.lock())
        });
        let mut locked: [_; MAX] = std::array::from_fn(|_| members.next());
        let mut growth = [const { None }; MAX];
        let mut slots = 0;
        for ((scope, owner, parked), entry) in locked.iter().flatten().zip(&mut growth) {
            if parked.closing || !parked.source_work.is_empty() {
                return false;
            }
            let Some(window) = OutputWindowGrowth::reserve(scope, &owner.inner) else {
                return false;
            };
            let layout = &window.layout;
            let Some(metadata) = owner.prepare_wide(
                scope,
                layout.aliases,
                layout.config.tx_capacity,
                layout.peer_capacity.sources,
            ) else {
                return false;
            };
            slots += layout.aliases;
            *entry = Some((window, metadata));
        }
        let install = || {
            for ((scope, owner, parked), (window, metadata)) in locked
                .iter_mut()
                .flatten()
                .zip(growth.into_iter().flatten())
            {
                let frames = window.layout.allocate(window.retained_frames);
                std::mem::swap(
                    &mut owner.inner.custody.source_work,
                    &mut parked.source_work,
                );
                window.install(&mut owner.inner, frames);
                std::mem::swap(
                    &mut owner.inner.custody.source_work,
                    &mut parked.source_work,
                );
                metadata.install(owner, scope);
            }
        };
        if workers > 2 {
            let wide_slots = (slots + crate::xdp::worker::CELLS + workers).next_multiple_of(2);
            dir.prepare_wide(&budget, wide_slots, install)
        } else {
            install();
            true
        }
    }
}

#[cfg(test)]
impl PacketRealm {
    pub(in crate::control::netstack) fn local_directory_cost(&self) -> (usize, usize) {
        let dir = self
            .0
            .affinity
            .as_ref()
            .unwrap()
            .directory
            .as_ref()
            .unwrap();
        (dir.capacity(), OwnershipDir::bytes(1).unwrap())
    }
}

struct OutputWindowGrowth {
    layout: ScopeFrameLayout,
    retained_frames: usize,
    ledger: FrameLedger<Option<FlowId>>,
    growth: MemoryReservation,
    overlap: MemoryReservation,
}

impl OutputWindowGrowth {
    fn reserve(scope: &PacketScope, inner: &Inner) -> Option<Self> {
        let ledger = inner.ledger.drain_state();
        let workers = scope.0.workers;
        let (control, bulk) = if workers > 2 {
            (8, 64)
        } else {
            (CAPTURE_CONTROL_FRAMES / 2, CAPTURE_WIDE_BULK_FRAMES / 2)
        };
        if inner
            .custody
            .capture_admission
            .as_ref()
            .is_none_or(|gate| gate.load(Ordering::Acquire))
            || inner.custody.closing
            || !inner.stack.as_ref().is_some_and(Stack::is_quiescent)
            || inner.queued != 0
            || !inner.slot_index.is_empty()
            || inner.slots.iter().any(Option::is_some)
            || inner.physical.peer_end != 0
            || !inner.custody.source_work.is_empty()
            || ledger.control_free != control
            || ledger.bulk_free != bulk
            || !ledger.is_drained()
        {
            return None;
        }
        let limits = RuntimeLimits {
            max_slots: inner.slot_index.max_slots(),
            control_frames: CAPTURE_CONTROL_FRAMES,
            bulk_frames: CAPTURE_WIDE_BULK_FRAMES,
            max_waiters: inner.waiters.len(),
        };
        let frame_size = inner.frame_size;
        let retained_frames = inner.frames.len();
        let original_bytes = inner._storage.bytes();
        let layout =
            ScopeFrameLayout::new(limits, frame_size, scope.worker(), workers, true).ok()?;
        let old_frame_bytes = retained_frames * frame_size;
        let old_metadata_bytes = original_bytes - old_frame_bytes;
        let growth_bytes = layout.storage_bytes + layout.metadata_bytes - original_bytes;
        let budget = &scope.0.budget;
        // The original CPU byte boxes move to the replacement. At the allocation peak
        // both ledgers and the old and new arrays coexist.
        let growth = scope.reserve_memory(growth_bytes)?;
        let overlap = scope.reserve_memory(old_metadata_bytes)?;
        let ledger = FrameLedger::new(layout.config, budget)
            .or_else(|error| {
                if error == honk_datapath::buffer::LedgerError::BudgetExhausted
                    && let Some(local) = scope.0.local.get()
                {
                    local.pool.drain();
                    return FrameLedger::new(layout.config, budget);
                }
                Err(error)
            })
            .ok()?;
        Some(Self {
            layout,
            retained_frames,
            ledger,
            growth,
            overlap,
        })
    }

    fn install(self, inner: &mut Inner, frames: ScopeFrames) {
        let mut ledger = self.ledger;
        // Shutdown may finish the shared scope before the coordinator opens capture.
        if inner.custody.finished {
            ledger.close();
        }
        let old_frames = frames.exchange(inner);
        let old_ledger = std::mem::replace(&mut inner.ledger, ledger);
        inner._storage.absorb(self.growth);
        drop((old_frames, old_ledger, self.overlap));
    }
}
