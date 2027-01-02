use super::*;
use std::sync::atomic::AtomicU64;

const WORK_CLOSED: usize = 1 << (usize::BITS - 1);

pub(super) struct Auxiliary {
    pub(super) root: Arc<MemoryBudget>,
    #[cfg(target_os = "linux")]
    prepared_mtu: u32,
    #[cfg(target_os = "linux")]
    congestion_control: CongestionControl,
    // Even stamps admit work. Closing sets the low bit; reopening always uses a new pair.
    stamp: AtomicU64,
    work: AtomicUsize,
    cancelled: Notify,
    pub(super) released: Notify,
    _memory: MemoryReservation,
}

impl Auxiliary {
    pub(super) fn close(&self) {
        self.work.fetch_or(WORK_CLOSED, Ordering::SeqCst);
        if self.stamp.fetch_or(1, Ordering::SeqCst) & 1 == 0 {
            self.cancelled.notify_waiters();
        }
    }
}

/// A queued or executing application operation from one binding. The last owner wakes drain.
#[derive(Debug)]
pub(crate) struct AuxiliaryWork {
    scope: PacketScope,
    stamp: u64,
}

impl AuxiliaryWork {
    pub(crate) fn is_active(&self) -> bool {
        self.scope.binding() == self.stamp
    }

    pub(in crate::control) async fn cancelled(&self) {
        let aux = self
            .scope
            .0
            .auxiliary
            .as_ref()
            .expect("auxiliary operation");
        let cancelled = aux.cancelled.notified();
        if self.is_active() {
            cancelled.await;
        }
    }
}

impl Clone for AuxiliaryWork {
    fn clone(&self) -> Self {
        let aux = self
            .scope
            .0
            .auxiliary
            .as_ref()
            .expect("auxiliary operation");
        aux.work.fetch_add(1, Ordering::SeqCst);
        Self {
            scope: self.scope.clone(),
            stamp: self.stamp,
        }
    }
}

impl Drop for AuxiliaryWork {
    fn drop(&mut self) {
        let aux = self
            .scope
            .0
            .auxiliary
            .as_ref()
            .expect("auxiliary operation");
        if aux.work.fetch_sub(1, Ordering::SeqCst) == WORK_CLOSED + 1 {
            aux.released.notify_one();
        }
    }
}

impl PacketScope {
    pub(in crate::control) fn is_auxiliary(&self) -> bool {
        self.0.auxiliary.is_some()
    }

    pub(crate) fn binding(&self) -> u64 {
        self.0
            .auxiliary
            .as_ref()
            .map_or(0, |aux| aux.stamp.load(Ordering::SeqCst))
    }

    pub(in crate::control) fn auxiliary_active(&self) -> bool {
        self.binding() & 1 == 0
    }

    pub(in crate::control) fn auxiliary_work(&self) -> io::Result<Option<AuxiliaryWork>> {
        let Some(aux) = &self.0.auxiliary else {
            return Ok(None);
        };
        let stamp = self.binding();
        if stamp & 1 != 0 {
            return Err(closed());
        }
        aux.work
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                (count < WORK_CLOSED - 1).then(|| count + 1)
            })
            .map_err(|_| closed())?;
        let work = AuxiliaryWork {
            scope: self.clone(),
            stamp,
        };
        // The increment and this recheck straddle a possible close and even a complete rebind.
        if !work.is_active() {
            return Err(closed());
        }
        Ok(Some(work))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn auxiliary_budget(&self) -> Option<&Arc<MemoryBudget>> {
        self.is_auxiliary().then_some(&self.0.budget)
    }
}

#[cfg(target_os = "linux")]
const BASE_GRANT: usize = 4 << 20;

#[cfg(target_os = "linux")]
pub(super) fn config(
    mtu: u32,
    cc: CongestionControl,
    budget: &Arc<MemoryBudget>,
) -> io::Result<Config> {
    let mut cfg = Config::new(rand::random());
    cfg.congestion_control = cc;
    cfg.tcp_gro_flight_cap = Some(realm::TUN_GRO_FLIGHT_CAP);
    cfg.mtu = u16::try_from(mtu)
        .ok()
        .filter(|&mtu| mtu >= 1280)
        .ok_or_else(|| invalid("auxiliary MTU outside 1280..=65535"))?;
    cfg.mode = Mode::Transparent {
        exclude: Default::default(),
    };
    // Only live flows need a TCP floor. Leave space in the pool for shared windows.
    let extra_bytes = budget.limit().saturating_sub(BASE_GRANT);
    let extra_flows = extra_bytes.div_ceil(112 << 10).min(240);
    cfg.max_flows = 32 + extra_flows as u32;
    cfg.memory_limit = (512 << 10) + extra_flows * (32 << 10);
    cfg.fragment_limits.max_entries = 8;
    cfg.fragment_limits.max_bytes = 256 << 10;
    cfg.shared_budget = Some(Arc::clone(budget));
    Ok(cfg)
}

#[cfg(target_os = "linux")]
pub(crate) fn auxiliary_scope(
    mtu: u32,
    cc: CongestionControl,
    root: &Arc<MemoryBudget>,
) -> anyhow::Result<(PacketScope, PacketOwner)> {
    // Twelve full grants together use at most an eighth above the default budget.
    let grant = (root.limit() / 96).clamp(BASE_GRANT, 32 << 20);
    let budget = root.child(grant).ok_or_else(capacity)?;
    let cfg = config(mtu, cc, &budget)?;
    // Compact TIME_WAIT entries still need slab slots, not full-size TUN frames.
    let slots = grant / (32 << 10);
    let live = cfg.max_flows as usize;
    let limits = RuntimeLimits {
        max_slots: slots,
        control_frames: 1 + live / 32,
        bulk_frames: 2 + live / 8,
        max_waiters: slots * 2,
    };
    let memory = budget
        .reserve(size_of::<Auxiliary>() + 2 * size_of::<usize>())
        .ok_or_else(capacity)?;
    let auxiliary = Arc::new(Auxiliary {
        root: Arc::clone(root),
        prepared_mtu: mtu,
        congestion_control: cc,
        stamp: AtomicU64::new(1),
        work: AtomicUsize::new(WORK_CLOSED),
        cancelled: Notify::new(),
        released: Notify::new(),
        _memory: memory,
    });
    let scope = ScopeId::allocate().ok_or_else(|| invalid("scope identities exhausted"))?;
    Ok(PacketScope::new_partition(
        cfg,
        budget,
        limits,
        Instant::now(),
        crate::tun::pump::TX_CAPS,
        crate::tun::pump::MAX_IP_BYTES,
        scope,
        0,
        1,
        None,
        false,
        true,
        Some(auxiliary),
    )?)
}

#[cfg(packet_datapath)]
impl PacketDriver {
    pub(crate) fn is_returned(&self) -> bool {
        // The parked owner may already have reclaimed the returned right.
        let inner = self.scope.0.inner.lock();
        inner.finished && inner.rights != Rights::Driven
    }
}

#[cfg(target_os = "linux")]
impl PacketDriver {
    /// Terminal protocol return can precede the final application completion or waiter drop.
    pub(crate) async fn wait_auxiliary_work(&mut self) -> io::Result<()> {
        let shared = &self.scope.0;
        let aux = shared
            .auxiliary
            .as_ref()
            .ok_or_else(|| invalid("ordinary packet scope"))?;
        loop {
            let released = aux.released.notified();
            {
                let inner = shared.inner.lock();
                if !inner.finished || inner.rights == Rights::Driven {
                    return Err(invalid("packet driver has not returned"));
                }
                if inner.active().is_some_and(Inner::binding_drained)
                    && aux.work.load(Ordering::SeqCst) == WORK_CLOSED
                {
                    break;
                }
            }
            released.await;
        }
        self.release_host_lookup();
        Ok(())
    }

    pub(in crate::control) fn begin_auxiliary_pause(&mut self) -> io::Result<()> {
        let shared = &self.scope.0;
        let aux = shared
            .auxiliary
            .as_ref()
            .ok_or_else(|| invalid("ordinary packet scope"))?;
        let mut inner = shared.inner.lock();
        if inner.closing || inner.rights != Rights::Driven {
            return Err(closed());
        }
        aux.close();
        let active = inner.active_mut().expect("auxiliary protocol");
        active.turn_needs_scan = None;
        active.abort();
        shared.stack_present.store(false, Ordering::Release);
        let mut wakes = Shared::events(&mut inner, None);
        Shared::wake_terminal_waiters(&mut inner, WaitFor::Credit, &mut wakes);
        drop(inner);
        shared.reap();
        self.fallback = None;
        self.deadline = None;
        resume_wake_panic(wakes);
        Ok(())
    }

    pub(in crate::control) async fn drain_auxiliary(&mut self) -> io::Result<()> {
        let aux = Arc::clone(
            self.scope
                .0
                .auxiliary
                .as_ref()
                .ok_or_else(|| invalid("ordinary packet scope"))?,
        );
        loop {
            tokio::select! {
                result = poll_fn(|cx| {
                    self.service_closing(cx, Instant::now());
                    let inner = self.scope.0.inner.lock();
                    if inner.closing || inner.rights != Rights::Driven { return Poll::Ready(Err(closed())); }
                    if !inner.aborted { return Poll::Ready(Err(invalid("active auxiliary scope"))); }
                    if inner.active().is_some_and(Inner::binding_drained) && aux.work.load(Ordering::SeqCst) == WORK_CLOSED {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    }
                }) => { result?; break; },
                _ = aux.released.notified() => {},
            }
        }
        self.release_host_lookup();
        Ok(())
    }

    fn release_host_lookup(&self) {
        #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
        {
            let mut inner = self.scope.0.protocol().expect("auxiliary protocol");
            if inner.custody.finished {
                inner.host_process.take();
            } else if let Some(binding) = &mut inner.host_process {
                binding.release_lookup();
            }
        }
    }

    pub(in crate::control) fn resume_auxiliary(
        &mut self,
        mtu: u32,
        admit: impl FnOnce() -> bool,
    ) -> io::Result<()> {
        let shared = &self.scope.0;
        let aux = shared
            .auxiliary
            .as_ref()
            .ok_or_else(|| invalid("ordinary packet scope"))?;
        let mut inner = shared.protocol().expect("auxiliary protocol");
        if inner.custody.closing || inner.custody.rights != Rights::Driven {
            return Err(closed());
        }
        if !inner.custody.aborted
            || !inner.binding_drained()
            || aux.work.load(Ordering::SeqCst) != WORK_CLOSED
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "auxiliary binding still owned",
            ));
        }
        let stamp = aux
            .stamp
            .load(Ordering::SeqCst)
            .checked_add(1)
            .ok_or_else(capacity)?;
        // Only the initially prepared, never-admitted Stack can still exist here.
        // Release it before allocating a different MTU against the same grant.
        let prepared = inner.stack.take().filter(|_| aux.prepared_mtu == mtu);
        shared.stack_present.store(false, Ordering::Release);
        let mut stack = match prepared {
            Some(stack) => stack,
            None => Stack::new_accounted(
                config(mtu, aux.congestion_control, &shared.budget)?,
                Instant::now(),
                shared.device.configured_slots,
            )
            .map_err(io::Error::other)?,
        };
        if !admit() {
            return Err(closed());
        }
        stack.set_accepting(true);
        inner.stack = Some(stack);
        shared.stack_present.store(true, Ordering::Release);
        inner.pending_closes = 0;
        inner.reap_pending = false;
        inner.next_tx = TxClass::Control;
        inner.custody.aborted = false;
        aux.stamp.store(stamp, Ordering::SeqCst);
        aux.work.store(0, Ordering::SeqCst);
        self.fallback = None;
        self.deadline = None;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Inner {
    pub(super) fn binding_drained(&self) -> bool {
        self.protocol.slot_index.is_empty()
            && self.protocol.slots.iter().all(Option::is_none)
            && self.custody.source_work.is_empty()
            && self.protocol.waiters.iter().all(Option::is_none)
            && self.protocol.queued == 0
            && self.protocol.ledger.outstanding_tx().next().is_none()
            && self.protocol.stack.as_ref().is_none_or(Stack::is_quiescent)
    }
}
