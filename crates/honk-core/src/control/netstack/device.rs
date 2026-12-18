use super::*;
use honk_netstack::IovTransmit;

pub(crate) use crate::control::resource_budget::CAPTURE_MEMORY;
pub(super) const CAPTURE_CONTROL_FRAMES: usize = 32;

pub fn capture_scope_with_output(
    mtu: u32,
    realms: usize,
    bulk_frames: usize,
    output_capacity: usize,
    caps: TxCaps,
    budget: &Arc<MemoryBudget>,
) -> anyhow::Result<(PacketScope, PacketOwner)> {
    let (mut scopes, mut owners) = realm::capture_partition(
        mtu,
        realms,
        bulk_frames,
        1,
        output_capacity,
        caps,
        budget,
        0,
        false,
        true,
    )?;
    Ok((
        scopes.pop().expect("singleton realm scope"),
        owners.pop().expect("singleton realm owner"),
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TunOutput {
    Idle,
    Closed,
    Progress,
    Packet(usize),
}

pub(super) struct DeviceBindings {
    pub(super) configured_slots: usize,
    pub(super) direct_relay_runtime: OnceLock<DirectRelayOwner>,
    udp_queue: Mutex<std::sync::Weak<crate::control::udp_endpoint::direct::Queue>>,
}

impl DeviceBindings {
    pub(super) fn new(configured_slots: usize) -> Self {
        Self {
            configured_slots,
            direct_relay_runtime: OnceLock::new(),
            udp_queue: Mutex::default(),
        }
    }
}

impl PacketScope {
    pub(crate) fn install_udp_queue(
        &self,
        queue: &Arc<crate::control::udp_endpoint::direct::Queue>,
    ) -> bool {
        let mut slot = self.0.device.udp_queue.lock();
        if slot.strong_count() != 0 {
            return false;
        }
        *slot = Arc::downgrade(queue);
        true
    }

    pub(in crate::control) fn direct_udp_queue(
        &self,
    ) -> Option<Arc<crate::control::udp_endpoint::direct::Queue>> {
        self.0.device.udp_queue.lock().upgrade()
    }

    pub(crate) fn direct_relay_published(&self) -> bool {
        self.0.device.direct_relay_runtime.get().is_some()
    }

    pub(crate) fn publish_direct_relay_runtime(
        &self,
        runtime: tokio::runtime::Handle,
        fence: Arc<DirectRelayFence>,
    ) -> io::Result<()> {
        self.0
            .device
            .direct_relay_runtime
            .set(DirectRelayOwner { runtime, fence })
            .map_err(|_| invalid("direct relay runtime already published"))
    }
}

impl Inner {
    pub(super) fn send_reserved_udp_gso(
        &mut self,
        lease: FrameLease,
        source: SocketAddr,
        client: SocketAddr,
        segments: &[&[u8]],
    ) -> io::Result<()> {
        let index = self.index(lease);
        let stack = self.protocol.stack.as_mut().expect("open scope stack");
        let out = self.protocol.frames[index]
            .as_mut()
            .expect("reserved frame storage");
        let result = stack.udp_send_gso_slices_from(
            (source, client),
            segments,
            self.protocol.cpu_tx_caps,
            out,
        );
        self.finish_reserved_udp(lease, result)
    }

    fn tun_idle(&mut self, class_index: usize) -> TunOutput {
        let core = &mut self.protocol;
        if core.pending_closes == 0
            && !self.custody.closing
            && let Some(rescan) = &mut core.turn_needs_scan
        {
            // Credit returns, external lease releases and new work all wake the driver.
            rescan[class_index] = false;
        }
        TunOutput::Idle
    }
}

// Only the driver consumes this FIFO. While the sink runs, producers can append
// and abort can discard the rest, but the outstanding lease pins its own slot.
struct TunFrame<'a> {
    scope: &'a PacketScope,
    queued: Queued,
    at: usize,
    bytes: Option<Box<[u8]>>,
    accepted: bool,
}

impl Drop for TunFrame<'_> {
    fn drop(&mut self) {
        let mut state = self.scope.0.inner.lock();
        let inner = state.active_mut().expect("exclusive TUN driver");
        if self.accepted || inner.custody.aborted {
            inner.release_output(self.queued.into(), self.bytes.take());
            inner.wake_credit_waiters();
            return;
        }

        let index = inner.index(self.queued.lease);
        inner.frames[index] = self.bytes.take();
        inner.exported_cpu[usize::from(self.queued.class == TxClass::Bulk)] -= 1;
        // Undo pop_at, including any older packets of the other class.
        let core = &mut inner.protocol;
        let len = core.queue.len();
        core.head = (core.head + len - 1) % len;
        for i in 0..self.at {
            core.queue[(core.head + i) % len] = core.queue[(core.head + i + 1) % len].take();
        }
        core.queue[(core.head + self.at) % len] = Some(self.queued);
        core.queued += 1;
    }
}

impl PacketDriver {
    pub(crate) fn owner_scope(&self) -> &PacketScope {
        &self.scope
    }

    pub(crate) fn bare_tun_budget(&self, budget: &Arc<MemoryBudget>) -> bool {
        Arc::ptr_eq(&self.scope.0.budget, budget)
            && self
                .scope
                .0
                .inner
                .lock()
                .active()
                .is_some_and(|s| s.cpu_tx_caps == TxCaps::NONE)
    }

    pub(crate) fn tun_direct_udp_ready(&self) -> bool {
        self.tun_pump.is_some() && self.scope.direct_udp_queue().is_some()
    }

    /// Discard only locally queued packets. Exported owners still need their actual CQ.
    pub(crate) fn service_closing(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let more = self.begin(now, Some(cx), |inner| {
            for _ in 0..BATCH {
                let Some(queued) = inner.pop(None) else { break };
                inner.release(queued.into());
            }
            inner.queued != 0
        });
        self.finish_turn(cx, now);
        more
    }

    /// Only borrowed stack output needs the scope lock during emission. The sink
    /// can only do synchronous device I/O and reports success after accepting the whole record.
    pub(crate) fn write_tun(
        &mut self,
        now: Instant,
        class: TxClass,
        mut emit: impl FnMut(&[u8], &[&[u8]], Transmit) -> io::Result<()>,
    ) -> io::Result<TunOutput> {
        let mut state = self.scope.0.inner.lock();
        let Some(inner) = state.active_mut() else {
            return Ok(TunOutput::Closed);
        };
        if inner.custody.rights != Rights::Driven
            || inner.custody.aborted
            || inner.custody.finished
            || inner.stack.is_none()
        {
            return Ok(TunOutput::Closed);
        }
        debug_assert!(self.scope.0.auxiliary.is_none());
        let class_index = usize::from(class == TxClass::Bulk);
        if inner.exported_cpu[class_index] != 0 {
            return Ok(inner.tun_idle(class_index));
        }
        if let Some(at) = inner.queue_offset(Some(class)) {
            let queued = inner.pop_at(at);
            let index = inner.index(queued.lease);
            inner.exported_cpu[class_index] += 1;
            let mut frame = TunFrame {
                scope: &self.scope,
                queued,
                at,
                bytes: inner.frames[index].take(),
                accepted: false,
            };
            drop(state);
            let packet = frame.bytes.as_deref().expect("queued frame owns storage");
            emit(&packet[..queued.tx.len], &[], queued.tx)?;
            frame.accepted = true;
            return Ok(TunOutput::Packet(queued.tx.len));
        }

        let Some(lease) = inner.reserve_output(class)? else {
            return Ok(inner.tun_idle(class_index));
        };
        let mut reservation = OutputReservation {
            inner,
            lease: Some(lease),
        };
        let state = &mut *reservation.inner;
        let max_len = state.protocol.frame_size;
        let caps = state.protocol.cpu_tx_caps;
        let control = class == TxClass::Control;
        let mut emit = |header: &[u8], parts: &[&[u8]], tx: Transmit| {
            if tx.len == 0 || tx.len > max_len {
                return Err(invalid("invalid scatter output extent"));
            }
            emit(header, parts, tx)
        };
        let stack = state.protocol.stack.as_mut().expect("live driven stack");
        let mut tx = IovTransmit::Idle;
        let mut service_at = now;
        for _ in 0..3 {
            tx = stack.poll_transmit_iov(service_at, max_len, caps, control, None, &mut emit)?;
            if !matches!(tx, IovTransmit::NeedsIcmp) {
                break;
            }
            let resources = state
                .custody
                .resources
                .as_ref()
                .expect("shared ICMP limiter");
            // Retain scope-first lock ordering through the shared limiter transaction.
            let mut icmp = resources.icmp.lock();
            service_at = Instant::now().max(icmp.1);
            icmp.1 = service_at;
            tx = stack.poll_transmit_iov(
                service_at,
                max_len,
                caps,
                control,
                Some(&mut icmp.0),
                &mut emit,
            )?;
            if !matches!(tx, IovTransmit::Idle) {
                break;
            }
        }
        match tx {
            IovTransmit::Packet(tx) => {
                // The protocol owner stayed live under this lock through the write. Record
                // its exact identity and return the credit before any stream/source reap.
                let slot = tx.flow.and_then(|id| state.slot_index(id));
                let queued = state
                    .submit_output(lease, tx, class, slot)
                    .expect("complete reserved TUN output");
                reservation.lease = None;
                reservation.inner.release(queued.into());
                reservation.inner.wake_credit_waiters();
                Ok(TunOutput::Packet(tx.len))
            }
            IovTransmit::Progress => Ok(TunOutput::Progress),
            IovTransmit::Idle | IovTransmit::Deferred => Ok(state.tun_idle(class_index)),
            IovTransmit::BufferTooSmall => Err(invalid("TUN output exceeds funded frame extent")),
            IovTransmit::NeedsIcmp => unreachable!("ICMP limiter supplied"),
        }
    }
}
