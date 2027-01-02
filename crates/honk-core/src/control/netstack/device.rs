use super::*;
use honk_netstack::IovTransmit;

pub(crate) use crate::control::resource_budget::CAPTURE_MEMORY;
#[cfg(test)]
thread_local! {
    pub(super) static WRITER_LOCKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) const BARE_FIN_WAIT: std::time::Duration = std::time::Duration::from_secs(15);
pub(super) const CAPTURE_CONTROL_FRAMES: usize = 32;

pub fn capture_scope_with_output(
    mtu: u32,
    realms: usize,
    bulk_frames: usize,
    output_capacity: usize,
    caps: TxCaps,
    cc: CongestionControl,
    budget: &Arc<MemoryBudget>,
) -> anyhow::Result<(PacketScope, PacketOwner)> {
    let (mut scopes, mut owners) = realm::capture_partition(
        mtu,
        realms,
        bulk_frames,
        1,
        output_capacity,
        caps,
        cc,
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
    Dropped,
}

pub(super) struct DeviceBindings {
    pub(super) configured_slots: usize,
    #[cfg(feature = "embedded")]
    live_flows: usize,
    pub(super) published: AtomicBool,
    pub(super) direct_relay_runtime: OnceLock<DirectRelayOwner>,
    udp_queue: Mutex<std::sync::Weak<crate::control::udp_endpoint::direct::Queue>>,
}

impl DeviceBindings {
    pub(super) fn new(configured_slots: usize, _live_flows: u32) -> Self {
        Self {
            configured_slots,
            #[cfg(feature = "embedded")]
            live_flows: _live_flows as usize,
            published: AtomicBool::new(false),
            direct_relay_runtime: OnceLock::new(),
            udp_queue: Mutex::default(),
        }
    }
}

impl PacketScope {
    #[cfg(feature = "embedded")]
    pub(crate) fn bare_tun(
        mtu: u16,
        budget: &Arc<MemoryBudget>,
    ) -> io::Result<(Self, PacketOwner)> {
        let (live, max_waiters) = realm::flow_limits(budget.limit(), 1);
        if max_waiters == 0 {
            return Err(capacity());
        }
        let mut cfg = Config::new(rand::random());
        cfg.mode = Mode::Transparent {
            exclude: Default::default(),
        };
        cfg.mtu = mtu;
        cfg.max_flows = live as u32;
        cfg.memory_limit = budget.limit() / 2;
        cfg.fin_wait2_timeout = BARE_FIN_WAIT;
        // At 24 MiB, keep 256 live floors and 640 more slab slots for compact TIME_WAIT.
        let limits = RuntimeLimits {
            max_slots: live * 7 / 2,
            control_frames: CAPTURE_CONTROL_FRAMES,
            bulk_frames: if usize::from(mtu) > 4096 { 16 } else { 64 },
            max_waiters,
        };
        Self::new(cfg, Arc::clone(budget), limits, Instant::now())
    }

    #[cfg(feature = "embedded")]
    pub(in crate::control) fn live_tcp_limit(&self) -> usize {
        self.0.device.live_flows
    }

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

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn direct_relay_published(&self) -> bool {
        self.0.device.direct_relay_runtime.get().is_some()
    }

    #[cfg(any(target_os = "linux", test))]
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
struct TunFrame {
    queued: Queued,
    at: usize,
    bytes: Option<Box<[u8]>>,
    payload: Option<Box<honk_netstack::TcpPayload>>,
    accepted: bool,
    dropped: bool,
}

impl TunFrame {
    fn finish(self, inner: &mut Inner) -> bool {
        let release = self.accepted || inner.custody.aborted;
        if let Some(payload) = self.payload {
            inner.tun_payload = Some(payload);
            if release {
                inner.release_tun_payload();
            }
        }
        if self.accepted {
            if self.queued.tun_staged {
                inner.unpublished_tun -= 1;
            }
            if self.dropped {
                inner.dropped_tun += 1;
            }
        }
        if release {
            inner.release_output(self.queued.into(), self.bytes);
            return true;
        }

        let index = inner.index(self.queued.lease);
        inner.frames[index] = self.bytes;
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
        false
    }
}

// Settle the previous lease under the next pull's lock, or on drop at turn exit.
pub(crate) struct TunWriter<'a> {
    driver: &'a mut PacketDriver,
    frame: Option<TunFrame>,
}

impl Drop for TunWriter<'_> {
    fn drop(&mut self) {
        if self.frame.is_some() {
            drop(self.lock());
        }
    }
}

impl Inner {
    pub(super) fn release_tun_payload(&mut self) {
        // The device snapshot can outlive the entire stack on abort.
        if let Some(stack) = &mut self.protocol.stack {
            if let Some(payload) = &mut self.tun_payload {
                stack.release_tcp_payload(payload);
            }
        } else {
            self.tun_payload.take();
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn prepare_pins(&mut self) -> io::Result<()> {
        if self.tun_payload.is_none() {
            let len = self.frame_size;
            self.tun_payload = Some(
                self.stack
                    .as_mut()
                    .ok_or_else(closed)?
                    .tcp_output_pins(len)
                    .ok_or_else(capacity)?,
            );
        }
        Ok(())
    }
}

impl PacketDriver {
    pub(crate) fn owner_scope(&self) -> &PacketScope {
        &self.scope
    }

    /// Discard only locally queued packets. Exported owners still need their actual CQ.
    pub(crate) fn service_closing(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let more = self.begin(now, Some(cx), |inner| {
            for _ in 0..BATCH {
                let Some(queued) = inner.pop(None) else { break };
                if queued.tun_staged && queued.class == TxClass::Bulk {
                    inner.release_tun_payload();
                }
                inner.release(queued.into());
            }
            inner.queued != 0
        });
        self.finish_turn(cx, now);
        more
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn prepare_tun_output(&mut self) -> io::Result<()> {
        if !self.serial_tun {
            self.scope.0.protocol().ok_or_else(closed)?.prepare_pins()?;
        }
        Ok(())
    }

    pub(crate) fn tun_writer(&mut self) -> TunWriter<'_> {
        TunWriter {
            driver: self,
            frame: None,
        }
    }
}

enum Write {
    Inline(TunOutput),
    Export(TunFrame, usize),
}

impl Inner {
    fn complete_write(&mut self, queued: Queued, written: bool) -> Write {
        self.release(queued.into());
        Write::Inline(if written {
            TunOutput::Packet(queued.tx.len)
        } else {
            self.dropped_tun += 1;
            TunOutput::Dropped
        })
    }

    fn prepare_write(
        &mut self,
        now: Instant,
        class: TxClass,
        serial: bool,
        local: bool,
        emit: &mut impl FnMut(&[u8], &[&[u8]], Transmit) -> io::Result<bool>,
    ) -> io::Result<Write> {
        if self.custody.rights != Rights::Driven
            || self.custody.aborted
            || self.custody.finished
            || self.stack.is_none()
        {
            return Ok(Write::Inline(TunOutput::Closed));
        }
        // A concurrent stream must be able to acquire the scope during writev.
        let staged = !serial && self.shared_apps != 0;
        #[cfg(any(target_os = "linux", test))]
        if staged && class == TxClass::Bulk && self.tun_payload.is_none() {
            self.prepare_pins()?;
        }
        let class_index = usize::from(class == TxClass::Bulk);
        if self.exported_cpu[class_index] != 0 {
            return Ok(Write::Inline(self.tun_idle(class_index)));
        }
        let (queued, at, split) = if let Some(at) = self.queue_offset(Some(class)) {
            if local {
                // Keep the original frame in the FIFO until writev accepts the whole record.
                let pos = (self.head + at) % self.queue.len();
                let queued = self.queue[pos].as_ref().expect("selected TUN output");
                let bytes = self.frames[self.index(queued.lease)].as_ref().unwrap();
                let written = emit(&bytes[..queued.tx.len], &[], queued.tx)?;
                let queued = self.pop_at(at);
                return Ok(self.complete_write(queued, written));
            }
            let queued = self.pop_at(at);
            (queued, at, queued.tx.len)
        } else {
            let Some(lease) = self.reserve_output(class)? else {
                return Ok(Write::Inline(self.tun_idle(class_index)));
            };
            let mut reservation = OutputReservation {
                inner: self,
                lease: Some(lease),
            };
            let state = &mut *reservation.inner;
            let mut tcp = None;
            let index = state.index(lease);
            let frames = &mut state.protocol.frames;
            let mut split = 0;
            let control = class == TxClass::Control;
            let max_len = if control {
                state.protocol.control_frame_size
            } else {
                state.protocol.frame_size
            };
            let caps = state.protocol.cpu_tx_caps;
            let mut written = true;
            let mut submit = |header: &[u8], parts: &[&[u8]], tx: Transmit| {
                if tx.len == 0 || tx.len > max_len {
                    return Err(invalid("invalid scatter output extent"));
                }
                if !staged {
                    written = emit(header, parts, tx)?;
                    return Ok(());
                }
                let frame = frames[index].as_mut().expect("reserved output storage");
                split = header.len();
                frame[..split].copy_from_slice(header);
                // Stack-generated TCP headers have no IP options or extension headers.
                let start = if header[0] >> 4 == 4 { 20 } else { 40 };
                if let Some(id) = tx.flow
                    && !parts.is_empty()
                    && header[if start == 20 { 9 } else { 6 }] == honk_netstack::wire::PROTO_TCP
                {
                    let seq = u32::from_be_bytes(header[start + 4..start + 8].try_into().unwrap());
                    tcp = Some((id, seq));
                } else {
                    let mut offset = split;
                    for part in parts {
                        frame[offset..offset + part.len()].copy_from_slice(part);
                        offset += part.len();
                    }
                    assert_eq!(offset, tx.len);
                }
                Ok(())
            };
            let stack = state.protocol.stack.as_mut().expect("live driven stack");
            let mut tx = IovTransmit::Idle;
            let mut service_at = now;
            for _ in 0..3 {
                tx = stack.poll_transmit_iov(
                    service_at,
                    max_len,
                    caps,
                    control,
                    None,
                    &mut submit,
                )?;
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
                    &mut submit,
                )?;
                if !matches!(tx, IovTransmit::Idle) {
                    break;
                }
            }
            match tx {
                IovTransmit::Packet(tx) => {
                    if let Some((id, seq)) = tcp
                        && !stack.pin_tcp_payload(
                            id,
                            seq,
                            tx.len - split,
                            state.tun_payload.as_mut().ok_or_else(capacity)?,
                        )
                    {
                        return Err(invalid("invalid TCP scatter range"));
                    }
                    let slot = tx.flow.and_then(|id| state.slot_index(id));
                    let queued = state
                        .submit_output(lease, tx, class, slot)
                        .expect("complete reserved TUN output");
                    reservation.lease = None;
                    if !staged {
                        return Ok(reservation.inner.complete_write(queued, written));
                    }
                    // The protocol has handed off to the lease, not to the kernel.
                    // No older packet of this class exists. Retry ahead of new producers.
                    reservation.inner.unpublished_tun += 1;
                    (
                        Queued {
                            tun_staged: true,
                            ..queued
                        },
                        reservation.inner.queued,
                        split,
                    )
                }
                IovTransmit::Progress => return Ok(Write::Inline(TunOutput::Progress)),
                IovTransmit::Idle | IovTransmit::Deferred => {
                    return Ok(Write::Inline(state.tun_idle(class_index)));
                }
                IovTransmit::BufferTooSmall => {
                    return Err(invalid("TUN output exceeds funded frame extent"));
                }
                IovTransmit::NeedsIcmp => unreachable!("ICMP limiter supplied"),
            }
        };
        let index = self.index(queued.lease);
        self.exported_cpu[class_index] += 1;
        let payload = if queued.tun_staged && class == TxClass::Bulk {
            self.tun_payload.take()
        } else {
            None
        };
        let frame = TunFrame {
            queued,
            at,
            bytes: self.frames[index].take(),
            payload,
            accepted: false,
            dropped: false,
        };
        Ok(Write::Export(frame, split))
    }
}

impl TunWriter<'_> {
    fn lock(&mut self) -> MutexGuard<'_, ScopeState> {
        #[cfg(test)]
        WRITER_LOCKS.update(|n| n + 1);
        let shared = &self.driver.scope.0;
        let mut state = shared.inner.lock();
        if let Some(frame) = self.frame.take() {
            let inner = state.active_mut().expect("exclusive TUN driver");
            if frame.accepted && frame.queued.tun_staged && !frame.dropped {
                shared.device.published.store(false, Ordering::Release);
            }
            if frame.finish(inner) && inner.credit_waiters != 0 && !inner.custody.closing {
                Self::notify_credit(&mut state);
            }
        }
        state
    }

    fn notify_credit(state: &mut MutexGuard<'_, ScopeState>) {
        let mut wakes = Ok(());
        Shared::wake_terminal_waiters(state, WaitFor::Credit, &mut wakes);
        resume_wake_panic(wakes);
    }

    /// Write a single standalone TUN record. The sink can only do synchronous device I/O;
    /// `Ok(true)` accepts the whole record, `Ok(false)` consumes it as a local drop without
    /// counting it as transmitted, and `Err` leaves it uncommitted.
    pub(crate) fn write_tun(
        &mut self,
        now: Instant,
        class: TxClass,
        mut emit: impl FnMut(&[u8], &[&[u8]], Transmit) -> io::Result<bool>,
    ) -> io::Result<TunOutput> {
        if let Some(owner) = &mut self.driver.local {
            let Write::Inline(out) = owner
                .inner
                .prepare_write(now, class, true, true, &mut emit)?
            else {
                unreachable!("local TUN never exports frames")
            };
            if class == TxClass::Bulk && matches!(out, TunOutput::Packet(_) | TunOutput::Dropped) {
                for waiter in owner.local_udp_credit_waiters.drain(..) {
                    waiter.wake();
                }
                let shared = self.driver.scope.0.local.get().expect("local owner");
                shared.wake_queued_replies();
            }
            return Ok(out);
        }
        let serial = self.driver.serial_tun;
        let mut scope = self.lock();
        let Some(inner) = scope.active_mut() else {
            return Ok(TunOutput::Closed);
        };
        let (frame, split) = match inner.prepare_write(now, class, serial, false, &mut emit)? {
            Write::Inline(out) => {
                if matches!(out, TunOutput::Packet(_) | TunOutput::Dropped)
                    && inner.credit_waiters != 0
                    && !inner.custody.closing
                {
                    Self::notify_credit(&mut scope);
                }
                return Ok(out);
            }
            Write::Export(frame, split) => (frame, split),
        };
        let queued = frame.queued;
        drop(scope);
        let frame = self.frame.insert(frame);
        let packet = frame.bytes.as_deref().expect("TUN lease owns storage");
        let written = if let Some(pin) = &frame.payload
            && pin.payload_len() != 0
        {
            let mut parts = [&[][..]; honk_netstack::TCP_PAYLOAD_PARTS];
            emit(
                &packet[..queued.tx.len - pin.payload_len()],
                pin.parts(&mut parts),
                queued.tx,
            )?
        } else {
            let (header, payload) = packet[..queued.tx.len].split_at(split);
            let parts = [payload];
            emit(
                header,
                &parts[..usize::from(!payload.is_empty())],
                queued.tx,
            )?
        };
        frame.accepted = true;
        frame.dropped = !written;
        if queued.tun_staged && written {
            self.driver
                .scope
                .0
                .device
                .published
                .store(true, Ordering::Release);
        }
        Ok(if written {
            TunOutput::Packet(queued.tx.len)
        } else {
            TunOutput::Dropped
        })
    }
}
