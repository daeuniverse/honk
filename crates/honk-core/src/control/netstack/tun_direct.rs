use super::*;
use crate::control::direct_io::tcp::{DirectAttach, DirectHandle, DirectReactor, DirectStep};
use std::collections::VecDeque;

pub(super) struct DirectBindings;

impl DirectBindings {
    pub(super) fn vacant(
        id: FlowId,
        current: Option<FlowId>,
        slot: &mut Option<DirectHandle>,
    ) -> Option<&mut Option<DirectHandle>> {
        (current == Some(id) && slot.is_none()).then_some(slot)
    }
}

#[derive(Default)]
struct Entry {
    id: Option<FlowId>,
    queued: bool,
    request: Option<DirectAttach>,
    active: Option<DirectHandle>,
    cancel: bool,
}

pub(super) struct Bindings {
    owner: std::sync::Weak<Shared>,
    entries: Box<[Entry]>,
    pub(super) ready: VecDeque<FlowId>,
    fence: Arc<DirectRelayFence>,
    _memory: MemoryReservation,
}

impl Bindings {
    fn clear(&mut self, id: FlowId) {
        let entry = &mut self.entries[id.index()];
        if entry.id == Some(id) {
            debug_assert!(entry.request.is_none());
            if entry.queued {
                self.ready.retain(|v| *v != id);
            }
            *entry = Entry::default();
        }
    }
    pub(super) fn cancel(&mut self, id: FlowId) {
        if self.mark(id) {
            self.entries[id.index()].cancel = true;
        }
    }

    pub(super) fn mark(&mut self, id: FlowId) -> bool {
        let Some(entry) = self
            .entries
            .get_mut(id.index())
            .filter(|e| e.id == Some(id))
        else {
            return false;
        };
        if !std::mem::replace(&mut entry.queued, true) {
            self.ready.push_back(id);
            if self.ready.len() == 1
                && let Some(owner) = self.owner.upgrade()
            {
                owner.device.tun_work.store(true, Ordering::Release);
            }
        }
        true
    }
}

#[cfg(test)]
impl PacketScope {
    pub(in crate::control) fn attached_tun_flow(&self) -> Option<FlowId> {
        self.0
            .protocol()?
            .tun_direct
            .as_ref()?
            .entries
            .iter()
            .find(|entry| entry.active.is_some())?
            .id
    }
}

impl PacketDriver {
    pub(crate) fn prepare_bare_tun_direct(
        drivers: &mut [Self],
        budget: &Arc<MemoryBudget>,
    ) -> io::Result<Option<Arc<DirectRelayFence>>> {
        // Keep the original Direct (including UDP) density independently of TIME_WAIT.
        let (reactor_slots, _) = realm::flow_limits(budget.limit(), 1);
        Self::prepare_tun_direct_limited(drivers, budget, reactor_slots)
    }

    pub(crate) fn prepare_tun_direct(
        drivers: &mut [Self],
        budget: &Arc<MemoryBudget>,
    ) -> io::Result<Option<Arc<DirectRelayFence>>> {
        Self::prepare_tun_direct_limited(drivers, budget, usize::MAX)
    }

    /// Called before capture publication. Refusal drops every provisional queue grant.
    fn prepare_tun_direct_limited(
        drivers: &mut [Self],
        budget: &Arc<MemoryBudget>,
        reactor_slots: usize,
    ) -> io::Result<Option<Arc<DirectRelayFence>>> {
        let mut prepare = || -> io::Result<Arc<DirectRelayFence>> {
            let fence = DirectRelayFence::new(budget)?;
            for driver in &mut *drivers {
                let n = driver.scope.0.device.configured_slots;
                let bytes = n
                    .checked_mul(size_of::<Entry>() + size_of::<FlowId>())
                    .and_then(|n| n.checked_add(size_of::<Bindings>()))
                    .ok_or_else(capacity)?;
                let memory = budget.reserve(bytes).ok_or_else(capacity)?;
                let reactor = DirectReactor::new(n.min(reactor_slots), |b| budget.reserve(b))?;
                // Bindings, unlike reactor handles, are indexed by the full protocol slab.
                let bindings = Bindings {
                    owner: Arc::downgrade(&driver.scope.0),
                    entries: (0..n).map(|_| Entry::default()).collect(),
                    ready: VecDeque::with_capacity(n),
                    fence: fence.clone(),
                    _memory: memory,
                };
                driver.tun_pump = Some(Box::new(reactor));
                driver
                    .scope
                    .0
                    .protocol()
                    .expect("original TUN driver")
                    .tun_direct = Some(Box::new(bindings));
            }
            Ok(fence)
        };
        match prepare() {
            Ok(fence) => {
                for driver in drivers {
                    driver.tun_pump.as_mut().unwrap().enable_udp(
                        &driver.scope,
                        fence.clone(),
                        driver.udp_live_cap.as_ref(),
                    );
                }
                Ok(Some(fence))
            }
            Err(e) => {
                for d in drivers {
                    d.close_tun_direct();
                }
                if e.kind() == io::ErrorKind::OutOfMemory && e.raw_os_error().is_none() {
                    Ok(None)
                } else {
                    Err(e)
                }
            }
        }
    }

    #[cfg(all(test, feature = "embedded", target_os = "linux"))]
    pub(in crate::control) fn pending_tun_attach(&self) -> bool {
        self.scope
            .0
            .protocol()
            .unwrap()
            .tun_direct
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .any(|entry| entry.request.is_some())
    }

    #[cfg(test)]
    pub(in crate::control) fn tun_direct_attached(&self) -> bool {
        self.scope.attached_tun_flow().is_some()
    }

    #[cfg(test)]
    pub(in crate::control) fn refuse_tun_direct_for_test(&mut self) {
        self.tun_pump
            .as_mut()
            .expect("prepared TUN reactor")
            .close();
    }

    pub(crate) fn enable_tun_direct_active_poll(&mut self) {
        if let Some(reactor) = &mut self.tun_pump {
            reactor.enable_active_inner_poll();
        }
    }

    pub(crate) fn arm_tun_direct_sleep(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        match &mut self.tun_pump {
            Some(reactor) => reactor.arm_for_sleep(cx),
            None => Ok(false),
        }
    }

    pub(crate) fn register_tun_direct(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Some(r) = &mut self.tun_pump {
            r.poll_ready(cx)?;
        }
        Ok(())
    }

    pub(crate) fn close_tun_direct(&mut self) {
        let Some(mut reactor) = self.tun_pump.take() else {
            return;
        };
        let bindings = self
            .scope
            .0
            .protocol()
            .and_then(|mut s| s.tun_direct.take());
        if let Some(mut b) = bindings {
            b.fence.close();
            for e in &mut b.entries {
                if let Some(attach) = e.request.take() {
                    attach.cancel();
                }
            }
        }
        reactor.close();
    }

    pub(crate) fn service_tun_direct(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
    ) -> io::Result<bool> {
        let Some(reactor) = &mut self.tun_pump else {
            return Ok(false);
        };
        let active_poll = reactor.active_inner_poll();
        let armed = !active_poll && reactor.arm_notification(cx)?;
        let shared = &self.scope.0;
        for _ in 0..BATCH {
            // Producers set the hint under the scope lock before notifying. Only
            // this driver clears it, after checking both close and FIFO state.
            if !shared.device.tun_work.load(Ordering::Acquire) {
                break;
            }
            let mut inner = shared.protocol().expect("prepared TUN driver");
            if inner.custody.closing || inner.stack.is_none() {
                drop(inner);
                self.close_tun_direct();
                return Ok(false);
            }
            let Some(id) = inner
                .tun_direct
                .as_mut()
                .expect("prepared TUN bindings")
                .ready
                .pop_front()
            else {
                shared.device.tun_work.store(false, Ordering::Release);
                break;
            };
            let state = inner.stack.as_ref().and_then(|stack| stack.tcp_state(id));
            let b = inner.tun_direct.as_mut().unwrap();
            if b.ready.is_empty() {
                shared.device.tun_work.store(false, Ordering::Release);
            }
            let entry = &mut b.entries[id.index()];
            debug_assert_eq!(entry.id, Some(id));
            entry.queued = false;
            let cancel = entry.cancel || b.fence.state.load(Ordering::Acquire) & RELAY_CLOSED != 0;
            if let Some(attach) = entry.request.take() {
                if cancel
                    || attach.cancelled()
                    || matches!(state, None | Some(honk_netstack::TcpState::Closed))
                {
                    b.clear(id);
                    drop(inner);
                    attach.cancel();
                    continue;
                }
                if state == Some(honk_netstack::TcpState::SynReceived) {
                    entry.request = Some(attach);
                    continue;
                }
                let registered = match DirectBindings::vacant(id, entry.id, &mut entry.active) {
                    Some(slot) => reactor
                        .attach_deferred(id, attach, now)
                        .map(|(handle, wake)| {
                            *slot = Some(handle);
                            wake
                        }),
                    None => Err(attach),
                };
                if registered.is_err() {
                    b.clear(id);
                } else if let Some(slot) = inner.slot(id)
                    && slot.app_open
                {
                    // Successful transfer is irrevocable. Refused sockets still use FlowIo.
                    slot.driver_owned = true;
                    inner.shared_apps -= 1;
                }
                drop(inner);
                match registered {
                    Ok(Some(wake)) => wake.wake(),
                    Ok(None) => (),
                    Err(attach) => attach.reject(),
                }
            } else if let Some(handle) = entry.active {
                if cancel {
                    b.clear(id);
                    if let Some(stack) = &mut inner.stack {
                        stack.tcp_abort(id);
                    }
                    drop(inner);
                    reactor.abort(handle);
                } else {
                    reactor.mark_ready(handle);
                }
            }
        }
        let mut published = false;
        let mut turn = reactor.begin_service()?;
        while reactor.has_tcp_work(&turn, now) {
            // Batch only silent steps from this bounded turn. Progress wakes and
            // terminal sends may re-enter the scope, including to close it.
            let action = {
                let mut state = shared.inner.lock();
                loop {
                    let inner = state.active_mut().expect("prepared TUN driver");
                    if inner.custody.closing || inner.stack.is_none() {
                        drop(state);
                        self.close_tun_direct();
                        return Ok(false);
                    }
                    let step = reactor.step(inner.stack.as_mut().unwrap(), now, &mut turn);
                    match step {
                        DirectStep::More(None) if reactor.has_tcp_work(&turn, now) => {
                            MutexGuard::bump(&mut state);
                            continue;
                        }
                        DirectStep::Finished(id, _) => inner.tun_direct.as_mut().unwrap().clear(id),
                        _ => (),
                    }
                    break step;
                }
            };
            published |= matches!(action, DirectStep::More(Some(_)));
            if !action.publish() {
                break;
            }
        }
        if !shared.stack_present.load(Ordering::Acquire) {
            self.close_tun_direct();
            return Ok(false);
        }
        let udp = reactor.service_udp(cx, now);
        if active_poll {
            return Ok(udp
                || reactor.has_pending_work()
                || reactor.deadline().is_some_and(|at| at <= now));
        }
        Ok(udp || reactor.poll_remaining(cx, now, armed, published)?)
    }
}

impl FlowIo {
    pub(in crate::control) fn tun_direct_fence(&self) -> Option<Arc<DirectRelayFence>> {
        self.scope
            .0
            .protocol()
            .as_deref()
            .and_then(|s| s.tun_direct.as_deref())
            .map(|b| b.fence.clone())
    }
    pub(in crate::control) fn submit_tun_direct(&self, attach: DirectAttach) {
        let id = self.flow_id();
        let mut request = Some(attach);
        let cancelled = self.scope.0.with(|inner| {
            if inner.custody.closing
                || inner.custody.aborted
                || self.binding != self.scope.binding()
            {
                return true;
            }
            if !inner
                .slot(id)
                .is_some_and(|s| s.app_open && s.accepted && !s.retiring && !s.close_pending)
            {
                return true;
            }
            let Some(b) = inner.tun_direct.as_mut() else {
                return false;
            };
            if b.fence.state.load(Ordering::Acquire) & RELAY_CLOSED != 0 {
                return true;
            }
            if let Some(e) = b.entries.get_mut(id.index())
                && e.id.is_none()
            {
                e.id = Some(id);
                e.request = request.take();
                b.mark(id);
            }
            false
        });
        if let Some(attach) = request {
            if cancelled.unwrap_or(true) {
                attach.cancel()
            } else {
                attach.reject()
            }
        }
    }
}
