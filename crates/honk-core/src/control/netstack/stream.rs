use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use honk_datapath::ScopeId;
use honk_netstack::{AcceptWhen, FlowId, MAX_DEFERRED, Refuse, StreamError, SynInfo};
use honk_quota::MemoryReservation;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    BareSyn, PacketScope, RetirementCallback, WaitFor, Waiter, capacity, closed, displace_waker,
    register,
};
#[cfg(packet_datapath)]
use super::{
    local::LocalFlow,
    remote::{RemoteEndpoint, RemoteProgress, RemoteReadHalf, RemoteWriteHalf},
};
// Keep the policy snapshot in the launch grant, not in every XDP flow signal.
type SynCurrentCheck = Box<dyn FnOnce() -> (std::time::Instant, Option<SynDecision>) + Send>;
pub(super) type SynResult = Result<Option<tokio::time::Instant>, StreamError>;

enum SynDecision {
    Decide(Option<std::time::Duration>),
    Finish(Result<(), Refuse>),
    #[cfg(all(feature = "embedded", packet_datapath))]
    Refuse(Refuse),
}
pub(super) struct BareSynOp {
    current: SynCurrentCheck,
    #[cfg(packet_datapath)]
    pub(super) commits: bool,
}
impl BareSynOp {
    pub(super) fn apply(
        self,
        inner: &mut super::Inner,
        id: FlowId,
        clock: &mut std::time::Instant,
    ) -> SynResult {
        if inner.custody.closing || inner.custody.finished || inner.custody.aborted {
            return Err(StreamError::Closed);
        }
        let core = &mut inner.protocol;
        let index = core.slot_index(id).ok_or(StreamError::Closed)?;
        let slot = core.slots[index].as_mut().unwrap();
        if !slot.accepted
            || !slot.app_open
            || slot.close_pending
            || slot.retiring
            || (!inner.local_owner && slot.callback.is_none())
        {
            return Err(StreamError::Closed);
        }
        let stamp = slot.syn.take().ok_or(StreamError::Closed)?;
        let epoch = match stamp {
            BareSyn::Pending(_, e) | BareSyn::Held(_, e) => e,
        };
        let stack = core.stack.as_mut().ok_or(StreamError::Closed)?;
        let result = epoch
            .with_current(|| {
                let (at, decision) = (self.current)();
                *clock = (*clock).max(at);
                let now = *clock;
                stack.handle_timeout(now);
                let decision = decision.ok_or(StreamError::Closed)?;
                if !stack.accepting() {
                    return Err(StreamError::Closed);
                }
                if matches!(stamp, BareSyn::Held(until,_) if now >= until)
                    && (stack.tcp_state(id) == Some(honk_netstack::TcpState::SynReceived)
                        || matches!(stack.tcp_peek_rx(id, 0), Err(StreamError::TimedOut)))
                {
                    return Err(StreamError::TimedOut);
                }
                if stack.tcp_state(id) != Some(honk_netstack::TcpState::SynReceived) {
                    return Err(StreamError::Closed);
                }
                match (decision, stamp) {
                    (SynDecision::Decide(budget), BareSyn::Pending(at, _)) => {
                        let until = at + budget.unwrap_or(MAX_DEFERRED).min(MAX_DEFERRED);
                        if now >= until {
                            return Err(StreamError::Closed);
                        }
                        let when = if budget.is_some() {
                            AcceptWhen::Deferred {
                                deadline: until - now,
                            }
                        } else {
                            AcceptWhen::Now
                        };
                        if !super::ProtocolCore::accept_when(stack, id, when) {
                            return Err(StreamError::Closed);
                        }
                        Ok(budget.map(|_| {
                            slot.syn = Some(BareSyn::Held(until, epoch));
                            until.into()
                        }))
                    }
                    (SynDecision::Finish(outcome), BareSyn::Held(..)) => {
                        match outcome {
                            Ok(()) => stack.tcp_complete(id).map_err(|_| StreamError::Closed)?,
                            Err(how) => stack.tcp_refuse(id, how),
                        }
                        Ok(None)
                    }
                    #[cfg(all(feature = "embedded", packet_datapath))]
                    (SynDecision::Refuse(how), _) => {
                        stack.tcp_refuse(id, how);
                        Ok(None)
                    }
                    _ => Err(StreamError::Closed),
                }
            })
            .unwrap_or(Err(StreamError::Closed));
        if result.is_err() {
            stack.tcp_refuse(id, Refuse::Drop);
        }
        result
    }
}

/// Application ownership of an original, Stack-local TCP incarnation.
#[derive(Debug)]
pub struct FlowIo {
    pub(super) scope: PacketScope,
    pub(super) binding: u64,
    #[cfg(packet_datapath)]
    physical: Option<LocalFlow>,
    #[cfg(packet_datapath)]
    remote: Option<RemoteEndpoint>,
    id: FlowId,
    local: SocketAddr,
    peer: SocketAddr,
    dscp: u8,
    open: bool,
    abort_on_drop: bool,
    pub(in crate::control) bare: Option<std::sync::Arc<crate::control::connection::BareTcp>>,
    routing: Option<crate::control::packet_endpoint::EndpointAdmission>,
    packet_source: Option<super::SourceWork>,
    process: Option<super::ProcessMeta>,
    source_mac: Option<[u8; 6]>,
}

impl FlowIo {
    pub(super) fn new(
        scope: PacketScope,
        syn: SynInfo,
        process: Option<super::ProcessMeta>,
        source_mac: Option<[u8; 6]>,
    ) -> Self {
        Self {
            binding: scope.binding(),
            scope,
            #[cfg(packet_datapath)]
            physical: None,
            #[cfg(packet_datapath)]
            remote: None,
            id: syn.id,
            local: syn.original_dst,
            peer: syn.client,
            dscp: syn.dscp,
            open: true,
            abort_on_drop: false,
            bare: None,
            routing: None,
            packet_source: None,
            process,
            source_mac,
        }
    }

    pub(in crate::control) fn is_local(&self) -> bool {
        #[cfg(packet_datapath)]
        {
            self.physical.is_some()
        }
        #[cfg(not(packet_datapath))]
        {
            false
        }
    }

    pub(in crate::control) fn process(&self) -> Option<super::ProcessMeta> {
        self.process
    }

    pub(in crate::control) fn source_mac(&self) -> Option<[u8; 6]> {
        self.source_mac
    }

    #[cfg(test)]
    pub(in crate::control) fn with_process_input(mut self, process: super::ProcessMeta) -> Self {
        self.process = Some(process);
        self
    }

    pub(in crate::control) fn packet_scope(&self) -> &PacketScope {
        &self.scope
    }

    pub fn scope(&self) -> ScopeId {
        self.scope.scope()
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
    pub fn dscp(&self) -> u8 {
        self.dscp
    }
    pub fn flow_id(&self) -> FlowId {
        self.id
    }

    pub(in crate::control) fn direct_relay_runtime(&self) -> Option<&super::DirectRelayOwner> {
        #[cfg(packet_datapath)]
        if !self.is_local() {
            return self.scope.0.device.direct_relay_runtime.get();
        }
        None
    }

    pub(in crate::control) fn packet_source(&self) -> Option<&super::SourceWork> {
        self.packet_source.as_ref()
    }

    pub(super) fn set_packet_source(&mut self, source: super::SourceWork) {
        self.packet_source = Some(source);
    }

    /// Mark only a successfully selected non-Block outbound stream, never pending routing.
    pub(in crate::control) fn mark_rx_admitted(&self) {
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            local.mark_rx_admitted();
            return;
        }
        self.scope.0.with(|inner| {
            if inner.custody.closing
                || inner.custody.finished
                || self.binding != self.scope.binding()
            {
                return;
            }
            if let Some(slot) = inner.slot(self.id)
                && slot.app_open
                && !slot.close_pending
                && !slot.retiring
            {
                slot.rx_admitted = true;
            }
        });
    }

    pub(in crate::control) fn set_routing(
        &mut self,
        routing: Option<crate::control::packet_endpoint::EndpointAdmission>,
    ) {
        self.routing = routing;
    }

    pub(in crate::control) fn take_routing(
        &mut self,
    ) -> Option<crate::control::connection::routing::PacketRoutingSnapshot> {
        self.routing
            .take()
            .map(|admission| *admission.into_snapshot())
    }

    pub(in crate::control) fn memory_budget(&self) -> &std::sync::Arc<honk_quota::MemoryBudget> {
        &self.scope.0.budget
    }

    pub(in crate::control) fn bare_budget(
        &self,
    ) -> Option<std::sync::Arc<honk_quota::MemoryBudget>> {
        self.bare
            .is_some()
            .then(|| std::sync::Arc::clone(self.memory_budget()))
    }

    pub fn reserve_memory(&self, bytes: usize) -> io::Result<MemoryReservation> {
        self.try_reserve_memory(bytes).ok_or_else(capacity)
    }

    pub(in crate::control) fn try_reserve_memory(&self, bytes: usize) -> Option<MemoryReservation> {
        self.scope.reserve_memory(bytes)
    }

    /// The guard aborts on cancellation; exact completion is still owned by the runtime.
    pub fn retirement(&self) -> FlowRetirement {
        FlowRetirement {
            scope: self.scope.clone(),
            binding: self.binding,
            #[cfg(packet_datapath)]
            physical: self.physical.clone(),
            id: self.id,
            completed: false,
        }
    }

    /// A core relay owns cancellation until the original protocol and all its output retire.
    pub(in crate::control) fn arm_retirement(&mut self) {
        self.abort_on_drop = true;
    }

    /// Install before publishing core registration. Closure backing is charged before boxing;
    /// callers retain their own charges for heap-backed captures. Runs outside the runtime
    /// mutex at exact retirement, including on cancellation.
    pub fn set_retirement_callback<F: FnOnce() + Send + 'static>(
        &mut self,
        callback: F,
    ) -> io::Result<()> {
        self.set_retirement_callback_with_credit(None, None, callback)
    }

    pub(in crate::control) fn set_retirement_callback_with_credit<F: FnOnce() + Send + 'static>(
        &mut self,
        credit: Option<MemoryReservation>,
        on_failure: Option<std::sync::Arc<crate::connection_tracker::CloseSignal>>,
        callback: F,
    ) -> io::Result<()> {
        let callback = funded_callback(&self.scope, credit, callback)?;
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            return local.set_retirement_callback(callback, on_failure);
        }
        debug_assert!(on_failure.is_none());
        set_callback(&self.scope, self.id, self.binding, callback)
    }

    fn close(&mut self) {
        if !self.open {
            return;
        }
        self.open = false;
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            local.close();
            drop(self.remote.take());
            return;
        }
        let registrations = self.scope.0.with(|inner| {
            let index = inner.slot_index(self.id)?;
            let slot = inner.slots[index].as_mut().unwrap();
            slot.app_open = false;
            slot.close_pending = true;
            #[cfg(packet_datapath)]
            if !slot.driver_owned {
                inner.shared_apps -= 1;
            }
            let registrations = inner.take_stream_wakers(index, true, true);
            inner.pending_closes += 1;
            inner.closed_apps += 1;
            inner.reap_pending = true;
            Some(registrations)
        });
        drop(registrations);
    }

    // Capacity is charged only before the funded application owns this SYN.
    pub(in crate::control) fn drop_syn(&mut self, capacity: bool) {
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            local.drop_syn(capacity);
            self.close();
            return;
        }
        self.scope.0.with(|inner| {
            if self.binding != self.scope.binding() || inner.custody.closing {
                return;
            }
            if let Some(stack) = &mut inner.protocol.stack {
                if capacity
                    && stack.accepting()
                    && stack.tcp_state(self.id) == Some(honk_netstack::TcpState::SynReceived)
                    && let Some(stats) = &inner.bare_stats
                {
                    stats.record_pre_accept_drop();
                }
                stack.tcp_refuse(self.id, Refuse::Drop);
            }
        });
        self.close();
    }

    async fn with_syn(
        &self,
        decision: SynDecision,
        current: impl FnOnce() -> bool + Send + 'static,
    ) -> SynResult {
        if !self.open || self.binding != self.scope.binding() {
            return Err(StreamError::Closed);
        }
        let bare = self.bare.clone().ok_or(StreamError::Closed)?;
        let at = tokio::time::Instant::now().into_std();
        let op = BareSynOp {
            #[cfg(packet_datapath)]
            commits: matches!(
                decision,
                SynDecision::Decide(None) | SynDecision::Finish(Ok(()))
            ),
            current: Box::new(move || (at, (current() && bare.current()).then_some(decision))),
        };
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            return local.syn(op).await;
        }
        let mut now = at;
        self.scope
            .0
            .with(|inner| op.apply(inner, self.id, &mut now))
            .unwrap_or(Err(StreamError::Closed))
    }
    pub(in crate::control) async fn decide_syn(
        &self,
        budget: Option<std::time::Duration>,
        current: impl FnOnce() -> bool + Send + 'static,
    ) -> io::Result<Option<tokio::time::Instant>> {
        self.with_syn(SynDecision::Decide(budget), current)
            .await
            .map_err(stream_error)
    }
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(in crate::control) async fn refuse_syn(&self, how: Refuse) {
        let _ = self.with_syn(SynDecision::Refuse(how), || true).await;
    }
    pub(in crate::control) async fn finish_syn(
        &self,
        result: Result<(), Refuse>,
        current: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<(), StreamError> {
        self.with_syn(SynDecision::Finish(result), current)
            .await
            .map(drop)
    }
    #[cfg(packet_datapath)]
    pub(in crate::control) fn record_budget_abort(&self) {
        if let Some(local) = &self.physical {
            local.record_budget_abort();
            return;
        }
        self.scope.0.with_silent(|inner| {
            let state = inner.stack.as_ref()?.tcp_state(self.id)?;
            if !inner.custody.closing
                && self.binding == self.scope.binding()
                && state != honk_netstack::TcpState::Closed
            {
                inner.bare_stats.as_ref()?.record_post_accept_abort();
            }
            Some(())
        });
    }

    pub(in crate::control) fn can_commit_application(&self) -> bool {
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            return local.clean_eof()
                && self
                    .remote
                    .as_ref()
                    .is_none_or(RemoteEndpoint::rx_eof_drained);
        }
        self.scope.0.with_silent(|inner| {
            !inner.custody.closing
                && inner
                    .stack
                    .as_ref()
                    .is_some_and(|stack| matches!(stack.tcp_peek_rx(self.id, 0), Ok((_, 0, true))))
        }) == Some(true)
    }

    pub(in crate::control) fn commit_application(&mut self) {
        self.close();
        self.abort_on_drop = false;
    }

    pub fn abort(&mut self) {
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            self.open = false;
            local.abort_and_close();
            drop(self.remote.take());
            return;
        }
        self.scope.0.with(|inner| {
            if self.binding == self.scope.binding()
                && let Some(stack) = &mut inner.stack
            {
                stack.tcp_abort(self.id);
            }
        });
        self.close();
    }

    /// Release application ownership, then wait for protocol state and every original output.
    /// Cancellation leaves a runtime-owned callback/alias, not a detached cleanup task.
    pub async fn retire(&mut self) -> io::Result<()> {
        self.close();
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            local.wait().await?;
            self.abort_on_drop = false;
            return Ok(());
        }
        wait(&self.scope, self.id, self.binding).await?;
        self.abort_on_drop = false;
        Ok(())
    }
}

#[cfg(packet_datapath)]
impl FlowIo {
    pub(super) fn new_local(
        scope: PacketScope,
        syn: SynInfo,
        local: LocalFlow,
        process: Option<super::ProcessMeta>,
        source_mac: Option<[u8; 6]>,
    ) -> Self {
        let mut io = Self::new(scope, syn, process, source_mac);
        io.physical = Some(local);
        io
    }

    pub(in crate::control) fn local(&self) -> Option<&LocalFlow> {
        self.physical.as_ref()
    }

    pub(in crate::control) async fn attach_remote(&mut self) -> io::Result<()> {
        self.attach_remote_with(None).await
    }

    pub(in crate::control) async fn attach_remote_with(
        &mut self,
        counters: Option<super::RemoteCounters>,
    ) -> io::Result<()> {
        if !self.open || self.remote.is_some() {
            return Err(super::invalid(
                "remote attachment requires an open unbound stream",
            ));
        }
        let local = self.local().ok_or_else(closed)?;
        if !local.is_established() {
            local.wait_established().await?;
        }
        self.remote = Some(local.attach_remote(counters).await?);
        Ok(())
    }

    pub(in crate::control) fn remote_progress(&self) -> Option<RemoteProgress> {
        self.remote.as_ref().map(RemoteEndpoint::progress)
    }

    pub(in crate::control) fn split_remote_mut(
        &mut self,
    ) -> io::Result<(RemoteReadHalf<'_>, RemoteWriteHalf<'_>)> {
        if !self.open {
            return Err(closed());
        }
        self.remote
            .as_mut()
            .map(RemoteEndpoint::split_mut)
            .ok_or_else(|| stream_error(StreamError::Stale))
    }
}

impl Drop for FlowIo {
    fn drop(&mut self) {
        if self.abort_on_drop {
            #[cfg(packet_datapath)]
            if let Some(local) = &self.physical {
                self.open = false;
                local.abort_and_close();
                drop(self.remote.take());
                return;
            }
            abort_retirement(&self.scope, self.id, self.binding);
        }
        self.close();
    }
}

/// A cancellation guard, not kernel capture/handoff or final-retirement evidence by itself.
#[derive(Debug)]
pub struct FlowRetirement {
    scope: PacketScope,
    binding: u64,
    #[cfg(packet_datapath)]
    physical: Option<LocalFlow>,
    id: FlowId,
    completed: bool,
}

impl FlowRetirement {
    pub fn abort(&self) {
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            local.abort();
            return;
        }
        abort_retirement(&self.scope, self.id, self.binding);
    }

    pub fn on_retired<F: FnOnce() + Send + 'static>(&self, callback: F) -> io::Result<()> {
        let callback = funded_callback(&self.scope, None, callback)?;
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            return local.set_retirement_callback(callback, None);
        }
        set_callback(&self.scope, self.id, self.binding, callback)
    }

    #[cfg(packet_datapath)]
    pub(in crate::control) fn transfer(mut self) {
        self.completed = true;
    }

    pub async fn wait(&mut self) -> io::Result<()> {
        #[cfg(packet_datapath)]
        if let Some(local) = &self.physical {
            local.wait().await?;
            self.completed = true;
            return Ok(());
        }
        wait(&self.scope, self.id, self.binding).await?;
        self.completed = true;
        Ok(())
    }
}

impl Drop for FlowRetirement {
    fn drop(&mut self) {
        if !self.completed {
            self.abort();
        }
    }
}

fn abort_retirement(scope: &PacketScope, id: FlowId, binding: u64) {
    let mut inner = scope.0.inner.lock();
    if binding >> 1 != scope.binding() >> 1 {
        return;
    }
    let Some(active) = inner.active_mut() else {
        return;
    };
    if let Some(stack) = &mut active.stack {
        stack.tcp_abort(id);
    }
    let wakers = active
        .slot_index(id)
        .map(|index| active.take_stream_wakers(index, true, true));
    scope.0.finish_with(inner, wakers);
}

fn funded_callback<F: FnOnce() + Send + 'static>(
    scope: &PacketScope,
    credit: Option<MemoryReservation>,
    callback: F,
) -> io::Result<RetirementCallback> {
    let memory = match credit {
        Some(credit) => {
            assert_eq!(credit.bytes(), size_of::<F>());
            credit
        }
        None => scope.reserve_memory(size_of::<F>()).ok_or_else(capacity)?,
    };
    Ok(RetirementCallback {
        callback: Box::new(callback),
        _memory: memory,
    })
}

fn set_callback(
    scope: &PacketScope,
    id: FlowId,
    binding: u64,
    callback: RetirementCallback,
) -> io::Result<()> {
    let mut callback = Some(callback);
    scope
        .0
        .with(|inner| {
            if scope.binding() >> 1 != binding >> 1 {
                return Err(closed());
            }
            let slot = inner.slot(id).ok_or_else(closed)?;
            if slot.callback.is_some() || slot.retiring {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "retirement callback already set",
                ));
            }
            slot.callback = callback.take();
            Ok(())
        })
        .unwrap_or_else(|| Err(closed()))
}

enum RetireRegistration<'a> {
    None,
    Slot(u64),
    Overflow(Waiter<'a>),
}

struct RetireWaiter<'a> {
    scope: &'a PacketScope,
    id: FlowId,
    binding: u64,
    registration: RetireRegistration<'a>,
}

impl RetireWaiter<'_> {
    fn poll_wait(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let (result, displaced) = self
            .scope
            .0
            .with_silent(|inner| {
                let index = (self.scope.binding() >> 1 == self.binding >> 1)
                    .then(|| inner.slot_index(self.id))
                    .flatten();
                let Some(index) = index else {
                    // Overflow owns a shared cell: its Drop takes this mutex to release it.
                    if matches!(self.registration, RetireRegistration::Slot(_)) {
                        self.registration = RetireRegistration::None;
                    }
                    return (Poll::Ready(Ok(())), None);
                };
                let core = &mut inner.protocol;
                let entry = &mut core.slots[index].as_mut().unwrap().retire;
                match &mut self.registration {
                    RetireRegistration::Overflow(waiter) => {
                        waiter.pending(inner, cx, WaitFor::Retirement(self.id))
                    }
                    RetireRegistration::Slot(token) => {
                        let (owner, previous) = entry.as_mut().expect("registered primary waiter");
                        debug_assert_eq!(owner, token);
                        (Poll::Pending, displace_waker(previous, cx.waker()))
                    }
                    RetireRegistration::None if entry.is_none() => {
                        let token = core.next_retire_token;
                        core.next_retire_token = token.wrapping_add(1);
                        *entry = Some((token, cx.waker().clone()));
                        self.registration = RetireRegistration::Slot(token);
                        (Poll::Pending, None)
                    }
                    RetireRegistration::None => {
                        let mut waiter = Waiter::new(self.scope);
                        let result = waiter.pending(inner, cx, WaitFor::Retirement(self.id));
                        if result.0.is_pending() {
                            self.registration = RetireRegistration::Overflow(waiter);
                        }
                        result
                    }
                }
            })
            .unwrap_or((Poll::Ready(Ok(())), None));
        drop(displaced);
        result
    }
}

impl Drop for RetireWaiter<'_> {
    fn drop(&mut self) {
        if let RetireRegistration::Slot(token) = self.registration {
            let mut state = self.scope.0.inner.lock();
            if self.scope.binding() >> 1 == self.binding >> 1 {
                let removed = state
                    .active_mut()
                    .and_then(|inner| inner.slot(self.id))
                    .and_then(|slot| slot.retire.take_if(|(owner, _)| *owner == token));
                drop(state);
                drop(removed);
            }
        }
    }
}

async fn wait(scope: &PacketScope, id: FlowId, binding: u64) -> io::Result<()> {
    let mut waiter = RetireWaiter {
        scope,
        id,
        binding,
        registration: RetireRegistration::None,
    };
    poll_fn(|cx| waiter.poll_wait(cx)).await
}

pub(crate) fn stream_error(error: StreamError) -> io::Error {
    let kind = match error {
        StreamError::WouldBlock => io::ErrorKind::WouldBlock,
        StreamError::Closed => io::ErrorKind::BrokenPipe,
        StreamError::Reset => io::ErrorKind::ConnectionReset,
        StreamError::TimedOut => io::ErrorKind::TimedOut,
        StreamError::Unreachable => io::ErrorKind::HostUnreachable,
        StreamError::Stale => io::ErrorKind::NotConnected,
    };
    io::Error::new(kind, error)
}

impl FlowIo {
    // Only shared TUN streams access the stack directly. Local XDP uses RemoteEndpoint.
    #[cfg(packet_datapath)]
    pub(crate) fn tx_chunk_size(&self) -> io::Result<usize> {
        debug_assert!(!self.is_local());
        self.scope
            .0
            .protocol()
            .and_then(|s| s.stack.as_ref().map(honk_netstack::Stack::tcp_chunk_size))
            .ok_or_else(closed)
    }

    // The iterator runs under the shared scope lock: no codec I/O or callbacks.
    #[cfg(packet_datapath)]
    pub(crate) fn poll_write_chunks<'a>(
        &mut self,
        cx: &mut Context<'_>,
        chunks: impl Iterator<Item = honk_netstack::TcpChunk<'a>>,
    ) -> Poll<io::Result<(usize, usize)>> {
        debug_assert!(!self.is_local());
        self.poll_protocol(
            |stack| {
                #[cfg(test)]
                super::tests::TX_BATCHES.update(|n| n + 1);
                let mut total = 0;
                let mut tail = stack.tcp_chunk_size();
                for chunk in chunks {
                    use honk_netstack::TcpChunk;
                    let (len, result) = match chunk {
                        TcpChunk::Exchange(bytes, len) => {
                            (len, stack.tcp_write_chunk(self.id, bytes, len))
                        }
                        TcpChunk::Borrowed(bytes) => (
                            bytes.len(),
                            stack
                                .tcp_write(self.id, bytes)
                                .map(|n| (n, stack.tcp_chunk_size())),
                        ),
                    };
                    match result {
                        Ok((n, next)) => {
                            total += n;
                            tail = next;
                            if n < len {
                                break;
                            }
                        }
                        Err(_) if total != 0 => break,
                        Err(e) => return Err(e),
                    }
                }
                Ok((total, tail))
            },
            |core| core.register_tx(self.id, cx.waker()),
        )
    }

    fn poll_protocol<T>(
        &self,
        op: impl FnOnce(&mut honk_netstack::Stack) -> Result<T, StreamError>,
        wait: impl FnOnce(&mut super::ProtocolCore),
    ) -> Poll<io::Result<T>> {
        self.scope
            .0
            .with(|inner| {
                if self.binding != self.scope.binding() {
                    return Poll::Ready(Err(closed()));
                }
                let Some(stack) = &mut inner.stack else {
                    return Poll::Ready(Err(closed()));
                };
                match op(stack) {
                    Err(StreamError::WouldBlock) => {
                        wait(inner);
                        Poll::Pending
                    }
                    result => Poll::Ready(result.map_err(stream_error)),
                }
            })
            .unwrap_or_else(|| Poll::Ready(Err(closed())))
    }
}

impl AsyncRead for FlowIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        #[cfg(packet_datapath)]
        if self.physical.is_some() {
            return match &mut self.get_mut().remote {
                Some(remote) => Pin::new(remote).poll_read(cx, buf),
                None => Poll::Ready(Err(stream_error(StreamError::Stale))),
            };
        }
        self.poll_protocol(
            |stack| stack.tcp_read(self.id, buf.initialize_unfilled()),
            |core| {
                if let Some(slot) = core.slot(self.id) {
                    register(&mut slot.rx, cx.waker());
                }
            },
        )
        .map_ok(|n| buf.advance(n))
    }
}

impl AsyncWrite for FlowIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        #[cfg(packet_datapath)]
        if self.physical.is_some() {
            return match self.get_mut().split_remote_mut() {
                Ok((_, mut tx)) => Pin::new(&mut tx).poll_write(cx, data),
                Err(error) => Poll::Ready(Err(error)),
            };
        }
        self.poll_protocol(
            |stack| stack.tcp_write(self.id, data),
            |core| core.register_tx(self.id, cx.waker()),
        )
    }

    /// Accepted bytes belong to the stack's retransmission queue until acknowledged.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.open {
            return Poll::Ready(Err(closed()));
        }
        #[cfg(packet_datapath)]
        if self.physical.is_some() {
            return match &mut self.get_mut().remote {
                Some(remote) => Pin::new(remote).poll_flush(_cx),
                None => Poll::Ready(Err(stream_error(StreamError::Stale))),
            };
        }
        let shared = &self.scope.0;
        let present = if shared.auxiliary.is_some() {
            // Rebind takes, validates and replaces the Stack in one locked transaction.
            shared.protocol().is_some_and(|s| s.stack.is_some())
        } else {
            shared
                .stack_present
                .load(std::sync::atomic::Ordering::Acquire)
        };
        Poll::Ready(if present { Ok(()) } else { Err(closed()) })
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(packet_datapath)]
        if self.physical.is_some() {
            if !self.open {
                return Poll::Ready(Err(closed()));
            }
            return match &mut self.get_mut().remote {
                Some(remote) => Pin::new(remote).poll_shutdown(cx),
                None => Poll::Ready(Err(stream_error(StreamError::Stale))),
            };
        }
        self.poll_protocol(
            |stack| stack.tcp_shutdown(self.id),
            |core| core.register_tx(self.id, cx.waker()),
        )
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn direct_relay_runtime_belongs_to_the_original_flow_scope() {
    use honk_netstack::{Rx, wire::tcp};
    use honk_quota::MemoryBudget;
    use std::time::Instant;
    use tokio::runtime::Builder;

    let coordinator = Builder::new_current_thread().build().unwrap();
    let shared = Builder::new_current_thread().build().unwrap();
    let budget = MemoryBudget::new(32 << 20);
    let (realm, mut owners) = super::capture_realm(1280, 64, 1, 1, 1, &budget).unwrap();
    let coordinator_owner = owners.pop().unwrap();
    let driver = coordinator_owner.hand_off();
    let scope = realm.owner(0).unwrap();
    let (other_scope, _other_owner) = super::capture_scope(1280, 64, 1, &budget).unwrap();
    let fence = super::DirectRelayFence::new(&budget).unwrap();

    {
        let _entered = coordinator.enter();
        driver
            .owner_scope()
            .publish_direct_relay_runtime(tokio::runtime::Handle::current(), fence.clone())
            .unwrap();
    }
    let _entered = shared.enter();
    assert!(
        scope
            .publish_direct_relay_runtime(tokio::runtime::Handle::current(), fence.clone())
            .is_err()
    );

    let mut packet = [0; 60];
    let len = tcp::emit_packet(
        &mut packet,
        "192.0.2.10".parse().unwrap(),
        "203.0.113.9".parse().unwrap(),
        &tcp::Header {
            src_port: 40000,
            dst_port: 443,
            seq: 100,
            ack: 0,
            flags: tcp::SYN,
            window: 1024,
            urgent: 0,
            options: tcp::Options::default(),
        },
        [&[], &[]],
    )
    .unwrap();
    let now = Instant::now();
    assert_eq!(scope.receive(&packet[..len], now), Rx::Consumed);
    assert_eq!(other_scope.receive(&packet[..len], now), Rx::Consumed);
    let (_, flow) = scope.poll_accept().unwrap();
    let (_, other_flow) = other_scope.poll_accept().unwrap();

    assert_ne!(flow.scope(), other_flow.scope());
    assert_eq!(flow.flow_id(), other_flow.flow_id());
    let owner = flow.direct_relay_runtime().unwrap();
    assert_eq!(owner.runtime.id(), coordinator.handle().id());
    assert!(std::sync::Arc::ptr_eq(&owner.fence, &fence));
    assert!(other_flow.direct_relay_runtime().is_none());
}

#[cfg(test)]
#[tokio::test]
async fn direct_relay_close_waits_for_existing_lease_and_bars_new_owners() {
    let budget = honk_quota::MemoryBudget::new(4096);
    let fence = super::DirectRelayFence::new(&budget).unwrap();
    let (started, active) = tokio::sync::oneshot::channel();
    let (observed, closing) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let owner = fence.clone();
    let relay = tokio::spawn(async move {
        let _lease = owner.try_join_lease().unwrap();
        started.send(()).unwrap();
        owner.wait_closed().await;
        observed.send(()).unwrap();
        released.await.unwrap();
    });
    active.await.unwrap();
    let last_lease = fence.try_join_lease().unwrap();
    {
        let join = fence.close_and_join();
        tokio::pin!(join);
        assert!(futures::poll!(&mut join).is_pending());
        tokio::time::timeout(std::time::Duration::from_secs(3), closing)
            .await
            .unwrap()
            .unwrap();
        assert!(futures::poll!(std::pin::pin!(fence.wait_closed())).is_ready());
        assert!(fence.try_join_lease().is_none());
        assert!(futures::poll!(&mut join).is_pending());
        release.send(()).unwrap();
        relay.await.unwrap();
        assert!(futures::poll!(&mut join).is_pending());
        drop(last_lease);
        join.await;
    }
    assert!(fence.try_join_lease().is_none());
    assert!(budget.used() > 0);
    drop(fence);
    assert_eq!(budget.used(), 0);
}
