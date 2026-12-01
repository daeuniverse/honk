use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use honk_datapath::ScopeId;
use honk_netstack::{FlowId, MemoryReservation, StreamError, SynInfo};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(target_os = "linux")]
use super::local::LocalFlow;
use super::{PacketScope, RetirementCallback, WaitFor, Waiter, capacity, closed, register};
#[cfg(packet_datapath)]
use super::{
    RemoteProgress,
    remote::{RemoteEndpoint, RemoteReadHalf, RemoteWriteHalf},
};

/// Application ownership of an original, Stack-local TCP incarnation.
#[derive(Debug)]
pub struct FlowIo {
    pub(super) scope: PacketScope,
    pub(super) binding: u64,
    #[cfg(target_os = "linux")]
    physical: Option<LocalFlow>,
    #[cfg(packet_datapath)]
    remote: Option<RemoteEndpoint>,
    id: FlowId,
    local: SocketAddr,
    peer: SocketAddr,
    dscp: u8,
    open: bool,
    abort_on_drop: bool,
    routing: Option<crate::control::packet_endpoint::EndpointAdmission>,
    packet_source: Option<super::SourceWork>,
    process: Option<super::ProcessMeta>,
}

impl FlowIo {
    pub(super) fn new(
        scope: PacketScope,
        syn: SynInfo,
        process: Option<super::ProcessMeta>,
    ) -> Self {
        Self {
            binding: scope.binding(),
            scope,
            #[cfg(target_os = "linux")]
            physical: None,
            #[cfg(packet_datapath)]
            remote: None,
            id: syn.id,
            local: syn.original_dst,
            peer: syn.client,
            dscp: syn.dscp,
            open: true,
            abort_on_drop: false,
            routing: None,
            packet_source: None,
            process,
        }
    }

    #[cfg(packet_datapath)]
    pub(in crate::control) fn is_local(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.physical.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    pub(in crate::control) fn process(&self) -> Option<super::ProcessMeta> {
        self.process
    }

    #[cfg(test)]
    pub(in crate::control) fn with_process_input(mut self, process: super::ProcessMeta) -> Self {
        self.process = Some(process);
        self
    }

    #[cfg(target_os = "linux")]
    pub(super) fn new_local(
        scope: PacketScope,
        syn: SynInfo,
        local: LocalFlow,
        process: Option<super::ProcessMeta>,
    ) -> Self {
        let mut io = Self::new(scope, syn, process);
        io.physical = Some(local);
        io
    }

    #[cfg(target_os = "linux")]
    pub(in crate::control) fn local(&self) -> Option<&LocalFlow> {
        self.physical.as_ref()
    }

    #[cfg(target_os = "linux")]
    pub(in crate::control) async fn attach_remote(&mut self) -> io::Result<()> {
        self.attach_remote_with(None).await
    }

    #[cfg(target_os = "linux")]
    pub(in crate::control) async fn attach_remote_with(
        &mut self,
        counters: Option<super::RemoteCounters>,
    ) -> io::Result<()> {
        if !self.open || self.remote.is_some() {
            return Err(super::invalid(
                "remote attachment requires an open unbound stream",
            ));
        }
        self.remote = Some(
            self.physical
                .as_ref()
                .ok_or_else(closed)?
                .attach_remote(counters)
                .await?,
        );
        Ok(())
    }

    #[cfg(packet_datapath)]
    pub(in crate::control) fn remote_progress(&self) -> Option<RemoteProgress> {
        self.remote.as_ref().map(RemoteEndpoint::progress)
    }

    #[cfg(packet_datapath)]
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
        {
            #[cfg(target_os = "linux")]
            if self.physical.is_some() {
                return None;
            }
            self.scope.0.direct_relay_runtime.get()
        }
        #[cfg(not(packet_datapath))]
        {
            None
        }
    }

    pub(in crate::control) fn packet_source(&self) -> Option<&super::SourceWork> {
        self.packet_source.as_ref()
    }

    pub(super) fn set_packet_source(&mut self, source: super::SourceWork) {
        self.packet_source = Some(source);
    }

    /// Mark only a successfully selected non-Block outbound stream, never pending routing.
    pub(in crate::control) fn mark_rx_admitted(&self) {
        #[cfg(target_os = "linux")]
        if let Some(local) = &self.physical {
            local.mark_rx_admitted();
            return;
        }
        self.scope.0.with(|inner| {
            if inner.closing || inner.finished || self.binding != self.scope.binding() {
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
            .map(crate::control::packet_endpoint::EndpointAdmission::into_snapshot)
    }

    #[cfg(feature = "native-api")]
    pub(in crate::control) fn memory_budget(&self) -> &std::sync::Arc<honk_netstack::MemoryBudget> {
        &self.scope.0.budget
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
            #[cfg(target_os = "linux")]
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
        #[cfg(target_os = "linux")]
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
        #[cfg(target_os = "linux")]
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
            let registrations = inner.take_stream_wakers(index, true, true);
            inner.pending_closes += 1;
            inner.closed_apps += 1;
            inner.reap_pending = true;
            Some(registrations)
        });
        drop(registrations);
    }

    pub fn abort(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(local) = &self.physical {
            local.abort();
            self.close();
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
        #[cfg(target_os = "linux")]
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

impl Drop for FlowIo {
    fn drop(&mut self) {
        if self.abort_on_drop {
            #[cfg(target_os = "linux")]
            if let Some(local) = &self.physical {
                local.abort();
                self.close();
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
    #[cfg(target_os = "linux")]
    physical: Option<LocalFlow>,
    id: FlowId,
    completed: bool,
}

impl FlowRetirement {
    #[cfg(packet_datapath)]
    pub(in crate::control) fn cancel_tun_direct(&self) {
        self.scope.0.with(|inner| {
            if let Some(b) = &mut inner.tun_direct {
                b.cancel(self.id)
            }
        });
    }
    pub fn abort(&self) {
        #[cfg(target_os = "linux")]
        if let Some(local) = &self.physical {
            local.abort();
            return;
        }
        abort_retirement(&self.scope, self.id, self.binding);
    }

    pub fn on_retired<F: FnOnce() + Send + 'static>(&self, callback: F) -> io::Result<()> {
        let callback = funded_callback(&self.scope, None, callback)?;
        #[cfg(target_os = "linux")]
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
        #[cfg(target_os = "linux")]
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
    if let Some(stack) = &mut inner.stack {
        stack.tcp_abort(id);
    }
    #[cfg(packet_datapath)]
    if let Some(b) = &mut inner.tun_direct {
        b.cancel(id);
    }
    let wakers = inner
        .slot_index(id)
        .map(|index| inner.take_stream_wakers(index, true, true));
    scope.0.finish_with_wakers(inner, wakers);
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
    scope.0.with(|inner| {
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
}

async fn wait(scope: &PacketScope, id: FlowId, binding: u64) -> io::Result<()> {
    let mut waiter = Waiter::new(scope);
    poll_fn(|cx| {
        scope.0.with_silent(|inner| {
            if scope.binding() >> 1 != binding >> 1 || inner.slot(id).is_none() {
                Poll::Ready(Ok(()))
            } else {
                waiter.pending(inner, cx, WaitFor::Retirement(id))
            }
        })
    })
    .await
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

impl AsyncRead for FlowIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        #[cfg(target_os = "linux")]
        if self.physical.is_some() {
            return match &mut self.get_mut().remote {
                Some(remote) => Pin::new(remote).poll_read(cx, buf),
                None => Poll::Ready(Err(stream_error(StreamError::Stale))),
            };
        }
        self.scope.0.with(|inner| {
            if self.binding != self.scope.binding() {
                return Poll::Ready(Err(closed()));
            }
            let Some(stack) = &mut inner.stack else {
                return Poll::Ready(Err(closed()));
            };
            match stack.tcp_read(self.id, buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    Poll::Ready(Ok(()))
                }
                Err(StreamError::WouldBlock) => {
                    if let Some(slot) = inner.slot(self.id) {
                        register(&mut slot.rx, cx.waker());
                    }
                    Poll::Pending
                }
                Err(error) => Poll::Ready(Err(stream_error(error))),
            }
        })
    }
}

impl AsyncWrite for FlowIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        #[cfg(target_os = "linux")]
        if self.physical.is_some() {
            return match self.get_mut().split_remote_mut() {
                Ok((_, mut tx)) => Pin::new(&mut tx).poll_write(cx, data),
                Err(error) => Poll::Ready(Err(error)),
            };
        }
        self.scope.0.with(|inner| {
            if self.binding != self.scope.binding() {
                return Poll::Ready(Err(closed()));
            }
            let Some(stack) = &mut inner.stack else {
                return Poll::Ready(Err(closed()));
            };
            match stack.tcp_write(self.id, data) {
                Ok(n) => Poll::Ready(Ok(n)),
                Err(StreamError::WouldBlock) => {
                    inner.register_tx(self.id, cx.waker());
                    Poll::Pending
                }
                Err(error) => Poll::Ready(Err(stream_error(error))),
            }
        })
    }

    /// Accepted bytes belong to the stack's retransmission queue until acknowledged.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(target_os = "linux")]
        if self.physical.is_some() {
            if !self.open {
                return Poll::Ready(Err(closed()));
            }
            return match &mut self.get_mut().remote {
                Some(remote) => Pin::new(remote).poll_flush(cx),
                None => Poll::Ready(Err(stream_error(StreamError::Stale))),
            };
        }
        #[cfg(not(target_os = "linux"))]
        let _ = cx;
        if !self.open {
            return Poll::Ready(Err(closed()));
        }
        let shared = &self.scope.0;
        let present = if shared.auxiliary.is_some() {
            // Rebind takes, validates and replaces the Stack in one locked transaction.
            shared.inner.lock().stack.is_some()
        } else {
            shared
                .stack_present
                .load(std::sync::atomic::Ordering::Acquire)
        };
        Poll::Ready(if present { Ok(()) } else { Err(closed()) })
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(target_os = "linux")]
        if self.physical.is_some() {
            if !self.open {
                return Poll::Ready(Err(closed()));
            }
            return match &mut self.get_mut().remote {
                Some(remote) => Pin::new(remote).poll_shutdown(cx),
                None => Poll::Ready(Err(stream_error(StreamError::Stale))),
            };
        }
        self.scope.0.with(|inner| {
            if self.binding != self.scope.binding() {
                return Poll::Ready(Err(closed()));
            }
            let Some(stack) = &mut inner.stack else {
                return Poll::Ready(Err(closed()));
            };
            match stack.tcp_shutdown(self.id) {
                Ok(()) => Poll::Ready(Ok(())),
                Err(StreamError::WouldBlock) => {
                    inner.register_tx(self.id, cx.waker());
                    Poll::Pending
                }
                Err(error) => Poll::Ready(Err(stream_error(error))),
            }
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn direct_relay_runtime_belongs_to_the_original_flow_scope() {
    use honk_netstack::{MemoryBudget, Rx, wire::tcp};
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
    let budget = honk_netstack::MemoryBudget::new(4096);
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
