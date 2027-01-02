#[cfg(all(test, target_os = "linux"))]
use super::source_shared_tests::ReceiptStep;
mod burst;
mod coalesce;
pub(super) use coalesce::ReplyBurst;
mod receive;
pub(super) use burst::SourceBurst;
mod preparation;
mod reply;
mod uplink_stall;
pub(in crate::control) use honk_outbound::proxy::SharedSourceKey;
pub(in crate::control) use preparation::{SourceCarrier, SourcePreparation};
#[cfg(any(packet_datapath, all(test, feature = "rprx")))]
pub(super) use reply::SourceReplyTarget;
#[cfg(packet_datapath)]
pub(super) use reply::{DeliveryRun, ReplyId};
use reply::{SourceReplyDisposition, deliver_source_reply_batch};
pub(in crate::control) use uplink_stall::UplinkStall;

#[cfg(packet_datapath)]
use super::driver::proxy_source::Inbox;
use super::driver::{REPLY_IDLE_TIMEOUT, TRANSPORT_SEND_TIMEOUT};
use super::*;
use honk_outbound::PacketTransport;
use honk_outbound::proxy::{
    DatagramSlot, MultiTargetTransport, PreparedUdpTransport, ProxyRegistry, QuicSendAttempt,
};
use honk_outbound::proxy::{DialFailureScope, dial_failure_scope};
use honk_outbound::runtime::{NodeRuntime, OutboundRuntimeRegistry};
use honk_outbound::{AmbiguousKind, FaultOrigin, FaultPhase};

const MAX_RETIRED_REPLY_PEERS: usize = 64;
const MAX_ACTIVE_TRACKERS: usize = 16;
const NO_REPLY_TIMEOUT: FaultOrigin = FaultOrigin::Ambiguous {
    phase: FaultPhase::PostSetupNoReply,
    kind: AmbiguousKind::Timeout,
};

#[cfg(test)]
#[derive(Default)]
pub(super) struct ReplyAdmissionHook {
    pub(super) entered: Notify,
    pub(super) release: Notify,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ReplyProjection {
    ActualPeer,
    RewriteTo(SocketAddr),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(in crate::control) struct SourceScope {
    domain: ScopeId,
    runtime: usize,
    client: SocketAddr,
    path: SharedSourceKey,
    reply: ReplyProjection,
    packet_source: Option<SourceContext>,
}

impl SourceScope {
    #[cfg(test)]
    pub(super) fn owns_client(&self, domain: ScopeId, address: std::net::IpAddr) -> bool {
        self.domain == domain && self.client.ip() == address
    }

    pub(super) fn new(
        domain: ScopeId,
        runtime: &Arc<NodeRuntime>,
        client: SocketAddr,
        path: SharedSourceKey,
        reply_destination: Option<SocketAddr>,
        packet_source: Option<SourceContext>,
    ) -> Self {
        Self {
            domain,
            packet_source,
            runtime: Arc::as_ptr(runtime) as usize,
            client: normalize_socket_addr(client),
            path,
            reply: reply_destination
                .map(normalize_socket_addr)
                .map(ReplyProjection::RewriteTo)
                .unwrap_or(ReplyProjection::ActualPeer),
        }
    }
}

pub(super) fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(addr) => addr
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddr::new(ip.into(), addr.port()))
            .unwrap_or(SocketAddr::V6(addr)),
        addr => addr,
    }
}

#[derive(Clone, Copy)]
pub(super) enum SourceRetirement {
    Neutral(ScoreOutcome),
    Failure(ScoreOutcome, DialFailureScope),
}

enum BindingTracker {
    Tracked,
    Overflow,
}

struct SourceState {
    retirement: Option<SourceRetirement>,
    attachments: usize,
    bindings: usize,
    active_trackers: Vec<(Arc<OutboundTracker>, usize)>,
    overflow_trackers: usize,
    last_sender_tracker: Option<Arc<OutboundTracker>>,
    active_sender: u64,
    intentional_sender: u64,
    retired_reply_peers: std::collections::VecDeque<SocketAddr>,
    active_foreign_reply: Option<SocketAddr>,
    /// The last view's endpoint slot, kept until the receiver and transport drop so
    /// retiring sources cannot overlap new endpoints beyond the descriptor partition.
    retained_endpoint_permit: Option<OwnedSemaphorePermit>,
}

impl SourceState {
    fn track(&mut self, tracker: &Arc<OutboundTracker>) -> BindingTracker {
        if let Some((_, count)) = self
            .active_trackers
            .iter_mut()
            .find(|(active, _)| Arc::ptr_eq(active, tracker))
        {
            *count += 1;
        } else if self.active_trackers.len() < MAX_ACTIVE_TRACKERS {
            self.active_trackers.push((Arc::clone(tracker), 1));
        } else {
            self.overflow_trackers += 1;
            return BindingTracker::Overflow;
        }
        if self.overflow_trackers == 0 {
            self.note_sender(tracker);
        }
        BindingTracker::Tracked
    }

    fn note_sender(&mut self, tracker: &Arc<OutboundTracker>) {
        if self
            .last_sender_tracker
            .as_ref()
            .is_none_or(|last| !Arc::ptr_eq(last, tracker))
        {
            self.last_sender_tracker = Some(Arc::clone(tracker));
        }
    }

    fn untrack(&mut self, tracker: &Arc<OutboundTracker>, binding: BindingTracker) {
        match binding {
            BindingTracker::Overflow => self.overflow_trackers -= 1,
            BindingTracker::Tracked => {
                let index = self
                    .active_trackers
                    .iter()
                    .position(|(active, _)| Arc::ptr_eq(active, tracker))
                    .expect("committed tracker");
                self.active_trackers[index].1 -= 1;
                if self.active_trackers[index].1 == 0 {
                    self.active_trackers.remove(index);
                    if self
                        .last_sender_tracker
                        .as_ref()
                        .is_some_and(|last| Arc::ptr_eq(last, tracker))
                    {
                        self.last_sender_tracker = self
                            .active_trackers
                            .first()
                            .map(|(active, _)| Arc::clone(active));
                    }
                }
            }
        }
    }

    fn foreign_tracker(&self) -> Option<&OutboundTracker> {
        if self.overflow_trackers != 0 {
            return None;
        }
        match self.active_trackers.as_slice() {
            [] => None,
            [(only, _)] => Some(only),
            _ => self.last_sender_tracker.as_deref(),
        }
    }

    fn mark_intentional_sender(&mut self, view: u64) {
        if self.active_sender == view {
            self.intentional_sender = view;
        }
    }

    /// Keeps late replies of the most recently closed flows from foreign delivery.
    // ponytail: heavy churn shortens each peer's fence; add deadlines if that matters.
    fn note_retired_peer(&mut self, peer: SocketAddr) {
        self.retired_reply_peers.retain(|retired| *retired != peer);
        if self.retired_reply_peers.len() >= MAX_RETIRED_REPLY_PEERS {
            self.retired_reply_peers.pop_front();
        }
        self.retired_reply_peers.push_back(peer);
    }
}

enum SourceTransport {
    Tokio(Arc<dyn MultiTargetTransport>),
    #[cfg(packet_datapath)]
    Native(Inbox),
    #[cfg(packet_datapath)]
    Bridge(
        Inbox,
        Arc<dyn MultiTargetTransport>,
        Arc<honk_outbound::proxy::BindingClock>,
    ),
}
impl SourceTransport {
    fn runs_tokio(&self) -> bool {
        matches!(self, Self::Tokio(_))
    }
    fn packet(&self) -> Option<&dyn MultiTargetTransport> {
        match self {
            Self::Tokio(t) => Some(t.as_ref()),
            #[cfg(packet_datapath)]
            Self::Native(_) => None,
            #[cfg(packet_datapath)]
            Self::Bridge(_, t, _) => Some(t.as_ref()),
        }
    }
}

pub(super) struct SourceOwner {
    reply_base: tokio::time::Instant,
    reply_runtime: Option<tokio::runtime::Handle>,
    id: u64,
    scope: SourceScope,
    transport: SourceTransport,
    packet_source: Option<SourceWork>,
    _runtime: Arc<NodeRuntime>,
    state: Mutex<SourceState>,
    ready: AtomicBool,
    retire_notify: Notify,
    pub(super) sent: AtomicBool,
    receive_started: AtomicBool,
    valid_rx: AtomicBool,
    has_reply: AtomicBool,
    receive_slots: AtomicU8,
    pub(super) send_gate: Arc<tokio::sync::Mutex<()>>,
    pub(super) binding_seq: AtomicU64,
    receive_notify: Notify,
    next_alive_report_at: AtomicI64,
    pub(super) uplink_stall: UplinkStall,
    pool: std::sync::Weak<UdpEndpointPool>,
    alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
    node_id: uuid::Uuid,
    health_family: honk_outbound::alive::IpVersion,
    evidence: Option<Arc<UdpTrafficEvidence>>,
    stats: Arc<StatsManager>,
    _source_permit: OwnedSemaphorePermit,
    #[cfg(test)]
    send_timeout_nanos: AtomicU64,
    #[cfg(test)]
    pub(super) foreign_reply_hook: Mutex<Option<Arc<ReplyAdmissionHook>>>,
    _memory: Option<MemoryCharge>,
}

impl SourceOwner {
    #[cfg(packet_datapath)]
    fn native_peer(&self) -> bool {
        self.inbox().is_some() && matches!(self.scope.reply, ReplyProjection::ActualPeer)
    }
    fn tokio(&self) -> &dyn MultiTargetTransport {
        self.transport.packet().expect("Tokio source driver")
    }
    #[cfg(packet_datapath)]
    pub(super) fn inbox(&self) -> Option<&Inbox> {
        match &self.transport {
            SourceTransport::Native(i) | SourceTransport::Bridge(i, ..) => Some(i),
            _ => None,
        }
    }

    fn advance(&self) -> u64 {
        #[cfg(packet_datapath)]
        if let SourceTransport::Bridge(_, _, clock) = &self.transport {
            let seq = clock.advance();
            self.binding_seq.fetch_max(seq, Ordering::Release);
            return seq;
        }
        self.binding_seq.fetch_add(1, Ordering::Release) + 1
    }
    fn wake(&self) {
        #[cfg(packet_datapath)]
        if let Some(i) = self.inbox() {
            i.waker.wake_by_ref();
        }
    }

    pub(super) fn set_receive_slots(&self, slots: u8) {
        self.receive_slots.store(slots, Ordering::Relaxed);
    }

    pub(super) fn receive_slots(&self) -> u8 {
        self.receive_slots.load(Ordering::Relaxed)
    }

    fn observe_reuse(&self) {
        use honk_outbound::runtime::flow_observation::{self, FlowEvent, ResolutionLocation};
        if let Some(observer) = flow_observation::current()
            && let Some(server_addr) = (match &self.transport {
                SourceTransport::Tokio(t) => t.reuse_attachment(),
                #[cfg(packet_datapath)]
                SourceTransport::Native(i) | SourceTransport::Bridge(i, ..) => Some(Some(i.peer)),
            })
        {
            observer.publish(FlowEvent::TransportAttached {
                server_addr,
                resolution_location: ResolutionLocation::Reused,
            });
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn delivering_foreign_reply(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> bool {
        self.scope.domain == scope
            && self.scope.client == normalize_socket_addr(client)
            && self.state.lock().active_foreign_reply == Some(normalize_socket_addr(destination))
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        id: u64,
        scope: SourceScope,
        transport: SourceTransport,
        runtime: Arc<NodeRuntime>,
        pool: &Arc<UdpEndpointPool>,
        alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
        node_id: uuid::Uuid,
        health_family: honk_outbound::alive::IpVersion,
        stats: Arc<StatsManager>,
        source_permit: OwnedSemaphorePermit,
        packet_source: Option<SourceWork>,
        evidence: Option<Arc<UdpTrafficEvidence>>,
    ) -> Result<Arc<Self>, honk_outbound::proxy::PacketRejection> {
        let memory = match &pool.memory_budget {
            Some(budget) => Some(
                reserve_with_cap(
                    budget,
                    pool.live_cap.as_ref(),
                    size_of::<Self>()
                        + 4 * size_of::<usize>()
                        + size_of::<tokio::sync::Mutex<()>>()
                        + MAX_ACTIVE_TRACKERS * size_of::<(Arc<OutboundTracker>, usize)>()
                        + 2 * MAX_RETIRED_REPLY_PEERS * size_of::<SocketAddr>(),
                )
                .ok_or(honk_outbound::proxy::PacketRejection::Capacity)?,
            ),
            None => None,
        };
        Ok(Arc::new(Self {
            reply_base: tokio::time::Instant::now(),
            reply_runtime: tokio::runtime::Handle::try_current().ok(),
            id,
            scope,
            transport,
            packet_source: packet_source.map(SourceWork::into_shared_reply_source),
            _runtime: runtime,
            state: Mutex::new(SourceState {
                retirement: None,
                attachments: 1,
                bindings: 0,
                active_trackers: Vec::with_capacity(MAX_ACTIVE_TRACKERS),
                overflow_trackers: 0,
                last_sender_tracker: None,
                active_sender: 0,
                intentional_sender: 0,
                retired_reply_peers: std::collections::VecDeque::new(),
                active_foreign_reply: None,
                retained_endpoint_permit: None,
            }),
            ready: AtomicBool::new(true),
            retire_notify: Notify::new(),
            sent: AtomicBool::new(false),
            receive_started: AtomicBool::new(false),
            valid_rx: AtomicBool::new(false),
            has_reply: AtomicBool::new(false),
            receive_slots: AtomicU8::new(1),
            receive_notify: Notify::new(),
            next_alive_report_at: AtomicI64::new(0),
            uplink_stall: UplinkStall::default(),
            pool: Arc::downgrade(pool),
            send_gate: Default::default(),
            binding_seq: AtomicU64::new(0),
            alive_set,
            node_id,
            health_family,
            evidence,
            stats,
            _source_permit: source_permit,
            #[cfg(test)]
            send_timeout_nanos: AtomicU64::new(0),
            #[cfg(test)]
            foreign_reply_hook: Mutex::new(None),
            _memory: memory,
        }))
    }

    // Called outside the owner state lock and source map guards. Withdrawal
    // wakes the receiver, whose lease removes only this owner from the index.
    fn retire_if_drained(&self) -> bool {
        if !self
            .transport
            .packet()
            .is_some_and(|t| t.budget_exhausted())
        {
            return false;
        }
        if let Some(pool) = self.pool.upgrade() {
            pool.retire_source_neutral(self, ScoreOutcome::Cancelled);
        }
        true
    }

    fn attach(self: &Arc<Self>) -> Option<SourceAttachment> {
        if self.retire_if_drained() {
            return None;
        }
        let mut state = self.state.lock();
        if state.retirement.is_some() {
            return None;
        }
        state.attachments = state
            .attachments
            .checked_add(1)
            .expect("source attachment count overflow");
        Some(SourceAttachment {
            owner: Arc::clone(self),
            committed: false,
        })
    }

    fn commit_attachment(
        &self,
        target: SocketAddr,
        tracker: &Arc<OutboundTracker>,
    ) -> Option<BindingTracker> {
        let target = normalize_socket_addr(target);
        let mut state = self.state.lock();
        if state.retirement.is_some() || state.active_foreign_reply == Some(target) {
            return None;
        }
        debug_assert_ne!(state.attachments, 0);
        state.attachments -= 1;
        state.bindings = state
            .bindings
            .checked_add(1)
            .expect("source binding count overflow");
        state.retired_reply_peers.retain(|peer| *peer != target);
        state.retained_endpoint_permit = None;
        Some(state.track(tracker))
    }

    fn drop_attachment(&self) {
        let mut state = self.state.lock();
        debug_assert_ne!(state.attachments, 0);
        state.attachments -= 1;
        self.retire_if_unused(state);
    }

    fn retire_if_unused(&self, state: parking_lot::MutexGuard<'_, SourceState>) {
        if state.bindings == 0 && state.attachments == 0 {
            self.retire_locked(state, SourceRetirement::Neutral(ScoreOutcome::Cancelled));
        }
    }

    pub(super) fn start_retiring(&self, retirement: SourceRetirement) -> bool {
        self.retire_locked(self.state.lock(), retirement)
    }

    fn retire_locked(
        &self,
        mut state: parking_lot::MutexGuard<'_, SourceState>,
        retirement: SourceRetirement,
    ) -> bool {
        if state.retirement.is_some() {
            return false;
        }
        state.retirement = Some(retirement);
        // Fence send credit before the receiver wakes or the pool sweeps individual views.
        self.ready.store(false, Ordering::Release);
        drop(state);
        self.retire_notify.notify_waiters();
        self.wake();
        true
    }

    pub(super) fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn begin_receive(&self) {
        if !self.receive_started.swap(true, Ordering::AcqRel) {
            self.receive_notify.notify_waiters();
        }
    }

    pub(super) fn fail(&self, error: &io::Error) {
        if let Some(pool) = self.pool.upgrade() {
            let origin = match super::driver::transport_fault(
                self.transport.packet().map(|t| t as &dyn PacketTransport),
                error,
                self.has_reply.load(Ordering::Acquire),
            ) {
                FaultOrigin::NodeFault { episode: None } => FaultOrigin::shared_node_failure(),
                origin => origin,
            };
            pool.fail_source(self, origin, Some(error));
        }
    }
    #[cfg(test)]
    pub(super) fn set_send_timeout_for_test(&self, timeout: Duration) {
        self.send_timeout_nanos.store(
            u64::try_from(timeout.as_nanos()).expect("source test timeout fits u64 nanos"),
            Ordering::Release,
        );
    }

    #[cfg(test)]
    pub(super) async fn hold_send_gate_for_test(&self) -> impl Drop + '_ {
        self.send_gate.lock().await
    }

    pub(super) fn handle_transport_error(&self, error: &io::Error) -> bool {
        // A simultaneous carrier fault must retain its original attribution.
        if !honk_outbound::proxy::is_source_drained(error) {
            let mut state = self.state.lock();
            if !self.tokio().is_interruption(error) {
                state.intentional_sender = 0;
                return false;
            }
            // Sender and receiver can observe the same terminal before retirement linearizes.
            if state.intentional_sender == 0 {
                return false;
            }
        }
        if let Some(pool) = self.pool.upgrade() {
            pool.retire_interrupted_source(self);
        }
        true
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn reply_state_for_test(&self) -> (bool, i64) {
        (
            self.has_reply.load(Ordering::Acquire),
            self.next_alive_report_at.load(Ordering::Acquire),
        )
    }

    fn note_reply(&self) {
        #[cfg(test)]
        RUN_EVENTS.with(|e| e[2].set(e[2].get() + 1));
        if self.has_reply.load(Ordering::Acquire) {
            return;
        }
        let state = self.state.lock();
        if state.retirement.is_none() {
            self.has_reply.store(true, Ordering::Release);
        }
    }

    fn report_available(&self, now: i64) {
        if let Some(notify) = self.settle_available(now) {
            notify();
        }
    }

    fn settle_available(&self, now: i64) -> Option<impl FnOnce() + '_> {
        // A future deadline certifies a completed report, not just a reserved slot.
        let due = &self.next_alive_report_at;
        if now < due.load(Ordering::Acquire) {
            return None;
        }
        #[cfg(all(test, target_os = "linux"))]
        ReceiptStep::WaitHealth.hit();
        let state = self.state.lock();
        if state.retirement.is_some() || now < due.load(Ordering::Relaxed) {
            return None;
        }
        #[cfg(all(test, target_os = "linux"))]
        ReceiptStep::Health.hit();
        let notify = UdpTrafficEvidence::settle_reply(
            self.evidence.as_deref(),
            &self.alive_set,
            self.node_id,
            self.health_family,
        );
        self.has_reply.store(true, Ordering::Release);
        due.store(
            now + nanos_from_dur(TRAFFIC_ALIVE_REPORT_INTERVAL),
            Ordering::Release,
        );
        // Observers may re-enter retirement. The caller publishes the view before notifying.
        Some(notify)
    }

    fn no_reply_origin(&self) -> FaultOrigin {
        self.transport
            .packet()
            .and_then(|t| t.quic_stall_episode())
            .map_or(NO_REPLY_TIMEOUT, |ep| FaultOrigin::NodeFault {
                episode: Some(ep),
            })
    }

    fn observed_reply(&self) -> bool {
        self.valid_rx.load(Ordering::Acquire) || self.has_reply.load(Ordering::Acquire)
    }

    pub(super) fn idle_expired(&self) {
        if self.retire_if_drained() {
            return;
        }
        if let Some(pool) = self.pool.upgrade() {
            if !packet_binding_active(self.packet_source.as_ref())
                || !self.sent.load(Ordering::Acquire)
            {
                pool.retire_source_neutral(self, ScoreOutcome::Cancelled);
            } else if self.observed_reply() {
                pool.retire_source_neutral(self, ScoreOutcome::Timeout);
            } else {
                pool.fail_source(self, self.no_reply_origin(), None);
            }
        }
    }
}

pub(in crate::control) struct SourceAttachment {
    owner: Arc<SourceOwner>,
    committed: bool,
}

impl SourceAttachment {
    fn commit(
        &mut self,
        target: SocketAddr,
        tracker: &Arc<OutboundTracker>,
    ) -> Option<BindingTracker> {
        let binding = self.owner.commit_attachment(target, tracker)?;
        self.committed = true;
        Some(binding)
    }

    #[cfg(test)]
    pub(super) fn owner(&self) -> Arc<SourceOwner> {
        Arc::clone(&self.owner)
    }
}

impl Drop for SourceAttachment {
    fn drop(&mut self) {
        if !self.committed {
            self.owner.drop_attachment();
        }
    }
}

pub(super) struct SourceEndpoint {
    pub(super) owner: Arc<SourceOwner>,
    view: AtomicU64,
    retired: AtomicBool,
    pub(super) target: SocketAddr,
    pub(super) target_domain: Option<Box<str>>,
    reply_socket: Arc<ReplySocket>,
    flow_tracker: Arc<OutboundTracker>,
    binding: Mutex<SourceEndpointBinding>,
}

struct SourceEndpointBinding {
    attachment: Option<SourceAttachment>,
    retirement: Option<SourceRetirement>,
    endpoint_permit: Option<(OwnedSemaphorePermit, BindingTracker)>,
}

impl SourceEndpoint {
    pub(super) fn publish(&self) {
        if self.id() != 0 {
            return;
        }
        let seq = self.owner.advance();
        self.view.store(seq, Ordering::Relaxed);
    }
    pub(super) fn id(&self) -> u64 {
        self.view.load(Ordering::Relaxed)
    }

    pub(super) fn reply_stamp(&self) -> u64 {
        // Detached physical receipts can settle outside Tokio, even on another clock.
        let _clock = self.owner.reply_runtime.as_ref().map(|rt| rt.enter());
        let elapsed = self.owner.reply_base.elapsed();
        u64::try_from(elapsed.as_nanos())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    pub(super) fn reply_due(&self, stamp: u64, window: Duration) -> Option<tokio::time::Instant> {
        self.owner
            .reply_base
            .checked_add(Duration::from_nanos(stamp - 1))?
            .checked_add(window)
    }

    pub(super) fn packet_source(&self) -> Option<&SourceWork> {
        self.owner.packet_source.as_ref()
    }

    pub(super) fn receive_slots(&self) -> u8 {
        self.owner.receive_slots()
    }

    pub(super) fn new(
        attachment: SourceAttachment,
        target: SocketAddr,
        target_domain: Option<&str>,
        reply_socket: Arc<ReplySocket>,
        flow_tracker: Arc<OutboundTracker>,
    ) -> Self {
        let owner = &attachment.owner;
        let id = if owner.transport.runs_tokio() {
            owner.advance()
        } else {
            0
        };
        Self {
            owner: owner.clone(),
            view: AtomicU64::new(id),
            retired: AtomicBool::new(false),
            target,
            target_domain: target_domain.map(Box::from),
            reply_socket,
            flow_tracker,
            binding: Mutex::new(SourceEndpointBinding {
                attachment: Some(attachment),
                retirement: None,
                endpoint_permit: None,
            }),
        }
    }

    #[cfg(all(test, feature = "rprx"))]
    pub(super) fn owner_id(&self) -> u64 {
        self.owner.id
    }

    pub(super) fn score_retirement(&self) -> Option<SourceRetirement> {
        let binding = self.binding.lock();
        if binding.endpoint_permit.is_some() {
            self.owner.state.lock().retirement
        } else {
            binding.retirement
        }
    }

    #[cfg(all(test, feature = "rprx"))]
    pub(super) fn hold_binding_for_test(&self) -> impl Drop + '_ {
        self.binding.lock()
    }

    #[cfg(all(test, feature = "rprx"))]
    pub(super) fn mark_send_active_for_test(&self) {
        self.owner.state.lock().active_sender = self.id();
    }

    pub(super) fn scope(&self) -> ScopeId {
        self.owner.scope.domain
    }

    pub(super) fn commit_binding(&self, endpoint_permit: OwnedSemaphorePermit) -> bool {
        let mut binding = self.binding.lock();
        let Some(attachment) = binding.attachment.as_mut() else {
            return false;
        };
        let Some(tracker) = attachment.commit(self.target, &self.flow_tracker) else {
            return false;
        };
        binding.attachment.take();
        binding.endpoint_permit = Some((endpoint_permit, tracker));
        true
    }

    /// `fence_peer` drops the target's later replies instead of delivering them
    /// as foreign: set for an explicit close, not for idle expiry or failure.
    pub(super) fn retire(&self, dead: &AtomicBool, fence_peer: bool) {
        self.release(Some(dead), fence_peer);
    }

    fn release(&self, dead: Option<&AtomicBool>, fence_peer: bool) {
        let mut binding = self.binding.lock();
        binding.attachment.take();
        let mut state = self.owner.state.lock();
        if fence_peer && matches!(self.owner.scope.reply, ReplyProjection::ActualPeer) {
            state.note_retired_peer(normalize_socket_addr(self.target));
        }
        // Publish intent before a sender can observe retirement and drop its send.
        self.retired.store(true, Ordering::Release);
        if let Some(dead) = dead {
            dead.store(true, Ordering::Release);
        }
        if let Some((permit, tracker)) = binding.endpoint_permit.take() {
            // An old undecoded tail cannot become foreign after this binding leaves.
            self.owner.advance();
            state.mark_intentional_sender(self.id());
            binding.retirement = state.retirement;
            state.untrack(&self.flow_tracker, tracker);
            debug_assert_ne!(state.bindings, 0);
            state.bindings -= 1;
            // Keep the last slot until another view binds or the receiver exits.
            if state.bindings == 0 {
                state.retained_endpoint_permit = Some(permit);
            }
            self.owner.retire_if_unused(state);
        }
        self.owner.wake();
    }

    pub(super) fn retired(&self) -> bool {
        self.retired.load(Ordering::Acquire) || !self.owner.is_ready()
    }

    pub(super) fn reply_admitted(&self, owner_id: u64) -> bool {
        let state = self.owner.state.lock();
        self.owner.id == owner_id
            && state.retirement.is_none()
            && !self.retired.load(Ordering::Acquire)
    }

    pub(super) fn reply_socket(&self) -> &Arc<ReplySocket> {
        &self.reply_socket
    }

    pub(super) fn record_reply(&self, len: u64) {
        self.flow_tracker.add_bytes(0, len);
    }

    pub(super) fn atomic_datagrams(&self) -> Option<&dyn AtomicDatagrams> {
        self.owner.transport.packet()?.atomic_datagrams()
    }
    pub(super) async fn lock_sender(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.owner.send_gate.lock().await
    }

    pub(super) fn note_sent(&self) {
        let binding = self.binding.lock();
        if matches!(binding.endpoint_permit, Some((_, BindingTracker::Tracked))) {
            self.owner.state.lock().note_sender(&self.flow_tracker);
        }
        self.owner.sent.store(true, Ordering::Release);
        self.owner.uplink_stall.admitted();
    }

    pub(super) async fn send<'a>(
        &'a self,
        endpoint: &UdpEndpoint,
        _gate: tokio::sync::MutexGuard<'_, ()>,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&AtomicBool>,
        attempt: &mut Option<QuicSendAttempt<'a>>,
    ) -> io::Result<Option<Instant>> {
        let first_send = endpoint.evidence.as_deref().filter(|_| confirmed);
        let reusable = self.owner.tokio().send_usable().await;
        if !reusable && self.owner.retire_if_drained() {
            return Err(honk_outbound::proxy::source_drained());
        }
        let mut active = {
            let mut state = self.owner.state.lock();
            if self.retired.load(Ordering::Acquire) {
                return Err(retired_send(
                    self.packet_source(),
                    "UDP flow retired before source send",
                ));
            }
            if state.retirement.is_some() {
                return Err(retired_send(
                    self.packet_source(),
                    "UDP source retired before send",
                ));
            }
            if self.owner.tokio().rejects_empty_first_datagram()
                && !self.owner.sent.load(Ordering::Acquire)
                && data.is_empty()
            {
                return Err(honk_outbound::proxy::PacketRejection::InvalidSize.into());
            }
            if first_send.is_some_and(|evidence| !evidence.current()) {
                return Err(honk_outbound::proxy::PacketRejection::Cancelled.into());
            }
            if reusable {
                state.intentional_sender = 0;
            }
            state.active_sender = self.id();
            ActiveSourceSend {
                owner: &self.owner,
                view: self.id(),
                clear_intent: false,
            }
        };
        // A fragmented head may already own the batch attempt's ACK baseline.
        attempt.get_or_insert_with(|| QuicSendAttempt::new(self.owner.tokio()));
        let started_at = endpoint.record_send_start().then(Instant::now);
        self.owner.begin_receive();
        let current = || !self.retired() && first_send.is_some_and(UdpTrafficEvidence::current);
        let current = first_send
            .filter(|evidence| evidence.is_route())
            .map(|_| &current as &(dyn Fn() -> bool + Send + Sync));
        let result = if let Some(current) = current {
            self.owner
                .tokio()
                .send_to_checked(
                    self.target,
                    self.target_domain.as_deref(),
                    data,
                    admitted,
                    current,
                )
                .await
        } else {
            self.owner
                .tokio()
                .send_to(
                    self.target,
                    self.target_domain.as_deref(),
                    data,
                    confirmed,
                    admitted,
                )
                .await
        };
        if result.is_ok() {
            active.clear_intent = true;
            self.note_sent();
        } else if let Err(error) = &result {
            active.clear_intent = !self.owner.handle_transport_error(error);
        }
        result.map(|()| started_at)
    }

    pub(super) fn send_timeout(&self) -> Duration {
        #[cfg(test)]
        {
            let timeout = self.owner.send_timeout_nanos.load(Ordering::Acquire);
            if timeout != 0 {
                return Duration::from_nanos(timeout);
            }
        }
        self.owner
            .transport
            .packet()
            .map_or(TRANSPORT_SEND_TIMEOUT, |t| t.send_timeout())
    }

    pub(super) fn packet_transport(&self) -> Option<&dyn PacketTransport> {
        Some(self.owner.transport.packet()?)
    }

    pub(super) fn fail(&self, error: &io::Error) {
        self.owner.fail(error);
    }

    pub(super) fn uplink_stall(&self) -> &UplinkStall {
        &self.owner.uplink_stall
    }

    pub(super) fn flow_idle_expired(&self) {
        let owner = &self.owner;
        if owner.retire_if_drained() {
            return;
        }
        let Some(pool) = owner.pool.upgrade() else {
            return;
        };
        let origin = owner.no_reply_origin();
        let state = owner.state.lock();
        // Only a still-bound last bare view can expire its unanswered carrier.
        if state.retirement.is_some()
            || !packet_binding_active(owner.packet_source.as_ref())
            || !owner.sent.load(Ordering::Acquire)
            || owner.observed_reply()
            || (pool.bare_idle.is_some()
                && (self.retired.load(Ordering::Acquire)
                    || state.bindings != 1
                    || state.attachments != 0))
        {
            return;
        }
        let reason =
            SourceRetirement::Failure(origin.to_score_outcome(), DialFailureScope::Unattributed);
        if owner.retire_locked(state, reason) {
            pool.finish_source_failure(owner, origin, None);
        }
    }
}

struct ActiveSourceSend<'a> {
    owner: &'a SourceOwner,
    view: u64,
    clear_intent: bool,
}

impl Drop for ActiveSourceSend<'_> {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock();
        if state.active_sender == self.view {
            state.active_sender = 0;
        }
        if self.clear_intent && state.intentional_sender == self.view {
            state.intentional_sender = 0;
        }
    }
}

impl Drop for SourceEndpoint {
    fn drop(&mut self) {
        self.release(None, false);
    }
}

pub(super) struct SourceReplyLease {
    pub(super) pool: Arc<UdpEndpointPool>,
    pub(super) owner: Arc<SourceOwner>,
}

impl Drop for SourceReplyLease {
    fn drop(&mut self) {
        self.owner
            .start_retiring(SourceRetirement::Neutral(ScoreOutcome::Cancelled));
        match self.pool.sources.entry(self.owner.scope.clone()) {
            dashmap::mapref::entry::Entry::Occupied(entry) if entry.get().id == self.owner.id => {
                entry.remove();
                #[cfg(packet_datapath)]
                if self.owner.native_peer() {
                    self.pool.native_peers.fetch_sub(1, Ordering::Release);
                }
            }
            _ => {}
        }
        self.pool.source_changed.notify_waiters();
    }
}

fn packet_source_id(source: Option<&SourceWork>) -> Option<[u8; 16]> {
    let source = source?;
    let (lineage, snapshot) = match source.optional_context() {
        Some(context) => (context.lineage.get(), context.snapshot.get()),
        // Host lineages are nonzero. A new binding must not reclaim the peer's old XUDP association.
        None if source.owner().is_auxiliary() => (0, source.owner().binding()),
        None => return None,
    };
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&lineage.to_be_bytes());
    bytes[8..].copy_from_slice(&snapshot.to_be_bytes());
    Some(bytes)
}

async fn run_source_receiver(pool: Arc<UdpEndpointPool>, owner: Arc<SourceOwner>) {
    // Rejected task admission still holds the vacant shard; only a running receiver can remove it.
    let lease = SourceReplyLease { pool, owner };
    run_while_bound(
        lease.owner.packet_source.as_ref(),
        receive_source_replies(&lease.pool, &lease.owner),
    )
    .await;
}

async fn receive_source_replies(pool: &UdpEndpointPool, owner: &SourceOwner) {
    let mut slots = budget::ReceiveSlots::new();

    let retired = owner.retire_notify.notified();
    tokio::pin!(retired);
    retired.as_mut().enable();
    loop {
        let receive_started = owner.receive_notify.notified();
        if !owner.is_ready() {
            return;
        }
        if owner.receive_started.load(Ordering::Acquire) {
            break;
        }
        tokio::select! {
            biased;
            _ = retired.as_mut() => return,
            _ = receive_started => {}
        }
    }

    let mut pipe = reply::SourceReplyPipeline::new(owner);
    let mut burst = ReplyBurst::default();
    let reply_idle_timeout = tokio::time::sleep_until(pipe.last_reply + REPLY_IDLE_TIMEOUT);
    tokio::pin!(reply_idle_timeout);
    loop {
        if !owner.is_ready() {
            return;
        }
        if !pipe.can_receive() {
            pipe.wait_and_collect().await;
            continue;
        }
        // A stream decoder may have consumed a frame header before awaiting its body.
        // Receipt progress must not cancel and restart that read.
        let width = slots.buffers().len();
        let received = 'read: {
            let mut read = std::pin::pin!(
                owner
                    .tokio()
                    .receive(honk_outbound::proxy::PacketSlots::Batch(slots.buffers()))
            );
            if burst.pending() {
                let next = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(read.as_mut().poll_recv_batch(cx))
                })
                .await;
                if let std::task::Poll::Ready(result) = next {
                    break 'read result.map(|(n, _)| n);
                }
                // Backlog may mean just a header. Publish the run before waiting on this same read.
                receive::flush(pool, &mut pipe, &mut burst).await;
                if !owner.is_ready() {
                    return;
                }
            }
            loop {
                tokio::select! {
                    biased;
                    _ = retired.as_mut() => return,
                    result = std::future::poll_fn(|cx| read.as_mut().poll_recv_batch(cx)) => break result.map(|(n, _)| n),
                    ready = pipe.wait_ready(), if pipe.pending_endpoint().is_some() => { pipe.settle(ready); }
                    // Bare views own independent deadlines. The last binding retires the carrier.
                    _ = super::driver::reply_idle_elapsed(reply_idle_timeout.as_mut(), pipe.last_reply + REPLY_IDLE_TIMEOUT), if pool.bare_idle.is_none() => {
                        pipe.flush_all().await;
                        if !owner.is_ready() { return; }
                        if tokio::time::Instant::now() >= pipe.last_reply + REPLY_IDLE_TIMEOUT {
                            owner.idle_expired();
                            return;
                        }
                    }
                }
            }
        };
        let result = match received {
            Ok(n) if (1..=width).contains(&n) => {
                #[cfg(all(test, target_os = "linux"))]
                ReceiptStep::Decoded(n).hit();
                let burst_candidate = n > 1 && slots.full_tier();
                receive::deliver(
                    pool,
                    &mut pipe,
                    &mut slots.buffers()[..n],
                    &mut burst,
                    burst_candidate,
                )
                .await
                .map(|()| n)
            }
            Ok(_) => Err(io::Error::other("invalid UDP receive count")),
            Err(e) => Err(e),
        };
        match result {
            Ok(n) => {
                if let Some(funded) =
                    slots.after_receive(pool, owner.tokio(), n, pool.bare_idle.is_some(), || {
                        owner.tokio().receive_backlog()
                    })
                {
                    owner.set_receive_slots(funded);
                }
            }
            Err(error) => {
                receive::flush(pool, &mut pipe, &mut burst).await;
                pipe.flush_all().await;
                if owner.is_ready() && !owner.handle_transport_error(&error) {
                    owner.fail(&error);
                }
                return;
            }
        }
    }
}

impl UdpEndpointPool {
    #[cfg(any(packet_datapath, test))]
    pub(super) fn retire_scope_sources(&self, domain: ScopeId) {
        for entry in self.sources.iter() {
            if entry.key().domain == domain {
                entry.start_retiring(SourceRetirement::Neutral(ScoreOutcome::Cancelled));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) async fn prepare_source(
        self: &Arc<Self>,
        domain: ScopeId,
        registry: &ProxyRegistry,
        generation: Arc<OutboundRuntimeRegistry>,
        runtime: Arc<NodeRuntime>,
        client: SocketAddr,
        path: SharedSourceKey,
        reply_destination: Option<SocketAddr>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
        stats: Arc<StatsManager>,
        health_family: honk_outbound::alive::IpVersion,
        speculative: bool,
        packet_source: Option<SourceWork>,
    ) -> anyhow::Result<SourcePreparation> {
        if packet_source
            .as_ref()
            .is_some_and(|source| source.scope() != domain)
        {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "UDP source scope mismatch").into(),
            );
        }
        let scope = SourceScope::new(
            domain,
            &runtime,
            client,
            path,
            reply_destination,
            packet_source
                .as_ref()
                .and_then(SourceWork::optional_context),
        );
        loop {
            if generation.is_shutdown()
                || self.terminal.load(Ordering::Acquire)
                || !packet_binding_active(packet_source.as_ref())
            {
                return Err(honk_outbound::proxy::PacketRejection::Cancelled.into());
            }
            let changed = self.source_changed.notified();
            if let Some(owner) = self
                .sources
                .get(&scope)
                .map(|entry| Arc::clone(entry.value()))
            {
                if owner.packet_source.as_ref().map(SourceWork::identity)
                    != packet_source.as_ref().map(SourceWork::identity)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "shared UDP source execution owner mismatch",
                    )
                    .into());
                }
                if let Some(attachment) = owner.attach() {
                    return Ok(SourcePreparation::Reused(attachment));
                }
                changed.await;
                continue;
            }

            let source_permit =
                self.source_slots.clone().try_acquire_owned().map_err(|_| {
                    anyhow::Error::new(honk_outbound::proxy::PacketRejection::Capacity)
                })?;
            let prepared = {
                let operation = std::pin::pin!(async {
                    #[cfg(packet_datapath)]
                    if self.foreign_replies.packet_only()
                        && packet_source
                            .as_ref()
                            .is_some_and(|p| p.tun_udp_queue(scope.client).is_some())
                        && let Some(socket) = registry
                            .prepare_native_shared_source(
                                generation.clone(),
                                &runtime,
                                target,
                                target_domain,
                                connect_timeout,
                            )
                            .await?
                    {
                        return Ok::<_, anyhow::Error>(SourceCarrier::Native(socket));
                    }
                    registry
                        .prepare_shared_source(
                            Arc::clone(&runtime),
                            target,
                            target_domain,
                            connect_timeout,
                            speculative,
                            honk_outbound::proxy::SharedSourceContext {
                                domain_id: domain.as_u64(),
                                client: scope.client,
                                reply_destination,
                                packet_source: packet_source_id(packet_source.as_ref()),
                            },
                        )
                        .await
                        .map(SourceCarrier::Tokio)
                });
                generation
                    .scope_dials(runtime.scope_tasks(runtime.transport_quality().scope(operation)))
                    .await?
            };
            if generation.is_shutdown() {
                return Err(honk_outbound::proxy::PacketRejection::Cancelled.into());
            }
            return Ok(SourcePreparation::Fresh {
                scope,
                prepared,
                source_permit,
                packet_source,
                runtime: Arc::clone(&runtime),
                alive_set,
                stats,
                node_id: runtime.node.id,
                health_family,
                evidence: None,
            });
        }
    }

    pub(super) fn retire_sources_matching(&self, matches: impl Fn(&UdpTrafficEvidence) -> bool) {
        let stale: Vec<_> = self
            .sources
            .iter()
            .filter_map(|entry| {
                let owner = entry.value();
                owner
                    .evidence
                    .as_deref()
                    .is_some_and(&matches)
                    .then(|| Arc::clone(owner))
            })
            .collect();
        for owner in stale {
            self.retire_source_neutral(&owner, ScoreOutcome::Cancelled);
        }
    }

    fn retire_interrupted_source(&self, owner: &SourceOwner) {
        self.retire_source_neutral(owner, ScoreOutcome::Cancelled);
    }

    fn source_settlement_endpoints(
        &self,
        owner: &SourceOwner,
    ) -> Vec<(EndpointKey, u32, u64, Arc<UdpEndpoint>)> {
        self.endpoints
            .iter()
            .filter_map(|entry| match entry.value() {
                EndpointEntry::Ready(ready)
                    if matches!(
                        &ready.endpoint.transport,
                        EndpointTransport::Source(source)
                            if source.owner.id == owner.id && source.score_retirement().is_some()
                    ) =>
                {
                    Some((
                        *entry.key(),
                        ready.owner.token,
                        ready.generation,
                        Arc::clone(&ready.endpoint),
                    ))
                }
                _ => None,
            })
            .collect()
    }

    pub(super) fn retire_source_neutral(&self, owner: &SourceOwner, no_reply: ScoreOutcome) {
        if !owner.start_retiring(SourceRetirement::Neutral(no_reply)) {
            return;
        }
        let stale = self.source_settlement_endpoints(owner);
        for (key, token, generation, endpoint) in stale {
            endpoint.finish_native_source(SourceRetirement::Neutral(no_reply));
            endpoint.finish_score(no_reply);
            self.retire_if_same(key, token, generation);
        }
    }

    fn fail_source(&self, owner: &SourceOwner, origin: FaultOrigin, error: Option<&io::Error>) {
        if !packet_binding_active(owner.packet_source.as_ref()) {
            self.retire_interrupted_source(owner);
            return;
        }
        let scope = error.map_or(DialFailureScope::Unattributed, |error| {
            dial_failure_scope(error)
        });
        if owner.start_retiring(SourceRetirement::Failure(origin.to_score_outcome(), scope)) {
            self.finish_source_failure(owner, origin, error);
        }
    }

    fn finish_source_failure(
        &self,
        owner: &SourceOwner,
        origin: FaultOrigin,
        error: Option<&io::Error>,
    ) {
        let terminal = self.terminal.load(Ordering::Acquire);
        let outcome = if terminal {
            ScoreOutcome::Shutdown
        } else {
            origin.to_score_outcome()
        };
        let scope = error.map_or(DialFailureScope::Unattributed, |error| {
            dial_failure_scope(error)
        });
        let stale = self.source_settlement_endpoints(owner);
        for (_, _, _, endpoint) in &stale {
            endpoint.finish_native_source(SourceRetirement::Failure(outcome, scope));
            endpoint.finish_score(outcome);
        }
        for (key, token, generation, _) in stale {
            self.retire_if_same(key, token, generation);
        }
        if !terminal {
            if let Some(evidence) = &owner.evidence
                && evidence.is_route()
            {
                if let Some(error) = error {
                    evidence.report_failure(error);
                }
                return;
            }
            // A dead shared association or a terminal send deadline belongs to the source,
            // not to its last view. QUIC stream resets do not prove carrier loss.
            let health = match origin {
                FaultOrigin::Ambiguous { .. }
                    if error.is_some_and(|error| {
                        !matches!(
                            owner._runtime.node.protocol(),
                            honk_config::types::NodeProtocol::Hysteria2
                                | honk_config::types::NodeProtocol::Tuic
                                | honk_config::types::NodeProtocol::Juicity
                        ) && (error.kind() == io::ErrorKind::TimedOut
                            || honk_outbound::proxy::packet_error_class(error)
                                == honk_outbound::proxy::PacketErrorClass::ConnectionDead)
                    }) =>
                {
                    FaultOrigin::NodeFault { episode: None }
                }
                _ => origin,
            };
            owner.alive_set.apply_bare_health_effect(
                owner.node_id,
                honk_outbound::alive::ProbeDomain::DataUdp,
                owner.health_family,
                health.bare_health_effect(),
            );
        }
    }
}
