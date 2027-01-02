//! UDP endpoint pool — NAT mapping and connection tracking for UDP relay.
//!
//! Each UDP connection (scope + packet lineage + client + destination)
//! gets a pooled endpoint that handles bidirectional forwarding and
//! NAT timeout management. Mirrors the Go `udp_endpoint_pool.go`.
//!
//! The pool is a [`DashMap`] so that per-packet lookups on the UDP fast path
//! only contend on a single shard instead of one global mutex.

#[cfg(test)]
use self::driver::TRANSPORT_SEND_TIMEOUT;
use crate::control::netstack::{AuxiliaryBindingRetired, AuxiliaryWork, SourceWork};
use crate::control::task_registry::TaskRegistry;
use crate::ebpf::UdpFlowOwner;
use crate::observe::meter::CoreFlowMeter;
use crate::stats::{ActiveConnectionGuard, OutboundTracker, StatsManager};
use bytes::Bytes;
use dashmap::DashMap;
use honk_datapath::ScopeId;
use honk_netstack::SourceContext;
use honk_outbound::group::ScoreOutcome;
use honk_outbound::proxy::AtomicDatagrams;
use honk_quota::{MemoryCharge, reserve_with_cap};
use parking_lot::Mutex;
pub(in crate::control) use source::UplinkStall;
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tracing::debug;

/// How an observed UDP connection ended.
#[cfg_attr(
    not(feature = "legacy-tc"),
    allow(
        dead_code,
        reason = "builds name only the outcomes their engine paths report"
    )
)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::control) enum UdpTerminal {
    PolicyBlock,
    IntentionalRetirement,
    ReplyIdle,
    Shutdown,
    CleanupFailed,
    ClientDeliveryFailed,
    Congestion,
    DriverCancelled,
    InitializerCancelled,
    InitializerFirstPacketMissing,
    InitializerQueueMissing,
    InternalAddressSkipped,
    LocalRefusal,
    NoAvailableCandidate,
    PacketRejected,
    QuicSniffIncomplete,
    ReplyFamilyMismatch,
    ReplySocketFailed,
    SetupFailed,
    SpecialAddressSkipped,
    TimeoutAfterReply,
    TimeoutBeforeReply,
    TransportError,
    TransportTimeout,
    UdpCommitFailed,
    UdpCommitTimeout,
    UdpPrepareFailed,
    UdpPrepareTimeout,
    WinnerBindCancelled,
    WinnerIneligible,
    DriverCompleted,
    KernelHandoff,
}

impl UdpTerminal {
    fn outcome(self) -> (crate::observe::vocab::ConnectionState, &'static str) {
        use crate::observe::vocab::ConnectionState::{Blocked, Closed, Failed, Unknown};
        match self {
            Self::PolicyBlock => (Blocked, "policy_block"),
            Self::IntentionalRetirement => (Closed, "intentional_retirement"),
            Self::ReplyIdle => (Closed, "reply_idle"),
            Self::Shutdown => (Closed, "shutdown"),
            Self::CleanupFailed => (Failed, "cleanup_failed"),
            Self::ClientDeliveryFailed => (Failed, "client_delivery_failed"),
            Self::Congestion => (Failed, "congestion"),
            Self::DriverCancelled => (Failed, "driver_cancelled"),
            Self::InitializerCancelled => (Failed, "initializer_cancelled"),
            Self::InitializerFirstPacketMissing => (Failed, "initializer_first_packet_missing"),
            Self::InitializerQueueMissing => (Failed, "initializer_queue_missing"),
            Self::InternalAddressSkipped => (Failed, "internal_address_skipped"),
            Self::LocalRefusal => (Failed, "local_refusal"),
            Self::NoAvailableCandidate => (Failed, "no_available_candidate"),
            Self::PacketRejected => (Failed, "packet_rejected"),
            Self::QuicSniffIncomplete => (Failed, "quic_sniff_incomplete"),
            Self::ReplyFamilyMismatch => (Failed, "reply_family_mismatch"),
            Self::ReplySocketFailed => (Failed, "reply_socket_failed"),
            Self::SetupFailed => (Failed, "setup_failed"),
            Self::SpecialAddressSkipped => (Failed, "special_address_skipped"),
            Self::TimeoutAfterReply => (Failed, "timeout_after_reply"),
            Self::TimeoutBeforeReply => (Failed, "timeout_before_reply"),
            Self::TransportError => (Failed, "transport_error"),
            Self::TransportTimeout => (Failed, "transport_timeout"),
            Self::UdpCommitFailed => (Failed, "udp_commit_failed"),
            Self::UdpCommitTimeout => (Failed, "udp_commit_timeout"),
            Self::UdpPrepareFailed => (Failed, "udp_prepare_failed"),
            Self::UdpPrepareTimeout => (Failed, "udp_prepare_timeout"),
            Self::WinnerBindCancelled => (Failed, "winner_bind_cancelled"),
            Self::WinnerIneligible => (Failed, "winner_ineligible"),
            Self::DriverCompleted => (Unknown, "driver_completed"),
            Self::KernelHandoff => (Unknown, "kernel_handoff"),
        }
    }
}

mod admission;
pub(super) mod budget;
#[cfg(packet_datapath)]
pub(crate) mod direct;
mod evidence;
mod foreign_reply;
mod observation;
mod retirement;
mod source;
#[cfg(test)]
mod source_quic_tests;
#[cfg(test)]
mod source_shared_tests;
#[cfg(all(test, feature = "rprx"))]
mod source_tests;
pub(in crate::control) use evidence::UdpTrafficEvidence;
use foreign_reply::ForeignReplySockets;
pub(in crate::control) use observation::EndpointObservation;
use retirement::{EndpointIoGuard, RetirementIo};
pub(crate) use retirement::{EndpointRemoval, RemovalReason};
pub(in crate::control) use source::{SharedSourceKey, SourceAttachment, SourcePreparation};
use source::{SourceEndpoint, SourceOwner, SourceRetirement, SourceScope};
#[cfg(feature = "udp-bench")]
#[doc(hidden)]
pub mod bench_support;
#[cfg(feature = "legacy-tc")]
pub(in crate::control) use admission::OwnedEnqueueError;
pub(in crate::control) use admission::{
    BoundPacket, DatagramPayload, EndpointReservation, FundedDatagram, QueuedDatagram, RawDnsRoute,
    UdpInitLease, queue_now,
};
use admission::{EndpointEntry, EndpointKey, FLOW_QUEUE_CAPACITY, GLOBAL_PAYLOAD_CAPACITY};
#[cfg(test)]
use admission::{ReservationGateHook, ReservationPublicationHook};

// A SourceWork keeps its original Stack alive through the auxiliary drain.
fn packet_binding_active(source: Option<&SourceWork>) -> bool {
    source.is_none_or(|source| source.owner().auxiliary_active())
}

fn is_auxiliary_retirement(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<AuxiliaryBindingRetired>())
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("{0}")]
struct LocalSendClosed(&'static str);

fn retired_send(source: Option<&SourceWork>, reason: &'static str) -> io::Error {
    if packet_binding_active(source) {
        io::Error::new(io::ErrorKind::ConnectionAborted, LocalSendClosed(reason))
    } else {
        io::Error::new(io::ErrorKind::ConnectionAborted, AuxiliaryBindingRetired)
    }
}

async fn run_while_bound(source: Option<&SourceWork>, run: impl Future<Output = ()>) -> bool {
    match source.map_or(Ok(None), |source| source.owner().auxiliary_work()) {
        Ok(None) => {
            run.await;
            true
        }
        Ok(Some(work)) => tokio::select! {
            biased;
            _ = work.cancelled() => false,
            () = run => true,
        },
        Err(_) => false,
    }
}

const DEFAULT_NAT_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard cap on pooled endpoints. A unique-tuple UDP flood must not be able
/// to grow the pool (and with it sockets, reply tasks and memory) without
/// bound — at the cap new mappings are refused and the datagram is dropped,
/// which UDP tolerates by design.
pub(crate) const MAX_ENDPOINTS: usize = 32_768;
/// Reply sockets budgeted per endpoint: its eager primary plus a share of the
/// process-wide foreign pool.
pub(in crate::control) const MAX_REPLY_SOCKETS_PER_ENDPOINT: usize = 8;
enum EndpointTransport {
    Flow(Arc<dyn honk_outbound::proxy::PacketTransport>),
    #[cfg(packet_datapath)]
    Direct(Arc<direct::Socket>),
    Source(SourceEndpoint),
}

#[cfg(all(feature = "embedded", packet_datapath))]
struct BareDirect {
    published: crate::control::PublishedGenerationHandle,
    policy: crate::control::published::WeakRoutingIdentity,
    mode: Option<(crate::mode::SharedModeState, u64)>,
    network: honk_outbound::util::NetworkEpoch,
    memory: std::sync::Weak<budget::EntryMemory>,
    pool: std::sync::Weak<UdpEndpointPool>,
}

/// A pooled UDP endpoint representing one NAT mapping.
pub struct UdpEndpoint {
    transport: EndpointTransport,
    #[cfg(all(feature = "embedded", packet_datapath))]
    bare_direct: Option<Box<BareDirect>>,
    packet_source: Option<SourceWork>,
    /// The relay target address (upstream proxy).
    pub relay_addr: SocketAddr,
    target_is_domain: bool,
    /// Retirement index for the bound node or a composed route's framing exit.
    node_id: uuid::Uuid,
    /// When this endpoint expires (monotonic nanos).
    expires_at: AtomicI64,
    /// Whether the endpoint has received at least one reply.
    reply_stamp: AtomicU64,
    valid_rx: AtomicBool,
    local_delivery_dropped: AtomicBool,
    has_sent_datagram: AtomicBool,
    reply_epoch: AtomicU64,
    reply_notify: Notify,
    /// Guard for the exactly-once first-reply metric.
    first_reply_recorded: AtomicBool,
    /// Bounds traffic-state lock acquisition to five times per second per endpoint.
    next_alive_report_at: AtomicI64,
    /// Creation time used for reply latency accounting.
    created_at: Instant,
    /// Reference count for active operations.
    ref_count: AtomicI64,
    /// Set when node retirement wins before a packet send starts.
    dead: AtomicBool,
    /// Funded receive slot width for private flow OOM eviction priority.
    receive_slots: AtomicU8,
    /// Serializes retirement with send and shared-reply admission.
    send_gate: Mutex<DeliveryState>,
    /// Ring buffer of peers we've sent packets to (for reply validation).
    pending_reply_peers: Mutex<[(SocketAddr, bool); 8]>,
    /// Next ring position to write.
    pending_reply_next: AtomicU64,
    /// Live byte counters shared with the clash-API tracker entry.
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    score_reporter: Option<CoreFlowMeter>,
    health_family: honk_outbound::alive::IpVersion,
    evidence: Option<Arc<UdpTrafficEvidence>>,
    #[cfg(test)]
    source_reply_hook: Mutex<Option<Arc<source::ReplyAdmissionHook>>>,
    tracker_id: Mutex<Option<uuid::Uuid>>,
    pub(in crate::control) native: EndpointObservation,
    retirement: EndpointIoGuard,
}

// A bare view has one reply producer. Never hold the gate across I/O.
#[derive(PartialEq)]
enum DeliveryState {
    Idle,
    Delivering,
    Evicting,
}

struct Delivery(Arc<UdpEndpoint>);

#[cfg(test)]
thread_local! {
    static RUN_EVENTS: [std::cell::Cell<usize>; 3] = Default::default();
}

impl Drop for Delivery {
    fn drop(&mut self) {
        *self.0.send_gate.lock() = DeliveryState::Idle;
    }
}

impl UdpEndpoint {
    fn begin_delivery(self: &Arc<Self>) -> io::Result<Delivery> {
        #[cfg(test)]
        RUN_EVENTS.with(|e| e[0].set(e[0].get() + 1));
        let mut state = self.send_gate.lock();
        if *state != DeliveryState::Idle || self.dead.load(Ordering::Acquire) {
            return Err(retired_send(self.packet_source(), "UDP reply retired"));
        }
        *state = DeliveryState::Delivering;
        Ok(Delivery(self.clone()))
    }

    pub fn new(
        proxy_socket: Arc<dyn honk_outbound::proxy::PacketTransport>,
        relay_addr: SocketAddr,
        node_id: uuid::Uuid,
    ) -> Self {
        Self::new_scored(
            proxy_socket,
            relay_addr,
            false,
            node_id,
            honk_outbound::alive::IpVersion::V4,
            None,
        )
    }

    pub fn new_scored(
        proxy_socket: Arc<dyn honk_outbound::proxy::PacketTransport>,
        relay_addr: SocketAddr,
        target_is_domain: bool,
        node_id: uuid::Uuid,
        health_family: honk_outbound::alive::IpVersion,
        score_reporter: Option<CoreFlowMeter>,
    ) -> Self {
        Self::new_inner(
            EndpointTransport::Flow(proxy_socket),
            relay_addr,
            target_is_domain,
            node_id,
            health_family,
            score_reporter,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) fn new_source_scored(
        attachment: SourceAttachment,
        target: SocketAddr,
        target_domain: Option<&str>,
        reply_socket: Arc<ReplySocket>,
        flow_tracker: Arc<OutboundTracker>,
        node_id: uuid::Uuid,
        health_family: honk_outbound::alive::IpVersion,
        score_reporter: Option<CoreFlowMeter>,
    ) -> Self {
        Self::new_inner(
            EndpointTransport::Source(SourceEndpoint::new(
                attachment,
                target,
                target_domain,
                reply_socket,
                flow_tracker,
            )),
            target,
            target_domain.is_some(),
            node_id,
            health_family,
            score_reporter,
        )
    }

    fn new_inner(
        transport: EndpointTransport,
        relay_addr: SocketAddr,
        target_is_domain: bool,
        node_id: uuid::Uuid,
        health_family: honk_outbound::alive::IpVersion,
        score_reporter: Option<CoreFlowMeter>,
    ) -> Self {
        let now = monotonic_nanos();
        Self {
            dead: AtomicBool::new(false),
            receive_slots: AtomicU8::new(1),
            transport,
            #[cfg(all(feature = "embedded", packet_datapath))]
            bare_direct: None,
            packet_source: None,
            relay_addr,
            target_is_domain,
            node_id,
            expires_at: AtomicI64::new(now + nanos_from_dur(DEFAULT_NAT_TIMEOUT)),
            reply_stamp: AtomicU64::new(0),
            valid_rx: AtomicBool::new(false),
            local_delivery_dropped: AtomicBool::new(false),
            has_sent_datagram: AtomicBool::new(false),
            reply_epoch: AtomicU64::new(0),
            reply_notify: Notify::new(),
            first_reply_recorded: AtomicBool::new(false),
            next_alive_report_at: AtomicI64::new(0),
            created_at: Instant::now(),
            ref_count: AtomicI64::new(1),
            send_gate: Mutex::new(DeliveryState::Idle),
            pending_reply_peers: Mutex::new(
                [(
                    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
                    false,
                ); 8],
            ),
            pending_reply_next: AtomicU64::new(0),
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            source_reply_hook: Mutex::new(None),
            tracker_id: Mutex::new(None),
            score_reporter,
            health_family,
            evidence: None,
            native: Default::default(),
            retirement: EndpointIoGuard(RetirementIo::new()),
        }
    }

    #[cfg(packet_datapath)]
    pub(in crate::control) fn new_direct(
        socket: Arc<direct::Socket>,
        node: uuid::Uuid,
        family: honk_outbound::alive::IpVersion,
        score: Option<CoreFlowMeter>,
    ) -> Self {
        let peer = socket.target();
        let endpoint = Self::new_inner(
            EndpointTransport::Direct(socket),
            peer,
            false,
            node,
            family,
            score,
        );
        endpoint.record_pending_reply_peer(peer);
        endpoint
    }

    pub(in crate::control) fn packet_source(&self) -> Option<&SourceWork> {
        self.packet_source
            .as_ref()
            .or_else(|| match &self.transport {
                EndpointTransport::Source(source) => source.packet_source(),
                _ => None,
            })
    }

    pub(super) fn set_receive_slots(&self, slots: u8) {
        self.receive_slots.store(slots, Ordering::Relaxed);
    }

    pub(super) fn receive_slots(&self) -> u8 {
        match &self.transport {
            EndpointTransport::Source(source) => source.receive_slots(),
            _ => self.receive_slots.load(Ordering::Relaxed),
        }
    }

    pub(in crate::control) fn bind_packet_source(
        &mut self,
        source: Option<SourceWork>,
    ) -> io::Result<()> {
        if let EndpointTransport::Source(owner) = &self.transport {
            if owner.packet_source().map(SourceWork::identity)
                != source.as_ref().map(SourceWork::identity)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP source context mismatch",
                ));
            }
            if source
                .as_ref()
                .is_none_or(|source| !source.has_gateway_process())
            {
                return Ok(());
            }
        }
        self.packet_source = source;
        Ok(())
    }

    pub(in crate::control) fn set_traffic_evidence(
        &mut self,
        evidence: Option<Arc<UdpTrafficEvidence>>,
    ) {
        self.evidence = evidence;
    }

    fn has_valid_rx(&self) -> bool {
        self.valid_rx.load(Ordering::Acquire)
    }

    fn idle_terminal(&self) -> UdpTerminal {
        if self.has_reply() {
            UdpTerminal::ReplyIdle
        } else if self.has_valid_rx() {
            UdpTerminal::TimeoutAfterReply
        } else {
            UdpTerminal::TimeoutBeforeReply
        }
    }

    fn finish_native_source(&self, retirement: SourceRetirement) {
        let outcome = match retirement {
            SourceRetirement::Neutral(ScoreOutcome::Timeout)
            | SourceRetirement::Failure(ScoreOutcome::Timeout, _) => self.idle_terminal(),
            SourceRetirement::Neutral(_) => UdpTerminal::IntentionalRetirement,
            SourceRetirement::Failure(ScoreOutcome::Io(io::ErrorKind::TimedOut), _) => {
                UdpTerminal::TransportTimeout
            }
            SourceRetirement::Failure(..) => UdpTerminal::TransportError,
        };
        self.native.finish(outcome);
    }

    /// Bind the clash-API tracker entry to this endpoint: the entry shares
    /// the endpoint's atomic counters, and `conn_id` is stored for removal.
    pub fn set_tracker(&self, conn_id: uuid::Uuid) {
        *self.tracker_id.lock() = Some(conn_id);
    }

    /// Counter clones for the tracker entry.
    pub fn byte_counters(&self) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        (self.upload.clone(), self.download.clone())
    }

    /// Count client→proxy bytes (lock-free).
    pub fn tracker_upload(&self, n: u64) {
        self.upload.fetch_add(n, Ordering::Relaxed);
    }

    /// Count proxy→client bytes (lock-free).
    pub fn tracker_download(&self, n: u64) {
        self.download.fetch_add(n, Ordering::Relaxed);
    }

    fn score_reply(&self, bytes: u64) {
        self.with_score(|reporter| reporter.datagram_rx(bytes));
    }

    fn with_score(&self, publish: impl FnOnce(&CoreFlowMeter)) {
        if let Some(reporter) = &self.score_reporter {
            UdpTrafficEvidence::publish_score(self.evidence.as_deref(), reporter, publish);
        }
    }

    fn terminal_score(&self, outcome: ScoreOutcome) -> ScoreOutcome {
        let outcome = match &self.transport {
            EndpointTransport::Source(source) if outcome != ScoreOutcome::Shutdown => {
                match source.score_retirement() {
                    Some(SourceRetirement::Neutral(_)) if self.has_reply() => ScoreOutcome::Success,
                    Some(SourceRetirement::Neutral(outcome)) => outcome,
                    Some(SourceRetirement::Failure(outcome, scope)) => {
                        self.score_failure(outcome, scope)
                    }
                    None => outcome,
                }
            }
            _ => outcome,
        };
        match outcome {
            ScoreOutcome::Timeout if self.has_reply() => ScoreOutcome::Success,
            ScoreOutcome::Timeout if self.has_valid_rx() => ScoreOutcome::Cancelled,
            _ => outcome,
        }
    }

    pub(crate) fn finish_score(&self, outcome: ScoreOutcome) {
        let Some(reporter) = &self.score_reporter else {
            return;
        };
        let outcome = self.terminal_score(outcome);
        UdpTrafficEvidence::publish_score(self.evidence.as_deref(), reporter, |reporter| {
            reporter.finish(outcome)
        });
    }

    fn score_failure(
        &self,
        outcome: ScoreOutcome,
        scope: honk_outbound::proxy::DialFailureScope,
    ) -> ScoreOutcome {
        self.evidence
            .as_ref()
            .map_or(outcome, |evidence| evidence.score_failure(outcome, scope))
    }

    /// Take the tracker connection id (on endpoint removal).
    pub fn take_tracker_id(&self) -> Option<uuid::Uuid> {
        self.tracker_id.lock().take()
    }

    pub fn is_expired(&self) -> bool {
        monotonic_nanos() > self.expires_at.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(in crate::control) fn expire_for_test(&self) {
        self.expires_at
            .store(monotonic_nanos() - 1, Ordering::Relaxed);
    }

    pub fn refresh(&self) {
        self.refresh_at(monotonic_nanos());
    }

    fn refresh_at(&self, now: i64) {
        // All endpoints use the same NAT offset, so ordering is last successful I/O.
        self.expires_at
            .fetch_max(now + nanos_from_dur(DEFAULT_NAT_TIMEOUT), Ordering::Relaxed);
    }

    pub fn mark_reply(&self) {
        self.mark_reply_at(monotonic_nanos(), 1, self.delivery_stamp());
    }

    fn delivery_stamp(&self) -> u64 {
        match &self.transport {
            EndpointTransport::Source(source) => source.reply_stamp(),
            _ => 1,
        }
    }

    fn mark_reply_at(&self, now: i64, count: usize, stamp: u64) {
        let first = self.reply_stamp.fetch_max(stamp, Ordering::AcqRel) == 0;
        if first && let Some(flow) = self.native.flow() {
            flow.transition(
                crate::observe::vocab::ConnectionState::Active,
                "client_delivery_succeeded",
                crate::observe::vocab::ConnectionMilestone::Unknown,
                Some(true),
            );
        }
        self.refresh_at(now);
        self.reply_epoch.fetch_add(count as u64, Ordering::Release);
        if first {
            self.reply_notify.notify_waiters();
        }
    }

    fn take_first_reply_metric(&self) -> Option<Duration> {
        if self.first_reply_recorded.load(Ordering::Acquire) {
            return None;
        }
        (!self.first_reply_recorded.swap(true, Ordering::AcqRel)).then(|| self.created_at.elapsed())
    }

    fn take_alive_report_slot_at(&self, now: i64) -> bool {
        if now < self.next_alive_report_at.load(Ordering::Relaxed) {
            return false;
        }
        self.next_alive_report_at.store(
            now + nanos_from_dur(TRAFFIC_ALIVE_REPORT_INTERVAL),
            Ordering::Relaxed,
        );
        true
    }

    pub fn has_reply(&self) -> bool {
        self.reply_stamp.load(Ordering::Acquire) != 0
    }

    pub fn release(&self) {
        self.ref_count.fetch_sub(1, Ordering::Relaxed);
    }

    fn retired(&self) -> bool {
        self.dead.load(Ordering::Acquire)
            || matches!(&self.transport, EndpointTransport::Source(view) if view.retired())
            || !packet_binding_active(self.packet_source())
    }

    pub fn kill(&self, fence_peer: bool) {
        // A retirement ordered before `begin_send_attempt` must prevent the
        // transport call; an attempt already admitted remains ambiguous.
        let mut state = self.send_gate.lock();
        if *state == DeliveryState::Evicting {
            // The shard already fenced I/O. Release the transport only outside it.
            *state = DeliveryState::Idle;
        } else if self.dead.load(Ordering::Acquire) {
            return;
        }
        match &self.transport {
            EndpointTransport::Source(source) => source.retire(&self.dead, fence_peer),
            #[cfg(packet_datapath)]
            EndpointTransport::Direct(socket) => {
                self.dead.store(true, Ordering::Release);
                socket.watch.wake();
            }
            _ => self.dead.store(true, Ordering::Release),
        }
    }

    fn begin_send_attempt(&self, first: bool) -> io::Result<()> {
        let _send_gate = self.send_gate.lock();
        if self.dead.load(Ordering::Acquire) {
            return Err(retired_send(
                self.packet_source(),
                "UDP endpoint was retired before transport send",
            ));
        }
        if first
            && !self.is_source()
            && self
                .evidence
                .as_ref()
                .is_some_and(|evidence| !evidence.current())
        {
            return Err(honk_outbound::proxy::PacketRejection::Cancelled.into());
        }
        Ok(())
    }

    fn flow_transport(&self) -> Option<&dyn honk_outbound::proxy::PacketTransport> {
        match &self.transport {
            EndpointTransport::Flow(transport) => Some(transport.as_ref()),
            _ => None,
        }
    }

    fn is_source(&self) -> bool {
        matches!(&self.transport, EndpointTransport::Source(_))
    }

    fn send_timeout(&self) -> Duration {
        match &self.transport {
            EndpointTransport::Flow(transport) => transport.send_timeout(),
            EndpointTransport::Source(source) => source.send_timeout(),
            #[cfg(packet_datapath)]
            EndpointTransport::Direct(_) => driver::TRANSPORT_SEND_TIMEOUT,
        }
    }

    fn send_timeout_is_congestion(&self) -> bool {
        self.packet_transport()
            .is_none_or(|p| p.send_timeout_is_congestion())
    }

    fn packet_transport(&self) -> Option<&dyn honk_outbound::proxy::PacketTransport> {
        match &self.transport {
            EndpointTransport::Flow(transport) => Some(transport.as_ref()),
            EndpointTransport::Source(source) => source.packet_transport(),
            #[cfg(packet_datapath)]
            EndpointTransport::Direct(_) => None,
        }
    }

    pub(in crate::control) fn executor_name(&self) -> &'static str {
        match self.transport {
            EndpointTransport::Flow(_) => "flow_driver",
            EndpointTransport::Source(_) => "shared_source",
            #[cfg(packet_datapath)]
            EndpointTransport::Direct(_) => "queue_direct",
        }
    }
    fn atomic_datagrams(&self) -> Option<&dyn AtomicDatagrams> {
        match &self.transport {
            EndpointTransport::Source(s) => s.atomic_datagrams(),
            _ => None,
        }
    }

    #[cfg(test)]
    async fn send_packet(&self, data: &[u8], confirmed: bool) -> io::Result<()> {
        self.send_packet_with_admission(data, confirmed, None, &mut None)
            .await
            .map(|_| ())
    }

    fn record_send_start(&self) -> bool {
        !self.has_sent_datagram.load(Ordering::Relaxed)
            && self
                .score_reporter
                .as_ref()
                .is_some_and(CoreFlowMeter::has_score)
    }

    async fn send_packet_with_admission<'a>(
        &'a self,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&AtomicBool>,
        attempt: &mut Option<honk_outbound::proxy::QuicSendAttempt<'a>>,
    ) -> io::Result<Option<Instant>> {
        #[cfg(all(test, feature = "embedded", target_os = "linux"))]
        if let Some(error) = crate::control::packet_endpoint::tests::udp::unreachable::send_error(
            self.relay_addr,
            self.executor_name(),
            &[data],
        ) {
            return Err(honk_outbound::socket_error::PhysicalSocketError::annotate(
                self.relay_addr.ip(),
                error,
            ));
        }
        let operation = async {
            match &self.transport {
                #[cfg(packet_datapath)]
                EndpointTransport::Direct(_) => {
                    unreachable!("queue-owned Direct has one synchronous sender")
                }
                EndpointTransport::Flow(transport) if confirmed => {
                    if let Some(evidence) = self
                        .evidence
                        .as_ref()
                        .filter(|evidence| evidence.is_route())
                    {
                        let current = || !self.dead.load(Ordering::Acquire) && evidence.current();
                        return transport
                            .send_packet_checked(data, &current)
                            .await
                            .map(|()| None);
                    }
                    transport.send_packet_confirmed(data).await.map(|()| None)
                }
                EndpointTransport::Flow(transport) => {
                    transport.send_packet(data).await.map(|()| None)
                }
                EndpointTransport::Source(source) => {
                    source
                        .send(
                            self,
                            source.lock_sender().await,
                            data,
                            confirmed,
                            admitted,
                            attempt,
                        )
                        .await
                }
            }
        };
        if !self.is_source()
            && let Some(observer) = self.native.observer()
        {
            return observer.scope(operation).await;
        }
        operation.await
    }

    fn fail_source(&self, error: &io::Error) {
        if let EndpointTransport::Source(source) = &self.transport {
            source.fail(error);
        }
    }

    fn source_uplink_stall(&self) -> Option<&UplinkStall> {
        match &self.transport {
            EndpointTransport::Source(source)
                if source
                    .packet_transport()
                    .is_none_or(|t| t.quic_path().is_none()) =>
            {
                Some(source.uplink_stall())
            }
            _ => None,
        }
    }

    fn source_flow_idle_expired(&self) {
        if let EndpointTransport::Source(source) = &self.transport {
            source.flow_idle_expired();
        }
    }

    #[cfg(all(test, feature = "rprx"))]
    fn source_owner_id(&self) -> Option<u64> {
        match &self.transport {
            EndpointTransport::Source(source) => Some(source.owner_id()),
            _ => None,
        }
    }

    fn commit_source_binding(&self, endpoint_permit: OwnedSemaphorePermit) -> bool {
        match &self.transport {
            EndpointTransport::Source(source) => source.commit_binding(endpoint_permit),
            _ => {
                drop(endpoint_permit);
                false
            }
        }
    }

    fn begin_source_reply(&self, owner_id: u64) -> bool {
        match &self.transport {
            EndpointTransport::Source(source) => source.reply_admitted(owner_id),
            _ => false,
        }
    }

    fn source_view(&self) -> &source::SourceEndpoint {
        let EndpointTransport::Source(view) = &self.transport else {
            unreachable!("not a UDP source")
        };
        view
    }
    fn source_reply_socket(&self) -> &Arc<ReplySocket> {
        self.source_view().reply_socket()
    }

    fn record_source_reply(&self, len: u64) {
        self.tracker_download(len);
        self.score_reply(len);
        if let EndpointTransport::Source(source) = &self.transport {
            source.record_reply(len);
        }
    }

    #[cfg(all(test, feature = "rprx"))]
    fn mark_source_send_active_for_test(&self) {
        let EndpointTransport::Source(source) = &self.transport else {
            panic!("test endpoint is not source-bound");
        };
        source.mark_send_active_for_test();
    }

    pub fn ref_count(&self) -> i64 {
        self.ref_count.load(Ordering::Relaxed)
    }

    /// Record a peer we've sent a packet to (for reply validation).
    ///
    /// Stores the peer address in a ring buffer. Transports without an
    /// explicit full-cone capability accept replies only from these peers.
    pub fn record_pending_reply_peer(&self, peer: SocketAddr) {
        let mut ring = self.pending_reply_peers.lock();
        let next = self.pending_reply_next.fetch_add(1, Ordering::Relaxed) as usize % 8;
        ring[next] = (peer, true);
    }

    /// Validate that a reply peer is expected for a fixed-peer transport.
    pub fn validate_reply_peer(&self, peer: SocketAddr) -> bool {
        self.pending_reply_peers
            .lock()
            .iter()
            .any(|(addr, valid)| *valid && *addr == peer)
    }
}

/// Creates a reply transport for the supplied scope, address and original packet source.
/// The pool reserves descriptor credit before invoking FD-using factories.
pub(super) trait UdpReplySocketFactory: Send + Sync + std::fmt::Debug {
    fn create(
        &self,
        scope: ScopeId,
        source: SocketAddr,
        packet_source: Option<&SourceWork>,
    ) -> io::Result<ReplySocketFd>;

    /// False only when creation and transport lifetime require no socket FD.
    fn uses_fd(&self) -> bool {
        true
    }
}

pub(super) struct ReplySocket {
    scope: ScopeId,
    packet_source: Option<SourceContext>,
    socket: ReplySocketFd,
    _permit: Option<OwnedSemaphorePermit>,
}

#[derive(Debug)]
pub(super) enum ReplySocketFd {
    Kernel(UdpSocket),
    Packet(crate::control::netstack::DatagramSender),
    #[cfg(test)]
    Untracked(Arc<UdpSocket>),
}

impl ReplySocket {
    fn create(
        factory: &dyn UdpReplySocketFactory,
        slots: &Arc<Semaphore>,
        scope: ScopeId,
        source: SocketAddr,
        packet_source: Option<&SourceWork>,
    ) -> io::Result<Self> {
        let permit = if factory.uses_fd() {
            Some(Arc::clone(slots).try_acquire_owned().map_err(|_| {
                io::Error::new(io::ErrorKind::WouldBlock, "UDP reply socket capacity")
            })?)
        } else {
            None
        };
        if packet_source.is_some_and(|source| source.scope() != scope) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP reply source belongs to another scope",
            ));
        }
        let socket = factory.create(scope, source, packet_source)?;
        if let ReplySocketFd::Packet(sender) = &socket
            && (sender.scope() != scope
                || sender.source_context() != packet_source.and_then(SourceWork::optional_context))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP reply sender does not match the original scope and source",
            ));
        }
        Ok(Self {
            scope,
            packet_source: packet_source.and_then(SourceWork::optional_context),
            socket,
            _permit: permit,
        })
    }

    pub(super) fn scope(&self) -> ScopeId {
        self.scope
    }

    pub(super) async fn send_to(&self, payload: &[u8], client: SocketAddr) -> io::Result<usize> {
        match &self.socket {
            ReplySocketFd::Kernel(socket) => socket.send_to(payload, client).await,
            ReplySocketFd::Packet(sender) => sender.send_to(payload, client).await,
            #[cfg(test)]
            ReplySocketFd::Untracked(socket) => socket.send_to(payload, client).await,
        }
    }

    async fn send_batch(
        &self,
        payloads: &[&[u8]],
        client: SocketAddr,
        sent: &Mutex<super::netstack::BatchSend>,
        suffix_current: &(dyn Fn() -> bool + Sync),
    ) -> io::Result<()> {
        let socket = match &self.socket {
            ReplySocketFd::Packet(sender) => {
                return sender
                    .send_batch_checked(payloads, client, sent, suffix_current)
                    .await;
            }
            ReplySocketFd::Kernel(socket) => socket,
            #[cfg(test)]
            ReplySocketFd::Untracked(socket) => socket.as_ref(),
        };
        for (i, &payload) in payloads.iter().enumerate() {
            if i != 0 && !suffix_current() {
                break;
            }
            let n = socket.send_to(payload, client).await?;
            let mut sent = sent.lock();
            sent.accepted += 1;
            sent.bytes += n;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::control) async fn loopback(scope: ScopeId) -> Arc<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Arc::new(Self::untracked(scope, Arc::new(socket)))
    }

    #[cfg(test)]
    fn untracked(scope: ScopeId, socket: Arc<UdpSocket>) -> Self {
        Self {
            scope,
            packet_source: None,
            socket: ReplySocketFd::Untracked(socket),
            _permit: None,
        }
    }
}

#[derive(Debug)]
struct SystemUdpReplySocketFactory;

impl UdpReplySocketFactory for SystemUdpReplySocketFactory {
    fn create(
        &self,
        scope: ScopeId,
        source: SocketAddr,
        packet_source: Option<&SourceWork>,
    ) -> io::Result<ReplySocketFd> {
        if scope != ScopeId::HOST || packet_source.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel UDP reply sockets require the HOST scope",
            ));
        }
        super::new_udp_reply_socket(source).map(ReplySocketFd::Kernel)
    }
}

pub(in crate::control) struct UdpShutdown {
    pub joined: bool,
    pub graceful: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct ReplyIdle {
    pub unreplied: Duration,
    pub replied: Duration,
}

impl ReplyIdle {
    fn window(bare: Option<Self>, replied: bool) -> Duration {
        match bare {
            Some(idle) if replied => idle.replied,
            Some(idle) => idle.unreplied,
            None => driver::REPLY_IDLE_TIMEOUT,
        }
    }
}

/// Pool state is a single entry per scope, packet lineage and tuple: Initializing, Ready, or
/// the exact Retiring identity that fences reuse until cleanup is acknowledged.
pub struct UdpEndpointPool {
    bare_idle: Option<ReplyIdle>,
    eviction: Mutex<()>,
    endpoints: DashMap<EndpointKey, EndpointEntry>,
    endpoint_slots: Arc<Semaphore>,
    global_payload_bytes: Arc<Semaphore>,
    /// Every reply socket: primaries and the process-wide foreign pool.
    foreign_replies: Arc<ForeignReplySockets>,
    sources: DashMap<SourceScope, Arc<SourceOwner>>,
    source_slots: Arc<Semaphore>,
    next_source_owner: AtomicU64,
    #[cfg(packet_datapath)]
    native_peers: std::sync::atomic::AtomicU32,
    source_tasks: Mutex<TaskRegistry>,
    source_changed: Notify,
    /// Linearizes finalized-node binding against node-death scans. Without
    /// this gate a scan can observe an unbound initializer, then binding can
    /// publish a dead winner after the scan has passed.
    node_binding_gate: Mutex<()>,
    /// Monotonic per-reservation incarnation; used only for map ownership.
    next_generation: AtomicU64,
    /// Serializes initializer publication, cancellation bumps, and Ready
    /// commits. Reservations and commits take a map entry before this gate;
    /// cancellation takes only this gate. It is never held across await.
    initialization_epoch: Mutex<u64>,
    cancel_epoch: watch::Sender<u64>,
    active_initializers: AtomicUsize,
    initializers_empty: Notify,
    terminal: AtomicBool,
    slow_tasks: Mutex<TaskRegistry>,
    drivers: Mutex<TaskRegistry>,
    /// Sink notified whenever an endpoint is removed; the control plane uses
    /// it to retire conntrack and tracker state exactly once.
    remove_sink: Mutex<Option<tokio::sync::mpsc::Sender<EndpointRemoval>>>,
    /// Bounded compensation for removals observed while the sink is full.
    removal_dirty: Mutex<HashSet<EndpointRemoval>>,
    active_retirements: AtomicUsize,
    retirements_empty: Notify,
    /// Test-only synchronous barrier at the historical publication point.
    /// It makes the cancellation linearization regression reproducible
    /// without introducing an await into reservation.
    #[cfg(test)]
    reservation_publication_hook: Mutex<Option<Arc<ReservationPublicationHook>>>,
    #[cfg(test)]
    reservation_gate_hook: Mutex<Option<Arc<ReservationGateHook>>>,
    memory_budget: Option<Arc<honk_quota::MemoryBudget>>,
    pub(in crate::control) live_cap: Option<Arc<honk_quota::MemoryBudget>>,
    metadata_slots: Option<Arc<Semaphore>>,
    completed_tasks: Option<Arc<AtomicUsize>>,
    _map_memory: Option<honk_quota::MemoryReservation>,
}

impl UdpEndpointPool {
    /// Construct a max-capacity pool for tests and standalone callers.
    pub fn new() -> Self {
        Self::with_capacity_limit(MAX_ENDPOINTS)
    }

    /// Construct a pool with an explicit endpoint cap.
    pub fn with_capacity_limit(capacity_limit: usize) -> Self {
        Self::with_reply_socket_factory(
            capacity_limit.min(MAX_ENDPOINTS),
            Arc::new(SystemUdpReplySocketFactory),
        )
    }

    /// The primary reply transport is created before the driver starts; foreign
    /// reply sources use the same factory lazily through the shared pool.
    pub(super) fn with_reply_socket_factory(
        capacity_limit: usize,
        reply_socket_factory: Arc<dyn UdpReplySocketFactory>,
    ) -> Self {
        Self::build_pool((capacity_limit, None), reply_socket_factory, None)
    }

    fn build_pool(
        (capacity_limit, bare_idle): (usize, Option<ReplyIdle>),
        reply_socket_factory: Arc<dyn UdpReplySocketFactory>,
        memory: Option<budget::PoolMemory>,
    ) -> Self {
        let accounted = memory.is_some();
        let (
            memory_budget,
            live_cap,
            metadata_slots,
            completed_tasks,
            map_memory,
            source_tasks,
            drivers,
            slow_tasks,
        ) = match memory {
            Some(memory) => (
                Some(memory.budget),
                Some(memory.live_cap),
                Some(memory.slots),
                Some(memory.completed_tasks),
                Some(memory.maps),
                memory.source_tasks,
                memory.drivers,
                memory.slow_tasks,
            ),
            None => (
                None,
                None,
                None,
                None,
                None,
                TaskRegistry::default(),
                TaskRegistry::default(),
                TaskRegistry::default(),
            ),
        };
        let (cancel_epoch, _) = watch::channel(0u64);
        let shards = budget::map_shards(capacity_limit);
        Self {
            bare_idle,
            eviction: Mutex::new(()),
            endpoints: if accounted {
                DashMap::with_shard_amount(shards)
            } else {
                DashMap::new()
            },
            endpoint_slots: Arc::new(Semaphore::new(capacity_limit)),
            global_payload_bytes: Arc::new(Semaphore::new(GLOBAL_PAYLOAD_CAPACITY)),
            foreign_replies: Arc::new(ForeignReplySockets::new(
                capacity_limit,
                reply_socket_factory,
            )),
            sources: if accounted {
                DashMap::with_shard_amount(shards)
            } else {
                DashMap::new()
            },
            source_slots: Arc::new(Semaphore::new(capacity_limit)),
            next_source_owner: AtomicU64::new(1),
            #[cfg(packet_datapath)]
            native_peers: Default::default(),
            source_tasks: Mutex::new(source_tasks),
            source_changed: Notify::new(),
            node_binding_gate: Mutex::new(()),
            next_generation: AtomicU64::new(1),
            initialization_epoch: Mutex::new(0),
            cancel_epoch,
            active_initializers: AtomicUsize::new(0),
            initializers_empty: Notify::new(),
            terminal: AtomicBool::new(false),
            slow_tasks: Mutex::new(slow_tasks),
            drivers: Mutex::new(drivers),
            remove_sink: Mutex::new(None),
            removal_dirty: Mutex::new(HashSet::new()),
            active_retirements: AtomicUsize::new(0),
            retirements_empty: Notify::new(),
            #[cfg(test)]
            reservation_publication_hook: Mutex::new(None),
            #[cfg(test)]
            reservation_gate_hook: Mutex::new(None),
            memory_budget,
            live_cap,
            metadata_slots,
            completed_tasks,
            _map_memory: map_memory,
        }
    }

    pub(in crate::control) fn packet_memory_budget(
        &self,
    ) -> Option<&Arc<honk_quota::MemoryBudget>> {
        self.memory_budget.as_ref()
    }

    pub(in crate::control) fn with_packet_reply_factory(
        udp: (usize, Option<ReplyIdle>),
        factory: Arc<dyn UdpReplySocketFactory>,
        budget: Arc<honk_quota::MemoryBudget>,
    ) -> io::Result<Self> {
        let memory = budget::PoolMemory::new(udp.0, budget)?;
        Ok(Self::build_pool(udp, factory, Some(memory)))
    }

    pub(super) fn create_reply_socket(
        &self,
        scope: ScopeId,
        source: SocketAddr,
        packet_source: Option<&SourceWork>,
    ) -> io::Result<ReplySocket> {
        self.foreign_replies
            .create_primary(scope, source, packet_source)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.endpoints.len()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    pub(in crate::control) fn contains(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        packet_lineage: Option<NonZeroU64>,
    ) -> bool {
        self.endpoints
            .contains_key(&EndpointKey::new(scope, client, dst, packet_lineage))
    }

    #[cfg(any(target_os = "linux", test))]
    pub(in crate::control) fn retains_udp_flow(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> bool {
        self.contains(scope, client, destination, None)
            || self
                .sources
                .iter()
                .any(|owner| owner.delivering_foreign_reply(scope, client, destination))
    }

    #[cfg(test)]
    pub(in crate::control) fn retains_source(
        &self,
        scope: ScopeId,
        address: std::net::IpAddr,
    ) -> bool {
        self.endpoints
            .iter()
            .any(|entry| entry.key().scope == scope && entry.key().client_ip() == address)
            || self
                .sources
                .iter()
                .any(|entry| entry.key().owns_client(scope, address))
    }

    #[cfg(test)]
    fn is_terminal(&self) -> bool {
        self.terminal.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn slow_task_count(&self) -> usize {
        self.slow_tasks.lock().len()
    }

    #[cfg(test)]
    fn driver_count(&self) -> usize {
        self.drivers.lock().len()
    }
}

impl Default for UdpEndpointPool {
    fn default() -> Self {
        Self::new()
    }
}

mod driver;

#[cfg(test)]
use driver::score_driver_outcome;
use driver::{
    DRIVER_ABORT_TIMEOUT, DRIVER_SHUTDOWN_TIMEOUT, TRAFFIC_ALIVE_REPORT_INTERVAL,
    join_registered_tasks, monotonic_nanos, nanos_from_dur,
};
#[cfg(test)]
use driver::{
    REPLY_IDLE_TIMEOUT, ReplyIdleTimeout, UdpDriverContext, UdpDriverStart, run_endpoint_driver,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
fn host_packet_scope() -> (
    crate::control::netstack::PacketScope,
    crate::control::netstack::PacketOwner,
) {
    let mut config = honk_netstack::Config::new([91; 32]);
    config.mode = honk_netstack::Mode::Transparent {
        exclude: Default::default(),
    };
    config.max_flows = 4;
    config.mtu = 1280;
    config.memory_limit = 2 << 20;
    config.tcp_rcv_buf_max = 4096;
    config.tcp_snd_buf_max = 8192;
    let (scope, owner) = crate::control::netstack::PacketScope::new(
        config,
        honk_quota::MemoryBudget::new(32 << 20),
        crate::control::netstack::RuntimeLimits {
            max_slots: 4,
            control_frames: 2,
            bulk_frames: 2,
            max_waiters: 4,
        },
        Instant::now(),
    )
    .unwrap();
    scope.prepare_host().unwrap();
    (scope, owner)
}

#[cfg(test)]
fn host_facts(cookie: u64, mark: u32) -> honk_ebpf_common::host::HostSourceFacts {
    honk_ebpf_common::host::HostSourceFacts {
        netns_cookie: 1,
        attachment: 2,
        socket_cookie: cookie,
        return_generation: 3,
        output_ifindex: 4,
        skb_mark: mark,
        socket_mark: 0,
        pid: 0,
        pname: [0; 16],
        flags: 1,
        stage: 1,
        family: libc::AF_INET as u16,
        operation_incarnation: 1,
    }
}
