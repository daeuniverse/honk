//! Source-owned, optional evidence for one observed business operation.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use uuid::Uuid;

/// A closed vocabulary with one spelling per variant.
#[doc(hidden)]
#[macro_export]
macro_rules! wire_enum {
    ($(#[$meta:meta])* $vis:vis enum $name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        $vis enum $name { $($variant),+ }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire),+ }
            }
        }
    };
}

wire_enum! {
    /// Progress a source reports once per business context.
    pub enum Milestone {
        TransportReady => "transport_ready",
        TargetRequestSent => "target_request_sent",
        TargetConfirmed => "target_confirmed",
    }
}

impl Milestone {
    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

wire_enum! {
    pub enum TransportStatus {
        Started => "started",
        Succeeded => "succeeded",
        Failed => "failed",
        Cancelled => "cancelled",
    }
}

wire_enum! {
    pub enum ResolutionLocation {
        Unknown => "unknown",
        Local => "local",
        Reused => "reused",
        OriginalIp => "original_ip",
        NotApplicable => "not_applicable",
    }
}

wire_enum! {
    pub enum TransportError {
        Cancelled => "cancelled",
        Timeout => "timeout",
        ConnectionRefused => "connection_refused",
        ConnectFailed => "connect_failed",
        QuicConnectFailed => "quic_connect_failed",
        QuicConnectTimeout => "quic_connect_timeout",
        UdpSocketFailed => "udp_socket_failed",
    }
}

wire_enum! {
    /// Why evidence is incomplete; recorders fold these into trace flags.
    pub enum GapReason {
        NotInstrumented => "not_instrumented",
        StartedLate => "started_late",
        BufferOverflow => "buffer_overflow",
        Redacted => "redacted",
        SharedDialContinuesAfterWaiter => "shared_dial_continues_after_waiter",
        RetirementOwnerLost => "retirement_owner_lost",
    }
}

wire_enum! {
    /// A session-level step: each variant fixes its wire reason and error.
    pub enum SessionEvent {
        OpenStarted => "session_open_started",
        OpenSucceeded => "session_open_succeeded",
        OpenRefused => "session_open_refused",
        OpenDraining => "session_open_draining",
        OpenFailed => "session_open_failed",
        OpenCancelled => "session_open_cancelled",
        OpenCapacity => "session_open_capacity",
        DnsResponseTruncatedTcpFallback => "dns_response_truncated_tcp_fallback",
        DnsSessionReadySucceeded => "dns_session_ready_succeeded",
        DnsSessionAcquired => "dns_session_acquired",
        DnsSessionReadyFailed => "dns_session_ready_failed",
        DnsSessionReadyRefused => "dns_session_ready_failed",
        DnsSessionReadyCancelled => "dns_session_ready_cancelled",
        DnsSessionRetryStarted => "dns_session_retry_started",
    }
}

impl SessionEvent {
    pub const fn reason(self) -> &'static str {
        self.as_str()
    }

    pub const fn error(self) -> Option<&'static str> {
        match self {
            Self::OpenRefused => Some("refused"),
            Self::OpenDraining => Some("draining"),
            Self::OpenFailed => Some("session"),
            Self::OpenCancelled | Self::DnsSessionReadyCancelled => Some("cancelled"),
            Self::OpenCapacity => Some("capacity"),
            Self::DnsSessionReadyFailed => Some("upstream_failed"),
            Self::DnsSessionReadyRefused => Some("local_refusal"),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowContext {
    pub flow_id: Uuid,
    pub generation: u64,
    pub attempt_id: Option<Uuid>,
    pub lookup_id: Option<Uuid>,
    pub dns_purpose: &'static str,
}

type ObserverCallback = dyn Fn(FlowContext, FlowEvent) + Send + Sync;

pub struct ObserverBinding(Arc<parking_lot::Mutex<Option<FlowObserver>>>);

impl Drop for ObserverBinding {
    fn drop(&mut self) {
        self.0.lock().take();
    }
}

#[derive(Clone)]
pub struct FlowObserver {
    context: FlowContext,
    callback: Arc<ObserverCallback>,
    milestones: Arc<std::sync::atomic::AtomicU8>,
    /// Milestones this view drops before they reach the shared once-state.
    dropped: u8,
}

impl std::fmt::Debug for FlowObserver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FlowObserver")
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

impl FlowObserver {
    pub fn new(
        context: FlowContext,
        callback: Arc<dyn Fn(FlowContext, FlowEvent) + Send + Sync>,
    ) -> Self {
        Self {
            context,
            callback,
            milestones: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            dropped: 0,
        }
    }

    pub fn context(&self) -> FlowContext {
        self.context
    }

    pub fn with_context(&self, context: FlowContext) -> Self {
        if context == self.context {
            return self.clone();
        }
        Self {
            dropped: self.dropped,
            ..Self::new(context, Arc::clone(&self.callback))
        }
    }

    /// Retained carrier work can forward facts only during the originating request.
    pub fn detachable(&self) -> (Self, ObserverBinding) {
        let target = Arc::new(parking_lot::Mutex::new(Some(self.clone())));
        let binding = ObserverBinding(target.clone());
        (
            Self {
                callback: Arc::new(move |context, event| {
                    if let Some(source) = target.lock().as_ref() {
                        if context == source.context
                            && let FlowEvent::Milestone { milestone } = event
                        {
                            source.milestone_once(milestone);
                        } else {
                            (source.callback)(context, event);
                        }
                    }
                }),
                milestones: Default::default(),
                ..self.clone()
            },
            binding,
        )
    }

    pub(crate) fn attached(&self, server_addr: Option<SocketAddr>) {
        self.publish(FlowEvent::TransportAttached {
            server_addr,
            resolution_location: ResolutionLocation::Unknown,
        });
    }

    /// Callbacks must remain bounded, synchronous and non-reentrant, with no I/O.
    pub fn publish(&self, event: FlowEvent) {
        if let FlowEvent::Milestone { milestone } = event
            && self.dropped & milestone.bit() != 0
        {
            return;
        }
        (self.callback)(self.context, event);
    }

    pub fn milestone_once(&self, milestone: Milestone) {
        let bit = milestone.bit();
        if self.dropped & bit != 0
            || self.milestones.load(std::sync::atomic::Ordering::Relaxed) & bit != 0
        {
            return;
        }
        if self
            .milestones
            .fetch_or(bit, std::sync::atomic::Ordering::Relaxed)
            & bit
            == 0
        {
            (self.callback)(self.context, FlowEvent::Milestone { milestone });
        }
    }

    pub fn scope<F: Future>(&self, future: F) -> impl Future<Output = F::Output> + use<F> {
        scope(Some(self.clone()), future)
    }

    pub fn sync_scope<T>(&self, build: impl FnOnce() -> T) -> T {
        FLOW_OBSERVER.sync_scope(Some(self.clone()), build)
    }
}

tokio::task_local! {
    static FLOW_OBSERVER: Option<FlowObserver>;
    static SUPPRESSED: bool;
}

pub fn current() -> Option<FlowObserver> {
    if is_suppressed() {
        return None;
    }
    FLOW_OBSERVER.try_with(Clone::clone).ok().flatten()
}

pub(crate) fn target_observer() -> Option<FlowObserver> {
    current().filter(|flow| flow.dropped & Milestone::TargetRequestSent.bit() == 0)
}

pub(crate) fn is_suppressed() -> bool {
    SUPPRESSED
        .try_with(|suppressed| *suppressed)
        .unwrap_or(false)
}

pub(crate) fn scope<F: Future>(
    observer: Option<FlowObserver>,
    future: F,
) -> impl Future<Output = F::Output> {
    FLOW_OBSERVER.scope(observer, future)
}

pub fn without<F: Future>(future: F) -> impl Future<Output = F::Output> {
    SUPPRESSED.scope(true, scope(None, future))
}

/// Run a proxy chain hop other than the last. Its target is the next hop's
/// server, so its target milestones are dropped; transport events and
/// `TransportReady` still reach the flow, deduplicated with the other hops.
pub(crate) fn without_target_milestones<F: Future>(future: F) -> impl Future<Output = F::Output> {
    let observer = current().map(|flow| FlowObserver {
        dropped: flow.dropped
            | Milestone::TargetRequestSent.bit()
            | Milestone::TargetConfirmed.bit(),
        ..flow
    });
    scope(observer, future)
}

pub fn milestone(milestone: Milestone) {
    if let Some(observer) = current() {
        observer.milestone_once(milestone);
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "Synchronous callbacks avoid a separate allocation for every DNS event"
)]
#[derive(Debug)]
pub enum FlowEvent {
    Transport {
        attempt_id: Uuid,
        server_addr: Option<SocketAddr>,
        status: TransportStatus,
        resolution_location: ResolutionLocation,
        error: Option<TransportError>,
    },
    TransportAttached {
        server_addr: Option<SocketAddr>,
        resolution_location: ResolutionLocation,
    },
    Milestone {
        milestone: Milestone,
    },
    Session(SessionEvent),
    Dns(DnsLookup),
    Gap(GapReason),
}

#[derive(Clone, Debug)]
pub struct DnsLookup {
    pub lookup_id: Uuid,
    pub parent_lookup_id: Option<Uuid>,
    pub attempt_id: Option<Uuid>,
    pub purpose: &'static str,
    pub name: String,
    pub qtype: String,
    pub source: &'static str,
    pub upstream_transport: Option<&'static str>,
    pub carrier_transport: Option<&'static str>,
    pub cache: &'static str,
    pub cache_entry_id: Option<String>,
    pub upstream: Option<String>,
    pub route_evaluation_ids: Vec<String>,
    pub status: &'static str,
    pub addresses: Vec<IpAddr>,
    pub selected_ip: Option<IpAddr>,
    pub error: Option<&'static str>,
}

/// Lookup facts captured by this resolution operation, never recovered by name.
pub struct LookupSelection {
    observer: FlowObserver,
    lookups: Arc<parking_lot::Mutex<Vec<(FlowContext, DnsLookup)>>>,
}

impl LookupSelection {
    pub fn selected_ip(&self, ip: IpAddr) {
        let (selected, ambiguous) = {
            let lookups = self.lookups.lock();
            let mut matches = lookups
                .iter()
                .filter(|(_, lookup)| lookup.addresses.contains(&ip));
            let selected = matches.next();
            let ambiguous = selected.is_some_and(|(_, selected)| {
                matches.any(|(_, other)| other.lookup_id != selected.lookup_id)
            });
            (selected.cloned(), ambiguous)
        };
        if ambiguous {
            self.observer.publish(FlowEvent::Gap(
                crate::runtime::flow_observation::GapReason::NotInstrumented,
            ));
            return;
        }
        if let Some((context, mut lookup)) = selected {
            lookup.selected_ip = Some(ip);
            (self.observer.callback)(context, FlowEvent::Dns(lookup));
        }
    }
}

/// Preserve source identity until a consumer chooses an address from the result.
pub async fn observe_resolution<F: Future>(future: F) -> (F::Output, Option<LookupSelection>) {
    let future = std::pin::pin!(future);
    let Some(observer) = current() else {
        return (future.await, None);
    };
    let context = observer.context();
    let lookups = Arc::new(parking_lot::Mutex::new(
        Vec::<(FlowContext, DnsLookup)>::new(),
    ));
    let captured = Arc::clone(&lookups);
    let output = observer.clone();
    let mut nested = FlowObserver::new(
        context,
        Arc::new(move |source, event| {
            if let FlowEvent::Dns(lookup) = &event
                && lookup.parent_lookup_id == context.lookup_id
                && lookup.purpose == context.dns_purpose
                && lookup.selected_ip.is_none()
                && !lookup.addresses.is_empty()
            {
                let overflow = {
                    let mut captured = captured.lock();
                    if captured.len() == 4 || lookup.addresses.len() > 32 {
                        true
                    } else {
                        captured.push((source, lookup.clone()));
                        false
                    }
                };
                if overflow {
                    output.publish(FlowEvent::Gap(
                        crate::runtime::flow_observation::GapReason::BufferOverflow,
                    ));
                }
            }
            (output.callback)(source, event);
        }),
    );
    nested.dropped = observer.dropped;
    let result = nested.scope(future).await;
    (result, Some(LookupSelection { observer, lookups }))
}

/// One real physical attempt. Capture before starting I/O, not before admission.
pub struct TransportAttempt {
    observer: FlowObserver,
    attempt_id: Uuid,
    server_addr: Option<SocketAddr>,
    resolution_location: ResolutionLocation,
    finished: bool,
}

impl TransportAttempt {
    pub fn start(
        server_addr: Option<SocketAddr>,
        resolution_location: ResolutionLocation,
    ) -> Option<Self> {
        let observer = current()?;
        let attempt = Self {
            observer,
            attempt_id: Uuid::new_v4(),
            server_addr,
            resolution_location,
            finished: false,
        };
        attempt.publish(TransportStatus::Started, None);
        Some(attempt)
    }

    pub fn finish(&mut self, status: TransportStatus, error: Option<TransportError>) {
        if !self.finished {
            self.finished = true;
            self.publish(status, error);
        }
    }

    fn publish(&self, status: TransportStatus, error: Option<TransportError>) {
        self.observer.publish(FlowEvent::Transport {
            attempt_id: self.attempt_id,
            server_addr: self.server_addr,
            status,
            resolution_location: self.resolution_location,
            error,
        });
    }
}

impl Drop for TransportAttempt {
    fn drop(&mut self) {
        self.finish(TransportStatus::Cancelled, Some(TransportError::Cancelled));
    }
}

#[cfg(test)]
mod tests;
