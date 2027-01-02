use super::*;
use super::{UdpTerminal, UplinkStall};
use honk_outbound::proxy::{PacketRejection, QuicSendAttempt, dial_failure_scope};
use honk_outbound::{AmbiguousKind, FaultOrigin, FaultPhase};
use std::task::Poll;

#[cfg(test)]
mod deadline_tests;
mod reply;
use reply::{is_local_reply_error, receive_loop};
#[cfg(packet_datapath)]
mod direct_flow;
#[cfg(packet_datapath)]
mod local_view;
#[cfg(packet_datapath)]
pub(super) mod proxy_source;
#[cfg(packet_datapath)]
pub(super) use direct_flow::DirectUdpFlow;

/// How long the endpoint driver waits for proxy data before giving up.
pub(super) const REPLY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) const TRANSPORT_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Setup may consume the dynamic send deadline; queue retention still has one fixed bound.
pub(super) const QUEUED_PACKET_MAX_AGE: Duration = Duration::from_secs(5);
pub(super) const TRAFFIC_ALIVE_REPORT_INTERVAL: Duration = Duration::from_millis(200);
pub(super) const DRIVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(6);
pub(super) const DRIVER_ABORT_TIMEOUT: Duration = Duration::from_secs(1);
#[derive(Debug)]
pub(super) enum PacketSendFailure {
    Congestion(io::Error),
    Rejected(io::Error),
    Transport(io::Error),
}

pub(super) const QUEUED_PACKET_EXPIRED: &str = "UDP packet expired in endpoint queue";

/// Marker separating receiver-idle expiry from a transport send timeout.
#[derive(Debug)]
pub(super) struct ReplyIdleTimeout;

impl std::fmt::Display for ReplyIdleTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UDP endpoint reply idle timeout")
    }
}

impl std::error::Error for ReplyIdleTimeout {}

fn is_reply_idle_timeout(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<ReplyIdleTimeout>())
        .is_some()
}

impl PacketSendFailure {
    pub(super) fn follower(self, drop_oversize: bool) -> io::Result<()> {
        match self {
            Self::Congestion(error) => {
                debug!(%error, "UDP endpoint packet dropped under send congestion");
                Ok(())
            }
            Self::Rejected(error)
                if drop_oversize
                    && error
                        .get_ref()
                        .and_then(|e| e.downcast_ref::<PacketRejection>())
                        == Some(&PacketRejection::InvalidSize) =>
            {
                Ok(())
            }
            Self::Rejected(error) | Self::Transport(error) => Err(error),
        }
    }

    fn into_io_error(self) -> io::Error {
        match self {
            Self::Congestion(error) => io::Error::new(io::ErrorKind::WouldBlock, error),
            Self::Rejected(error) => error,
            Self::Transport(error) => error,
        }
    }
}

pub(super) fn classify_send_error(endpoint: &UdpEndpoint, error: io::Error) -> PacketSendFailure {
    match honk_outbound::proxy::packet_error_class(&error) {
        honk_outbound::proxy::PacketErrorClass::Rejected => PacketSendFailure::Rejected(error),
        honk_outbound::proxy::PacketErrorClass::Congestion => PacketSendFailure::Congestion(error),
        _ if error.kind() == io::ErrorKind::TimedOut && endpoint.send_timeout_is_congestion() => {
            PacketSendFailure::Congestion(error)
        }
        _ => PacketSendFailure::Transport(error),
    }
}

fn duplicate_send_error(error: &mut io::Error) -> io::Error {
    if is_auxiliary_retirement(error) {
        return io::Error::new(error.kind(), AuxiliaryBindingRetired);
    }
    if let Some(local) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<LocalSendClosed>())
    {
        return io::Error::new(error.kind(), *local);
    }
    if let Some(errno) = error.raw_os_error() {
        return io::Error::from_raw_os_error(errno);
    }
    let kind = error.kind();
    let original = std::mem::replace(error, io::Error::from(io::ErrorKind::Other));
    let shared = honk_outbound::SharedError::new(original.into());
    *error = io::Error::new(kind, shared.clone());
    io::Error::new(kind, shared)
}

async fn drain_registered_tasks(
    tasks: &mut TaskRegistry,
    label: &str,
    disposition: &mut UdpShutdown,
) {
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result {
            disposition.graceful = false;
            if !error.is_cancelled() {
                disposition.joined = false;
                debug!("UDP {} task join failed during shutdown: {}", label, error);
            }
        }
    }
}

pub(super) async fn join_registered_tasks(
    mut tasks: TaskRegistry,
    label: &str,
    graceful_timeout: Duration,
    abort_first: bool,
) -> UdpShutdown {
    let mut disposition = UdpShutdown {
        joined: true,
        graceful: !abort_first,
    };
    if abort_first {
        tasks.abort_all();
    }
    if tokio::time::timeout(
        if abort_first {
            DRIVER_ABORT_TIMEOUT
        } else {
            graceful_timeout
        },
        drain_registered_tasks(&mut tasks, label, &mut disposition),
    )
    .await
    .is_err()
    {
        disposition.graceful = false;
        debug!(
            "Forcing cancellation of UDP {} tasks during shutdown",
            label
        );
        tasks.abort_all();
        if tokio::time::timeout(
            DRIVER_ABORT_TIMEOUT,
            drain_registered_tasks(&mut tasks, label, &mut disposition),
        )
        .await
        .is_err()
        {
            if tasks.is_accounted() {
                tracing::warn!(
                    label,
                    "Packet task cleanup exceeded its deadline; retaining allocation credit until join"
                );
                drain_registered_tasks(&mut tasks, label, &mut disposition).await;
            } else {
                debug!("Timed out joining aborted UDP {} tasks", label);
                disposition.joined = false;
            }
        }
    }
    disposition
}

pub(super) struct UdpDriverStart {
    pub(super) first: QueuedDatagram,
    pub(super) followers: Vec<QueuedDatagram>,
}

/// Channels that establish the driver barrier. The initializer creates the
/// anyfrom socket, spawns this driver, awaits `ready`, commits the map entry,
/// then transfers the retained initial flight and waits for `first_ack`.
pub(in crate::control) struct UdpDriverHandle {
    ready: Option<oneshot::Receiver<()>>,
    start: Option<oneshot::Sender<UdpDriverStart>>,
    first_ack: Option<oneshot::Receiver<io::Result<()>>>,
    admission_error: Option<io::Error>,
    /// Test-only cancellation handle; production ownership remains in the
    /// pool's driver registry until terminal shutdown joins every task.
    #[cfg(test)]
    task: Option<tokio::task::AbortHandle>,
}

/// Owns every terminal driver action. Its synchronous Drop runs after normal
/// completion, panic unwind, and Tokio task abort; token-and-generation-safe
/// retirement makes a stale driver harmless to a replacement mapping.
struct UdpDriverCleanupGuard {
    pool: Arc<UdpEndpointPool>,
    key: EndpointKey,
    generation: u64,
    decision_token: u32,
    endpoint: Arc<UdpEndpoint>,
    outcome: Option<ScoreOutcome>,
}

impl UdpDriverCleanupGuard {
    fn new(
        pool: Arc<UdpEndpointPool>,
        key: EndpointKey,
        generation: u64,
        decision_token: u32,
        endpoint: Arc<UdpEndpoint>,
    ) -> Self {
        Self {
            pool,
            key,
            generation,
            decision_token,
            endpoint,
            outcome: None,
        }
    }

    fn set_outcome(&mut self, outcome: ScoreOutcome) {
        self.outcome = Some(outcome);
    }
}

pub(super) struct UdpDriverResult {
    pub(super) result: io::Result<()>,
    pub(super) outcome: ScoreOutcome,
}

pub(super) struct UdpDriverContext {
    pub(super) bare_idle: Option<ReplyIdle>,
    pub(super) endpoint: Arc<UdpEndpoint>,
    pub(super) queue_rx: mpsc::Receiver<QueuedDatagram>,
    pub(super) reply_socket: Arc<ReplySocket>,
    pub(super) pool: Arc<UdpEndpointPool>,
    pub(super) client_addr: SocketAddr,
    pub(super) client_dst: SocketAddr,
    pub(super) alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
    pub(super) stats: Arc<StatsManager>,
    pub(super) outbound_tracker: Arc<OutboundTracker>,
    pub(super) health_family: honk_outbound::alive::IpVersion,
}

impl Drop for UdpDriverCleanupGuard {
    fn drop(&mut self) {
        self.endpoint.native.finish(UdpTerminal::DriverCancelled);
        self.endpoint
            .finish_score(if self.pool.terminal.load(Ordering::Acquire) {
                ScoreOutcome::Shutdown
            } else {
                self.outcome.unwrap_or(ScoreOutcome::Cancelled)
            });
        self.endpoint.release();
        self.pool
            .retire_if_same(self.key, self.decision_token, self.generation);
    }
}

impl UdpDriverHandle {
    pub(in crate::control) async fn wait_ready(&mut self) -> io::Result<()> {
        if let Some(error) = self.admission_error.take() {
            return Err(error);
        }
        self.ready
            .take()
            .ok_or_else(|| io::Error::other("UDP endpoint driver ready already consumed"))?
            .await
            .map_err(|_| io::Error::other("UDP endpoint driver exited before ready"))
    }

    #[cfg(test)]
    pub(in crate::control) fn start(&mut self, first: QueuedDatagram) -> io::Result<()> {
        self.start_with_followers(first, Vec::new())
    }

    pub(in crate::control) fn start_with_followers(
        &mut self,
        first: QueuedDatagram,
        followers: Vec<QueuedDatagram>,
    ) -> io::Result<()> {
        self.start
            .take()
            .ok_or_else(|| io::Error::other("UDP endpoint driver start already consumed"))?
            .send(UdpDriverStart { first, followers })
            .map_err(|_| io::Error::other("UDP endpoint driver exited before first send"))
    }

    pub(in crate::control) async fn wait_first_ack(&mut self) -> io::Result<()> {
        self.first_ack
            .take()
            .ok_or_else(|| io::Error::other("UDP endpoint driver first ack already consumed"))?
            .await
            .map_err(|_| {
                io::Error::other(LocalSendClosed(
                    "UDP endpoint driver exited before first send",
                ))
            })?
    }

    /// False means the auxiliary binding retired before the driver acknowledged the first flight.
    pub(in crate::control) async fn confirm_first_send(
        &mut self,
        outbound: &OutboundTracker,
    ) -> io::Result<bool> {
        match self.wait_first_ack().await {
            Ok(()) => Ok(true),
            Err(error) if is_auxiliary_retirement(&error) => Ok(false),
            Err(error) => {
                use honk_outbound::proxy::{PacketErrorClass, packet_error_class};
                if !matches!(
                    packet_error_class(&error),
                    PacketErrorClass::Rejected | PacketErrorClass::Congestion
                ) && !error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<LocalSendClosed>())
                {
                    outbound.increment_errors();
                }
                Err(error)
            }
        }
    }

    #[cfg(test)]
    pub(super) fn abort(&self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

pub(super) fn score_driver_outcome(
    endpoint: &UdpEndpoint,
    result: &io::Result<()>,
) -> ScoreOutcome {
    if endpoint.retired() {
        return endpoint.terminal_score(if endpoint.has_reply() {
            ScoreOutcome::Success
        } else {
            ScoreOutcome::Cancelled
        });
    }
    let Err(error) = result else {
        return ScoreOutcome::Success;
    };
    if is_local_reply_error(error) {
        return ScoreOutcome::Cancelled;
    }
    let origin = transport_fault(endpoint.packet_transport(), error, endpoint.has_reply());
    let outcome = match origin {
        FaultOrigin::Ambiguous { .. }
            if honk_outbound::proxy::packet_error_class(error)
                == honk_outbound::proxy::PacketErrorClass::Congestion =>
        {
            ScoreOutcome::Cancelled
        }
        FaultOrigin::Ambiguous { .. } if is_reply_idle_timeout(error) && endpoint.has_reply() => {
            ScoreOutcome::Success
        }
        FaultOrigin::Ambiguous { .. }
            if is_reply_idle_timeout(error) && endpoint.has_valid_rx() =>
        {
            ScoreOutcome::Cancelled
        }
        origin => origin.to_score_outcome(),
    };
    endpoint.score_failure(outcome, dial_failure_scope(error))
}

pub(super) fn transport_fault(
    transport: Option<&dyn honk_outbound::PacketTransport>,
    error: &io::Error,
    replied: bool,
) -> FaultOrigin {
    let origin = FaultOrigin::from_cause(error, FaultPhase::after_setup(replied));
    // A watchdog may explain a deadline or backpressure, never an unrelated stream reset.
    if matches!(origin, FaultOrigin::Ambiguous { .. })
        && (error.kind() == io::ErrorKind::TimedOut
            || honk_outbound::proxy::packet_error_class(error)
                == honk_outbound::proxy::PacketErrorClass::Congestion)
        && let Some(episode) = transport.and_then(|t| t.quic_stall_episode())
    {
        return FaultOrigin::NodeFault {
            episode: Some(episode),
        };
    }
    // Only receive-idle expiry can mean an unanswered request to the meter.
    match origin {
        FaultOrigin::Ambiguous {
            phase,
            kind: AmbiguousKind::Timeout,
        } if !is_reply_idle_timeout(error) => FaultOrigin::Ambiguous {
            phase,
            kind: AmbiguousKind::Io(io::ErrorKind::TimedOut),
        },
        _ => origin,
    }
}

fn report_flow_failure(
    endpoint: &UdpEndpoint,
    alive_set: &honk_outbound::alive::AliveDialerSet,
    family: honk_outbound::alive::IpVersion,
    error: &io::Error,
) {
    if let Some(evidence) = &endpoint.evidence
        && evidence.is_route()
    {
        evidence.report_failure(error);
    } else {
        let origin = transport_fault(endpoint.packet_transport(), error, endpoint.has_reply());
        alive_set.apply_bare_health_effect(
            endpoint.node_id,
            honk_outbound::alive::ProbeDomain::DataUdp,
            family,
            origin.bare_health_effect(),
        );
    }
}

impl UdpEndpoint {
    fn finish_native_driver(&self, result: &io::Result<()>) {
        if let EndpointTransport::Source(source) = &self.transport
            && let Some(retirement) = source.score_retirement()
        {
            self.finish_native_source(retirement);
            return;
        }
        let outcome = if self.retired() {
            UdpTerminal::IntentionalRetirement
        } else {
            match result {
                Err(error) if is_reply_idle_timeout(error) => self.idle_terminal(),
                Err(error) => match honk_outbound::proxy::packet_error_class(error) {
                    honk_outbound::proxy::PacketErrorClass::Rejected => UdpTerminal::PacketRejected,
                    honk_outbound::proxy::PacketErrorClass::Congestion => UdpTerminal::Congestion,
                    _ if error.kind() == io::ErrorKind::TimedOut => UdpTerminal::TransportTimeout,
                    _ => UdpTerminal::TransportError,
                },
                Ok(()) => UdpTerminal::DriverCompleted,
            }
        };
        self.native.finish(outcome);
    }
}

pub(super) struct DriverLaunch {
    pool: Arc<UdpEndpointPool>,
    key: EndpointKey,
    generation: u64,
    decision_token: u32,
    ready_tx: oneshot::Sender<()>,
    start_rx: oneshot::Receiver<UdpDriverStart>,
    first_ack_tx: oneshot::Sender<io::Result<()>>,
    context: UdpDriverContext,
}

impl DriverLaunch {
    fn run(self) -> impl Future<Output = ()> + Send {
        let Self {
            pool,
            key,
            generation,
            decision_token,
            ready_tx,
            start_rx,
            first_ack_tx,
            context,
        } = self;
        let endpoint = Arc::clone(&context.endpoint);
        let mut io = endpoint.retirement.0.start_driver();
        async move {
            let mut cleanup = UdpDriverCleanupGuard::new(
                pool,
                key,
                generation,
                decision_token,
                Arc::clone(&endpoint),
            );
            let mut first_ack = Some(first_ack_tx);
            let (client, dst) = (context.client_addr, context.client_dst);
            let run = async {
                let _ = ready_tx.send(());
                let Ok(initial) = start_rx.await else { return };
                let operation = run_endpoint_driver(context, initial, |result| {
                    let _ = first_ack
                        .take()
                        .expect("one first-send acknowledgement")
                        .send(result);
                });
                #[cfg(packet_datapath)]
                let operation = std::pin::pin!(operation);
                #[cfg(packet_datapath)]
                let operation =
                    super::observation::observe_packet_drops(endpoint.native.terminal(), operation);
                let UdpDriverResult { result, outcome } = operation.await;
                cleanup.set_outcome(outcome);
                if let Err(error) = result {
                    debug!(%client, %dst, %error, "UDP endpoint driver stopped");
                }
            };
            let ran = run_while_bound(endpoint.packet_source(), run).await;
            if !ran {
                endpoint.kill(true);
                endpoint.native.finish(UdpTerminal::IntentionalRetirement);
                if let Some(ack) = first_ack {
                    let _ = ack.send(Err(retired_send(
                        endpoint.packet_source(),
                        "capture owner closed",
                    )));
                }
            }
            drop(cleanup);
            io.completed = true;
            drop(io);
        }
    }
}

impl UdpEndpointPool {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) fn spawn_driver(
        self: &Arc<Self>,
        scope: ScopeId,
        client_addr: SocketAddr,
        client_dst: SocketAddr,
        generation: u64,
        decision_token: u32,
        endpoint: Arc<UdpEndpoint>,
        queue_rx: mpsc::Receiver<QueuedDatagram>,
        reply_socket: Arc<ReplySocket>,
        alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
        stats: Arc<StatsManager>,
        outbound_tracker: Arc<OutboundTracker>,
    ) -> UdpDriverHandle {
        let key = EndpointKey::new(
            scope,
            client_addr,
            client_dst,
            endpoint
                .packet_source()
                .and_then(SourceWork::optional_context)
                .map(|source| source.lineage),
        );
        let (ready_tx, ready) = oneshot::channel();
        let (start, start_rx) = oneshot::channel();
        let (first_ack_tx, first_ack) = oneshot::channel();
        let pool = Arc::clone(self);
        let mut drivers = self.drivers.lock();
        while let Some(result) = drivers.try_join_next() {
            if let Err(error) = result {
                debug!("UDP endpoint driver join failed: {}", error);
            }
        }
        if drivers.closed
            || reply_socket.packet_source
                != endpoint
                    .packet_source()
                    .and_then(SourceWork::optional_context)
        {
            drop(ready_tx);
            drop(start_rx);
            drop(first_ack_tx);
            return UdpDriverHandle {
                ready: Some(ready),
                start: Some(start),
                first_ack: Some(first_ack),
                admission_error: None,
                #[cfg(test)]
                task: None,
            };
        }
        let launch = DriverLaunch {
            pool: Arc::clone(&pool),
            key,
            generation,
            decision_token,
            ready_tx,
            start_rx,
            first_ack_tx,
            context: UdpDriverContext {
                bare_idle: self.bare_idle,
                endpoint: Arc::clone(&endpoint),
                queue_rx,
                reply_socket,
                pool,
                client_addr,
                client_dst,
                alive_set,
                stats,
                outbound_tracker,
                health_family: endpoint.health_family,
            },
        };
        let spawned = match &endpoint.transport {
            #[cfg(packet_datapath)]
            EndpointTransport::Direct(socket) => socket.launch(launch).map(|()| None),
            #[cfg(packet_datapath)]
            EndpointTransport::Source(view) if let Some(inbox) = view.owner.inbox() => {
                inbox.push(launch).map(|()| None)
            }
            _ => drivers
                .spawn_with(|| launch.run(), budget::SLOT_BYTES)
                .map(Some),
        };
        let (task, admission_error) = match spawned {
            Ok(task) => (task, None),
            Err(e) if e.kind() == io::ErrorKind::OutOfMemory => (
                None,
                Some(io::Error::new(e.kind(), PacketRejection::Capacity)),
            ),
            Err(_) => (None, None),
        };
        drop(drivers);
        if task.is_some() {
            self.foreign_replies.janitor_work.notify_one();
        }
        #[cfg(not(test))]
        drop(task);
        UdpDriverHandle {
            ready: Some(ready),
            start: Some(start),
            first_ack: Some(first_ack),
            admission_error,
            #[cfg(test)]
            task,
        }
    }
}
pub(super) async fn run_endpoint_driver(
    context: UdpDriverContext,
    initial: UdpDriverStart,
    first_ack: impl FnOnce(io::Result<()>),
) -> UdpDriverResult {
    let UdpDriverContext {
        bare_idle,
        endpoint,
        queue_rx,
        reply_socket,
        pool,
        client_addr,
        client_dst,
        alive_set,
        stats,
        outbound_tracker,
        health_family,
    } = context;
    // Sniffing may have consumed later QUIC Initial fragments from the queue.
    // Send that retained prefix before the untouched receiver queue so the
    // server sees the original flight in order without waiting for a PTO.
    let UdpDriverStart { first, followers } = initial;
    let send_timeout = tokio::time::sleep(TRANSPORT_SEND_TIMEOUT);
    tokio::pin!(send_timeout);
    let mut tx = ViewTx {
        endpoint: &endpoint,
        stats: &stats,
        tracker: &outbound_tracker,
        bare_idle,
        timer: send_timeout.as_mut(),
    };
    let drop_oversize = endpoint.packet_transport().is_some_and(|p| {
        p.size_rejection_is_packet_local()
            || (endpoint.atomic_datagrams().is_some() && p.quic_path().is_none())
    });
    for (i, packet) in std::iter::once(first).chain(followers).enumerate() {
        if endpoint.retired() {
            break;
        }
        let Err(failure) = tx.send_one(&packet, i == 0).await else {
            continue;
        };
        let terminal = matches!(failure, PacketSendFailure::Transport(_));
        let mut result = if i == 0 {
            Err(failure.into_io_error())
        } else {
            failure.follower(drop_oversize)
        };
        if result.is_ok() {
            continue;
        }
        // Health reporting can synchronously retire the endpoint; capture Score first.
        let outcome = score_driver_outcome(&endpoint, &result);
        endpoint.finish_native_driver(&result);
        if terminal
            && !endpoint.is_source()
            && !endpoint.retired()
            && let Err(error) = &result
        {
            report_flow_failure(&endpoint, &alive_set, health_family, error);
        }
        first_ack(result.as_mut().map(|_| ()).map_err(duplicate_send_error));
        return UdpDriverResult { result, outcome };
    }
    if endpoint.retired() {
        let mut error = retired_send(endpoint.packet_source(), "UDP initial flight retired");
        let ack = duplicate_send_error(&mut error);
        let result = finish_driver(&endpoint, &alive_set, health_family, Err(error));
        first_ack(Err(ack));
        return result;
    }
    first_ack(Ok(()));

    let sender = send_followers(tx, drop_oversize, queue_rx);
    let result = if endpoint.is_source() {
        sender.await
    } else {
        let receiver = receive_loop(
            Arc::clone(&endpoint),
            bare_idle,
            reply_socket,
            pool,
            client_addr,
            client_dst,
            Arc::clone(&alive_set),
            Arc::clone(&stats),
            Arc::clone(&outbound_tracker),
        );
        tokio::pin!(sender);
        tokio::pin!(receiver);
        tokio::select! {
            result = &mut sender => result,
            result = &mut receiver => result,
        }
    };
    finish_driver(&endpoint, &alive_set, health_family, result)
}

fn finish_driver(
    endpoint: &UdpEndpoint,
    alive_set: &honk_outbound::alive::AliveDialerSet,
    health_family: honk_outbound::alive::IpVersion,
    result: io::Result<()>,
) -> UdpDriverResult {
    endpoint.finish_native_driver(&result);
    if endpoint.is_source()
        && !endpoint.has_valid_rx()
        && result.as_ref().err().is_some_and(is_reply_idle_timeout)
    {
        endpoint.source_flow_idle_expired();
    }
    // Capture the score before the error-triggered death callback can retire it.
    let outcome = score_driver_outcome(endpoint, &result);
    if let Err(error) = &result
        && !endpoint.is_source()
        && !endpoint.retired()
        && !is_local_reply_error(error)
        && !matches!(
            honk_outbound::proxy::packet_error_class(error),
            honk_outbound::proxy::PacketErrorClass::Congestion
                | honk_outbound::proxy::PacketErrorClass::Rejected
        )
        && !(is_reply_idle_timeout(error) && (endpoint.has_reply() || endpoint.has_valid_rx()))
    {
        report_flow_failure(endpoint, alive_set, health_family, error);
    }
    UdpDriverResult { result, outcome }
}

// A stale timer wake is not a receive timeout. Keep the competing I/O future alive during rearm.
pub(super) async fn reply_idle_elapsed(
    mut timer: std::pin::Pin<&mut tokio::time::Sleep>,
    due: tokio::time::Instant,
) {
    // The first delivery may switch to a shorter window than the initial one.
    if due < timer.deadline() {
        timer.as_mut().reset(due);
    }
    timer.as_mut().await;
    if due > tokio::time::Instant::now() {
        timer.as_mut().reset(due);
        timer.await;
    }
}

async fn send_followers(
    mut tx: ViewTx<'_>,
    drop_oversize: bool,
    mut queue_rx: mpsc::Receiver<QueuedDatagram>,
) -> io::Result<()> {
    use tokio::time::Instant as ReplyTime;
    let ViewTx {
        endpoint,
        bare_idle,
        ..
    } = tx;
    let native = endpoint.atomic_datagrams();
    let mut burst = native.and_then(|io| source::SourceBurst::new(endpoint, io));
    let unreplied = ReplyIdle::window(bare_idle, false);
    let replied = ReplyIdle::window(bare_idle, true);
    let shorten = replied < unreplied && endpoint.is_source() && !endpoint.has_reply();
    let unreplied_due = ReplyTime::now()
        .checked_add(unreplied)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut timer = std::pin::pin!(tokio::time::sleep_until(unreplied_due));
    let mut first = std::pin::pin!(endpoint.reply_notify.notified());
    if shorten {
        first.as_mut().enable();
    }
    loop {
        let packet = if let EndpointTransport::Source(source) = &endpoint.transport {
            let check_idle = || loop {
                let stamp = endpoint.reply_stamp.load(Ordering::Acquire);
                let due = match stamp {
                    0 => unreplied_due,
                    _ => source
                        .reply_due(stamp, replied)
                        .ok_or(io::ErrorKind::InvalidInput)?,
                };
                if due > ReplyTime::now() {
                    return Ok((stamp, due));
                }
                if endpoint.reply_stamp.load(Ordering::Acquire) == stamp {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
                }
            };
            let (stamp, due) = check_idle()?;
            let packet = tokio::select! {
                packet = queue_rx.recv() => packet,
                _ = &mut first, if shorten && stamp == 0 => continue,
                _ = reply_idle_elapsed(timer.as_mut(), due) => continue,
            };
            // A queue wake can win after expiry. Keep the packet if a receipt renewed this view.
            check_idle()?;
            packet
        } else {
            queue_rx.recv().await
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::Interrupted, "UDP endpoint queue closed"))?;
        if let Some(burst) = &mut burst {
            burst.send(&mut tx, packet, &mut queue_rx).await?;
        } else if let Err(failure) = tx.send_one(&packet, false).await {
            failure.follower(drop_oversize)?;
        }
    }
}

fn prepare_send(
    endpoint: &UdpEndpoint,
    stats: &StatsManager,
    packet: &QueuedDatagram,
    first: bool,
    now: u32,
) -> Result<(), PacketSendFailure> {
    if packet.expired_at(now, QUEUED_PACKET_MAX_AGE) {
        if first {
            stats.record_udp_first_send_failure();
        }
        endpoint
            .native
            .dropped("queue_expired", Some("queue_expired"));
        return Err(PacketSendFailure::Congestion(io::Error::new(
            io::ErrorKind::TimedOut,
            QUEUED_PACKET_EXPIRED,
        )));
    }
    endpoint.begin_send_attempt(first).map_err(|error| {
        if is_auxiliary_retirement(&error) {
            return PacketSendFailure::Transport(error);
        }
        endpoint
            .native
            .dropped("endpoint_retired", Some("send_cancelled"));
        classify_send_error(endpoint, error)
    })
}

pub(super) fn accepted_send(endpoint: &UdpEndpoint) {
    if endpoint.is_source()
        && let Some(observer) = endpoint.native.observer()
    {
        observer
            .milestone_once(honk_outbound::runtime::flow_observation::Milestone::TargetRequestSent);
    }
    if let Some(flow) = endpoint.native.flow() {
        flow.accepted_send();
    }
}

pub(super) async fn send_before_deadline<F: Future>(
    send: F,
    mut timer: std::pin::Pin<&mut tokio::time::Sleep>,
    deadline: tokio::time::Instant,
) -> io::Result<F::Output> {
    let mut send = std::pin::pin!(send);
    let mut arm = Some(deadline);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(result) = send.as_mut().poll(cx) {
            return Poll::Ready(Ok(result));
        }
        if let Some(deadline) = arm.take() {
            timer.as_mut().reset(deadline);
            #[cfg(test)]
            SEND_TIMER_ARMS.set(SEND_TIMER_ARMS.get() + 1);
        }
        timer.as_mut().poll(cx).map(|()| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "UDP PacketTransport send timed out",
            ))
        })
    })
    .await
}

#[cfg(test)]
thread_local! { pub(super) static SEND_TIMER_ARMS:std::cell::Cell<usize>=const{std::cell::Cell::new(0)}; }

fn unadmitted_timeout(stall: Option<&UplinkStall>, error: io::Error) -> PacketSendFailure {
    if stall.is_some_and(UplinkStall::unadmitted_deadline) {
        PacketSendFailure::Transport(io::Error::new(
            io::ErrorKind::TimedOut,
            "UDP source uplink admitted no datagram within the stall limit",
        ))
    } else {
        PacketSendFailure::Congestion(error)
    }
}
#[cfg(all(feature = "embedded", packet_datapath))]
impl UdpEndpoint {
    // Only the synchronous, unsubmitted head is attributable. Both stock sockets
    // are unconnected: ECONNREFUSED may describe an earlier datagram.
    fn refuse_unsubmitted(&self, packet: &QueuedDatagram, error: &io::Error) {
        use honk_outbound::socket_error::{PhysicalSocketError, SocketOsError};
        let (Some(direct), admission::DatagramData::Bare(ip), Some(source)) =
            (&self.bare_direct, &packet.data, self.packet_source())
        else {
            return;
        };
        let unreachable = match error.raw_os_error() {
            Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENETDOWN | libc::EHOSTDOWN) => true,
            // Flow attaches a physical socket fact to the two unreachable errors.
            None => PhysicalSocketError::extract(error).is_some_and(|fact| {
                matches!(
                    fact.os_error,
                    SocketOsError::HostUnreachable | SocketOsError::NetworkUnreachable
                )
            }),
            _ => false,
        };
        if !unreachable
            || direct.network != ip.network
            || honk_outbound::util::socket_protection_refused(error)
        {
            return;
        }
        let (Some(pool), Some(memory)) = (direct.pool.upgrade(), direct.memory.upgrade()) else {
            return;
        };
        if !self.retired()
            && !pool.terminal.load(Ordering::Acquire)
            && !packet.expired_at(queue_now(), QUEUED_PACKET_MAX_AGE)
            && !ip.shutdown.requested()
            && direct.published.routing_live(&direct.policy)
            && direct.mode.as_ref().is_none_or(|(live, pinned)| {
                live.try_read().is_some_and(|m| m.revision() == *pinned)
            })
            && memory.app.get().is_some_and(|app| app.current())
        {
            source.owner().udp_refuse(
                ip.scope,
                ip.binding,
                ip.network,
                &ip.original,
                honk_netstack::UdpRefuse::HostUnreachable,
                &ip.shutdown,
            );
        }
    }
}

pub(super) struct ViewTx<'a, T = std::pin::Pin<&'a mut tokio::time::Sleep>> {
    pub(super) endpoint: &'a UdpEndpoint,
    pub(super) stats: &'a StatsManager,
    pub(super) tracker: &'a OutboundTracker,
    pub(super) bare_idle: Option<ReplyIdle>,
    pub(super) timer: T,
}

pub(super) enum Prefix<'a> {
    One(&'a QueuedDatagram),
    Burst(&'a mut std::collections::VecDeque<QueuedDatagram>, bool),
}

impl ViewTx<'_> {
    pub(super) fn deadline(&self) -> tokio::time::Instant {
        tokio::time::Instant::now() + self.endpoint.send_timeout().max(Duration::from_millis(1))
    }

    async fn send_one(
        &mut self,
        packet: &QueuedDatagram,
        first: bool,
    ) -> Result<(), PacketSendFailure> {
        let endpoint = self.endpoint;
        let started = first.then(Instant::now);
        prepare_send(endpoint, self.stats, packet, first, queue_now())?;
        let mut attempt = endpoint.flow_transport().map(QuicSendAttempt::new);
        let admitted = endpoint.is_source().then(|| AtomicBool::new(false));
        let deadline = self.deadline();
        let sent = send_before_deadline(
            endpoint.send_packet_with_admission(
                &packet.data,
                first,
                admitted.as_ref(),
                &mut attempt,
            ),
            self.timer.as_mut(),
            deadline,
        )
        .await
        .map(|r| r.map(|start| (1, start)));
        self.settle(
            Prefix::One(packet),
            started,
            attempt,
            admitted.as_ref(),
            sent,
        )
    }
}
impl<T> ViewTx<'_, T> {
    pub(super) fn settle(
        &self,
        mut prefix: Prefix<'_>,
        mut started: Option<Instant>,
        attempt: Option<QuicSendAttempt<'_>>,
        admitted: Option<&AtomicBool>,
        sent: io::Result<io::Result<(usize, Option<Instant>)>>,
    ) -> Result<(), PacketSendFailure> {
        use PacketSendFailure::Transport;
        let endpoint = self.endpoint;
        let retired = endpoint.retired();
        let closed = || {
            Transport(retired_send(
                endpoint.packet_source(),
                "UDP endpoint retired while sending",
            ))
        };
        let admitted = admitted.map(|flag| flag.load(Ordering::Acquire));
        let gate_only =
            admitted == Some(false) && !attempt.as_ref().is_some_and(QuicSendAttempt::is_active);
        if let Some(attempt) = attempt {
            match &sent {
                Ok(Ok(_)) => attempt.success(),
                _ if retired => attempt.failure(),
                Ok(Err(e)) | Err(e) if e.kind() == io::ErrorKind::TimedOut => attempt.timeout(),
                _ => attempt.failure(),
            }
        }
        let stall = match &endpoint.transport {
            #[cfg(packet_datapath)]
            EndpointTransport::Source(view) if view.owner.inbox().is_some() => {
                Some(view.uplink_stall())
            }
            _ => endpoint.source_uplink_stall(),
        };
        let (n, mut start, failure) = match sent {
            Ok(Ok((n, start))) => (n, start, None),
            Ok(Err(e)) if is_auxiliary_retirement(&e) => return Err(Transport(e)),
            _ if retired => return Err(closed()),
            Err(e) if gate_only => (1, None, Some(unadmitted_timeout(stall, e))),
            Err(e) | Ok(Err(e)) => {
                if admitted == Some(true)
                    && let Some(stall) = stall
                {
                    stall.admitted();
                }
                (1, None, Some(classify_send_error(endpoint, e)))
            }
        };
        if let Some(Transport(error)) = &failure {
            if endpoint.is_source() {
                endpoint.fail_source(error);
            }
            #[cfg(all(feature = "embedded", packet_datapath))]
            if let Prefix::One(packet) = prefix {
                endpoint.refuse_unsubmitted(packet, error);
            }
        }
        let mut failure = failure;
        let now = monotonic_nanos();
        for _ in 0..n {
            let (len, refresh) = match &mut prefix {
                Prefix::One(packet) => (packet.data.len(), self.bare_idle.is_none()),
                Prefix::Burst(queue, refresh) => (queue.pop_front().unwrap().data.len(), *refresh),
            };
            if failure.is_none() {
                accepted_send(endpoint);
            }
            settle_send(
                endpoint,
                self.stats,
                self.tracker,
                len,
                started.is_some(),
                started.take(),
                failure.take().map_or(Ok(start.take()), Err),
                now,
                refresh,
            )?;
        }
        if endpoint.retired() {
            return Err(closed());
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn settle_send(
    endpoint: &UdpEndpoint,
    stats: &StatsManager,
    outbound_tracker: &OutboundTracker,
    length: usize,
    first: bool,
    started: Option<Instant>,
    result: Result<Option<Instant>, PacketSendFailure>,
    now: i64,
    refresh_on_send: bool,
) -> Result<(), PacketSendFailure> {
    if let Some(started) = started {
        stats.record_udp_first_send_latency(started.elapsed());
    }
    match result {
        Ok(started_at) => {
            endpoint.tracker_upload(length as u64);
            endpoint.has_sent_datagram.store(true, Ordering::Release);
            outbound_tracker.add_bytes(length as u64, 0);
            if !endpoint.retired() {
                if refresh_on_send {
                    endpoint.refresh_at(now);
                }
                endpoint.with_score(|r| r.datagram_tx(length as u64, started_at));
            }
            Ok(())
        }
        Err(failure) => {
            if let PacketSendFailure::Transport(error) = &failure {
                stats.report_socket_error(error);
            }
            endpoint.native.dropped(
                if first {
                    "first_send_failed"
                } else {
                    "send_failed"
                },
                Some(match &failure {
                    PacketSendFailure::Congestion(_) => "congestion",
                    PacketSendFailure::Rejected(_) => "packet_rejected",
                    PacketSendFailure::Transport(error)
                        if error.kind() == io::ErrorKind::TimedOut =>
                    {
                        "send_timeout"
                    }
                    PacketSendFailure::Transport(_) => "transport_error",
                }),
            );
            if first {
                stats.record_udp_first_send_failure();
            }
            Err(failure)
        }
    }
}

#[cfg(packet_datapath)]
pub(super) fn monotonic_nanos() -> i64 {
    // Queue expiry is second-scale; the coarse clock keeps receive-batch stamping cheap.
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut ts) } == 0 {
        ts.tv_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec)
    } else {
        fallback_monotonic_nanos()
    }
}

#[cfg(not(packet_datapath))]
pub(super) fn monotonic_nanos() -> i64 {
    fallback_monotonic_nanos()
}

fn fallback_monotonic_nanos() -> i64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let epoch = EPOCH.get_or_init(Instant::now);
    epoch.elapsed().as_nanos() as i64
}

pub(super) fn nanos_from_dur(d: Duration) -> i64 {
    d.as_nanos() as i64
}
