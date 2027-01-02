use super::handoff::RetireAck;
use super::overall_dial_timeout;
use super::routing::{PacketRoutingSnapshot, build_connection_info};
use crate::control::dns_control::PacketDnsScopeRetired;
use crate::control::netstack::{AuxiliaryWork, FlowIo};
use crate::control::packet_endpoint::run_until_auxiliary_pause;
use crate::control::reload::{ResolvedCandidate, ResolvedScorePlan};
use crate::control::*;
use crate::group::{OwnedTarget, SelectionNetwork, SelectionPlanMode};
use honk_outbound::fault::{FaultOrigin, FaultPhase, HealthEffect};

use futures::{
    FutureExt,
    future::{AbortRegistration, Abortable},
};

use crate::connection_tracker::{
    CloseAction, CloseCompletion, CloseSignal, ConnectionOwner, captured_groups,
};

use super::observation::{ConnectionObservation, RouteTraceSlot};

mod dial;
mod direct_relay;
mod input;
#[cfg(packet_datapath)]
mod physical;
mod score;
mod terminal;
#[cfg(packet_datapath)]
mod worker;

use direct_relay::{DirectRelay, RelayPublication};
pub(in crate::control) use input::BareTcp;
use input::{IngressStream, TcpFlow};

use score::{
    retain_tcp_candidates, tcp_relay_score_outcome, tcp_score_context,
    timeout_started_score_reporters,
};
use terminal::TcpTerminal;
use terminal::{wait_for_close, write_sniff_prefix};

pub(super) fn should_record_outbound_relay_error(
    error: &anyhow::Error,
    shutting_down: bool,
    had_reply: bool,
) -> bool {
    use crate::group::ScoreOutcome;
    if shutting_down || error.is::<relay::ClientIoError>() {
        return false;
    }
    if matches!(
        tcp_relay_score_outcome(error),
        ScoreOutcome::Cancelled | ScoreOutcome::Shutdown | ScoreOutcome::Rejected
    ) {
        return false;
    }
    !(had_reply
        && error
            .downcast_ref::<io::Error>()
            .is_some_and(is_normal_post_reply_teardown))
}

fn is_normal_post_reply_teardown(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

const BARE_MAX_DEFERRED: Duration = Duration::from_secs(8);

enum TcpOwner<'a, 'b> {
    Task(Option<(honk_quota::MemoryReservation, honk_quota::MemoryReservation)>),
    Auxiliary(&'a AuxiliaryWork, AbortRegistration),
    Direct(&'a mut DirectRelay<'b>, honk_quota::MemoryReservation),
    #[cfg(packet_datapath)]
    Worker(&'a mut worker::WorkerTcp<'b>, honk_quota::MemoryReservation),
}

struct SniffPrefix {
    bytes: Vec<u8>,
    reporter: Option<crate::observe::meter::CoreFlowMeter>,
    flow: Option<Arc<crate::observe::flows::FlowGuard>>,
}

enum RelayCompletion {
    Closed,
    PrefixFailed(std::io::Error),
    LocalError(std::io::Error),
    Relayed(anyhow::Result<relay::RelayStats>),
}

impl RelayCompletion {
    fn bare_failure(&self, shutting_down: bool, had_reply: bool) -> Option<HealthEffect> {
        if shutting_down {
            return None;
        }
        let origin = match self {
            Self::PrefixFailed(error) => {
                FaultOrigin::from_cause(error, FaultPhase::PostSetupNoReply)
            }
            Self::Relayed(Err(error))
                if should_record_outbound_relay_error(error, false, had_reply) =>
            {
                FaultOrigin::from_error(error, FaultPhase::after_setup(had_reply))
            }
            _ => return None,
        };
        match origin {
            FaultOrigin::NodeFault { episode } => Some(HealthEffect::TrafficFailure { episode }),
            _ => None,
        }
    }

    fn bare_health(
        &self,
        alive: &honk_outbound::alive::AliveDialerSet,
        id: uuid::Uuid,
        family: IpVersion,
        stopped: bool,
        reply: bool,
    ) {
        if reply {
            alive.apply_signal(honk_outbound::alive::HealthSignal::TrafficSuccess(
                id,
                ProbeDomain::Tcp,
                family,
            ));
        }
        if let Some(effect) = self.bare_failure(stopped, reply) {
            alive.apply_bare_health_effect(id, ProbeDomain::Tcp, family, effect);
        }
    }

    fn terminal(&self) -> TcpTerminal {
        match self {
            Self::Closed => TcpTerminal::IntentionalRetirement,
            Self::PrefixFailed(_) => TcpTerminal::PrefixWriteFailed,
            Self::LocalError(_) => TcpTerminal::ConnectionFailed,
            Self::Relayed(Ok(_)) => TcpTerminal::RelayClosed,
            Self::Relayed(Err(_)) => TcpTerminal::RelayFailed,
        }
    }
}

fn first_response(
    meter: Option<&crate::observe::meter::CoreFlowMeter>,
    route: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Option<Arc<dyn Fn() + Send + Sync>> {
    let Some(meter) = meter.filter(|m| m.records_flow()).cloned() else {
        return route;
    };
    Some(Arc::new(move || {
        meter.first_response();
        if let Some(report) = &route {
            report();
        }
    }))
}

fn accepted_transfer(
    meter: Option<&crate::observe::meter::CoreFlowMeter>,
) -> Option<Arc<dyn relay::TransferObserver>> {
    Some(Arc::new(meter?.clone()))
}

async fn write_prefix(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin + ?Sized),
    prefix: &SniffPrefix,
    progress: &relay::RelayProgress,
    close: Option<&Arc<CloseSignal>>,
) -> Result<(), RelayCompletion> {
    tokio::select! {
        biased;
        _ = wait_for_close(close) => Err(RelayCompletion::Closed),
        result = write_sniff_prefix(stream, &prefix.bytes, |bytes| {
            use std::sync::atomic::Ordering::Relaxed;
            progress.upload.fetch_add(bytes as u64, Relaxed);
            if let Some(outbound) = &progress.outbound {
                outbound.tx_bytes.fetch_add(bytes as u64, Relaxed);
            }
            if let Some(flow) = &prefix.flow {
                flow.accepted_send();
            }
            if let Some(reporter) = &prefix.reporter {
                reporter.tx(bytes as u64);
            }
        }) => result.map_err(RelayCompletion::PrefixFailed),
    }
}

// A check is evidence for Domain only. The other modes use the original sniff result,
// not the possibly discarded result of an earlier mode's verification.
fn dial_domain(
    mode: DialMode,
    checked_mode: DialMode,
    raw: Option<&str>,
    verified: bool,
) -> Option<&str> {
    match mode {
        DialMode::Ip => None,
        DialMode::Domain if checked_mode != DialMode::Domain || !verified => None,
        _ => raw,
    }
}

fn relay_retirement(
    score: Option<&crate::observe::meter::CoreFlowMeter>,
    binding_active: bool,
    shutdown: bool,
) -> TcpTerminal {
    use crate::group::ScoreOutcome;
    if let Some(reporter) = score {
        reporter.finish(if binding_active && !shutdown {
            ScoreOutcome::Cancelled
        } else {
            ScoreOutcome::Shutdown
        });
    }
    TcpTerminal::IntentionalRetirement
}

/// Block nodes "dial" by failing and the dial path reports no other signal,
/// so a failure where every tried node is a block node is the policy's doing.
pub(super) fn only_block_nodes<'a>(nodes: impl IntoIterator<Item = &'a Node>) -> bool {
    nodes
        .into_iter()
        .all(|node| node.protocol() == honk_config::types::NodeProtocol::Block)
}

/// Whether a successful relay refills the pool for its target. A route's
/// streams come from its hops, so its leaf's pool gains nothing from it.
fn replenishes_pool(outbound_name: &str, target: &OwnedTarget) -> bool {
    !matches!(outbound_name, "direct" | "block") && target.route.is_none()
}

impl ControlPlaneHandle {
    /// Emergency probes to recover a group with no available candidate: its
    /// leaves (sub-group tags carry no probe state) and its exit, whose death
    /// empties the group too.
    pub(super) fn probe_unavailable_group(&self, group: &str) {
        let group_manager = self.published.load().group_manager.clone();
        for node in group_manager.leaf_nodes_in_group(group) {
            self.alive_set.notify_check_tcp(node.id);
        }
        if let Some(exit) = group_manager.group_exit(group)
            && self.alive_set.is_registered(exit)
        {
            self.alive_set.notify_check_tcp(exit);
        }
    }

    async fn pin_tcp_dns_route(
        &self,
        handoff: &super::handoff::HandoffResult,
        record_route: bool,
    ) -> anyhow::Result<PacketRoutingSnapshot> {
        let backend = self.ebpf.read().await;
        let published = self.published.load();
        let config = &published.config;
        anyhow::ensure!(
            handoff.routing_generation != 0
                && handoff.routing_generation == backend.routing_policy_generation(),
            "TCP DNS routing generation is stale"
        );
        let outbound = if handoff.outbound == OutboundIndex::Direct as u8 {
            "direct".to_owned()
        } else {
            handoff
                .outbound
                .checked_sub(OutboundIndex::UserBase as u8)
                .filter(|_| handoff.outbound < OutboundIndex::MustRules as u8)
                .and_then(|index| config.groups.get(index as usize))
                .ok_or_else(|| anyhow::anyhow!("invalid terminal TCP DNS outbound"))?
                .name
                .clone()
        };
        let decision = super::routing::RoutingDecision {
            outbound,
            must: true,
            mark: (handoff.mark != 0).then_some(handoff.mark),
            native_route: RouteTraceSlot::kernel(record_route),
            ..Default::default()
        };
        drop(backend);
        Ok(PacketRoutingSnapshot::terminal(
            published,
            decision,
            record_route,
        ))
    }

    pub(in crate::control) async fn serve_connection(
        &self,
        stream: TcpStream,
        client_addr: SocketAddr,
    ) -> anyhow::Result<()> {
        debug!("TPROXY TCP connection from {}", client_addr);

        let original_dst = match get_original_dst(&stream) {
            Ok(d) => d,
            Err(e) => {
                // When the eBPF datapath delivers the SYN directly with
                // bpf_sk_assign(), the kernel does not set SO_ORIGINAL_DST.
                // The transparent socket's local address is the original
                // destination, so fall back to that.
                match stream.local_addr() {
                    Ok(d) => {
                        trace!(
                            "SO_ORIGINAL_DST unavailable for {} ({}); using local_addr {}",
                            client_addr, e, d
                        );
                        d
                    }
                    Err(le) => {
                        debug!(
                            "Failed to get original destination for {}: {}; local_addr also failed: {}",
                            client_addr, e, le
                        );
                        return Err(anyhow::anyhow!(
                            "original destination unavailable for {}: {} (local_addr: {})",
                            client_addr,
                            e,
                            le
                        ));
                    }
                }
            }
        };
        debug!("Original destination: {}", original_dst);
        self.serve_tcp_input(
            IngressStream::Kernel(stream),
            (client_addr, original_dst),
            TcpOwner::Task(None),
        )
        .await
    }

    pub(in crate::control) async fn serve_packet_connection(
        &self,
        stream: FlowIo,
        auxiliary: Option<(&AuxiliaryWork, AbortRegistration)>,
        bare_buffers: Option<(honk_quota::MemoryReservation, honk_quota::MemoryReservation)>,
    ) -> anyhow::Result<()> {
        let owner = match auxiliary {
            Some((binding, cancel)) if binding.is_active() => TcpOwner::Auxiliary(binding, cancel),
            Some(_) => return Ok(()),
            None => TcpOwner::Task(bare_buffers),
        };
        let endpoints = (stream.peer_addr(), stream.local_addr());
        self.serve_tcp_input(IngressStream::Packet(stream), endpoints, owner)
            .await
    }

    pub(in crate::control) async fn serve_owned_packet_connection(
        &self,
        stream: FlowIo,
        (owner, credit): (
            crate::control::netstack::DirectRelayOwner,
            honk_quota::MemoryReservation,
        ),
        cancel: AbortRegistration,
    ) -> anyhow::Result<()> {
        let client = stream.peer_addr();
        let destination = stream.local_addr();
        let publication = RelayPublication::default();
        let mut relay = DirectRelay::new(owner.runtime, &publication, &owner.fence);
        let result = std::panic::AssertUnwindSafe(async {
            let mut operation = std::pin::pin!(self.serve_tcp_input(
                IngressStream::Packet(stream),
                (client, destination),
                TcpOwner::Direct(&mut relay, credit),
            ));
            let mut stop = std::pin::pin!(Abortable::new(std::future::pending::<()>(), cancel));
            let mut stopping = false;
            std::future::poll_fn(|cx| {
                if !stopping && stop.as_mut().poll(cx).is_ready() {
                    stopping = true;
                    if !publication.cancel_active() {
                        return std::task::Poll::Ready(Ok(()));
                    }
                }
                // A completed owner may have won the abort. Let the original caller settle
                // that result before cancelling its next wait (usually exact retirement).
                let result = operation.as_mut().poll(cx);
                if stopping && result.is_pending() && !publication.active() {
                    std::task::Poll::Ready(Ok(()))
                } else {
                    result
                }
            })
            .await
        })
        .catch_unwind()
        .await;
        // Even an unwind or logical abort must join the original remote socket owner.
        relay.cancel_and_join().await;
        match result {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    async fn serve_tcp_input(
        &self,
        input: IngressStream,
        (client_addr, original_dst): (SocketAddr, SocketAddr),
        owner: TcpOwner<'_, '_>,
    ) -> anyhow::Result<()> {
        #[cfg(packet_datapath)]
        let mut worker = None;
        let mut copy_credit = None;
        let mut sniff_credit = None;
        let (direct, credit, auxiliary) = match owner {
            TcpOwner::Task(buffers) => {
                if let Some((copy, sniff)) = buffers {
                    copy_credit = Some(copy);
                    sniff_credit = Some(sniff);
                }
                (None, None, None)
            }
            TcpOwner::Direct(relay, credit) => (Some(relay), Some(credit), None),
            TcpOwner::Auxiliary(binding, cancel) => (None, None, Some((binding, cancel))),
            #[cfg(packet_datapath)]
            TcpOwner::Worker(w, copy) => {
                copy_credit = Some(copy);
                let credit = w.completion_credit.take();
                worker = Some(w);
                (None, credit, None)
            }
        };
        let (auxiliary, task_cancel) = auxiliary.unzip();
        #[cfg(all(feature = "embedded", packet_datapath))]
        let app = if let IngressStream::Packet(stream) = &input
            && let Some(bare) = &stream.bare
        {
            let admission = self
                .connection_tracker
                .app_routes
                .admit(self.uid.as_ref(), (6, client_addr, original_dst))
                .await;
            let decision = admission.decision.clone();
            bare.app.lock().0 = Some(admission);
            Some(decision)
        } else {
            None
        };
        let mut observation = ConnectionObservation::begin_in(
            self.native.as_deref(),
            crate::observe::vocab::Network::Tcp,
            client_addr,
            original_dst,
            match &input {
                IngressStream::Packet(s) => Some(s.memory_budget()),
                IngressStream::Kernel(_) => None,
            },
        );
        if let IngressStream::Packet(stream) = &input {
            observation.packet_mac(stream.source_mac());
        }
        #[cfg(all(feature = "embedded", packet_datapath))]
        if let Some(app) = &app {
            app.attribute(observation.flow());
        }
        let native_observer = observation
            .flow()
            .and_then(|flow| flow.observer(self.published.load().generation, None, "dial_target"));
        let mut terminal = None;
        let mut close = self
            .connection_tracker
            .is_enabled()
            .then(|| CloseCompletion(CloseSignal::new()));
        let close_signal = close.as_ref().map(|close| Arc::clone(&close.0));
        #[cfg(all(feature = "embedded", packet_datapath))]
        let in_worker_relay = std::sync::atomic::AtomicBool::new(false);
        let result = {
            let operation = async {
                let (mut flow, mut handoff) = match input {
                    IngressStream::Kernel(stream) => {
                        let tuples = build_tuples_key(
                            original_dst.ip(),
                            original_dst.port(),
                            client_addr.ip(),
                            client_addr.port(),
                            6,
                        );
                        let (flow, handoff) =
                            self.adopt_tcp_flow(stream, tuples, &observation).await?;
                        (TcpFlow::Kernel(flow), handoff)
                    }
                    IngressStream::Packet(stream) => (
                        TcpFlow::packet(stream, Arc::clone(&self.connection_tracker)),
                        None,
                    ),
                };
                #[cfg(packet_datapath)]
                if flow.bare_stream().is_none()
                    && let Some(local) = flow.local()
                {
                    local.wait_established().await?;
                }
                let stream = flow.packet_stream();
                let gateway_process = stream.and_then(FlowIo::process);
                #[cfg(packet_datapath)]
                let packet_scope = stream.map(FlowIo::scope);
                let packet_dscp = stream.map(FlowIo::dscp);
                let packet_input = gateway_process.map(|process| (process, None)).or_else(|| {
                    flow.packet_source()
                        .and_then(|source| source.packet_input())
                });
                if let Some((process, mark)) = packet_input {
                    observation.packet_facts(
                        process,
                        packet_dscp.expect("packet stream carries admitted DSCP"),
                        mark,
                    );
                }
                if flow.is_kernel() {
                    observation.handoff(handoff.as_mut(), true);
                }
                observation.routing_started();

                let pinned_route = if let TcpFlow::Packet(packet) = &mut flow {
                    let stream = &mut packet.stream;
                    let snapshot = match stream.take_routing() {
                        #[cfg(all(feature = "embedded", packet_datapath))]
                        _ if app.as_ref().is_some_and(|a| a.direct()) => {
                            PacketRoutingSnapshot::app_direct(self)
                        }
                        Some(snapshot) => snapshot,
                        None => {
                            self.prepare_packet_routing_snapshot(
                                Some(stream.packet_scope()),
                                client_addr,
                                original_dst,
                                "tcp",
                                stream.dscp(),
                                stream.packet_source(),
                                Some(stream),
                                (observation.is_recording(), Some(stream.memory_budget())),
                            )
                            .await?
                        }
                    };
                    anyhow::ensure!(
                        snapshot.source
                            == stream.packet_source().and_then(|s| s.optional_context()),
                        "packet TCP routing source changed"
                    );
                    Some(snapshot)
                } else if original_dst.port() == 53 {
                    let handoff = handoff.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("transparent TCP DNS has no routing handoff")
                    })?;
                    if handoff.outbound != OutboundIndex::Block as u8 && handoff.must != 0 {
                        Some(
                            self.pin_tcp_dns_route(handoff, observation.is_recording())
                                .await?,
                        )
                    } else {
                        None
                    }
                } else {
                    None
                };
                #[cfg(all(feature = "embedded", packet_datapath))]
                let app_direct_dns = app.as_ref().is_some_and(|a| a.direct())
                    && super::is_virtual_dns_ip(&self.virtual_dns_ips, original_dst.ip());
                #[cfg(not(all(feature = "embedded", packet_datapath)))]
                let app_direct_dns = false;
                let intercept_dns = app_direct_dns
                    || (original_dst.port() == 53
                        && !pinned_route.as_ref().is_some_and(|route| {
                            route.decision.must
                                || route.mode.builtin_outbound() == Some(OutboundIndex::Block)
                        })
                        && !handoff
                            .as_ref()
                            .is_some_and(|handoff| handoff.outbound == OutboundIndex::Block as u8));
                if intercept_dns {
                    sniff_credit = None;
                    copy_credit = None;
                    #[cfg(all(feature = "embedded", packet_datapath))]
                    if app_direct_dns && original_dst.port() != 53 {
                        if let Some(stream) = flow.bare_stream() {
                            stream.refuse_syn(honk_netstack::Refuse::Rst).await;
                        }
                        terminal = Some(TcpTerminal::PolicyBlock);
                        return Ok(());
                    }
                    if let Some(stream) = flow.bare_stream() {
                        stream.decide_syn(None, || true).await?;
                    }
                    if app_direct_dns {
                        #[cfg(all(feature = "embedded", packet_datapath))]
                        flow.serve_app_direct_virtual_dns(auxiliary).await?;
                    } else {
                        flow.serve_dns(&self.dns_controller, client_addr, original_dst, auxiliary)
                            .await?;
                    }
                    terminal = Some(TcpTerminal::DnsInterceptCompleted);
                    let retired = flow
                        .retire(
                            RetireAck {
                                close: close.take(),
                                outbound: None,
                            },
                            credit,
                            true,
                            None::<(_, Arc<Node>)>,
                        )
                        .await?;
                    #[cfg(packet_datapath)]
                    if let Some(w) = worker
                        && matches!(retired, input::Retirement::Transferred)
                    {
                        w.handed_off = true;
                    }
                    return Ok(());
                }

                let mut published = pinned_route.as_ref().map_or_else(
                    || self.published.load(),
                    |route| Arc::clone(&route.published),
                );
                let mode = |p: &PublishedGeneration| {
                    p.config
                        .global
                        .dial_mode
                        .parse::<DialMode>()
                        .map_err(|_| anyhow::anyhow!("invalid global.dial_mode"))
                };
                let mut dial_mode = mode(&published)?;
                let refresh = |published: &mut Arc<PublishedGeneration>,
                               dial_mode: &mut DialMode|
                 -> anyhow::Result<()> {
                    if pinned_route.is_none() {
                        let next = self.published.load();
                        if !Arc::ptr_eq(&next.config, &published.config) {
                            *dial_mode = mode(&next)?;
                        }
                        *published = next;
                    }
                    Ok(())
                };
                // A numeric SYN slot belongs to the original group, even if reload reorders it.
                let handoff_group = if pinned_route.is_none()
                    && let Some(ho) = &handoff
                    && !OutboundIndex::from_user(ho.outbound.into()).is_reserved()
                {
                    let slot = usize::from(ho.outbound - OutboundIndex::UserBase as u8);
                    let group = published
                        .config
                        .groups
                        .get(slot)
                        .ok_or_else(|| anyhow::anyhow!("unknown TCP handoff group"))?;
                    Some(group.name.clone())
                } else {
                    None
                };

                // Skip sniffing when the datapath already made a final decision.
                // In ip mode we always dial by original_dst.
                let mut skip_sniff = matches!(dial_mode, DialMode::Ip);
                skip_sniff |= pinned_route
                    .as_ref()
                    .is_some_and(|route| route.final_before_sniff());
                if let Some(ref ho) = handoff {
                    let final_handoff = matches!(
                        ho.outbound,
                        x if x == OutboundIndex::Direct as u8
                            || x == OutboundIndex::Block as u8
                            || x == OutboundIndex::MustRules as u8
                    ) || (ho.must != 0
                        && ho.outbound != OutboundIndex::ControlPlaneRouting as u8);
                    if !skip_sniff && final_handoff {
                        debug!(
                            "Skip TCP sniffing by final eBPF handoff for {} (outbound={})",
                            original_dst, ho.outbound
                        );
                        skip_sniff = true;
                    }
                    let cache_key = (original_dst, ho.outbound);
                    let now = std::time::Instant::now();
                    if !skip_sniff && self.tcp_sniff_neg_cache.should_skip_sniff(&cache_key, now) {
                        debug!("Skip TCP sniffing by negative cache for {}", original_dst);
                        skip_sniff = true;
                    }
                }

                let sniff_result = if skip_sniff {
                    sniffing::SniffResult::unknown()
                } else {
                    if let Some(stream) = flow.bare_stream() {
                        stream.decide_syn(None, || true).await?;
                    }
                    flow.sniff().await?
                };
                sniff_credit = None;
                if auxiliary.is_some_and(|binding| !binding.is_active()) {
                    terminal = Some(TcpTerminal::IntentionalRetirement);
                    return Ok(());
                }
                if let Some(ref domain) = sniff_result.domain {
                    debug!("SNI sniffed domain: {}", domain);
                }
                let packet_mac = pinned_route.as_ref().and_then(|s| s.source_mac);
                observation.tcp_sniffed(&sniff_result, handoff.as_ref(), packet_mac);
                refresh(&mut published, &mut dial_mode)?;
                let checked_mode = dial_mode;
                let (_, verified, domain_verification) = self
                    .apply_domain_reality_check(
                        &published.config,
                        checked_mode,
                        sniff_result.domain.clone(),
                        original_dst.ip(),
                        client_addr,
                    )
                    .await;
                let checked_generation = published.generation;
                refresh(&mut published, &mut dial_mode)?;
                observation.pin_dial_mode(if let Some(snapshot) = &pinned_route {
                    snapshot.catalog.as_ref().map(|_| published.generation)
                } else {
                    observation.is_recording().then_some(published.generation)
                });
                let connect_timeout =
                    Duration::from_millis(published.config.global.connect_timeout_ms);
                let overall_dial_timeout = overall_dial_timeout(connect_timeout);
                let domain = dial_domain(
                    dial_mode,
                    checked_mode,
                    sniff_result.domain.as_deref(),
                    verified,
                );
                let domain_verified = dial_mode == DialMode::Domain && domain.is_some();
                if !skip_sniff && let Some(ref ho) = handoff {
                    let cache_key = (original_dst, ho.outbound);
                    if domain.is_some() {
                        self.tcp_sniff_neg_cache.clear_sniff_negative(&cache_key);
                    } else if dial_mode != DialMode::Ip
                        && checked_generation == published.generation
                        && (sniff_result.domain.is_none() || checked_mode == DialMode::Domain)
                    {
                        self.tcp_sniff_neg_cache
                            .note_sniff_failure(cache_key, std::time::Instant::now());
                    }
                }

                let mut conn_info = build_connection_info(
                    domain.map(str::to_owned),
                    original_dst,
                    client_addr,
                    "tcp",
                    handoff.as_ref(),
                );
                if let Some(dscp) = packet_dscp {
                    conn_info.dscp = Some(dscp);
                }
                let src_mac = packet_mac.or(conn_info.mac);
                let mut admitted_mode = None;
                let mut syn_mode = None;
                let mut _routing_memory = None;
                let (mut route, rule_generation) = if let Some(mut snapshot) = pinned_route {
                    if !flow.is_kernel()
                        && let Err(error) = self
                            .route_packet_with_sniffed(
                                &mut snapshot,
                                dial_mode,
                                &conn_info,
                                domain_verified,
                                (observation.is_recording(), flow.packet_memory_budget()),
                            )
                            .await
                    {
                        #[cfg(packet_datapath)]
                        if error
                            .downcast_ref::<io::Error>()
                            .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock)
                            && let Some(stream) = flow.bare_stream()
                        {
                            stream.record_budget_abort();
                        }
                        return Err(error);
                    }
                    if skip_sniff && flow.bare_stream().is_some() {
                        syn_mode = snapshot.mode_state;
                    }
                    admitted_mode = Some(snapshot.mode);
                    _routing_memory = snapshot.memory;
                    (snapshot.decision, published.generation)
                } else {
                    self.prepare_routing(
                        &published,
                        dial_mode,
                        &conn_info,
                        domain_verified,
                        handoff.as_ref(),
                        handoff_group.as_deref(),
                        observation.is_recording(),
                    )
                };
                // AppDirect supplies a terminal matched Direct decision. Rule fallback
                // has no match, even though its accounting slot is a real rule index.
                let positive_direct = syn_mode
                    .as_ref()
                    .is_some_and(crate::mode::ModeState::is_direct)
                    || (route.outbound == "direct" && route.matched_rule.is_some());
                let rule_traffic = route.rule_traffic(rule_generation);
                observation.routed(&mut route);
                let reroute_by_sniffed_domain = route.reroute_by_sniffed_domain;
                let matched_rule = route.matched_rule.take();
                let kernel_group = handoff_group
                    .as_deref()
                    .filter(|_| !reroute_by_sniffed_domain);
                let mode_decision = if let Some(mode) = admitted_mode {
                    route.apply_mode_decision(&mode);
                    mode
                } else {
                    let constraint = if let Some(name) = kernel_group {
                        anyhow::ensure!(
                            published.group_manager.group(name).is_some(),
                            "TCP handoff group retired"
                        );
                        OutboundConstraint::Group
                    } else {
                        OutboundConstraint::Any
                    };
                    self.apply_mode_override(&published, &mut route, constraint)
                };
                anyhow::ensure!(
                    route
                        .mark
                        .is_none_or(|mark| !honk_ebpf_common::skb_mark_has_reserved_bits(mark)),
                    "direct rule mark uses a reserved datapath bit"
                );
                let mode_builtin = mode_decision.builtin_outbound();
                let outbound_name = mode_decision.name;
                let mode_constraint = mode_decision.constraint;
                observation.mode_applied(&outbound_name);

                // Seed current predicate facts so later flows need not repeat sniffing.
                if flow.is_kernel()
                    && let Some(domain) = domain
                    && Self::should_write_sniffed_domain_bitmap(
                        handoff.as_ref(),
                        reroute_by_sniffed_domain,
                    )
                {
                    self.push_sniffed_domain_bitmap(domain, original_dst.ip())
                        .await;
                }

                let ipver = if original_dst.is_ipv6() {
                    IpVersion::V6
                } else {
                    IpVersion::V4
                };
                let generation_config = &published.config;
                let generation_group_manager = &published.group_manager;
                let runtime_generation = Arc::clone(&published.runtime_registry);
                let pinned_native = published
                    .catalog
                    .as_ref()
                    .filter(|_| {
                        observation.is_recording()
                            || close.is_some()
                            || mode_decision.group_id.is_some()
                    })
                    .map(|catalog| (published.generation, Arc::clone(catalog)));
                let mode_constraint = if mode_decision.group_id.as_ref().is_some_and(|expected| {
                    pinned_native
                        .as_ref()
                        .and_then(|(_, catalog)| catalog.groups.get(&outbound_name))
                        != Some(expected)
                }) {
                    crate::control::reload::OutboundConstraint::Unavailable
                } else {
                    mode_constraint
                };
                let outbound_kind =
                    crate::stats::OutboundKind::routed(generation_group_manager, &outbound_name);
                let outbound = self.stats.outbound_tracker(&outbound_name, outbound_kind);
                let mut outbound_guard = Some(self.stats.track_outbound(Arc::clone(&outbound)));
                let observed_id = observation.flow().map(|flow| flow.key);
                flow.hold_packet_completion(&mut close, &mut outbound_guard, observed_id, credit)?;
                let close_catalog = pinned_native
                    .as_ref()
                    .map(|(_, catalog)| Arc::clone(catalog));
                if let Some((generation, catalog)) = &pinned_native {
                    observation.pin_selection(*generation, catalog, generation_config);
                }
                let selection_observer = observation.selection_observer();
                let mut plan = {
                    let context = tcp_score_context(original_dst, domain, ipver);
                    let select = || {
                        crate::control::reload::resolve_outbound_plan_for_target(
                            generation_config,
                            generation_group_manager,
                            &outbound_name,
                            &context,
                            mode_constraint,
                        )
                    };
                    observation.observe_tcp_plan(selection_observer.as_ref(), select)
                };
                let current = || {
                    let live = self.published.clone();
                    let expected = Arc::clone(&published);
                    let mode = self.mode_state.clone();
                    let pinned = syn_mode.clone();
                    move || {
                        live.routing_current(&expected)
                            && !expected.runtime_registry.is_shutdown()
                            && pinned.as_ref().is_none_or(|pinned| {
                                mode.as_ref()
                                    .and_then(|m| m.try_read())
                                    .is_some_and(|now| *now == *pinned)
                            })
                    }
                };
                // Inspect the actual selection before truncation. Never infer the
                // builtin from the winning leaf of a group, chain or retry.
                let held = if skip_sniff && let Some(stream) = flow.bare_stream() {
                    let defer = positive_direct
                        && mode_builtin == Some(OutboundIndex::Direct)
                        && domain.is_none()
                        && stream.local_addr() == original_dst
                        && plan.mode == SelectionPlanMode::Authoritative
                        && matches!(plan.candidates.as_slice(), [sole] if sole.feedback.is_none()
                        && sole.target.node.id == honk_config::config::DIRECT_NODE_ID
                        && self.proxy_registry.can_handoff_packet_direct(&runtime_generation, &sole.target));
                    stream
                        .decide_syn(
                            defer.then_some(
                                overall_dial_timeout
                                    .min(connect_timeout.saturating_mul(3))
                                    .min(BARE_MAX_DEFERRED),
                            ),
                            current(),
                        )
                        .await?
                } else {
                    None
                };
                let cold_urltest = plan.mode == SelectionPlanMode::ColdUrlTest;
                retain_tcp_candidates(&mut plan.candidates, if cold_urltest { 3 } else { 1 }, None);

                if plan.candidates.is_empty() {
                    observation.tcp_dial_mode(
                        dial_mode,
                        &sniff_result,
                        domain_verification,
                        &plan.candidates,
                        None,
                    );
                    debug!(
                        "No available candidate nodes for outbound '{}' ({})",
                        outbound_name, client_addr
                    );
                    self.probe_unavailable_group(&outbound_name);
                    self.stats.record_error(&outbound_name, outbound_kind);
                    drop(outbound_guard);
                    terminal = Some(TcpTerminal::NoAvailableNodes);
                    return Ok(());
                }
                // Domain targets are meaningful only for non-reserved proxy
                // outbounds. Direct and block always use the original IP.
                let target_domain = if mode_builtin.is_some()
                    || (matches!(mode_constraint, OutboundConstraint::Any)
                        && matches!(
                            outbound_name.as_str(),
                            "must_rules" | "control_plane_routing"
                        )) {
                    None
                } else {
                    domain.map(str::to_owned)
                };
                observation.tcp_dial_mode(
                    dial_mode,
                    &sniff_result,
                    domain_verification,
                    &plan.candidates,
                    target_domain.as_deref(),
                );

                if let Some(flow) = observation.flow() {
                    flow.transition(
                        crate::observe::vocab::ConnectionState::Dialing,
                        "tcp_dial_started",
                        crate::observe::vocab::ConnectionMilestone::Unknown,
                        Some(false),
                    );
                }
                let dial_deadline =
                    held.unwrap_or_else(|| tokio::time::Instant::now() + overall_dial_timeout);
                let health_ipver = plan.health_family;
                let race = async |plan: &ResolvedScorePlan,
                                  deadline,
                                  cold,
                                  observation: &ConnectionObservation| {
                    let dial = self.race_candidates(
                        &plan.candidates,
                        original_dst,
                        target_domain.as_deref(),
                        &outbound_name,
                        outbound_kind,
                        route.mark.and_then(honk_outbound::proxy::DirectMark::new),
                        connect_timeout,
                        deadline,
                        &runtime_generation,
                        generation_group_manager,
                        plan.health_family,
                        plan.route_revision,
                        cold,
                        observation,
                    );
                    let dial = std::pin::pin!(dial);
                    #[cfg(all(feature = "embedded", packet_datapath))]
                    let dial = uid::app::dial(app.as_deref(), dial);
                    dial.await
                };
                let raced = race(&plan, dial_deadline, cold_urltest, &observation).await;
                #[cfg(all(test, feature = "embedded", target_os = "linux"))]
                crate::control::packet_endpoint::tests::tcp_budget::bare::after_race(original_dst)
                    .await;
                if held.is_some()
                    && let Some(stream) = flow.bare_stream()
                {
                    use dial::DialFailure;
                    use honk_netstack::{Refuse, StreamError};
                    use honk_outbound::util::DirectConnectFailure;
                    let outcome = match &raced {
                        Ok((Some(_), _)) => Ok(()),
                        Ok((
                            None,
                            Some(DialFailure::Direct(DirectConnectFailure::Unreachable)),
                        )) => Err(Refuse::IcmpUnreachable),
                        Ok((None, Some(DialFailure::Direct(DirectConnectFailure::Refused)))) => {
                            Err(Refuse::Rst)
                        }
                        _ => Err(Refuse::Drop),
                    };
                    // The worker cannot attach in SynReceived. Publish neither
                    // admission nor a connected observation if the commit lost.
                    if let Err(reason) = stream.finish_syn(outcome, current()).await {
                        terminal = Some(
                            if matches!(reason, StreamError::TimedOut)
                                && matches!(raced, Ok((None, Some(DialFailure::Deadline))))
                            {
                                TcpTerminal::DialFailed
                            } else {
                                TcpTerminal::IntentionalRetirement
                            },
                        );
                        return Ok(());
                    }
                }
                let (winner, row) = match raced {
                    Ok((Some(winner), _)) => {
                        let row = plan.candidates.swap_remove(winner.index);
                        (winner, row)
                    }
                    Err(error) => {
                        drop(outbound_guard);
                        return Err(error);
                    }
                    Ok((None, _)) => {
                        let mut retried = None;
                        if held.is_none()
                            && !cold_urltest
                            && let [failed] = plan.candidates.as_slice()
                            && (matches!(mode_constraint, OutboundConstraint::Any)
                                || (kernel_group == Some(outbound_name.as_str())
                                    && matches!(mode_constraint, OutboundConstraint::Group)))
                            && !runtime_generation.is_shutdown()
                        {
                            let original = failed
                                .feedback
                                .as_ref()
                                .and_then(|route| route.origin().ok());
                            if original.as_ref().is_some_and(|route| !route.is_current()) {
                                return Err(honk_outbound::proxy::PacketRejection::Cancelled.into());
                            }
                            // A Score retry excludes the failed route's leaf.
                            let failed_node = failed.target.node.id;
                            let failed_key = failed.target.key();
                            let context = tcp_score_context(
                                original_dst,
                                target_domain.as_deref(),
                                plan.health_family,
                            );
                            let select = || {
                                crate::control::reload::resolve_urltest_retry_dial_plan(
                                    generation_group_manager,
                                    &outbound_name,
                                    &context,
                                    original.as_ref(),
                                )
                            };
                            let mut plan =
                                observation.observe_tcp_plan(selection_observer.as_ref(), select);
                            let urltest_retry = !plan.candidates.is_empty();
                            // URLTest retains its existing fresh retry-round budget.
                            let mut retry_deadline =
                                tokio::time::Instant::now() + overall_dial_timeout;
                            if !urltest_retry
                                && let Some(original) = original.as_ref()
                                && tokio::time::Instant::now() < dial_deadline
                            {
                                let select = || {
                                    crate::control::reload::resolve_score_retry_plan_for_target(
                                        generation_group_manager,
                                        &outbound_name,
                                        &context,
                                        failed_node,
                                        &failed.final_owners,
                                        original,
                                    )
                                };
                                plan = observation
                                    .observe_tcp_plan(selection_observer.as_ref(), select);
                                retry_deadline = dial_deadline;
                            }
                            retain_tcp_candidates(&mut plan.candidates, 3, Some(failed_key));
                            if !plan.candidates.is_empty() {
                                retried =
                                    match race(&plan, retry_deadline, false, &observation).await {
                                        Ok((retry, _)) => retry.map(|winner| {
                                            let row = plan.candidates.swap_remove(winner.index);
                                            (winner, row)
                                        }),
                                        Err(error) => {
                                            drop(outbound_guard);
                                            return Err(error);
                                        }
                                    };
                                if retried.is_none()
                                    && only_block_nodes(
                                        plan.candidates.iter().map(|row| &row.target.node),
                                    )
                                {
                                    terminal = Some(TcpTerminal::PolicyBlock);
                                }
                            }
                        }
                        match retried {
                            Some(pair) => pair,
                            None => {
                                drop(outbound_guard);
                                if terminal.is_none() {
                                    terminal = Some(
                                        if mode_builtin == Some(OutboundIndex::Block)
                                            || only_block_nodes(
                                                plan.candidates.iter().map(|row| &row.target.node),
                                            )
                                        {
                                            TcpTerminal::PolicyBlock
                                        } else {
                                            TcpTerminal::DialFailed
                                        },
                                    );
                                }
                                return Ok(());
                            }
                        }
                    }
                };
                let proxy_stream = winner.stream;
                let ResolvedCandidate {
                    target,
                    selection_chain,
                    ..
                } = row;
                let node = &target.node;
                let score_reporter = winner.reporter;
                let route_traffic = winner.route_traffic;
                if node.protocol() != honk_config::types::NodeProtocol::Block {
                    flow.mark_packet_rx_admitted();
                }
                let attempt_id = winner.attempt_id;
                let winner_observer = winner.observer;
                {
                    if let Some(flow) = observation.flow()
                        && let Some(attempt_id) = attempt_id
                    {
                        flow.select_attempt(&attempt_id.to_string());
                    }
                    observation.tcp_connected(&selection_chain, &target);
                    observation.release_selection();
                }

                let dscp_val = handoff.as_ref().map(|ho| ho.dscp);

                let conn_upload = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                let conn_download = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                let registration = super::context::FlowRegistration {
                    endpoints: (client_addr, original_dst),
                    src_mac,
                    network: "tcp",
                    #[cfg(all(feature = "embedded", packet_datapath))]
                    app: app.as_deref(),
                    flow: observation.flow(),
                    tracker: &self.connection_tracker,
                };
                let tracker_id = if let Some(close) = &close_signal {
                    let groups = captured_groups(
                        &selection_chain,
                        target.selected_member().1,
                        generation_config,
                        close_catalog.as_ref().map(|catalog| &catalog.groups),
                    );
                    flow.track_if_enabled(
                        observed_id,
                        |id| {
                            registration.entry(
                                id,
                                &target,
                                selection_chain,
                                matched_rule,
                                rule_traffic,
                                &outbound_name,
                                target_domain.clone(),
                                match packet_input {
                                    Some((process, _)) => process.name(),
                                    None => handoff.as_ref().and_then(|ho| ho.process_name()),
                                },
                                (Arc::clone(&conn_upload), Arc::clone(&conn_download)),
                            )
                        },
                        ConnectionOwner {
                            signal: Arc::clone(close),
                            action: CloseAction::Tcp,
                            groups,
                        },
                    )
                } else {
                    None
                };
                registration.registered(tracker_id, self.uid.as_ref(), 6);
                if let Some(id) = tracker_id {
                    self.spawn_process_path_enrichment(id, handoff.as_ref());
                }

                debug!(
                    network = "tcp",
                    outbound = %outbound_name,
                    dialer = %node.name,
                    sniffed = target_domain.as_deref().unwrap_or(""),
                    ip = %original_dst,
                    dscp = ?dscp_val,
                    src = %client_addr,
                    "TCP connection: {} <-> {}", client_addr, original_dst,
                );

                let has_direct_owner = direct.is_some();
                #[cfg(packet_datapath)]
                let has_direct_owner = has_direct_owner || worker.is_some();
                let handoff_direct = has_direct_owner
                    && self
                        .proxy_registry
                        .can_handoff_packet_direct(&runtime_generation, &target);
                let pool_refill = |domain, generation| dial::TcpPoolRefill {
                    pool: Arc::clone(&self.connection_pool),
                    registry: Arc::clone(&self.proxy_registry),
                    generation,
                    target: (original_dst, domain),
                    connect_timeout,
                };
                #[cfg(packet_datapath)]
                let proxy_relay_node = if worker.is_some() && !handoff_direct {
                    self.proxy_registry
                        .plain_packet_relay_node(&runtime_generation, &target)
                } else {
                    None
                };
                let flow_meter = crate::observe::meter::CoreFlowMeter::assemble(
                    score_reporter.clone(),
                    observation.flow().cloned(),
                );
                let bare_health_owner = (route_traffic.is_none()
                    && target.node.id != honk_config::config::DIRECT_NODE_ID
                    && target.node.id != honk_config::config::BLOCK_NODE_ID)
                    .then_some(target.node.id);
                let mut conn_progress = relay::RelayProgress {
                    upload: conn_upload,
                    download: conn_download,
                    outbound: Some(outbound),
                    first_response: None,
                    on_transfer: None,
                };
                #[cfg(target_os = "linux")]
                let mut direct_fallback = None;
                #[cfg(packet_datapath)]
                let (flow, proxy_stream) = if let Some(worker) = worker.as_deref_mut() {
                    let selected = handoff_direct || proxy_relay_node.is_some();
                    match flow.try_handoff_reactor(
                        proxy_stream,
                        (
                            selected.then_some(target.node.protocol()),
                            &sniff_result.buffered,
                        ),
                        &conn_progress,
                        flow_meter.is_some(),
                        close_signal.as_ref(),
                        || {
                            #[cfg(target_os = "linux")]
                            {
                                direct_fallback = Some(physical::DirectFallback::new(&self.stats));
                            }
                        },
                    ) {
                        Ok(worker::ReactorHandoff::HandedOff(flow, observer, credit)) => {
                            let job = worker::WorkerDirect {
                                stock_direct: handoff_direct,
                                runtime_generation: Arc::clone(&runtime_generation),
                                refill: proxy_relay_node
                                    .filter(|_| replenishes_pool(&outbound_name, &target))
                                    .cloned()
                                    .map(|node| {
                                        (pool_refill(target_domain, runtime_generation), node)
                                    }),
                                flow,
                                observer,
                                close: close_signal.clone(),
                                meter: flow_meter,
                                bare_health: bare_health_owner
                                    .map(|id| (Arc::clone(&self.alive_set), id, health_ipver)),
                                observation: std::mem::take(&mut observation),
                                relay_observer: winner_observer,
                                stats: Arc::clone(&self.stats),
                                outbound: (outbound_name, outbound_kind),
                                endpoints: (client_addr, original_dst),
                            };
                            copy_credit = None;
                            return worker.complete_on_worker(job, credit);
                        }
                        Ok(worker::ReactorHandoff::Relay(flow, socket)) => (flow, socket),
                        Ok(worker::ReactorHandoff::Closed(flow)) => {
                            copy_credit = None;
                            if let Some(score) = &score_reporter {
                                score.finish(crate::group::ScoreOutcome::Cancelled);
                            }
                            flow.retire(RetireAck::default(), None, false, None::<(_, Arc<Node>)>)
                                .await?;
                            terminal = Some(TcpTerminal::IntentionalRetirement);
                            return Ok(());
                        }
                        Err(error) => {
                            if let Some(score) = &score_reporter {
                                score.finish(crate::group::ScoreOutcome::Rejected);
                            }
                            return Err(
                                anyhow::Error::new(error).context("attaching packet Direct socket")
                            );
                        }
                    }
                } else {
                    (flow, proxy_stream)
                };

                let has_prefix = !sniff_result.buffered.is_empty();
                let prefix = SniffPrefix {
                    bytes: sniff_result.buffered,
                    reporter: score_reporter.as_ref().filter(|_| has_prefix).cloned(),
                    flow: observation.flow().filter(|_| has_prefix).cloned(),
                };

                let route_response =
                    if let Some(traffic) = route_traffic.filter(|traffic| !traffic.confirmed) {
                        let manager = Arc::clone(generation_group_manager);
                        let generation = Arc::clone(&runtime_generation);
                        let group = outbound_name.clone();
                        let key = target.key();
                        Some(Arc::new(move || {
                            if !generation.is_shutdown() {
                                manager.report_route_response(
                                    &group,
                                    key,
                                    traffic.family,
                                    traffic.stamp,
                                    traffic.latency,
                                );
                            }
                        }) as Arc<dyn Fn() + Send + Sync>)
                    } else {
                        None
                    };
                conn_progress.first_response = first_response(flow_meter.as_ref(), route_response);
                conn_progress.on_transfer = accepted_transfer(flow_meter.as_ref());
                let direct = direct.filter(|_| handoff_direct);
                #[cfg(packet_datapath)]
                let worker_remote = worker
                    .as_deref_mut()
                    .filter(|_| flow.local().is_some())
                    .map(|worker| {
                        worker.remote(
                            copy_credit.take().expect("one worker copy reservation"),
                            flow_meter.as_ref(),
                            #[cfg(target_os = "linux")]
                            direct_fallback,
                        )
                    });
                #[cfg(packet_datapath)]
                let buffered_tun = auxiliary.is_none()
                    && !flow.is_local()
                    && packet_scope.is_some_and(|s| Some(s) == self.buffered_tun_scope);
                let download = Arc::clone(&conn_progress.download);
                #[cfg(all(feature = "embedded", packet_datapath))]
                in_worker_relay.store(
                    worker_remote.is_some(),
                    std::sync::atomic::Ordering::Relaxed,
                );
                let relayed = flow
                    .relay(
                        direct,
                        proxy_stream,
                        client_addr,
                        original_dst,
                        conn_progress,
                        prefix,
                        close_signal.as_ref(),
                        #[cfg(packet_datapath)]
                        worker_remote,
                        #[cfg(packet_datapath)]
                        buffered_tun,
                        winner_observer.as_ref(),
                    )
                    .await;
                #[cfg(all(feature = "embedded", packet_datapath))]
                in_worker_relay.store(false, std::sync::atomic::Ordering::Relaxed);
                // Relay buffers are already dropped: release copy credit strictly before retire().
                copy_credit = None;
                // A local reset can race auxiliary withdrawal. Only a live Direct join
                // cancellation counts as a cancelled score attempt, not shutdown.
                let active = auxiliary.is_none_or(|binding| binding.is_active());
                let Some((flow, relay_result)) = relayed.filter(|_| active) else {
                    terminal = Some(relay_retirement(
                        score_reporter.as_ref(),
                        active,
                        runtime_generation.is_shutdown(),
                    ));
                    return Ok(());
                };
                terminal = Some(relay_result.terminal());
                let relay_succeeded = matches!(&relay_result, RelayCompletion::Relayed(Ok(_)));
                let had_reply = download.load(std::sync::atomic::Ordering::Relaxed) != 0;
                if let Some(owner) = bare_health_owner {
                    let stopped = runtime_generation.is_shutdown()
                        || close_signal.as_deref().is_some_and(CloseSignal::is_closing);
                    #[cfg(all(feature = "embedded", packet_datapath))]
                    let stopped = stopped || flow.policy_stop().is_some_and(|s| s.is_closing());
                    relay_result.bare_health(
                        &self.alive_set,
                        owner,
                        health_ipver,
                        stopped,
                        had_reply,
                    );
                }
                if runtime_generation.is_shutdown()
                    && let Some(reporter) = &score_reporter
                {
                    reporter.discard();
                }
                match relay_result {
                    RelayCompletion::Closed => {
                        if let Some(reporter) = &score_reporter {
                            reporter.finish(crate::group::ScoreOutcome::Cancelled);
                        }
                    }
                    RelayCompletion::LocalError(error) => {
                        if let Some(reporter) = &score_reporter {
                            reporter.finish(crate::group::ScoreOutcome::Rejected);
                        }
                        return Err(anyhow::Error::new(error)
                            .context("moving Direct TCP socket between reactors"));
                    }
                    RelayCompletion::PrefixFailed(error) => {
                        debug!(%error, "Failed to write sniffed bytes to proxy");
                        if !runtime_generation.is_shutdown() {
                            self.stats.record_error(&outbound_name, outbound_kind);
                        }
                        if let Some(traffic) = route_traffic
                            && !runtime_generation.is_shutdown()
                        {
                            generation_group_manager.report_route_failure(
                                &outbound_name,
                                &target,
                                traffic.family,
                                traffic.stamp,
                                &error,
                            );
                        }
                        if let Some(reporter) = &score_reporter {
                            reporter.finish(target.score_failure(
                                crate::group::ScoreOutcome::from_io_error(&error),
                                &error,
                            ));
                        }
                    }
                    RelayCompletion::Relayed(Ok(_)) => {
                        if let Some(reporter) = &score_reporter {
                            reporter.finish(crate::group::ScoreOutcome::Success);
                        }
                    }
                    RelayCompletion::Relayed(Err(e)) => {
                        let io_err = e.downcast_ref::<std::io::Error>();
                        if let Some(io_err) = io_err {
                            if relay::is_ignorable_connection_error(io_err) {
                                debug!(
                                    "TCP relay closed for {} -> {}: {}",
                                    client_addr, original_dst, io_err
                                );
                            } else {
                                debug!(
                                    "Relay error for {} -> {}: {}",
                                    client_addr, original_dst, e
                                );
                            }
                        } else {
                            debug!("Relay error for {} -> {}: {}", client_addr, original_dst, e);
                        }
                        if should_record_outbound_relay_error(
                            &e,
                            runtime_generation.is_shutdown(),
                            had_reply,
                        ) {
                            self.stats.record_error(&outbound_name, outbound_kind);
                        }
                        if let Some(traffic) = route_traffic
                            && !runtime_generation.is_shutdown()
                            && !e.is::<relay::ClientIoError>()
                        {
                            generation_group_manager.report_route_failure(
                                &outbound_name,
                                &target,
                                traffic.family,
                                traffic.stamp,
                                e.as_ref(),
                            );
                        }
                        if let Some(reporter) = &score_reporter {
                            reporter.finish(
                                target.score_failure(tcp_relay_score_outcome(&e), e.as_ref()),
                            );
                        }
                    }
                }
                let refill = (relay_succeeded && replenishes_pool(&outbound_name, &target))
                    .then(|| (pool_refill(target_domain, runtime_generation), target.node));
                let _retired = flow
                    .retire(
                        RetireAck {
                            close: close.take(),
                            outbound: outbound_guard.take(),
                        },
                        None,
                        relay_succeeded,
                        refill,
                    )
                    .await?;
                #[cfg(packet_datapath)]
                if let Some(worker) = worker
                    && matches!(_retired, input::Retirement::Transferred)
                {
                    worker.handed_off = true;
                }

                Ok(())
            };
            let operation = async {
                let operation = std::pin::pin!(operation);
                match &native_observer {
                    Some(observer) => observer.scope(operation).await,
                    None => operation.await,
                }
            };
            let operation = std::pin::pin!(operation);
            match task_cancel {
                Some(cancel) => {
                    Abortable::new(run_until_auxiliary_pause(auxiliary, operation), cancel)
                        .await
                        .ok()
                        .flatten()
                }
                #[cfg(all(feature = "embedded", packet_datapath))]
                None if let Some(app) = &app => {
                    // Only the worker relay owns cancellation while bound. Dropping its
                    // future here would bypass the final Score publication before retirement.
                    let mut operation = operation;
                    match app.run(&mut operation).await {
                        None if in_worker_relay.load(std::sync::atomic::Ordering::Relaxed) => {
                            Some(operation.await)
                        }
                        result => result,
                    }
                }
                None => Some(operation.await),
            }
        };
        let result = match result {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) if !error.is::<PacketDnsScopeRetired>() => Err(error),
            Some(Err(_)) | None => {
                terminal = Some(TcpTerminal::IntentionalRetirement);
                Ok(())
            }
        };
        if let Some(close) = &close {
            close.0.finish(result.is_ok());
        }
        if let Some(terminal) = if result.is_err() {
            Some(TcpTerminal::ConnectionFailed)
        } else {
            terminal
        } {
            let (state, reason) = terminal.outcome();
            observation.finish(state, reason);
        }
        result
    }
}

#[cfg(all(test, feature = "rprx"))]
pub(crate) async fn relay_kernel_fixture(
    stream: TcpStream,
    proxy: honk_outbound::ProxyStream,
    client: SocketAddr,
    destination: SocketAddr,
    progress: relay::RelayProgress,
) -> anyhow::Result<relay::RelayStats> {
    let guard = super::handoff::TcpFlowGuard::new(
        stream,
        build_tuples_key(
            destination.ip(),
            destination.port(),
            client.ip(),
            client.port(),
            6,
        ),
        1,
        Default::default(),
        Arc::new(ConnectionTracker::new()),
        Default::default(),
        crate::ebpf::TcpPin::Model,
    );
    let (_, outcome) = TcpFlow::Kernel(guard)
        .relay(
            None,
            proxy,
            client,
            destination,
            progress,
            SniffPrefix {
                bytes: Vec::new(),
                reporter: None,
                flow: None,
            },
            None,
            #[cfg(packet_datapath)]
            None,
            #[cfg(packet_datapath)]
            false,
            None,
        )
        .await
        .expect("kernel relay stays on its original task");
    match outcome {
        RelayCompletion::Relayed(result) => result,
        _ => anyhow::bail!("kernel relay ended before copying"),
    }
}

#[cfg(test)]
#[test]
fn final_mode_does_not_authorize_unverified_sni() {
    use DialMode::{Domain, DomainPlus, DomainPlusPlus, Ip};
    let raw = Some("sniff.test");
    assert_eq!(dial_domain(Domain, DomainPlusPlus, raw, false), None);
    assert_eq!(dial_domain(Domain, Domain, raw, false), None);
    assert_eq!(dial_domain(Domain, Domain, raw, true), raw);
    assert_eq!(dial_domain(Ip, Domain, raw, true), None);
    for mode in [DomainPlus, DomainPlusPlus] {
        assert_eq!(dial_domain(mode, Domain, raw, false), raw);
        assert_eq!(dial_domain(mode, Ip, None, false), None);
    }
}

#[cfg(test)]
#[path = "tcp_score_tests.rs"]
mod score_tests;

#[cfg(test)]
#[path = "cold_urltest_tests.rs"]
mod cold_urltest_tests;
#[cfg(test)]
#[path = "dial_permit_scope_tests.rs"]
mod dial_permit_scope_tests;

#[cfg(test)]
#[path = "route_chain_tests.rs"]
mod route_chain_tests;

#[cfg(all(test, feature = "native-api"))]
#[path = "tcp_native_flow_tests.rs"]
mod tcp_native_flow_tests;

#[cfg(test)]
#[tokio::test]
async fn pinned_tcp_dns_route_keeps_kernel_route_observation() -> anyhow::Result<()> {
    let plane = crate::control::tests::support::control_plane(Config::default());
    let handle = plane.spawn_handle();
    let generation = handle.ebpf.read().await.routing_policy_generation();
    let handoff = super::handoff::HandoffResult::from(RoutingHandoffEntry {
        routing_generation: generation,
        result: RoutingResult {
            outbound: OutboundIndex::Direct as u8,
            must: 1,
            ..Default::default()
        },
        ..Default::default()
    });
    let route = handle.pin_tcp_dns_route(&handoff, true).await?;
    assert_eq!(
        route.decision.native_route.retained_bytes(),
        size_of::<super::observation::RouteObservation>()
    );
    let route = handle.pin_tcp_dns_route(&handoff, false).await?;
    assert_eq!(route.decision.native_route.retained_bytes(), 0);
    Ok(())
}

#[cfg(test)]
#[path = "tcp_native_accounting_tests.rs"]
mod native_accounting_tests;

#[cfg(test)]
#[path = "tcp_packet_tests.rs"]
mod packet_tests;

#[cfg(test)]
mod bare_health_tests {
    use super::*;

    #[test]
    fn only_attributed_upstream_errors_charge_the_bare_tcp_owner() {
        let shared = honk_outbound::SharedError::fanout(
            honk_outbound::proxy::NodeFailure(anyhow::anyhow!("carrier lost")).into(),
        );
        let prefix = RelayCompletion::PrefixFailed(io::Error::other(shared.clone()));
        let relay =
            RelayCompletion::Relayed(Err(anyhow::Error::new(shared.clone()).context("relay")));
        let client =
            RelayCompletion::Relayed(Err(anyhow::Error::new(shared).context(relay::ClientIoError)));
        let effect = prefix.bare_failure(false, false);
        assert!(matches!(
            effect,
            Some(HealthEffect::TrafficFailure { episode: Some(_) })
        ));
        for replied in [false, true] {
            assert_eq!(relay.bare_failure(false, replied), effect);
            assert_eq!(client.bare_failure(false, replied), None);
            for completion in [&prefix, &relay] {
                assert_eq!(completion.bare_failure(true, replied), None);
            }
            let timeout = io::ErrorKind::TimedOut;
            for completion in [
                RelayCompletion::PrefixFailed(timeout.into()),
                RelayCompletion::Relayed(Err(io::Error::from(timeout).into())),
            ] {
                assert_eq!(completion.bare_failure(false, replied), None);
            }
        }
    }
}
