use super::*;
use crate::control::race::race_staggered;
use honk_outbound::alive::{RouteHealthRevision, RouteHealthStamp};
use honk_outbound::proxy::TcpOutbound as _;
use honk_outbound::util::DirectConnectFailure;
use std::task::Poll;

#[derive(Clone, Copy)]
pub(super) struct RouteTraffic {
    pub(super) stamp: RouteHealthStamp,
    pub(super) family: IpVersion,
    pub(super) latency: Option<Duration>,
    pub(super) confirmed: bool,
}

pub(super) enum DialFailure {
    Deadline,
    Direct(DirectConnectFailure),
}

pub(super) struct TcpDialWinner {
    pub(super) stream: crate::proxy::ProxyStream,
    pub(super) index: usize,
    pub(super) reporter: Option<crate::observe::meter::CoreFlowMeter>,
    pub(super) route_traffic: Option<RouteTraffic>,
    pub(super) attempt_id: Option<uuid::Uuid>,
    pub(super) observer: Option<honk_outbound::runtime::flow_observation::FlowObserver>,
}

pub(super) enum PoolDemand {
    RaceLoser,
    RelaySuccess,
}

pub(super) struct TcpPoolRefill {
    pub(super) pool: Arc<ConnectionPool>,
    pub(super) registry: Arc<ProxyRegistry>,
    pub(super) generation: Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    pub(super) target: (SocketAddr, Option<String>),
    pub(super) connect_timeout: Duration,
}

impl ControlPlaneHandle {
    /// Race the candidate dials: the first success wins, losers are
    /// cancelled, and fresh connections for losers are deposited into the
    /// pool (≤2 per race, off the critical path). Failures are reported via
    /// traffic-based thresholds to avoid killing a node from a single
    /// transient failure. Returns the winning stream and row index;
    /// or the sole numeric Direct connect failure, if known. Local refusal remains
    /// terminal as `Err`; close accounting stays with the caller.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn race_candidates(
        &self,
        candidates: &[ResolvedCandidate],
        target: SocketAddr,
        target_domain: Option<&str>,
        outbound_name: &str,
        outbound_kind: crate::stats::OutboundKind,
        direct_mark: Option<honk_outbound::proxy::DirectMark>,
        connect_timeout: Duration,
        dial_deadline: tokio::time::Instant,
        runtime_generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
        group_manager: &honk_outbound::group::GroupManager,
        ipver: IpVersion,
        route_revision: RouteHealthRevision,
        cold_urltest: bool,
        native: &ConnectionObservation,
    ) -> anyhow::Result<(Option<TcpDialWinner>, Option<DialFailure>)> {
        anyhow::ensure!(
            !runtime_generation.is_shutdown(),
            "outbound runtime generation is shut down"
        );
        if tokio::time::Instant::now() >= dial_deadline {
            native.tcp_deadline();
            return Ok((None, Some(DialFailure::Deadline)));
        }
        if let [row] = candidates {
            native.selected(&row.selection_chain, &row.target);
        }
        let dials = crate::control::race::DialRace::new(
            candidates.iter().any(|row| row.feedback.is_some()),
        );
        let mut expired_started = Vec::new();
        let start = |idx: usize| {
            let row = &candidates[idx];
            let candidate = &row.target;
            let dials = &dials;
            Ok(async move {
                let mut native_attempt =
                    native.attempt(&row.selection_chain, candidate, target_domain);
                let native_observer = native_attempt
                    .as_ref()
                    .and_then(|attempt| attempt.observer());
                let business = match row
                    .feedback
                    .as_ref()
                    .map(crate::observe::meter::CoreFlowMeter::admit)
                    .transpose()
                {
                    Ok(business) => business,
                    Err(error) => {
                        let error: anyhow::Error = error.into();
                        if let Some(attempt) = &mut native_attempt {
                            attempt.tcp_finished(Some(&error), &candidate.node);
                        }
                        return (Err(error), Duration::ZERO, None, (None, None), None);
                    }
                };
                let stamp = candidate
                    .uses_route_evidence()
                    .then(|| route_revision.admit());
                let entry = business
                    .clone()
                    .map(|meter| (meter, candidate.uses_route_evidence()));
                let scope = dials.scope(runtime_generation, move || entry);
                let start = std::time::Instant::now();
                let per_dial_timeout = connect_timeout * 3;
                let result = {
                    let dial = Self::dial_target(
                        &self.proxy_registry,
                        &self.connection_pool,
                        runtime_generation,
                        candidate,
                        (target, target_domain),
                        connect_timeout,
                        direct_mark,
                        &scope,
                    );
                    #[cfg(all(test, feature = "embedded", target_os = "linux"))]
                    let dial = crate::control::packet_endpoint::tests::tcp_budget::bare::connect(
                        target, dial,
                    );
                    let dial = match &native_observer {
                        Some(observer) => futures::future::Either::Left(observer.scope(dial)),
                        None => futures::future::Either::Right(dial),
                    };
                    let mut dial = std::pin::pin!(dial);
                    let per_deadline = tokio::time::Instant::now() + per_dial_timeout;
                    let mut timer = std::pin::pin!(tokio::time::sleep_until(per_deadline));
                    std::future::poll_fn(|cx| {
                        use tokio::task::coop;
                        let had_budget = coop::has_budget_remaining();
                        if let Poll::Ready(result) = dial.as_mut().poll(cx) {
                            return Poll::Ready(result);
                        }
                        // During drain only in-budget admission expiry can veto the frozen race.
                        let fenced = honk_outbound::runtime::is_physical_dial_fenced();
                        if fenced
                            && (per_deadline > dial_deadline || !scope.is_waiting_for_admission())
                        {
                            return Poll::Pending;
                        }
                        // Match Tokio Timeout when the dial used the last cooperative unit.
                        if had_budget && !coop::has_budget_remaining() {
                            std::task::ready!(
                                std::pin::pin!(coop::unconstrained(timer.as_mut())).poll(cx)
                            );
                        } else {
                            std::task::ready!(timer.as_mut().poll(cx));
                        }
                        Poll::Ready(Err(if fenced || scope.is_waiting_for_admission() {
                            honk_outbound::proxy::PacketRejection::Capacity.into()
                        } else {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!("dial timed out after {per_dial_timeout:?}"),
                            )
                            .into()
                        }))
                    })
                    .await
                };
                if let Err(e) = &result {
                    crate::logging::audit_dial_failure("tcp", e);
                    self.stats.report_socket_error(e.as_ref());
                }
                let elapsed = start.elapsed();
                let reporter = business;
                match &result {
                    Ok((_, fresh)) => {
                        if let Some(reporter) = &reporter {
                            if stamp.is_none() {
                                reporter.setup_succeeded_tcp(elapsed, *fresh);
                            } else {
                                reporter.setup_succeeded();
                            }
                        }
                    }
                    Err(error) => {
                        let outcome = || {
                            candidate.score_failure(
                                score_runtime_outcome(runtime_generation, error),
                                error.as_ref(),
                            )
                        };
                        if let Some(reporter) = &reporter {
                            reporter.finish(outcome());
                        }
                    }
                }
                if let Some(attempt) = &mut native_attempt {
                    attempt.tcp_finished(result.as_ref().err(), &candidate.node);
                }
                let native = (
                    native_attempt.as_ref().map(|attempt| attempt.id()),
                    native_observer,
                );
                (result, elapsed, reporter, native, stamp)
            })
        };
        let mut direct_failure = None;
        let mut deadline_exceeded = false;
        let destination = target;
        let mut last_err: Option<(String, String)> = None;
        let mut first_err: Option<(String, String)> = None;
        let mut timeout_count: usize = 0;
        let (winner, _) = race_staggered(
            candidates.len(),
            dial_deadline,
            |i| score::tcp_release(i, cold_urltest),
            |_| true,
            start,
            |idx, (result, elapsed, reporter, native, stamp), draining| {
                let target = &candidates[idx].target;
                if draining {
                    if let Some(reporter) = reporter.filter(|_| result.is_ok()) {
                        reporter.discard();
                    }
                    return match result {
                        Err(e)
                            if honk_outbound::proxy::is_packet_rejection(&e)
                                || runtime_generation.is_shutdown() =>
                        {
                            Err(e)
                        }
                        _ => Ok(None),
                    };
                }
                match result {
                    Ok((stream, fresh)) => Ok(Some((
                        stream,
                        reporter,
                        native,
                        stamp,
                        fresh.then_some(elapsed),
                    ))),
                    Err(e) => {
                        let node = &target.node;
                        debug!("Parallel dial to {} failed: {}", node.name, e);
                        if node.protocol() != honk_config::types::NodeProtocol::Block {
                            self.stats.record_error(outbound_name, outbound_kind);
                        }
                        if honk_outbound::proxy::is_packet_rejection(&e)
                            || runtime_generation.is_shutdown()
                        {
                            return Err(e);
                        }
                        if candidates.len() == 1
                            && target_domain.is_none()
                            && node.id == honk_config::config::DIRECT_NODE_ID
                            && target.route().is_none()
                        {
                            direct_failure = DirectConnectFailure::extract(destination, &e);
                        }
                        if let Some(stamp) = stamp {
                            group_manager.report_route_failure(
                                outbound_name,
                                target,
                                ipver,
                                stamp,
                                e.as_ref(),
                            );
                        } else if let Some(owner) = target.failure_owner(&e) {
                            report_dial_failure_origin_if_current(
                                runtime_generation,
                                &self.alive_set,
                                owner,
                                ProbeDomain::Tcp,
                                ipver,
                                &e,
                            );
                        }
                        let msg = e.to_string();
                        if msg.starts_with("dial timed out after") {
                            timeout_count += 1;
                        }
                        if first_err.is_none() {
                            first_err = Some((msg.clone(), node.name.clone()));
                        }
                        last_err = Some((msg, node.name.clone()));
                        Ok(None)
                    }
                }
            },
            |expired| {
                let snapshot = dials.stop();
                if expired {
                    expired_started = snapshot;
                    deadline_exceeded = true;
                    native.tcp_deadline();
                    debug!(
                        outbound = outbound_name,
                        candidates = candidates.len(),
                        "Overall dial deadline reached"
                    );
                }
            },
        )
        .await;

        timeout_started_score_reporters(expired_started, runtime_generation.is_shutdown());
        let winner = match winner? {
            Some((index, (stream, reporter, native, stamp, latency))) => {
                let target = &candidates[index].target;
                if let Some(elapsed) = latency
                    && stamp.is_none()
                    && !runtime_generation.is_shutdown()
                {
                    if let Some(reporter) = &reporter {
                        reporter.fresh_dial(elapsed);
                    }
                    if self.alive_set.report_dial_latency(
                        target.node.id,
                        ProbeDomain::Tcp,
                        ipver,
                        elapsed,
                    ) {
                        self.alive_set.notify_check_tcp(target.node.id);
                    }
                }
                for (_, row) in candidates
                    .iter()
                    .enumerate()
                    .filter(|(i, row)| *i != index && replenishes_pool(outbound_name, &row.target))
                    .take(2)
                {
                    TcpPoolRefill {
                        pool: self.connection_pool.clone(),
                        registry: self.proxy_registry.clone(),
                        generation: runtime_generation.clone(),
                        target: (destination, target_domain.map(str::to_owned)),
                        connect_timeout,
                    }
                    .deposit(row.target.node.clone(), PoolDemand::RaceLoser);
                }
                let route_traffic = stamp.map(|stamp| {
                    let confirmed = latency.is_some()
                        && self
                            .proxy_registry
                            .confirms_target_on_open(runtime_generation, target.dial_ref());
                    if confirmed && !runtime_generation.is_shutdown() {
                        group_manager.report_route_response(
                            outbound_name,
                            target.key(),
                            ipver,
                            stamp,
                            latency,
                        );
                    }
                    RouteTraffic {
                        stamp,
                        family: ipver,
                        latency,
                        confirmed,
                    }
                });
                Some(TcpDialWinner {
                    stream,
                    index,
                    reporter,
                    route_traffic,
                    attempt_id: native.0,
                    observer: native.1,
                })
            }
            None => {
                if let Some((last_msg, last_name)) = last_err {
                    let (first_msg, first_name) =
                        first_err.unwrap_or_else(|| (last_msg.clone(), last_name.clone()));
                    if outbound_name == "direct" || outbound_name == "block" {
                        debug!(
                            "Direct/block dial to {} failed ({}): {}",
                            target, last_name, last_msg
                        );
                    } else {
                        debug!(
                            "All {} candidate(s) failed to dial {} ({} timed out; first error from '{}': {}; last error from '{}': {})",
                            candidates.len(),
                            target,
                            timeout_count,
                            first_name,
                            first_msg,
                            last_name,
                            last_msg
                        );
                    }
                }
                None
            }
        };
        let failure = if deadline_exceeded {
            Some(DialFailure::Deadline)
        } else {
            direct_failure.map(DialFailure::Direct)
        };
        Ok((winner, failure))
    }
}

impl TcpPoolRefill {
    pub(super) fn deposit(
        self,
        node: impl std::borrow::Borrow<Node> + Send + 'static,
        demand: PoolDemand,
    ) {
        let Self {
            pool,
            registry,
            generation: runtime_generation,
            target: (original_dst, target_domain),
            connect_timeout,
        } = self;
        let generation = Arc::clone(&runtime_generation);
        let epoch = honk_outbound::util::current_network_epoch();
        let _ = runtime_generation.spawn_background(async move {
            let node = node.borrow();
            if registry.find(node.protocol()).is_none() {
                return;
            }
            if (honk_outbound::descriptor::descriptor(node.protocol()).pool_ready_streams)(node) {
                let key = ConnectionPool::ready_key(
                    generation.generation(),
                    node.id,
                    original_dst,
                    target_domain.as_deref(),
                );
                // Speculation claims a dial until deposit; only a completed relay adds heat.
                let _warm = match demand {
                    PoolDemand::RaceLoser => match pool.try_begin_warm(&key) {
                        Some(guard) => Some(guard),
                        None => return,
                    },
                    PoolDemand::RelaySuccess if pool.note_target(&key) => None,
                    PoolDemand::RelaySuccess => return,
                };
                match registry
                    .dial_runtime(
                        Arc::clone(&generation),
                        node.id,
                        original_dst,
                        target_domain.as_deref(),
                        connect_timeout,
                    )
                    .await
                {
                    Ok(stream) => {
                        if generation.is_shutdown() {
                            return;
                        }
                        pool.deposit_ready(epoch, &key, stream).await;
                    }
                    Err(e) => {
                        debug!(
                            "Pool deposit: ready dial to {} via {}:{} failed: {}",
                            original_dst,
                            node.host(),
                            node.port,
                            e
                        );
                    }
                }
                return;
            }
            if !(honk_outbound::descriptor::descriptor(node.protocol()).pool_bare_tcp)(node) {
                // Multiplexed protocols pool whole sessions
                // instead; a bare TCP is useless to them.
                return;
            }
            let node_addr = format!("{}:{}", node.host(), node.port);
            match generation
                .scope_dials(honk_outbound::util::connect_outbound(
                    &node_addr,
                    connect_timeout,
                ))
                .await
            {
                Ok(stream) => {
                    if generation.is_shutdown() {
                        return;
                    }
                    if !pool.deposit_tcp(epoch, &node_addr, stream).await {
                        debug!("Pool deposit: stream to {} is dead", node_addr);
                    }
                }
                Err(e) => {
                    debug!("Pool deposit: connect to {} failed: {}", node_addr, e);
                }
            }
        });
    }
}

impl ControlPlaneHandle {
    /// Dial a selected target: a route over the generation's hop runtimes,
    /// which no pool or mark applies to, or a node through
    /// [`Self::dial_pooled`].
    #[allow(clippy::too_many_arguments)]
    async fn dial_target(
        registry: &ProxyRegistry,
        pool: &ConnectionPool,
        generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
        target: &OwnedTarget,
        destination: (SocketAddr, Option<&str>),
        connect_timeout: Duration,
        direct_mark: Option<honk_outbound::proxy::DirectMark>,
        scope: &Arc<honk_outbound::runtime::DialScope>,
    ) -> anyhow::Result<(crate::proxy::ProxyStream, bool)> {
        let Some(route) = target.route() else {
            return Self::dial_pooled(
                registry,
                pool,
                generation,
                &target.node,
                destination,
                connect_timeout,
                direct_mark,
                scope,
            )
            .await;
        };
        let (destination, domain) = destination;
        scope
            .scope(registry.dial_ref(
                Arc::clone(generation),
                honk_outbound::proxy::DialRef::Route(route),
                destination,
                domain,
                connect_timeout,
            ))
            .await
            .map(|stream| (stream, true))
    }

    /// Dial through a node using the TCP connection pool.
    ///
    /// Acquisition order:
    /// 1. a pooled *ready* stream (full handshake already completed for
    ///    this exact node+target) — skips both the TCP connect and the
    ///    protocol handshake;
    /// 2. a pooled raw `TcpStream` to the proxy server — skips the TCP
    ///    connect, protocol handshake still runs via `dial_with_tcp()`;
    /// 3. a fresh full `dial()`.
    ///
    /// Set `HONK_POOL_DISABLE=1` to bypass both pools entirely (fresh dial
    /// every time) — an A/B switch for diagnosing pool-related stalls.
    ///
    /// Returns the stream plus `fresh_network`: false ONLY on a ready-pool
    /// acquire (local pool pop, no network round trip); bare-pool
    /// handshakes, warm logical streams, and fresh dials all perform ≥1
    /// round trip through the node and report true.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn dial_pooled(
        registry: &ProxyRegistry,
        pool: &ConnectionPool,
        generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
        node: &Node,
        target: (SocketAddr, Option<&str>),
        connect_timeout: Duration,
        direct_mark: Option<honk_outbound::proxy::DirectMark>,
        scope: &Arc<honk_outbound::runtime::DialScope>,
    ) -> anyhow::Result<(crate::proxy::ProxyStream, bool)> {
        anyhow::ensure!(
            !generation.is_shutdown(),
            "outbound runtime generation is shut down"
        );
        let (target, target_domain) = target;
        // A marked socket belongs to exactly one flow, so it never touches a pool.
        if let Some(mark) = direct_mark {
            return scope
                .scope(async {
                    registry
                        .dial_runtime_marked(
                            Arc::clone(generation),
                            node.id,
                            target,
                            target_domain,
                            connect_timeout,
                            mark,
                        )
                        .await
                        .map(|stream| (stream, true))
                })
                .await;
        }
        static POOL_DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let pool_disabled = *POOL_DISABLED.get_or_init(|| {
            std::env::var("HONK_POOL_DISABLE")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
        });

        let addr = format!("{}:{}", node.host(), node.port);
        let protocol = node.protocol();
        let entry = registry
            .find(protocol)
            .ok_or(honk_outbound::proxy::MissingProtocolHandler(protocol))?;

        if !pool_disabled
            && (honk_outbound::descriptor::descriptor(node.protocol()).pool_ready_streams)(node)
        {
            let key =
                ConnectionPool::ready_key(generation.generation(), node.id, target, target_domain);
            if let Some(stream) = pool.acquire_ready(&key).await {
                tracing::debug!(
                    "Pooled ready stream via {} acquired for {} (handshake skipped)",
                    addr,
                    target
                );
                if let Some(observer) = honk_outbound::runtime::flow_observation::current() {
                    observer.publish(
                        honk_outbound::runtime::flow_observation::FlowEvent::TransportAttached {
                            server_addr: None,
                            resolution_location: honk_outbound::runtime::flow_observation::ResolutionLocation::Reused,
                        },
                    );
                }
                scope.start();
                return Ok((stream, false));
            }
        }

        let dial = async {
            // A raw pooled TCP still needs its protocol handshake. Multiplexed
            // protocols opt out because their node runtime owns the transport.
            if !pool_disabled
                && (honk_outbound::descriptor::descriptor(node.protocol()).pool_bare_tcp)(node)
                && let Some(tcp) = pool.acquire_tcp(&addr).await
            {
                scope.start();
                tracing::debug!("Pooled TCP to {} acquired for {}", addr, target);
                if let Some(observer) = honk_outbound::runtime::flow_observation::current() {
                    observer.publish(
                        honk_outbound::runtime::flow_observation::FlowEvent::TransportAttached {
                            server_addr: tcp.peer_addr().ok(),
                            resolution_location: honk_outbound::runtime::flow_observation::ResolutionLocation::Reused,
                        },
                    );
                }
                let dial = entry.dial_with_tcp(node, target, target_domain, tcp, connect_timeout);
                return match generation.get(&node.id) {
                    Some(runtime) => {
                        runtime
                            .scope_tasks(runtime.transport_quality().scope(dial))
                            .await
                    }
                    None => dial.await,
                }
                .map(|stream| (stream, true));
            }

            // Pool miss (or pools disabled) — fresh connect through the
            // flow's pinned generation. A candidate absent from the generation
            // (e.g. a hand-built test config without the built-in nodes
            // injected) falls back to the stateless node-based dial.
            tracing::debug!("Fresh TCP connect to {} for {}", addr, target);
            if generation.get(&node.id).is_some() {
                registry
                    .dial_runtime(
                        Arc::clone(generation),
                        node.id,
                        target,
                        target_domain,
                        connect_timeout,
                    )
                    .await
                    .map(|stream| (stream, true))
            } else {
                entry
                    .dial(node, target, target_domain, connect_timeout)
                    .await
                    .map(|stream| (stream, true))
            }
        };
        scope.scope(dial).await
    }
}
