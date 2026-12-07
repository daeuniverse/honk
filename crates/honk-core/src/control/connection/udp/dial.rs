use super::*;
use crate::control::reload::{ResolvedCandidate, ResolvedScorePlan};
use crate::control::udp_dial::{UdpStaggerCallbacks, prepare_udp_plan};
use crate::control::udp_endpoint::{SourcePath, UdpTrafficEvidence};
use crate::group::SelectionPlanMode;
use honk_outbound::group::OwnedTarget;
use honk_outbound::proxy::{DialRef, PacketRejection, dial_failure_scope};

pub(super) struct PreparedEndpoint {
    pub(super) transport: PreparedEndpointTransport,
    pub(super) reporter: Option<crate::observe::meter::CoreFlowMeter>,
    pub(super) evidence: Option<Arc<UdpTrafficEvidence>>,
    pub(super) attempt: Option<super::super::observation::ConnectionAttempt>,
}

#[allow(
    clippy::large_enum_variant,
    reason = "keep source preparation inline without a per-attempt allocation"
)]
pub(super) enum PreparedEndpointTransport {
    Flow(honk_outbound::proxy::PreparedUdpTransport),
    #[cfg(packet_datapath)]
    Direct(honk_outbound::proxy::direct::DirectUdpCandidate),
    Source(crate::control::udp_endpoint::SourcePreparation),
}

pub(super) fn standalone_udp_target(target: &OwnedTarget) -> bool {
    target.node.chain_hops().is_none() && !target.uses_route_evidence()
}

/// The registry decides which protocols share one association per source: a
/// protocol joins by registering a shared-source slot, not by a core list.
pub(super) fn source_path(
    registry: &ProxyRegistry,
    generation: &honk_outbound::runtime::OutboundRuntimeRegistry,
    node: &Node,
    port: u16,
) -> Option<SourcePath> {
    let protocol = node.protocol();
    let shared = || {
        registry
            .has_shared_source(protocol)
            .then_some(SourcePath::Shared)
    };
    match protocol {
        honk_config::types::NodeProtocol::Hysteria2 => Some(SourcePath::Hysteria2),
        honk_config::types::NodeProtocol::Tuic => Some(SourcePath::Tuic),
        #[cfg(feature = "rprx")]
        honk_config::types::NodeProtocol::VLess => {
            use honk_config::node::VlessUdpPath;
            let path = node.vless()?.udp_path(port)?;
            match path {
                VlessUdpPath::Xudp | VlessUdpPath::CoolShared | VlessUdpPath::CoolSeparate => {
                    Some(SourcePath::Vless(path))
                }
                VlessUdpPath::UotV2 | VlessUdpPath::H2 => shared(),
                VlessUdpPath::Native => None,
            }
        }
        honk_config::types::NodeProtocol::Chain => generation
            .get(&node.id)
            .filter(|runtime| registry.has_shared_source_for(runtime))
            .map(|_| SourcePath::Shared),
        _ => {
            let _ = port;
            shared()
        }
    }
}

impl ControlPlaneHandle {
    /// Cold URLTest preparation owns no endpoint state: no lease binding,
    /// reply socket, driver, tracker, or application packet exists until
    /// a single eligible transport winner has been drained and accepted.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn prepare_udp_candidates(
        &self,
        scope: honk_datapath::ScopeId,
        packet_source: Option<crate::control::netstack::SourceWork>,
        #[cfg(packet_datapath)] plain_numeric: bool,
        plan: ResolvedScorePlan,
        mark: Option<honk_outbound::proxy::DirectMark>,
        client_addr: SocketAddr,
        original_dst: SocketAddr,
        target_domain: Option<Arc<str>>,
        connect_timeout: Duration,
        transport_deadline: tokio::time::Instant,
        runtime_generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
        selection_manager: &Arc<GroupManager>,
        observation: &ConnectionObservation,
    ) -> anyhow::Result<Option<(ResolvedCandidate, PreparedEndpoint)>> {
        let ResolvedScorePlan {
            mode: plan_mode,
            mut candidates,
            health_family: scheduler_ipver,
            route_revision,
            ..
        } = plan;
        if plan_mode == SelectionPlanMode::ColdUrlTest && candidates.len() > 1 {
            let mut seen = std::collections::HashSet::new();
            candidates.retain(|row| seen.insert(row.target.key()));
        }
        let target_is_domain = target_domain.is_some();
        // Only a literal direct route keeps a mark, and Cold URLTest is always
        // a group route, so speculative preparation never needs one.
        debug_assert!(plan_mode != SelectionPlanMode::ColdUrlTest || mark.is_none());
        let registry = &self.proxy_registry;
        let stats = &self.stats;
        let udp_pool = &self.udp_pool;
        let native = observation.shared(
            packet_source
                .as_ref()
                .map(|source| source.memory_budget())
                .or(udp_pool.packet_memory_budget()),
        );
        let prepare = async |_: usize, row: &ResolvedCandidate| {
            let target = &row.target;
            let path = target
                .route()
                .is_none()
                .then(|| {
                    source_path(
                        registry,
                        runtime_generation,
                        &target.node,
                        original_dst.port(),
                    )
                })
                .flatten();
            let node = &target.node;
            let configured_chain = target.route().is_none() && node.chain_hops().is_some();
            let evidence = if !standalone_udp_target(target) {
                Some(
                    UdpTrafficEvidence::capture_route(
                        selection_manager,
                        runtime_generation,
                        target,
                        &row.selection_chain,
                        &row.final_owners,
                        route_revision,
                        scheduler_ipver,
                    )
                    .ok_or(PacketRejection::Cancelled)?,
                )
            } else {
                UdpTrafficEvidence::capture_bare(
                    selection_manager,
                    runtime_generation,
                    node.id,
                    scheduler_ipver,
                )
            }
            .map(Arc::new);
            let mut native_attempt = native.as_ref().map(|observation| {
                observation.attempt(&row.selection_chain, target, target_domain.as_deref())
            });
            let reporter = row
                .feedback
                .as_ref()
                .map(crate::observe::meter::CoreFlowMeter::admit)
                .transpose()
                .map_err(|error| {
                    let error: anyhow::Error = error.into();
                    if let Some(attempt) = &mut native_attempt {
                        attempt.tcp_finished(Some(&error), node);
                    }
                    error
                })?;
            let dial_started_at = std::time::Instant::now();
            let flow_transport = async {
                let generation = Arc::clone(runtime_generation);
                let domain = target_domain.as_deref();
                #[cfg(packet_datapath)]
                if plain_numeric
                    && domain.is_none()
                    && path.is_none()
                    && let Some(candidate) = registry
                        .prepare_direct_udp(Arc::clone(&generation), target, original_dst, mark)
                        .await?
                {
                    return Ok(PreparedEndpointTransport::Direct(candidate));
                }
                match target.dial_ref() {
                    DialRef::Route(route) => registry
                        .dial_udp_route(generation, route, original_dst, domain, connect_timeout)
                        .await
                        .map(honk_outbound::proxy::PreparedUdpTransport::ready),
                    DialRef::Node(id) if plan_mode == SelectionPlanMode::ColdUrlTest => {
                        registry
                            .dial_udp_transport_speculative(
                                generation,
                                id,
                                original_dst,
                                domain,
                                connect_timeout,
                            )
                            .await
                    }
                    DialRef::Node(id) => match mark {
                        Some(mark) => {
                            registry
                                .dial_udp_transport_runtime_marked(
                                    generation,
                                    id,
                                    original_dst,
                                    domain,
                                    connect_timeout,
                                    mark,
                                )
                                .await
                        }
                        None => {
                            registry
                                .dial_udp_transport_runtime(
                                    generation,
                                    id,
                                    original_dst,
                                    domain,
                                    connect_timeout,
                                )
                                .await
                        }
                    }
                    .map(honk_outbound::proxy::PreparedUdpTransport::ready),
                }
                .map(PreparedEndpointTransport::Flow)
            };
            let operation = async {
                if configured_chain {
                    let framing =
                        registry.udp_framing_node(runtime_generation, target.dial_ref())?;
                    if !honk_outbound::descriptor::udp_target_allowed(framing, original_dst.port())
                    {
                        return Err(PacketRejection::Policy.into());
                    }
                }
                if let Some(path) = path {
                    let runtime = runtime_generation.get(&node.id).ok_or_else(|| {
                        anyhow::anyhow!(
                            "node {} is not in the captured runtime generation",
                            node.id
                        )
                    })?;
                    let creator_evidence = if target.uses_route_evidence() && !configured_chain {
                        UdpTrafficEvidence::capture_bare(
                            selection_manager,
                            runtime_generation,
                            node.id,
                            scheduler_ipver,
                        )
                        .map(Arc::new)
                    } else {
                        evidence.clone()
                    };
                    udp_pool
                        .prepare_source(
                            scope,
                            registry,
                            Arc::clone(runtime_generation),
                            runtime,
                            client_addr,
                            path,
                            target_is_domain.then_some(original_dst),
                            original_dst,
                            target_domain.as_deref(),
                            connect_timeout,
                            Arc::clone(&self.alive_set),
                            Arc::clone(stats),
                            scheduler_ipver,
                            plan_mode == SelectionPlanMode::ColdUrlTest,
                            packet_source.clone(),
                        )
                        .await
                        .map(|source| {
                            PreparedEndpointTransport::Source(
                                source.with_evidence(creator_evidence),
                            )
                        })
                } else {
                    flow_transport.await
                }
            };
            let result = match native_attempt
                .as_ref()
                .and_then(|attempt| attempt.observer())
            {
                Some(observer) => observer.scope(operation).await,
                None => operation.await,
            };
            stats.record_udp_dial_latency(dial_started_at.elapsed());
            match result {
                Ok(transport) => {
                    if let Some(attempt) = &native_attempt {
                        attempt.udp_prepared();
                    }
                    Ok(PreparedEndpoint {
                        transport,
                        reporter,
                        evidence,
                        attempt: native_attempt,
                    })
                }
                Err(error) => {
                    if let Some(attempt) = &mut native_attempt {
                        attempt.tcp_finished(Some(&error), node);
                    }
                    if let Some(reporter) = &reporter {
                        let outcome = score_runtime_outcome(runtime_generation, &error);
                        let outcome = evidence.as_ref().map_or(outcome, |evidence| {
                            evidence.score_failure(outcome, dial_failure_scope(error.as_ref()))
                        });
                        UdpTrafficEvidence::publish_score(evidence.as_deref(), reporter, |r| {
                            r.finish(outcome)
                        });
                    }
                    if let Some(evidence) = &evidence {
                        evidence.report_failure(error.as_ref());
                    }
                    Err(error)
                }
            }
        };
        let callbacks = UdpStaggerCallbacks {
            allows_target: |row: &ResolvedCandidate| {
                let target = &row.target;
                target.route().is_some()
                    || target.node.chain_hops().is_some()
                    || honk_outbound::descriptor::udp_target_allowed(
                        &target.node,
                        original_dst.port(),
                    )
            },
            is_eligible: |row: &ResolvedCandidate| {
                !runtime_generation.is_shutdown()
                    && self.published.load().group_manager.target_selectable(
                        &row.target,
                        ProbeDomain::DataUdp,
                        scheduler_ipver,
                    )
            },
            on_dial_error: |row: &ResolvedCandidate, error: &anyhow::Error| {
                let target = &row.target;
                if standalone_udp_target(target)
                    && let Some(owner) = target.failure_owner(error)
                {
                    report_dial_failure_origin_if_current(
                        runtime_generation,
                        &self.alive_set,
                        owner,
                        ProbeDomain::DataUdp,
                        scheduler_ipver,
                        error,
                    );
                }
            },
            stats: Arc::clone(stats),
        };
        let winner = prepare_udp_plan(
            plan_mode,
            &candidates,
            transport_deadline,
            prepare,
            callbacks,
        )
        .await?;
        Ok(winner.map(|(index, prepared)| (candidates.swap_remove(index), prepared)))
    }
}
