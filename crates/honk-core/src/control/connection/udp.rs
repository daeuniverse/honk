use super::handoff::HandoffResult;
use super::overall_dial_timeout;
use super::routing::{RoutingDecision, build_connection_info};
use crate::control::udp_endpoint::EndpointObservation;
use crate::control::udp_endpoint::{
    RawDnsRoute, UdpEndpoint, UdpInitLease, UdpTerminal, UdpTrafficEvidence,
};
use crate::control::*;
use crate::group::{ScoreOutcome, SelectionNetwork};
use crate::observe::flows::kernel::KernelRouteGap;
use crate::observe::meter::CoreFlowMeter;
use honk_outbound::proxy::{DialFailureScope, dial_failure_scope};

use super::observation::ConnectionObservation;

#[cfg(feature = "legacy-tc")]
fn kernel_enforcement(
    observation: &ConnectionObservation,
    action: &'static str,
    error: Option<&'static str>,
) {
    if let Some(flow) = observation.flow() {
        flow.datapath(
            crate::observe::vocab::Plane::Kernel,
            action,
            "udp_decision",
            error,
        );
    }
}

enum CommittedEndpointTransport {
    Flow(Arc<dyn honk_outbound::proxy::PacketTransport>),
    #[cfg(packet_datapath)]
    Direct(Arc<crate::control::udp_endpoint::direct::Socket>),
    Source(crate::control::udp_endpoint::SourceAttachment),
}

mod dial;
use dial::{PreparedEndpoint, PreparedEndpointTransport};

pub(in crate::control) fn log_udp_blocked(
    src: SocketAddr,
    dst: SocketAddr,
    outbound: &str,
    dscp: Option<u8>,
    domain_verification: &str,
) {
    debug!(network = "udp", %outbound, ip = %dst, %src, ?dscp, domain_verification, "UDP blocked: {src} -> {dst}");
}

fn finish_udp_score(
    generation: &honk_outbound::runtime::OutboundRuntimeRegistry,
    reporter: Option<&CoreFlowMeter>,
    evidence: Option<&UdpTrafficEvidence>,
    error: Option<&anyhow::Error>,
) {
    let Some(reporter) = reporter else { return };
    let base = if generation.is_shutdown() {
        ScoreOutcome::Shutdown
    } else {
        error.map_or(ScoreOutcome::Timeout, |e| {
            score_runtime_outcome(generation, e)
        })
    };
    let outcome = evidence.map_or(base, |ev| {
        let scope = error.map_or(DialFailureScope::Unattributed, |e| {
            dial_failure_scope(e.as_ref())
        });
        ev.score_failure(base, scope)
    });
    UdpTrafficEvidence::publish_score(evidence, reporter, |r| r.finish(outcome));
}

fn initializer_failure(error: Option<&anyhow::Error>) -> UdpTerminal {
    match error {
        None => UdpTerminal::InitializerCancelled,
        Some(error) if honk_outbound::fault::is_local_refusal(error.as_ref()) => {
            UdpTerminal::LocalRefusal
        }
        Some(_) => UdpTerminal::SetupFailed,
    }
}

impl ControlPlaneHandle {
    pub(in crate::control) async fn serve_udp_connection(
        &self,
        mut lease: UdpInitLease,
    ) -> anyhow::Result<()> {
        #[cfg(feature = "legacy-tc")]
        let pending_cleanup = if lease.decision_token() == 0 {
            None
        } else {
            let verdicts = self
                .pending_udp_verdicts
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("staged UDP lease has no verdict owner"))?;
            Some((
                verdicts,
                crate::control::nfqueue::PendingUdpVerdicts::identity_for_lease(&lease),
            ))
        };
        #[cfg(not(feature = "legacy-tc"))]
        anyhow::ensure!(
            lease.decision_token() == 0,
            "staged UDP lease requires the ebpf feature"
        );
        let data = lease.first_payload();
        let mut observation = lease.packet_observation.take().unwrap_or_else(|| {
            super::super::udp_ingress::IngressDatagram {
                source: lease.client_addr(),
                destination: lease.original_dst(),
                payload: &data,
                packet_source: lease.packet_source(),
            }
            .observe(
                self,
                lease
                    .packet_source()
                    .map(|s| s.memory_budget())
                    .or(self.udp_pool.packet_memory_budget()),
            )
        });
        #[cfg(all(feature = "embedded", packet_datapath))]
        if let Some(app) = lease.app() {
            app.attribute(observation.flow());
        }
        let native_terminal = lease.set_native_flow(observation.flow().cloned());
        if native_terminal.is_none() {
            observation = ConnectionObservation::default();
        }
        let mut initializer = native_terminal
            .as_ref()
            .map(|terminal| terminal.initializer());
        let cancellation = lease.wait_cancellation();
        let observer = observation.observer(|| self.published.load().generation, "dial_target");
        let operation = async {
            let error = tokio::select! {
                _ = cancellation => None,
                result = self.initialize_udp_connection(
                    lease, data, &mut observation, #[cfg(feature="legacy-tc")] pending_cleanup,
                ) => match result { Ok(()) => return Ok(()), Err(error) => Some(error) },
            };
            #[cfg(feature = "legacy-tc")]
            if let Some((verdicts, identity)) = pending_cleanup
                && let Err(cancel) = verdicts.cancel(identity).await
            {
                if let Some(terminal) = &native_terminal {
                    terminal.outcome(UdpTerminal::CleanupFailed);
                }
                return Err(match error {
                    Some(error) => {
                        error.context(format!("staged UDP cleanup also failed: {cancel}"))
                    }
                    None => cancel.into(),
                });
            }
            if let Some(terminal) = &native_terminal {
                terminal.outcome(initializer_failure(error.as_ref()));
            }
            error.map_or(Ok(()), Err)
        };
        let result = match observer {
            Some(observer) => observer.scope(operation).await,
            None => operation.await,
        };
        if let Some(initializer) = &mut initializer {
            initializer.complete();
        }
        result
    }

    async fn initialize_udp_connection(
        &self,
        mut lease: UdpInitLease,
        data: bytes::Bytes,
        observation: &mut ConnectionObservation,
        #[cfg(feature = "legacy-tc")] pending: Option<(
            &Arc<super::super::nfqueue::PendingUdpVerdicts>,
            super::super::nfqueue::PendingUdpIdentity,
        )>,
    ) -> anyhow::Result<()> {
        // Inert observation is a zero-sized value, so no borrow joins this future's state.
        let native_terminal = lease.native_terminal();
        let outcome = |reason| {
            if let Some(terminal) = &native_terminal {
                terminal.outcome(reason);
            }
        };
        observation.packet_route(lease.take_packet_route());
        let client_addr = lease.client_addr();
        let original_dst = lease.original_dst();
        let packet_input = lease
            .packet_source()
            .and_then(|source| source.packet_input());
        if let Some((process, mark)) = packet_input {
            observation.packet_facts(
                process,
                lease
                    .packet_dscp
                    .ok_or_else(|| anyhow::anyhow!("packet UDP has no admitted DSCP"))?,
                mark,
            );
        }
        #[cfg(all(feature = "embedded", packet_datapath))]
        let app = lease.app().cloned();
        let raw_dns_route = lease.raw_dns_route();
        let packet_route_budget = (observation.is_recording()
            && !lease.owner().has_kernel_capture())
        .then(|| {
            lease
                .packet_source()
                .map(|source| source.owner().budget())
                .or_else(|| self.udp_pool.packet_memory_budget().cloned())
        })
        .flatten();
        let mut packet_routing = if lease.owner().has_kernel_capture() {
            None
        } else {
            Some(match lease.packet_routing.take() {
                #[cfg(all(feature = "embedded", packet_datapath))]
                _ if app.as_ref().is_some_and(|a| a.direct()) => {
                    super::routing::PacketRoutingSnapshot::app_direct(self)
                }
                Some(snapshot) => *snapshot,
                None => {
                    self.prepare_packet_routing_snapshot(
                        lease.packet_source().map(|source| source.owner()),
                        client_addr,
                        original_dst,
                        "udp",
                        lease
                            .packet_dscp
                            .ok_or_else(|| anyhow::anyhow!("packet UDP has no admitted DSCP"))?,
                        lease.packet_source(),
                        None,
                        (observation.is_recording(), packet_route_budget.as_ref()),
                    )
                    .await?
                }
            })
        };
        if let Some(snapshot) = &packet_routing {
            anyhow::ensure!(
                snapshot.source
                    == lease
                        .packet_source()
                        .and_then(|source| source.optional_context()),
                "packet UDP routing source changed"
            );
        }
        debug!(
            "UDP datagram from {} -> {} ({} bytes, decision token {})",
            client_addr,
            original_dst,
            data.len(),
            lease.decision_token()
        );

        if let Some(route) = &raw_dns_route {
            anyhow::ensure!(
                original_dst.port() == 53 && lease.decision_token() == 0,
                "raw DNS ownership requires an unstaged UDP/53 lease"
            );
            anyhow::ensure!(
                route.is_final() || packet_routing.is_some(),
                "packet fallback identity requires captured routing"
            );
        }
        #[cfg(test)]
        if let Some(pause) = &self.routing_pause {
            drop(pause.read().await);
        }
        let published = packet_routing
            .as_ref()
            .map_or_else(|| self.published.load(), |r| Arc::clone(&r.published));
        let dial_mode = if raw_dns_route.as_ref().is_some_and(RawDnsRoute::is_final) {
            DialMode::Ip
        } else {
            published
                .config
                .global
                .dial_mode
                .parse::<DialMode>()
                .map_err(|_| anyhow::anyhow!("invalid global.dial_mode"))?
        };

        let reject = async |reason| -> anyhow::Result<()> {
            #[cfg(feature = "legacy-tc")]
            if let Some((verdicts, identity)) = &pending {
                verdicts.cancel(*identity).await?;
            }
            outcome(reason);
            Ok(())
        };
        if is_honk_internal_addr(&original_dst.ip()) || is_honk_internal_addr(&client_addr.ip()) {
            trace!("Skipping honk-internal UDP {client_addr} -> {original_dst}");
            return reject(UdpTerminal::InternalAddressSkipped).await;
        }
        if is_broadcast_or_multicast(&original_dst.ip()) {
            trace!("Skipping broadcast/multicast UDP {client_addr} -> {original_dst}");
            return reject(UdpTerminal::SpecialAddressSkipped).await;
        }

        let (mut handoff, original_group, conn_mac) = if raw_dns_route.is_some()
            || !lease.owner().has_kernel_capture()
        {
            (None, None, None)
        } else {
            let tuples = build_tuples_key(
                original_dst.ip(),
                original_dst.port(),
                client_addr.ip(),
                client_addr.port(),
                17, // UDP
            );
            self.lookup_udp_handoff(&tuples, lease.owner(), observation, lease.packet_trace_id())
                .await?
        };
        // Neither flow evidence nor bulk close may borrow a later token-zero tuple's MAC.
        let src_mac = packet_routing
            .as_ref()
            .and_then(|s| s.source_mac)
            .or_else(|| {
                handoff
                    .as_ref()
                    .filter(|h| h.capture_gap != Some(KernelRouteGap::HandoffAmbiguous))
                    .and_then(HandoffResult::mac_address)
            })
            .or(conn_mac);
        observation.handoff(
            handoff.as_mut(),
            raw_dns_route.is_none() && lease.owner().has_kernel_capture(),
        );
        let skip_sniff = matches!(dial_mode, DialMode::Ip)
            || packet_routing
                .as_ref()
                .is_some_and(|snapshot| snapshot.final_before_sniff())
            || handoff.as_ref().is_some_and(|ho| {
                ho.must != 0
                    || matches!(
                        ho.outbound,
                        x if x == OutboundIndex::Direct as u8
                            || x == OutboundIndex::Block as u8
                            || x == OutboundIndex::MustRules as u8
                    )
            });
        let mut follower_rx = None;
        let mut sniffed_followers = Vec::new();
        let quic_domain: Option<String> = if skip_sniff {
            None
        } else {
            use crate::control::packet_sniffer::QuicSniffOutcome;
            let sniffer_key = crate::control::packet_sniffer::PacketSnifferKey::new(
                lease.scope(),
                client_addr,
                original_dst,
                lease.packet_lineage(),
            );
            let mut outcome = self.sniffer_pool.feed_quic_initial(sniffer_key, &data);
            // A fragmented ClientHello: collect the rest of the Initial
            // flight before deciding which outbound owns the flow.
            if matches!(outcome, QuicSniffOutcome::Incomplete) {
                follower_rx = lease.take_queue_receiver();
                if let Some(rx) = follower_rx.as_mut() {
                    (outcome, sniffed_followers) =
                        self.collect_initial_fragments(sniffer_key, rx).await;
                }
            }
            if matches!(outcome, QuicSniffOutcome::Incomplete) {
                debug!(
                    "QUIC ClientHello unresolved within budget; dropping for retransmit {} -> {}",
                    client_addr, original_dst
                );
                return reject(UdpTerminal::QuicSniffIncomplete).await;
            }
            outcome.into_domain()
        };
        observation.udp_sniffed(quic_domain.as_deref(), handoff.as_ref(), src_mac);
        let (quic_domain, domain_verified, domain_verification) = self
            .apply_domain_reality_check(
                &published.config,
                dial_mode,
                quic_domain,
                original_dst.ip(),
                client_addr,
            )
            .await;

        let route_started_at = std::time::Instant::now();
        observation.routing_started();
        let handoff_group = handoff
            .as_ref()
            .and(original_group.as_ref())
            .map(|owner| owner.name());
        let group_owner =
            handoff_group.is_some() || matches!(&raw_dns_route, Some(RawDnsRoute::Group(_)));
        let (mut route, rule_generation) = if let Some(snapshot) = &mut packet_routing {
            let mut input =
                build_connection_info(quic_domain.clone(), original_dst, client_addr, "udp", None);
            input.dscp = lease.packet_dscp;
            self.route_packet_with_sniffed(
                snapshot,
                dial_mode,
                &input,
                domain_verified,
                (observation.is_recording(), packet_route_budget.as_ref()),
            )
            .await?;
            let rule_generation = snapshot.published.generation;
            (std::mem::take(&mut snapshot.decision), rule_generation)
        } else if let Some(raw_dns_route) = &raw_dns_route {
            let (outbound, mark) = match raw_dns_route {
                RawDnsRoute::Group(name) => (name.to_string(), None),
                RawDnsRoute::Direct(mark) => ("direct".to_owned(), (*mark != 0).then_some(*mark)),
                RawDnsRoute::FallbackGroup(_) | RawDnsRoute::FallbackDirect(_) => {
                    anyhow::bail!("packet fallback identity requires captured routing")
                }
            };
            (
                RoutingDecision {
                    outbound,
                    must: true,
                    mark,
                    ..Default::default()
                },
                0u64,
            )
        } else {
            let mut conn_info = build_connection_info(
                quic_domain.clone(),
                original_dst,
                client_addr,
                "udp",
                handoff.as_ref(),
            );
            conn_info.mac = conn_info.mac.or(conn_mac);
            self.prepare_routing(
                &published,
                dial_mode,
                &conn_info,
                domain_verified,
                handoff.as_ref(),
                handoff_group,
                observation.is_recording(),
            )
        };
        let rule_traffic = route.rule_traffic(rule_generation);
        observation.routed(&mut route);
        #[cfg(feature = "legacy-tc")]
        let reroute_by_sniffed_domain = route.reroute_by_sniffed_domain;
        let matched_rule = route.matched_rule.take();
        let routed_constraint = if group_owner && !route.reroute_by_sniffed_domain {
            OutboundConstraint::Group
        } else {
            OutboundConstraint::Any
        };
        let mode_decision = if let Some(snapshot) = &packet_routing {
            let mode = snapshot.mode.clone();
            route.apply_mode_decision(&mode);
            mode
        } else {
            self.apply_mode_override(&published, &mut route, routed_constraint)
        };
        let mode_builtin = mode_decision.builtin_outbound();
        let outbound_name = mode_decision.name;
        let mode_constraint = mode_decision.constraint;
        let target_domain = if mode_builtin.is_some()
            || (matches!(mode_constraint, OutboundConstraint::Any)
                && matches!(
                    outbound_name.as_str(),
                    "must_rules" | "control_plane_routing"
                )) {
            None
        } else {
            quic_domain.as_deref().map(Arc::<str>::from)
        };
        let target_is_domain = target_domain.is_some();
        observation.mode_applied(&outbound_name);
        observation.udp_dial_mode(dial_mode, quic_domain.as_deref(), domain_verification, None);
        let dscp = handoff.as_ref().map(|h| h.dscp).or(lease.packet_dscp);
        let mark = route.mark;
        anyhow::ensure!(
            mark.is_none_or(|mark| !honk_ebpf_common::skb_mark_has_reserved_bits(mark)),
            "direct rule mark uses a reserved datapath bit"
        );
        self.stats
            .record_udp_route_latency(route_started_at.elapsed());
        #[cfg(feature = "legacy-tc")]
        if let Some((verdicts, identity)) = &pending {
            match mode_builtin {
                Some(honk_ebpf_common::OutboundIndex::Direct) => {
                    if let Some(owner) = original_group {
                        self.revalidate_udp_group(&owner)?;
                    }
                    verdicts
                        .activate_direct(
                            *identity,
                            lease,
                            mark.and_then(honk_outbound::proxy::DirectMark::new)
                                .map_or(0, honk_outbound::proxy::DirectMark::get),
                        )
                        .await
                        .inspect_err(|_| {
                            kernel_enforcement(
                                observation,
                                "activate_direct",
                                Some("direct_activation_failed"),
                            );
                        })?;
                    kernel_enforcement(observation, "activate_direct", None);
                    if let Some(domain) = &quic_domain
                        && Self::should_write_sniffed_domain_bitmap(
                            handoff.as_ref(),
                            reroute_by_sniffed_domain,
                        )
                    {
                        self.push_sniffed_domain_bitmap(domain, original_dst.ip())
                            .await;
                    }
                    debug!(
                        network = "udp",
                        outbound = %outbound_name,
                        ip = %original_dst,
                        src = %client_addr,
                        sniffed = quic_domain.as_deref().unwrap_or(""),
                        ebpf_offload = true,
                        ?dscp, domain_verification,
                        "UDP offloaded to eBPF: {} -> {}",
                        client_addr,
                        original_dst,
                    );
                    outcome(UdpTerminal::KernelHandoff);
                    return Ok(());
                }
                Some(honk_ebpf_common::OutboundIndex::Block) => {
                    verdicts.block(*identity, lease).await.inspect_err(|_| {
                        kernel_enforcement(observation, "drop", Some("block_failed"));
                    })?;
                    kernel_enforcement(observation, "drop", None);
                    log_udp_blocked(
                        client_addr,
                        original_dst,
                        &outbound_name,
                        dscp,
                        domain_verification,
                    );
                    outcome(UdpTerminal::PolicyBlock);
                    return Ok(());
                }
                Some(other) => {
                    anyhow::bail!("unexpected built-in UDP mode target: {other:?}");
                }
                None => {}
            }
        }
        let requested_ipver = if original_dst.is_ipv6() {
            IpVersion::V6
        } else {
            IpVersion::V4
        };
        #[cfg(feature = "legacy-tc")]
        let staged_outbound;
        let (
            plan,
            close_group_id,
            outbound_kind,
            selection_manager,
            runtime_generation,
            connect_timeout,
        ) = {
            let config = &published.config;
            let tracking = self.connection_tracker.is_enabled();
            let pinned_native = published
                .catalog
                .as_ref()
                .filter(|_| {
                    observation.is_recording() || mode_decision.group_id.is_some() || tracking
                })
                .map(|catalog| (published.generation, Arc::clone(catalog)));
            let mode_constraint = if let Some(expected) = &mode_decision.group_id {
                if pinned_native
                    .as_ref()
                    .and_then(|(_, catalog)| catalog.groups.get(&outbound_name))
                    == Some(expected)
                {
                    OutboundConstraint::Group
                } else {
                    OutboundConstraint::Unavailable
                }
            } else {
                mode_constraint
            };
            if observation.is_recording()
                && let Some((generation, catalog)) = &pinned_native
            {
                observation.pin_selection(*generation, catalog, config);
            }
            let gm = &published.group_manager;
            if let Some(owner) = &original_group {
                self.revalidate_udp_group(owner)?;
            }
            if matches!(mode_constraint, OutboundConstraint::Group)
                && gm.group(&outbound_name).is_none()
            {
                return Err(honk_outbound::proxy::PacketRejection::Cancelled.into());
            }
            #[cfg(feature = "legacy-tc")]
            {
                staged_outbound = pending
                    .as_ref()
                    .map(|_| self.staged_udp_outbound(config, gm, &outbound_name, mode_constraint))
                    .transpose()?;
            }
            let select = || {
                let context = crate::group::ScoreSelectionContext {
                    network: SelectionNetwork::Udp,
                    probe_domain: ProbeDomain::DataUdp,
                    target_family: Some(requested_ipver),
                    health_family: requested_ipver,
                    target: Some(match target_domain.as_deref() {
                        Some(domain) => {
                            crate::group::ScoreTarget::domain(domain, original_dst.port())
                        }
                        None => original_dst.into(),
                    }),
                };
                resolve_outbound_plan_for_target(
                    config,
                    gm,
                    &outbound_name,
                    &context,
                    mode_constraint,
                )
            };
            let plan = match observation.observer(|| published.generation, "dial_target") {
                Some(observer) => observer.sync_scope(select),
                None => select(),
            };
            observation.selection_observed(plan.observation.as_ref(), plan.health_family);
            let close_group_id = tracking.then_some({
                move |name: &str, manager: &crate::group::GroupManager| {
                    if let Some((_, catalog)) = &pinned_native {
                        return catalog.groups.get(name).cloned();
                    }
                    manager.group(name).map(|group| group.id.to_string())
                }
            });
            let kind = crate::stats::OutboundKind::routed(gm, &outbound_name);
            (
                plan,
                close_group_id,
                kind,
                gm,
                Arc::clone(&published.runtime_registry),
                Duration::from_millis(config.global.connect_timeout_ms),
            )
        };
        let outbound_tracker = self.stats.outbound_tracker(&outbound_name, outbound_kind);
        // The same accounting identity survives candidate selection and driver publication.
        lease.set_connection_guard(self.stats.track_outbound(outbound_tracker.clone()));

        if plan.candidates.is_empty() {
            #[cfg(feature = "legacy-tc")]
            if let Some((verdicts, identity)) = &pending {
                verdicts.cancel(*identity).await?;
            }
            debug!(
                "No available candidate nodes for UDP outbound '{}' ({})",
                outbound_name, client_addr
            );
            self.probe_unavailable_group(&outbound_name);
            outbound_tracker.increment_errors();
            outcome(UdpTerminal::NoAvailableCandidate);
            return Ok(());
        }
        #[cfg(feature = "legacy-tc")]
        if let (Some((verdicts, identity)), Some(final_outbound)) = (&pending, staged_outbound) {
            verdicts
                .activate_proxy(*identity, &lease, final_outbound, mark.unwrap_or(0))
                .await
                .inspect_err(|_| {
                    kernel_enforcement(
                        observation,
                        "activate_proxy",
                        Some("proxy_activation_failed"),
                    );
                })?;
            kernel_enforcement(observation, "activate_proxy", None);
        }

        let all_block =
            super::tcp::only_block_nodes(plan.candidates.iter().map(|row| &row.target.node));

        let transport_deadline =
            tokio::time::Instant::now() + overall_dial_timeout(connect_timeout);
        let scheduler_ipver = plan.health_family;
        observation.udp_preparing();
        #[cfg(packet_datapath)]
        let plain_numeric = skip_sniff
            && original_dst.port() != 53
            && sniffed_followers.is_empty()
            && quic_domain.is_none()
            && raw_dns_route.is_none()
            && lease.decision_token() == 0
            && !lease.owner().has_kernel_capture()
            && lease
                .packet_source()
                .is_some_and(|source| source.direct_udp_owner(client_addr));
        // Prove the route before selection: a Group can also produce a Direct socket.
        #[cfg(all(feature = "embedded", packet_datapath))]
        let bare_direct = (mode_builtin == Some(honk_ebpf_common::OutboundIndex::Direct)
            && original_dst.port() != 53
            && raw_dns_route.is_none()
            && !target_is_domain
            && plan.mode == crate::group::SelectionPlanMode::Authoritative
            && matches!(plan.candidates.as_slice(), [sole] if sole.feedback.is_none()
                && sole.selection_chain.len() == 1
                && sole.target.node.id == honk_config::config::DIRECT_NODE_ID
                && dial::standalone_udp_target(&sole.target)
                && self.proxy_registry.can_handoff_packet_direct(&runtime_generation, &sole.target)))
            .then(honk_outbound::util::current_network_epoch);
        let prepared = {
            let prepare = self.prepare_udp_candidates(
                lease.scope(),
                lease.packet_source().cloned(),
                #[cfg(packet_datapath)]
                plain_numeric,
                plan,
                mark.and_then(honk_outbound::proxy::DirectMark::new),
                client_addr,
                original_dst,
                target_domain.clone(),
                connect_timeout,
                transport_deadline,
                &runtime_generation,
                selection_manager,
                observation,
            );
            let prepare = std::pin::pin!(prepare);
            #[cfg(all(feature = "embedded", packet_datapath))]
            let prepare = uid::app::dial(app.as_deref(), prepare);
            prepare.await?
        };
        let Some((row, prepared)) = prepared else {
            if all_block {
                log_udp_blocked(
                    client_addr,
                    original_dst,
                    &outbound_name,
                    dscp,
                    domain_verification,
                );
            } else {
                debug!(
                    "All UDP transport preparations failed for '{}'",
                    outbound_name
                );
                outbound_tracker.increment_errors();
            }
            if let Some(terminal) = &native_terminal {
                let outcome = if all_block {
                    UdpTerminal::PolicyBlock
                } else if tokio::time::Instant::now() >= transport_deadline {
                    UdpTerminal::UdpPrepareTimeout
                } else {
                    UdpTerminal::UdpPrepareFailed
                };
                terminal.outcome(outcome);
            }
            return Ok(());
        };
        let crate::control::reload::ResolvedCandidate {
            target,
            selection_chain,
            ..
        } = row;
        let PreparedEndpoint {
            transport: prepared_transport,
            reporter: score_reporter,
            evidence,
            mut attempt,
        } = prepared;
        observation.udp_dial_mode(
            dial_mode,
            quic_domain.as_deref(),
            domain_verification,
            Some((&target, target_domain.as_deref())),
        );

        // The prepared winner is bound only after every speculative loser has
        // been aborted/drained. Bind retirement to the actual framing exit
        // of a composed route, or to the standalone node for a native dial.
        let health_id = target.key().success_owner();
        let cancel_score = || {
            if let Some(reporter) = &score_reporter {
                UdpTrafficEvidence::publish_score(evidence.as_deref(), reporter, |r| {
                    r.finish(crate::group::ScoreOutcome::Cancelled)
                });
            }
        };
        if !lease.bind_selected(health_id, evidence.clone()) {
            outcome(UdpTerminal::WinnerBindCancelled);
            cancel_score();
            return Err(anyhow::anyhow!(
                "UDP initializer generation was cancelled before winner bind"
            ));
        }
        let requires_route_evidence = !dial::standalone_udp_target(&target);
        let winner_eligible = || {
            !runtime_generation.is_shutdown()
                && if requires_route_evidence {
                    evidence.as_ref().is_some_and(|evidence| evidence.current())
                } else {
                    self.published.load().group_manager.target_selectable(
                        &target,
                        ProbeDomain::DataUdp,
                        scheduler_ipver,
                    )
                }
        };
        if !lease.still_initializing() || !winner_eligible() {
            outcome(UdpTerminal::WinnerIneligible);
            lease.clear_selected_node();
            cancel_score();
            return Err(anyhow::anyhow!(
                "UDP winner '{}' became ineligible before endpoint setup",
                target.node.name
            ));
        }
        let node = &target.node;
        // Final promotion remains pre-publication and inside the unchanged
        // absolute preparation deadline.
        let source_pool = Arc::clone(&self.udp_pool);
        let commit_observer = attempt.as_ref().and_then(|attempt| attempt.observer());
        let transport = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(transport_deadline) => {
                if let Some(attempt) = &mut attempt {
                    attempt.finish(honk_outbound::runtime::flow_observation::TransportStatus::Failed, Some(crate::observe::flows::record::FlowError::Code("udp_commit_timeout")));
                    outcome(UdpTerminal::UdpCommitTimeout);
                }
                finish_udp_score(&runtime_generation, score_reporter.as_ref(), evidence.as_deref(), None);
                return Err(anyhow::anyhow!(
                    "UDP transport preparation exceeded its overall deadline"
                ));
            }
            result = async {
                let operation = async { match prepared_transport {
                    PreparedEndpointTransport::Flow(prepared) => prepared
                        .commit()
                        .await
                        .map(CommittedEndpointTransport::Flow),
                    #[cfg(packet_datapath)]
                    PreparedEndpointTransport::Direct(candidate) => {
                        candidate.check_handoff(&runtime_generation, original_dst)?;
                        let queue = lease.still_initializing().then(|| lease.packet_source()?.udp_queue(client_addr)).flatten();
                        match queue {
                            Some(queue) if candidate.verified_for(&runtime_generation) && candidate.target() == original_dst => match queue.register(candidate, &source_pool, native_terminal.as_ref()) {
                                Ok(socket) => Ok(CommittedEndpointTransport::Direct(socket)),
                                Err(candidate) => Ok(CommittedEndpointTransport::Flow(candidate.into_transport()?)),
                            },
                            _ => Ok(CommittedEndpointTransport::Flow(candidate.into_transport()?)),
                        }
                    }
                    PreparedEndpointTransport::Source(prepared) => prepared
                        .commit(&source_pool)
                        .await
                        .map(CommittedEndpointTransport::Source),
                }};
                if let Some(observer) = &commit_observer {
                    return observer.scope(operation).await;
                }
                operation.await
            } => match result {
                Ok(transport) => transport,
                Err(error) => {
                    if let Some(attempt) = &mut attempt {
                    attempt.finish(honk_outbound::runtime::flow_observation::TransportStatus::Failed, Some(crate::observe::flows::record::FlowError::Code("udp_commit_failed")));
                    outcome(UdpTerminal::UdpCommitFailed);
                }
                    finish_udp_score(&runtime_generation, score_reporter.as_ref(), evidence.as_deref(), Some(&error));
                    if let Some(evidence) = &evidence {
                        evidence.report_failure(error.as_ref());
                    }
                    return Err(error);
                }
            }
        };
        {
            if let Some(attempt) = &mut attempt {
                attempt.udp_finished(true);
                if let Some(flow) = observation.flow() {
                    flow.select_attempt(&attempt.id().to_string());
                }
            }
            observation.selected(&selection_chain, &target);
            observation.release_selection();
        }
        if let Some(reporter) = &score_reporter {
            UdpTrafficEvidence::publish_score(evidence.as_deref(), reporter, |r| {
                r.setup_succeeded()
            });
        }

        // Both capacity (at reservation time) and anyfrom creation happen
        // after the winner is finalized and before the only first send. Any
        // failure is fail-closed; there is no listener-socket fallback.
        let reply_ready_started = std::time::Instant::now();
        let reply_socket = match self.udp_pool.create_reply_socket(
            lease.scope(),
            original_dst,
            lease.packet_source(),
        ) {
            Ok(socket) => Arc::new(socket),
            Err(error) => {
                outcome(UdpTerminal::ReplySocketFailed);
                self.stats
                    .record_udp_reply_ready_latency(reply_ready_started.elapsed());
                cancel_score();
                return Err(error.into());
            }
        };
        self.stats
            .record_udp_reply_ready_latency(reply_ready_started.elapsed());

        let score_reporter = crate::observe::meter::CoreFlowMeter::assemble(
            score_reporter,
            observation.flow().cloned(),
        );
        let mut endpoint = match transport {
            CommittedEndpointTransport::Flow(transport) => {
                let relay_addr = transport.relay_addr();
                let endpoint = UdpEndpoint::new_scored(
                    transport,
                    relay_addr,
                    target_is_domain,
                    health_id,
                    scheduler_ipver,
                    score_reporter,
                );
                endpoint.record_pending_reply_peer(relay_addr);
                endpoint
            }
            #[cfg(packet_datapath)]
            CommittedEndpointTransport::Direct(socket) => {
                UdpEndpoint::new_direct(socket, health_id, scheduler_ipver, score_reporter)
            }
            CommittedEndpointTransport::Source(attachment) => UdpEndpoint::new_source_scored(
                attachment,
                original_dst,
                target_domain.as_deref(),
                Arc::clone(&reply_socket),
                outbound_tracker.clone(),
                health_id,
                scheduler_ipver,
                score_reporter,
            ),
        };
        endpoint.bind_packet_source(lease.packet_source().cloned())?;
        #[cfg(all(feature = "embedded", packet_datapath))]
        if let (Some(network), Some(snapshot)) = (bare_direct, &packet_routing) {
            lease.bind_bare_direct(
                &mut endpoint,
                &self.published,
                snapshot,
                self.mode_state.as_ref(),
                network,
            );
        }
        endpoint.set_traffic_evidence(evidence.clone());
        {
            endpoint.native = EndpointObservation::new(native_terminal.clone(), commit_observer);
        }
        let endpoint = Arc::new(endpoint);

        let queue_rx = match follower_rx {
            // Already taken while collecting a fragmented ClientHello.
            Some(rx) => rx,
            None => lease.take_queue_receiver().ok_or_else(|| {
                outcome(UdpTerminal::InitializerQueueMissing);
                anyhow::anyhow!("UDP initializer lost its bounded queue before driver start")
            })?,
        };
        let mut driver = self.udp_pool.spawn_driver(
            lease.scope(),
            client_addr,
            original_dst,
            lease.generation(),
            lease.decision_token(),
            Arc::clone(&endpoint),
            queue_rx,
            reply_socket,
            self.alive_set.clone(),
            self.stats.clone(),
            outbound_tracker.clone(),
        );
        driver.wait_ready().await?;
        if let Some(flow) = endpoint.native.flow() {
            flow.transition(
                crate::observe::vocab::ConnectionState::Active,
                "udp_transport_ready",
                crate::observe::vocab::ConnectionMilestone::TransportReady,
                Some(false),
            );
        }
        if !lease.still_initializing() {
            outcome(UdpTerminal::InitializerCancelled);
            return Err(anyhow::anyhow!(
                "UDP initializer generation was retired before ready commit"
            ));
        }
        if !winner_eligible() {
            outcome(UdpTerminal::WinnerIneligible);
            return Err(anyhow::anyhow!(
                "UDP winner '{}' became ineligible before ready commit",
                node.name
            ));
        }
        if !lease.commit_ready(Arc::clone(&endpoint)) {
            outcome(UdpTerminal::InitializerCancelled);
            return Err(anyhow::anyhow!(
                "UDP initializer generation was cancelled before ready commit"
            ));
        }
        let groups = close_group_id
            .map(|id| {
                selection_chain[..selection_chain.len().saturating_sub(1)]
                    .iter()
                    .filter_map(|name| id(name, selection_manager))
                    .collect()
            })
            .unwrap_or_default();
        let registration = super::context::FlowRegistration {
            endpoints: (client_addr, original_dst),
            src_mac,
            network: "udp",
            #[cfg(all(feature = "embedded", packet_datapath))]
            app: app.as_deref(),
            flow: endpoint.native.flow(),
            tracker: &self.connection_tracker,
        };
        let tracker_id = self
            .udp_pool
            .register_ready_tracker(
                lease.scope(),
                client_addr,
                original_dst,
                lease.decision_token(),
                lease.generation(),
                &endpoint,
                &self.connection_tracker,
                groups,
                || {
                    registration.entry(
                        registration.flow.map_or_else(uuid::Uuid::new_v4, |f| f.key),
                        &target,
                        selection_chain,
                        matched_rule,
                        rule_traffic,
                        &outbound_name,
                        quic_domain.clone(),
                        match packet_input {
                            Some((process, _)) => process.name(),
                            None => handoff.as_ref().and_then(|ho| ho.process_name()),
                        },
                        endpoint.byte_counters(),
                    )
                },
            )
            .map_err(|()| anyhow::anyhow!("UDP endpoint retired before tracker publication"))?;
        registration.registered(tracker_id, self.uid.as_ref(), 17);
        let first = lease.take_first().ok_or_else(|| {
            outcome(UdpTerminal::InitializerFirstPacketMissing);
            anyhow::anyhow!("UDP initializer lost its first packet before driver start")
        })?;
        driver.start_with_followers(first, sniffed_followers)?;
        if let Some(conn_id) = tracker_id {
            self.spawn_process_path_enrichment(conn_id, handoff.as_ref());
        }
        if !driver.confirm_first_send(&outbound_tracker).await? {
            debug!(network = "udp", reason = "auxiliary_retired", src = %client_addr, ip = %original_dst, "UDP first send not confirmed");
            return Ok(());
        }
        debug!(
            network = "udp",
            ?dscp, domain_verification,
            udp_executor = endpoint.executor_name(),
            outbound = %outbound_name,
            dialer = %node.name,
            sniffed = quic_domain.as_deref().unwrap_or(""),
            ip = %original_dst,
            src = %client_addr,
            "UDP connection: {} -> {} via {} (endpoint driver ready)",
            client_addr,
            original_dst,
            node.name,
        );
        Ok(())
    }

    /// A fragmented ClientHello: feed queued follower Initials to the
    /// sniffer until it resolves, or the packet/time budget runs out.
    /// Fragments of one flight arrive back-to-back, so the budget is small
    /// and the common single-Initial path never enters this loop. Retained
    /// followers are returned in receive order for the canonical UDP
    /// endpoint driver.
    async fn collect_initial_fragments(
        &self,
        sniffer_key: crate::control::packet_sniffer::PacketSnifferKey,
        rx: &mut tokio::sync::mpsc::Receiver<crate::control::udp_endpoint::QueuedDatagram>,
    ) -> (
        crate::control::packet_sniffer::QuicSniffOutcome,
        Vec<crate::control::udp_endpoint::QueuedDatagram>,
    ) {
        use crate::control::packet_sniffer::QuicSniffOutcome;
        const MAX_FRAGMENTS: u32 = 8;
        const MAX_WAIT: Duration = Duration::from_millis(250);
        let deadline = tokio::time::Instant::now() + MAX_WAIT;
        let mut outcome = QuicSniffOutcome::Incomplete;
        let mut collected = Vec::with_capacity(MAX_FRAGMENTS as usize);
        for _ in 0..MAX_FRAGMENTS {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(datagram)) => {
                    outcome = self
                        .sniffer_pool
                        .feed_quic_initial(sniffer_key, datagram.payload());
                    collected.push(datagram);
                    if !matches!(outcome, QuicSniffOutcome::Incomplete) {
                        break;
                    }
                }
                _ => break,
            }
        }
        (outcome, collected)
    }
}

#[cfg(test)]
mod tests;
