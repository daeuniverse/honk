use super::overall_dial_timeout;
use super::routing::{RoutingDecision, build_connection_info, connection_chains};
#[cfg(feature = "native-api")]
use crate::control::udp_endpoint::EndpointObservation;
use crate::control::udp_endpoint::{
    RawDnsRoute, UdpEndpoint, UdpInitLease, UdpTerminal, UdpTrafficEvidence,
};
use crate::control::*;
use crate::group::SelectionNetwork;

use super::observation::ConnectionObservation;

#[cfg(all(feature = "native-api", feature = "legacy-tc"))]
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
    #[cfg(target_os = "linux")]
    Direct(Arc<crate::control::udp_endpoint::direct::Socket>),
    Source(crate::control::udp_endpoint::SourceAttachment),
}

mod dial;
use dial::{PreparedEndpoint, PreparedEndpointTransport};

impl ControlPlaneHandle {
    pub(in crate::control) async fn serve_udp_connection(
        &self,
        lease: UdpInitLease,
    ) -> anyhow::Result<()> {
        #[cfg(feature = "native-api")]
        let mut lease = lease;
        #[cfg(feature = "native-api")]
        let captured = lease.packet_observation.take();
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
        if lease.decision_token() != 0 {
            anyhow::bail!("staged UDP lease requires the ebpf feature");
        }
        let begin = || {
            ConnectionObservation::begin_in(
                self.native.as_deref(),
                crate::observe::vocab::Network::Udp,
                lease.client_addr(),
                lease.original_dst(),
                #[cfg(feature = "native-api")]
                lease
                    .packet_source()
                    .map(|source| source.memory_budget())
                    .or(self.udp_pool.packet_memory_budget()),
            )
        };
        #[cfg(feature = "native-api")]
        let mut observation = captured.map_or_else(begin, Ok)?;
        #[cfg(not(feature = "native-api"))]
        let observation = begin()?;
        let native_terminal = lease.set_native_flow(observation.flow().cloned());
        let mut initializer = native_terminal
            .as_ref()
            .map(|terminal| terminal.initializer());
        let cancellation = lease.wait_cancellation();
        let observer = observation.observer(|| self.diagnostics.read().generation, "dial_target");
        let operation = async {
            tokio::select! {
                _ = cancellation => {
                    #[cfg(feature = "legacy-tc")]
                    if let Some((verdicts, identity)) = &pending_cleanup
                        && let Err(error) = verdicts.cancel(*identity).await
                    {
                            if let Some(terminal) = &native_terminal { terminal.outcome(UdpTerminal::CleanupFailed); }
                            return Err(error.into());
                        }
                    if let Some(terminal) = &native_terminal { terminal.outcome(UdpTerminal::InitializerCancelled); }
                    Ok(())
                }
                result = self.initialize_udp_connection(
                    lease,
                    #[cfg(feature = "native-api")]
                    &mut observation,
                ) => {
                    let Err(error) = result else {
                        return Ok(());
                    };
                    #[cfg(feature = "legacy-tc")]
                    if let Some((verdicts, identity)) = &pending_cleanup
                        && let Err(cancel_error) = verdicts.cancel(*identity).await
                    {
                        if let Some(terminal) = &native_terminal { terminal.outcome(UdpTerminal::CleanupFailed); }
                        return Err(error.context(format!(
                            "staged UDP cleanup also failed: {cancel_error}"
                        )));
                    }
                    if let Some(terminal) = &native_terminal {
                        terminal.outcome(if honk_outbound::proxy::is_packet_rejection(&error) {
                            UdpTerminal::LocalRefusal
                        } else {
                            UdpTerminal::SetupFailed
                        });
                    }
                    Err(error)
                }
            }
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
        #[cfg(feature = "native-api")] observation: &mut ConnectionObservation,
    ) -> anyhow::Result<()> {
        // Inert observation is a zero-sized value, so no borrow joins this future's state.
        #[cfg(not(feature = "native-api"))]
        let mut observation = ConnectionObservation;
        let native_terminal = lease.native_terminal();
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
        let data = lease.first_payload();
        let raw_dns_route = lease.raw_dns_route();
        #[cfg(feature = "native-api")]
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
                Some(snapshot) => snapshot,
                None => {
                    self.prepare_packet_routing_snapshot(
                        lease.scope(),
                        client_addr,
                        original_dst,
                        "udp",
                        lease
                            .packet_dscp
                            .ok_or_else(|| anyhow::anyhow!("packet UDP has no admitted DSCP"))?,
                        lease.packet_source(),
                        None,
                        #[cfg(feature = "native-api")]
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
        #[cfg(feature = "legacy-tc")]
        let pending = if lease.decision_token() == 0 {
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
        if lease.decision_token() != 0 {
            anyhow::bail!("staged UDP lease requires the ebpf feature");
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
        let dial_mode = if raw_dns_route.as_ref().is_some_and(RawDnsRoute::is_final) {
            DialMode::Ip
        } else {
            let current_config;
            let config = if let Some(snapshot) = &packet_routing {
                &snapshot.config
            } else {
                current_config = self.config.read().await;
                &*current_config
            };
            config
                .global
                .dial_mode
                .parse::<DialMode>()
                .map_err(|_| anyhow::anyhow!("invalid global.dial_mode"))?
        };

        // A staged early exit must retire its held originals immediately.
        if is_honk_internal_addr(&original_dst.ip()) || is_honk_internal_addr(&client_addr.ip()) {
            trace!(
                "Skipping honk-internal UDP {} -> {}",
                client_addr, original_dst
            );
            #[cfg(feature = "legacy-tc")]
            if let Some((verdicts, identity)) = &pending {
                verdicts.cancel(*identity).await?;
            }
            if let Some(terminal) = &native_terminal {
                terminal.outcome(UdpTerminal::InternalAddressSkipped);
            }
            return Ok(());
        }
        if is_broadcast_or_multicast(&original_dst.ip()) {
            trace!(
                "Skipping broadcast/multicast UDP {} -> {}",
                client_addr, original_dst
            );
            #[cfg(feature = "legacy-tc")]
            if let Some((verdicts, identity)) = &pending {
                verdicts.cancel(*identity).await?;
            }
            if let Some(terminal) = &native_terminal {
                terminal.outcome(UdpTerminal::SpecialAddressSkipped);
            }
            return Ok(());
        }

        let (mut handoff, original_group) =
            if raw_dns_route.is_some() || !lease.owner().has_kernel_capture() {
                (None, None)
            } else {
                let tuples = build_tuples_key(
                    original_dst.ip(),
                    original_dst.port(),
                    client_addr.ip(),
                    client_addr.port(),
                    17, // UDP
                );
                self.lookup_udp_handoff(
                    &tuples,
                    lease.owner(),
                    #[cfg(feature = "native-api")]
                    observation,
                    #[cfg(feature = "native-api")]
                    lease.packet_trace_id(),
                )
                .await?
            };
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
                #[cfg(feature = "legacy-tc")]
                if let Some((verdicts, identity)) = &pending {
                    verdicts.cancel(*identity).await?;
                }
                if let Some(terminal) = &native_terminal {
                    terminal.outcome(UdpTerminal::QuicSniffIncomplete);
                }
                return Ok(());
            }
            outcome.into_domain()
        };
        observation.udp_sniffed(quic_domain.as_deref(), handoff.as_ref());
        let (quic_domain, domain_verified, domain_verification) = self
            .apply_domain_reality_check(dial_mode, quic_domain, original_dst.ip(), client_addr)
            .await;

        let route_started_at = std::time::Instant::now();
        observation.routing_started();
        let handoff_group = handoff
            .as_ref()
            .and(original_group.as_ref())
            .map(|owner| owner.name());
        let group_owner =
            handoff_group.is_some() || matches!(&raw_dns_route, Some(RawDnsRoute::Group(_)));
        #[cfg_attr(not(feature = "native-api"), allow(unused_variables))]
        let (mut route, rule_generation) = if let Some(snapshot) = &mut packet_routing {
            let mut input =
                build_connection_info(quic_domain.clone(), original_dst, client_addr, "udp", None);
            input.dscp = lease.packet_dscp;
            self.route_packet_with_sniffed(
                snapshot,
                dial_mode,
                &input,
                domain_verified,
                #[cfg(feature = "native-api")]
                (observation.is_recording(), packet_route_budget.as_ref()),
            )
            .await?;
            #[cfg(feature = "native-api")]
            let rule_generation = snapshot.generation;
            #[cfg(not(feature = "native-api"))]
            let rule_generation = 0u64;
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
            let conn_info = build_connection_info(
                quic_domain.clone(),
                original_dst,
                client_addr,
                "udp",
                handoff.as_ref(),
            );
            #[cfg(feature = "native-api")]
            {
                self.prepare_routing(
                    dial_mode,
                    &conn_info,
                    domain_verified,
                    handoff.as_ref(),
                    handoff_group,
                    observation.is_recording(),
                )
                .await
            }
            #[cfg(not(feature = "native-api"))]
            {
                (
                    self.prepare_routing(
                        dial_mode,
                        &conn_info,
                        domain_verified,
                        handoff.as_ref(),
                        handoff_group,
                    )
                    .await,
                    0u64,
                )
            }
        };
        #[cfg(feature = "native-api")]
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
            self.apply_mode_override(&mut route, routed_constraint)
                .await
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
                        self.revalidate_udp_group(&self.group_manager.read(), &owner)?;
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
                            #[cfg(feature = "native-api")]
                            kernel_enforcement(
                                observation,
                                "activate_direct",
                                Some("direct_activation_failed"),
                            );
                        })?;
                    #[cfg(feature = "native-api")]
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
                        "UDP offloaded to eBPF: {} -> {}",
                        client_addr,
                        original_dst,
                    );
                    if let Some(terminal) = &native_terminal {
                        terminal.outcome(UdpTerminal::KernelHandoff);
                    }
                    return Ok(());
                }
                Some(honk_ebpf_common::OutboundIndex::Block) => {
                    verdicts.block(*identity, lease).await.inspect_err(|_| {
                        #[cfg(feature = "native-api")]
                        kernel_enforcement(observation, "drop", Some("block_failed"));
                    })?;
                    #[cfg(feature = "native-api")]
                    kernel_enforcement(observation, "drop", None);
                    if let Some(terminal) = &native_terminal {
                        terminal.outcome(UdpTerminal::PolicyBlock);
                    }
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
            close_group_ids,
            outbound_kind,
            selection_manager,
            runtime_generation,
            connect_timeout,
        ) = {
            let current_config;
            let config = if let Some(snapshot) = &packet_routing {
                &snapshot.config
            } else {
                current_config = self.config.read().await;
                &*current_config
            };
            #[cfg(feature = "native-api")]
            let pinned_native = packet_routing.as_ref().map_or_else(
                || {
                    self.native.as_ref().map(|native| {
                        (
                            self.diagnostics.read().generation,
                            native.catalog.snapshot(),
                        )
                    })
                },
                |snapshot| snapshot.native(),
            );
            #[cfg(feature = "native-api")]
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
            #[cfg(feature = "native-api")]
            if observation.is_recording()
                && let Some((generation, catalog)) = &pinned_native
            {
                observation.pin_selection(*generation, catalog, config);
            }
            let gm = match &packet_routing {
                Some(snapshot) => Arc::clone(&snapshot.group_manager),
                None => self.group_manager.read().clone(),
            };
            if let Some(owner) = &original_group {
                self.revalidate_udp_group(&gm, owner)?;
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
                    .map(|_| self.staged_udp_outbound(config, &gm, &outbound_name, mode_constraint))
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
                    &gm,
                    &outbound_name,
                    &context,
                    mode_constraint,
                )
            };
            let plan =
                match observation.observer(|| self.diagnostics.read().generation, "dial_target") {
                    Some(observer) => observer.sync_scope(select),
                    None => select(),
                };
            #[cfg(feature = "native-api")]
            observation.selection_observed(plan.observation.as_ref(), plan.health_family);
            let selection_chains = &plan.selection_chains;
            let close_group_ids: std::collections::HashMap<String, String> =
                if self.connection_tracker.is_enabled() {
                    #[cfg(feature = "native-api")]
                    let catalog = pinned_native.as_ref().map(|(_, catalog)| catalog);
                    selection_chains
                        .iter()
                        .flatten()
                        .filter_map(|name| {
                            #[cfg(feature = "native-api")]
                            if let Some(catalog) = &catalog {
                                return catalog
                                    .groups
                                    .get(name)
                                    .map(|id| (name.clone(), id.clone()));
                            }
                            config
                                .groups
                                .iter()
                                .rev()
                                .find(|group| group.name == *name)
                                .map(|group| (name.clone(), group.id.to_string()))
                        })
                        .collect()
                } else {
                    std::collections::HashMap::new()
                };
            let kind = crate::stats::OutboundKind::routed(&gm, &outbound_name);
            (
                plan,
                close_group_ids,
                kind,
                gm,
                packet_routing
                    .as_ref()
                    .map(|snapshot| Arc::clone(&snapshot.runtime))
                    .unwrap_or_else(|| self.runtime_registry.read().clone()),
                Duration::from_millis(config.global.connect_timeout_ms),
            )
        };
        let outbound_tracker = self.stats.outbound_tracker(&outbound_name, outbound_kind);
        // The same accounting identity survives candidate selection and driver publication.
        lease.set_connection_guard(self.stats.track_outbound(outbound_tracker.clone()));

        if plan.targets.is_empty() {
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
            if let Some(terminal) = &native_terminal {
                terminal.outcome(UdpTerminal::NoAvailableCandidate);
            }
            return Ok(());
        }
        #[cfg(feature = "legacy-tc")]
        if let (Some((verdicts, identity)), Some(final_outbound)) = (&pending, staged_outbound) {
            verdicts
                .activate_proxy(*identity, &lease, final_outbound, mark.unwrap_or(0))
                .await
                .inspect_err(|_| {
                    #[cfg(feature = "native-api")]
                    kernel_enforcement(
                        observation,
                        "activate_proxy",
                        Some("proxy_activation_failed"),
                    );
                })?;
            #[cfg(feature = "native-api")]
            kernel_enforcement(observation, "activate_proxy", None);
        }

        let all_block =
            super::tcp::only_block_nodes(plan.targets.iter().map(|target| &target.node));

        let transport_deadline =
            tokio::time::Instant::now() + overall_dial_timeout(connect_timeout);
        let scheduler_ipver = plan.health_family;
        observation.udp_preparing();
        #[cfg(target_os = "linux")]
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
        let Some((target, prepared)) = self
            .prepare_udp_candidates(
                lease.scope(),
                lease.packet_source().cloned(),
                #[cfg(target_os = "linux")]
                plain_numeric,
                plan,
                mark.and_then(honk_outbound::proxy::DirectMark::new),
                client_addr,
                original_dst,
                target_domain.clone(),
                connect_timeout,
                transport_deadline,
                &runtime_generation,
                &selection_manager,
                #[cfg(feature = "native-api")]
                observation,
            )
            .await?
        else {
            debug!(
                "All UDP transport preparations failed for '{}'",
                outbound_name
            );
            if !all_block {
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
        let PreparedEndpoint {
            transport: prepared_transport,
            reporter: score_reporter,
            chain: selection_chain,
            evidence,
            #[cfg(feature = "native-api")]
            mut attempt,
        } = prepared;
        #[cfg(feature = "native-api")]
        let target_observer = attempt.as_ref().and_then(|attempt| attempt.observer());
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
        if !lease.bind_selected(health_id, evidence.clone()) {
            if let Some(terminal) = &native_terminal {
                terminal.outcome(UdpTerminal::WinnerBindCancelled);
            }
            if let Some(reporter) = &score_reporter {
                UdpTrafficEvidence::publish_score(evidence.as_deref(), reporter, |r| {
                    r.finish(crate::group::ScoreOutcome::Cancelled)
                });
            }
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
                    self.group_manager.read().target_selectable(
                        &target,
                        ProbeDomain::DataUdp,
                        scheduler_ipver,
                    )
                }
        };
        if !lease.still_initializing() || !winner_eligible() {
            if let Some(terminal) = &native_terminal {
                terminal.outcome(UdpTerminal::WinnerIneligible);
            }
            lease.clear_selected_node();
            if let Some(reporter) = &score_reporter {
                UdpTrafficEvidence::publish_score(evidence.as_deref(), reporter, |r| {
                    r.finish(crate::group::ScoreOutcome::Cancelled)
                });
            }
            return Err(anyhow::anyhow!(
                "UDP winner '{}' became ineligible before endpoint setup",
                target.node.name
            ));
        }
        let node = &target.node;
        // A fresh shared source can publish during promotion, before the endpoint exists.
        #[cfg(feature = "native-api")]
        let endpoint_observation = EndpointObservation::reserve(
            &self.udp_pool,
            observation.flow().is_some() || native_terminal.is_some() || target_observer.is_some(),
        )?;
        // Final promotion remains pre-publication and inside the unchanged
        // absolute preparation deadline.
        let source_pool = Arc::clone(&self.udp_pool);
        #[cfg(feature = "native-api")]
        let commit_observer = target_observer.clone();
        let transport = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(transport_deadline) => {
                #[cfg(feature = "native-api")]
                if let Some(attempt) = &mut attempt {
                    attempt.finish(honk_outbound::runtime::flow_observation::TransportStatus::Failed, Some(crate::observe::flows::record::FlowError::Code("udp_commit_timeout")));
                    if let Some(terminal) = &native_terminal { terminal.outcome(UdpTerminal::UdpCommitTimeout); }
                }
                if let Some(reporter) = &score_reporter {
                    use crate::group::ScoreOutcome;
                    use honk_outbound::proxy::DialFailureScope;
                    let outcome = ScoreOutcome::Timeout;
                    let outcome = evidence.as_ref().map_or(outcome, |evidence| evidence.score_failure(outcome, DialFailureScope::Unattributed));
                    UdpTrafficEvidence::publish_score(evidence.as_deref(), reporter, |r| r.finish(outcome));
                }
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
                    #[cfg(target_os = "linux")]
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
                #[cfg(feature = "native-api")]
                if let Some(observer) = commit_observer {
                    return observer.scope(operation).await;
                }
                operation.await
            } => match result {
                Ok(transport) => transport,
                Err(error) => {
                    #[cfg(feature = "native-api")]
                    if let Some(attempt) = &mut attempt {
                    attempt.finish(honk_outbound::runtime::flow_observation::TransportStatus::Failed, Some(crate::observe::flows::record::FlowError::Code("udp_commit_failed")));
                    if let Some(terminal) = &native_terminal { terminal.outcome(UdpTerminal::UdpCommitFailed); }
                }
                    if let Some(reporter) = &score_reporter {
                        let outcome = score_runtime_outcome(&runtime_generation, &error);
                        let outcome = evidence.as_ref().map_or(outcome, |evidence| {
                            evidence.score_failure(outcome, honk_outbound::proxy::dial_failure_scope(error.as_ref()))
                        });
                        UdpTrafficEvidence::publish_score(evidence.as_deref(), reporter, |r| r.finish(outcome));
                    }
                    if let Some(evidence) = &evidence {
                        evidence.report_failure(error.as_ref());
                    }
                    return Err(error);
                }
            }
        };
        #[cfg(feature = "native-api")]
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
                if let Some(terminal) = &native_terminal {
                    terminal.outcome(UdpTerminal::ReplySocketFailed);
                }
                self.stats
                    .record_udp_reply_ready_latency(reply_ready_started.elapsed());
                outbound_tracker.increment_errors();
                if let Some(reporter) = &score_reporter {
                    UdpTrafficEvidence::publish_score(evidence.as_deref(), reporter, |r| {
                        r.finish(crate::group::ScoreOutcome::Cancelled)
                    });
                }
                return Err(error.into());
            }
        };
        self.stats
            .record_udp_reply_ready_latency(reply_ready_started.elapsed());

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
            #[cfg(target_os = "linux")]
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
        endpoint.set_traffic_evidence(evidence.clone());
        #[cfg(feature = "native-api")]
        {
            endpoint.native = endpoint_observation;
        }
        endpoint.native.set_flow(
            observation.take_flow(),
            &self.udp_pool,
            native_terminal.clone(),
        )?;
        #[cfg(feature = "native-api")]
        endpoint
            .native
            .set_observer(target_observer, &self.udp_pool)?;
        let endpoint = Arc::new(endpoint);

        let queue_rx = match follower_rx {
            // Already taken while collecting a fragmented ClientHello.
            Some(rx) => rx,
            None => lease.take_queue_receiver().ok_or_else(|| {
                if let Some(terminal) = &native_terminal {
                    terminal.outcome(UdpTerminal::InitializerQueueMissing);
                }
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
            if let Some(terminal) = &native_terminal {
                terminal.outcome(UdpTerminal::InitializerCancelled);
            }
            return Err(anyhow::anyhow!(
                "UDP initializer generation was retired before ready commit"
            ));
        }
        if !winner_eligible() {
            if let Some(terminal) = &native_terminal {
                terminal.outcome(UdpTerminal::WinnerIneligible);
            }
            return Err(anyhow::anyhow!(
                "UDP winner '{}' became ineligible before ready commit",
                node.name
            ));
        }
        if !lease.commit_ready(Arc::clone(&endpoint)) {
            if let Some(terminal) = &native_terminal {
                terminal.outcome(UdpTerminal::InitializerCancelled);
            }
            return Err(anyhow::anyhow!(
                "UDP initializer generation was cancelled before ready commit"
            ));
        }
        let groups = selection_chain
            .iter()
            .take(selection_chain.len().saturating_sub(1))
            .filter_map(|name| close_group_ids.get(name).cloned())
            .collect();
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
                    let id = uuid::Uuid::new_v4();
                    let (rule, rule_payload) =
                        matched_rule.unwrap_or_else(|| ("Fallback".to_string(), String::new()));
                    let (upload, download) = endpoint.byte_counters();
                    crate::connection_tracker::ConnectionEntry {
                        id,
                        owner_uid: crate::connection_tracker::NO_UID.into(),
                        source: client_addr,
                        destination: original_dst,
                        proxy: node.name.clone(),
                        #[cfg(feature = "native-api")]
                        routed_outbound: self
                            .connection_tracker
                            .native_enabled()
                            .then(|| outbound_name.clone()),
                        #[cfg(feature = "native-api")]
                        rule_traffic,
                        #[cfg(feature = "native-api")]
                        native_flow_id: endpoint.native.flow().map(|flow| flow.id().to_owned()),
                        rule,
                        rule_payload,
                        chains: connection_chains(
                            selection_chain,
                            node,
                            target.hop_names(),
                            target.collapse == honk_outbound::group::ExitCollapse::Direct,
                        ),
                        upload,
                        download,
                        start_time: std::time::Instant::now(),
                        started_at: std::time::SystemTime::now(),
                        domain: quic_domain.clone(),
                        network: "udp",
                        process: match packet_input {
                            Some((process, _)) => process.name(),
                            None => handoff.as_ref().and_then(|ho| ho.process_name()),
                        },
                        process_path: None,
                    }
                },
            )
            .map_err(|()| anyhow::anyhow!("UDP endpoint retired before tracker publication"))?;
        if let (Some(flow), Some(id)) = (endpoint.native.flow(), tracker_id) {
            flow.attach_connection(
                id.as_hyphenated()
                    .encode_lower(&mut uuid::Uuid::encode_buffer()),
            );
        }
        if let Some(uid) = &self.uid {
            uid.submit(
                tracker_id,
                endpoint.native.flow(),
                17,
                client_addr,
                original_dst,
            );
        }
        let first = lease.take_first().ok_or_else(|| {
            if let Some(terminal) = &native_terminal {
                terminal.outcome(UdpTerminal::InitializerFirstPacketMissing);
            }
            anyhow::anyhow!("UDP initializer lost its first packet before driver start")
        })?;
        driver.start_with_followers(first, sniffed_followers)?;
        if let Some(conn_id) = tracker_id {
            self.spawn_process_path_enrichment(conn_id, handoff.as_ref());
        }
        if !driver.confirm_first_send(&outbound_tracker).await? {
            return Ok(());
        }
        debug!(
            network = "udp",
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
