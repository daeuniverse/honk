use super::handoff::HandoffResult;
use super::observation::RouteTraceSlot;
use crate::control::*;

/// Clash lists captured hops exit first. A collapsed exit and the selected `direct` remain distinct.
pub(super) fn connection_chains(
    mut selection_chain: Vec<String>,
    node: &honk_config::node::Node,
    route_hops: Option<&[String]>,
    collapsed_from_direct: bool,
) -> Vec<String> {
    if collapsed_from_direct || selection_chain.last() != Some(&node.name) {
        selection_chain.push(node.name.clone());
    }
    match route_hops {
        Some(hops) => {
            let hops = match hops.split_first() {
                Some((first, rest)) if *first == node.name => rest,
                _ => hops,
            };
            selection_chain.extend(hops.iter().cloned());
        }
        None => selection_chain.extend(node.chain_hops().into_iter().flatten().cloned()),
    }
    selection_chain.reverse();
    selection_chain
}

pub(super) const UNATTRIBUTED_RULE: u32 = u32::MAX;

#[derive(Debug)]
pub(in crate::control) struct RoutingDecision {
    pub(in crate::control) outbound: String,
    pub(in crate::control) must: bool,
    pub(in crate::control) mark: Option<u32>,
    pub(in crate::control) matched_rule: Option<(String, String)>,
    pub(super) matched_rule_index: u32,
    pub(in crate::control) trace_overflow: bool,
    pub(in crate::control) reroute_by_sniffed_domain: bool,
    pub(super) native_route: RouteTraceSlot,
}

const _: () = assert!(size_of::<RoutingDecision>() <= 96);

pub(super) type PreparedRoute = (RoutingDecision, u64);

pub(in crate::control) struct PacketRoutingSnapshot {
    pub(in crate::control) source: Option<honk_netstack::SourceContext>,
    pub(in crate::control) source_mac: Option<[u8; 6]>,
    pub(in crate::control) process: Option<crate::control::netstack::ProcessMeta>,
    pub(in crate::control) mode: super::handoff::ModeDecision,
    pub(in crate::control) mode_state: Option<crate::mode::ModeState>,
    pub(in crate::control) admission_final: bool,
    pub(in crate::control) decision: RoutingDecision,
    pub(in crate::control) published: Arc<PublishedGeneration>,
    pub(in crate::control) catalog: Option<Arc<crate::observe::catalog::CatalogIdentity>>,
    pub(in crate::control) memory: Option<honk_netstack::MemoryReservation>,
}

impl PacketRoutingSnapshot {
    pub(super) fn terminal(
        published: Arc<PublishedGeneration>,
        decision: RoutingDecision,
        record_route: bool,
    ) -> Self {
        Self {
            source: None,
            source_mac: None,
            process: None,
            mode: super::handoff::ModeDecision {
                name: decision.outbound.clone(),
                constraint: Default::default(),
                group_id: None,
            },
            mode_state: None,
            admission_final: true,
            memory: None,
            decision,
            catalog: published.catalog.clone().filter(|_| record_route),
            published,
        }
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(in crate::control) fn app_direct(handle: &ControlPlaneHandle) -> Self {
        Self::terminal(
            handle.published.load(),
            RoutingDecision {
                outbound: "direct".into(),
                must: true,
                matched_rule: Some(("AppDirect".into(), String::new())),
                ..Default::default()
            },
            false,
        )
    }

    pub(in crate::control) fn final_before_sniff(&self) -> bool {
        self.admission_final
            || self.decision.must
            || self.decision.outbound == "block"
            || self.mode.builtin_outbound() == Some(honk_ebpf_common::OutboundIndex::Block)
    }
}

impl Default for RoutingDecision {
    fn default() -> Self {
        Self {
            outbound: String::new(),
            must: false,
            mark: None,
            matched_rule: None,
            matched_rule_index: UNATTRIBUTED_RULE,
            trace_overflow: false,
            reroute_by_sniffed_domain: false,
            native_route: Default::default(),
        }
    }
}

impl RoutingDecision {
    pub(in crate::control) fn from_router(
        router: &crate::routing::Router,
        input: &ConnectionInfo,
        domain_bitmap: Option<&[u32]>,
        native: Option<(&crate::observe::Observation, u64)>,
    ) -> Self {
        let (matched, native_route) = if let Some((native, generation)) = native {
            let observed = router.route_full_observed(
                input,
                domain_bitmap,
                crate::observe::flows::MAX_RULE_VALUES,
            );
            let rules = crate::observe::rules::observed_rule_evaluations(
                native.instance_id(),
                generation,
                router,
                &observed.rules,
            );
            let route = RouteTraceSlot::userspace(
                native.instance_id(),
                generation,
                input,
                router,
                observed.matched.as_ref(),
                rules,
                observed.truncated,
            );
            (observed.matched, route)
        } else {
            (
                router.route_with_sink(
                    input,
                    domain_bitmap,
                    &mut honk_matcher::eval::NoopTraceSink,
                ),
                RouteTraceSlot::default(),
            )
        };
        let action = matched.as_ref().map_or(router.fallback(), |hit| hit.action);
        Self {
            outbound: action.outbound.clone(),
            must: action.must,
            mark: action.mark,
            trace_overflow: false,
            matched_rule_index: matched
                .as_ref()
                .map_or_else(|| router.route_count() as u32, |hit| hit.rule_id),
            matched_rule: matched
                .map(|hit| (hit.rule_type.to_owned(), hit.rule_payload.to_owned())),
            reroute_by_sniffed_domain: false,
            native_route,
        }
    }

    pub(super) fn rule_traffic(&self, generation: u64) -> Option<(u64, u32)> {
        (self.matched_rule_index != UNATTRIBUTED_RULE)
            .then_some((generation, self.matched_rule_index))
    }

    fn action_bytes(&self) -> usize {
        self.outbound.capacity()
            + self
                .matched_rule
                .as_ref()
                .map_or(0, |(kind, payload)| kind.capacity() + payload.capacity())
    }

    pub(in crate::control) fn fund_packet(
        &mut self,
        budget: Option<&Arc<honk_netstack::MemoryBudget>>,
        memory: &mut Option<honk_netstack::MemoryReservation>,
        fixed: usize,
    ) -> std::io::Result<()> {
        let trace = self.native_route.retained_bytes();
        // Inline decisions run on an admitted task. Only a separately retained snapshot owns a second base charge.
        let required = if fixed == 0 {
            0
        } else {
            fixed + self.action_bytes()
        };
        let mut fund = |bytes: usize| {
            if bytes == 0 {
                *memory = None;
                true
            } else if let Some(m) = memory {
                if !m.try_grow(bytes.saturating_sub(m.bytes())) {
                    return false;
                }
                m.shrink_to(bytes);
                true
            } else {
                budget.is_none_or(|budget| {
                    *memory = budget.reserve(bytes);
                    memory.is_some()
                })
            }
        };
        if fund(required + trace) {
            return Ok(());
        }
        if trace != 0 {
            self.native_route = RouteTraceSlot::default();
            self.trace_overflow = true;
            if fund(required) {
                return Ok(());
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "packet routing admission memory capacity",
        ))
    }

    /// Installs a mode override's replacement outbound, if any. A rule mark
    /// survives only on a routed `direct` flow that remains `direct`.
    pub(in crate::control) fn apply_final_outbound(&mut self, replacement: Option<String>) {
        let routed_direct = self.outbound == "direct";
        if let Some(outbound) = replacement {
            self.outbound = outbound;
        }
        if !routed_direct || self.outbound != "direct" {
            self.mark = None;
        }
    }

    /// Installs a resolved mode decision. A rule mark survives only when the
    /// flow originally routed to `direct` and remains the built-in `direct`
    /// outbound (never a user group or subscription node named `"direct"`).
    pub(in crate::control) fn apply_mode_decision(
        &mut self,
        decision: &super::handoff::ModeDecision,
    ) {
        if decision.builtin_outbound() != Some(honk_ebpf_common::OutboundIndex::Direct) {
            self.mark = None;
        }
        let replacement = (decision.name != self.outbound).then(|| decision.name.clone());
        self.apply_final_outbound(replacement);
    }
}

pub(super) fn build_connection_info(
    domain: Option<String>,
    original_dst: std::net::SocketAddr,
    client_addr: std::net::SocketAddr,
    protocol: &'static str,
    handoff: Option<&HandoffResult>,
) -> ConnectionInfo {
    ConnectionInfo {
        domain,
        dst_ip: original_dst.ip(),
        dst_port: original_dst.port(),
        src_ip: client_addr.ip(),
        src_port: client_addr.port(),
        protocol,
        process_name: handoff.and_then(|ho| ho.process_name()),
        mac: handoff.and_then(|ho| ho.mac_address()),
        dscp: handoff.map(|ho| ho.dscp),
    }
}

impl ControlPlaneHandle {
    /// Verify that a sniffed domain actually resolves to the given IP address.
    ///
    /// This is used by `dial_mode: domain` to prevent routing based on a fake
    /// SNI sent by the client. Both IPv4 and IPv6 results are checked.
    ///
    /// When the connection is dual-stack but our resolver only returns the
    /// other family (common when the DNS strategy suppresses AAAA — e.g.
    /// `ipversion_prefer: 4` with A answers present, or an only-mode), the
    /// strict check trusts the SNI only when neither family used a verification fallback.
    /// Falling back to IP-only would mis-route CDN IPv6 (e.g. `tracker.m-team.cc`
    /// on Cloudflare AAAA) via `dport(443) → proxy` despite
    /// `domain(keyword: m-team) → direct`.
    pub(super) async fn verify_domain_reality(
        &self,
        config: &Config,
        domain: &str,
        expected: std::net::IpAddr,
        source: std::net::SocketAddr,
    ) -> RealityOutcome {
        let dns_timeout = std::time::Duration::from_millis(config.global.dns_resolve_timeout_ms);
        let resolution = self
            .dns_resolver
            .service()
            .verification_answers(domain, source, expected);
        let resolution = std::pin::pin!(resolution);
        let resolution =
            crate::observe::flows::dns::scope_purpose("domain_verification", resolution);
        match tokio::time::timeout(dns_timeout, resolution).await {
            Ok(Ok((resolved, attempted))) => {
                let verdict =
                    domain_reality_outcome(expected, &resolved.ipv4, &resolved.ipv6, attempted);
                debug!(%domain, %expected, ?verdict, ?resolved, attempted, "Domain reality check");
                verdict
            }
            Ok(Err(e))
                if e.downcast_ref::<honk_dns::executor::ExchangeError>()
                    == Some(&honk_dns::executor::ExchangeError::MissingOriginalDestination) =>
            {
                RealityOutcome::Unavailable
            }
            Ok(Err(e)) => {
                debug!(
                    "Domain reality check failed: unable to resolve {}: {}",
                    domain, e
                );
                RealityOutcome::Mismatch
            }
            Err(_) => {
                debug!("Domain reality check timed out for {}", domain);
                RealityOutcome::Mismatch
            }
        }
    }

    pub(super) async fn apply_domain_reality_check(
        &self,
        config: &Config,
        dial_mode: DialMode,
        domain: Option<String>,
        original_dst: std::net::IpAddr,
        client_addr: std::net::SocketAddr,
    ) -> (Option<String>, bool, &'static str) {
        match (dial_mode, domain) {
            (DialMode::Domain, Some(domain)) => {
                match self
                    .verify_domain_reality(config, &domain, original_dst, client_addr)
                    .await
                {
                    RealityOutcome::ExactMatch => (Some(domain), true, "matched"),
                    RealityOutcome::OtherFamilyOnly => (Some(domain), true, "other_family_trusted"),
                    RealityOutcome::Mismatch => (None, false, "failed"),
                    RealityOutcome::Unavailable => (None, false, "unavailable"),
                }
            }
            (_, domain) => (domain, false, "not_required"),
        }
    }

    /// Whether a sniffed domain should participate in userspace routing.
    /// `domain_verified` gates `domain`; `domain+` preserves the initial
    /// IP-rule decision, while `domain++` always re-evaluates it.
    pub(super) fn should_route_with_sniffed_domain(
        dial_mode: DialMode,
        domain: Option<&str>,
        domain_verified: bool,
    ) -> bool {
        domain.is_some()
            && match dial_mode {
                DialMode::Domain => domain_verified,
                DialMode::DomainPlusPlus => true,
                DialMode::Ip | DialMode::DomainPlus => false,
            }
    }

    /// Whether a sniffed domain is allowed to replace an eBPF handoff.
    /// Reserved handoffs and local `must` decisions remain final.
    pub(super) fn should_reroute_sniffed_domain(
        dial_mode: DialMode,
        domain: Option<&str>,
        domain_verified: bool,
        handoff: Option<&HandoffResult>,
    ) -> bool {
        Self::should_route_with_sniffed_domain(dial_mode, domain, domain_verified)
            && handoff.is_some_and(|handoff| {
                handoff.must == 0
                    && !matches!(
                        handoff.outbound,
                        x if x == OutboundIndex::Direct as u8
                            || x == OutboundIndex::Block as u8
                            || x == OutboundIndex::MustRules as u8
                            || x == OutboundIndex::ControlPlaneRouting as u8
                    )
            })
    }

    pub(super) fn should_write_sniffed_domain_bitmap(
        handoff: Option<&HandoffResult>,
        reroute_by_sniffed_domain: bool,
    ) -> bool {
        reroute_by_sniffed_domain
            || handoff
                .map(|handoff| handoff.outbound == OutboundIndex::ControlPlaneRouting as u8)
                .unwrap_or(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) async fn prepare_packet_routing_snapshot(
        &self,
        scope: Option<&crate::control::netstack::PacketScope>,
        client: SocketAddr,
        destination: SocketAddr,
        protocol: &'static str,
        dscp: u8,
        packet_source: Option<&crate::control::netstack::SourceWork>,
        tcp: Option<&crate::control::netstack::FlowIo>,
        (record_route, budget): (bool, Option<&Arc<honk_netstack::MemoryBudget>>),
    ) -> anyhow::Result<PacketRoutingSnapshot> {
        let published = self.published.load();
        #[cfg(test)]
        if let Some(pause) = &self.routing_pause {
            drop(pause.read().await);
        }
        let mut input = build_connection_info(None, destination, client, protocol, None);
        input.dscp = Some(dscp);
        let process = tcp.and_then(|flow| flow.process()).or_else(|| {
            packet_source
                .and_then(|source| source.packet_input())
                .map(|(process, _)| process)
        });
        input.process_name = process.and_then(|process| process.name());
        input.mac = packet_source
            .and_then(crate::control::netstack::SourceWork::source_mac)
            .or_else(|| tcp.and_then(|flow| flow.source_mac()));
        let (decision, facts) = {
            anyhow::ensure!(
                published.same_routing_identity(&self.published.load()),
                "packet routing generation changed"
            );
            let router = &published.router;
            let generation = published.generation;
            let facts = if scope.is_some_and(|s| s.project_dns()) {
                self.dns_controller
                    .packet_domain_bitmap(destination.ip(), router, generation)?
            } else {
                Default::default()
            };
            let decision = RoutingDecision::from_router(
                router,
                &input,
                facts
                    .bitmap
                    .as_ref()
                    .map(crate::routing::DomainFacts::words),
                self.native
                    .as_deref()
                    .filter(|_| record_route)
                    .map(|native| (native, generation)),
            );
            (decision, facts)
        };
        let (decision, memory) = {
            let mut decision = decision;
            let mut memory = None;
            if budget.is_some() {
                decision.fund_packet(budget, &mut memory, 0)?;
            }
            (decision, memory)
        };
        if let Some(owner) = scope.filter(|s| s.project_dns()) {
            self.dns_controller.hot_fill_packet_domain(facts, owner);
        }
        anyhow::ensure!(
            published.same_routing_identity(&self.published.load()),
            "packet routing generation changed"
        );
        let mode_state = self.mode_state.as_ref().map(|state| state.read().clone());
        let catalog = published
            .catalog
            .as_ref()
            .filter(|_| {
                record_route
                    || self.connection_tracker.is_enabled()
                    || mode_state
                        .as_ref()
                        .is_some_and(|mode| mode.is_native() && mode.is_global())
            })
            .cloned();
        let mode = super::handoff::mode_decision(
            mode_state.as_ref(),
            &published.config,
            catalog.as_deref(),
            decision.outbound.clone(),
            decision.must,
        );
        Ok(PacketRoutingSnapshot {
            source: packet_source.and_then(crate::control::netstack::SourceWork::optional_context),
            source_mac: input.mac,
            process,
            mode,
            mode_state,
            admission_final: false,
            memory,
            decision,
            published,
            catalog,
        })
    }

    pub(in crate::control) async fn route_packet_with_sniffed(
        &self,
        snapshot: &mut PacketRoutingSnapshot,
        dial_mode: DialMode,
        conn_info: &ConnectionInfo,
        domain_verified: bool,
        (record_route, budget): (bool, Option<&Arc<honk_netstack::MemoryBudget>>),
    ) -> anyhow::Result<()> {
        if snapshot.final_before_sniff()
            || !Self::should_route_with_sniffed_domain(
                dial_mode,
                conn_info.domain.as_deref(),
                domain_verified,
            )
        {
            return Ok(());
        }
        let mut conn_info = conn_info.clone();
        conn_info.mac = snapshot.source_mac;
        conn_info.process_name = snapshot.process.and_then(|process| process.name());
        let (decision, _) = self.prepare_routing(
            &snapshot.published,
            dial_mode,
            &conn_info,
            domain_verified,
            None,
            None,
            record_route && !snapshot.decision.trace_overflow,
        );
        {
            let fixed = snapshot.memory.as_ref().map_or(0, |m| {
                m.bytes().saturating_sub(
                    snapshot.decision.action_bytes()
                        + snapshot.decision.native_route.retained_bytes(),
                )
            });
            let overflow = snapshot.decision.trace_overflow;
            snapshot.decision = decision;
            snapshot.decision.reroute_by_sniffed_domain = true;
            snapshot.decision.trace_overflow = overflow;
            if budget.is_some() || snapshot.memory.is_some() {
                snapshot
                    .decision
                    .fund_packet(budget, &mut snapshot.memory, fixed)?;
            }
        }
        anyhow::ensure!(
            snapshot
                .published
                .same_routing_identity(&self.published.load()),
            "packet routing generation changed during sniffing"
        );
        snapshot.mode = super::handoff::mode_decision(
            snapshot.mode_state.as_ref(),
            &snapshot.published.config,
            snapshot.catalog.as_deref(),
            snapshot.decision.outbound.clone(),
            snapshot.decision.must,
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_routing(
        &self,
        published: &PublishedGeneration,
        dial_mode: DialMode,
        conn_info: &ConnectionInfo,
        domain_verified: bool,
        handoff: Option<&HandoffResult>,
        handoff_group: Option<&str>,
        record_route: bool,
    ) -> PreparedRoute {
        let reroute_by_sniffed_domain = Self::should_reroute_sniffed_domain(
            dial_mode,
            conn_info.domain.as_deref(),
            domain_verified,
            handoff,
        );
        let handoff_name = |index| {
            handoff_group.map_or_else(
                || Self::outbound_index_to_name(&published.config, index),
                str::to_owned,
            )
        };
        let kernel_route = handoff.filter(|handoff| {
            handoff.outbound != OutboundIndex::ControlPlaneRouting as u8
                && !reroute_by_sniffed_domain
        });
        if let Some(handoff) = kernel_route
            && !self.connection_tracker.needs_rule_details()
        {
            let decision = RoutingDecision {
                outbound: handoff_name(handoff.outbound),
                must: handoff.must != 0,
                mark: (handoff.mark != 0).then_some(handoff.mark),
                native_route: RouteTraceSlot::kernel(record_route),
                ..Default::default()
            };
            return (decision, 0);
        }
        let route_with_domain = Self::should_route_with_sniffed_domain(
            dial_mode,
            conn_info.domain.as_deref(),
            domain_verified,
        ) && kernel_route.is_none();
        let mut routing_conn_info = conn_info.clone();
        if !route_with_domain {
            routing_conn_info.domain = None;
        }
        let rule_generation = self.native.as_ref().map_or(0, |_| published.generation);
        let mut decision = RoutingDecision::from_router(
            &published.router,
            &routing_conn_info,
            None,
            self.native
                .as_deref()
                .filter(|_| record_route && kernel_route.is_none())
                .map(|n| (n, rule_generation)),
        );
        if let Some(ho) = handoff {
            debug!(
                outbound = ho.outbound,
                mark = ho.mark,
                must = ho.must,
                dscp = ho.dscp,
                decision_token = ho.decision_token,
                "eBPF routing handoff"
            );
        }
        if let Some(ho) = kernel_route {
            // A repeat for Clash display is not the decision that forwarded these bytes.
            decision.matched_rule_index = UNATTRIBUTED_RULE;
            decision.outbound = handoff_name(ho.outbound);
            decision.must = ho.must != 0;
            decision.mark = (ho.mark != 0).then_some(ho.mark);
            decision.native_route = RouteTraceSlot::kernel(record_route);
        }
        decision.reroute_by_sniffed_domain = reroute_by_sniffed_domain;
        (decision, rule_generation)
    }

    /// Publish all matching domain predicates, independently of the flow's
    /// non-domain conditions. Publication failure remains health-neutral.
    pub(super) async fn push_sniffed_domain_bitmap(&self, domain: &str, dst_ip: std::net::IpAddr) {
        let published = self.published.load();
        let Some(bitmap) = published.router.domain_bitmap(domain) else {
            return;
        };
        let lpm_key = crate::ebpf::maps::ip_addr_to_lpm_key(dst_ip);
        let mut ebpf = self.ebpf.write().await;
        let current = self.published.load();
        if current.generation != published.generation
            || !Arc::ptr_eq(&current.router, &published.router)
        {
            return;
        }
        match ebpf.add_domain_ip_bitmap(&lpm_key, &bitmap) {
            Ok(()) => debug!(%domain, %dst_ip, "sniffed domain facts published"),
            Err(error) => {
                debug!(%error, %domain, %dst_ip, "failed to publish sniffed domain facts")
            }
        }
    }
}

/// Outcome of comparing a connection destination IP against DNS answers for
/// the sniffed domain (`dial_mode: domain` reality check).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::control) enum RealityOutcome {
    /// Exact IP present in the same-family answer set.
    ExactMatch,
    /// Strict asis lacked an original destination and no private retry was permitted.
    Unavailable,
    /// No answers for the connection's family, but the other family has
    /// records — trust SNI (Happy Eyeballs / Ipv4Only DNS / single-stack auth).
    OtherFamilyOnly,
    /// Same-family answers exist but do not contain the destination, or the
    /// domain did not resolve at all.
    Mismatch,
}

/// Pure reality-check decision (unit-tested). See [`ControlPlane::verify_domain_reality`].
pub(in crate::control) fn domain_reality_outcome(
    expected: std::net::IpAddr,
    ipv4: &[std::net::IpAddr],
    ipv6: &[std::net::IpAddr],
    attempted: bool,
) -> RealityOutcome {
    let expected = expected.to_canonical();
    let (own, other) = if expected.is_ipv4() {
        (ipv4, ipv6)
    } else {
        (ipv6, ipv4)
    };
    if own.contains(&expected) {
        RealityOutcome::ExactMatch
    } else if !attempted && own.is_empty() && !other.is_empty() {
        RealityOutcome::OtherFamilyOnly
    } else {
        RealityOutcome::Mismatch
    }
}

#[cfg(test)]
#[path = "sniffed_domain_routing_tests.rs"]
mod sniffed_domain_routing_tests;

#[cfg(test)]
mod chains_tests {
    use super::connection_chains;
    use honk_config::node::{Node, OutboundConfig};

    #[test]
    fn chain_hops_follow_the_selected_node_with_the_exit_first() {
        let node = Node::chain("via", vec!["front".into(), "land".into()]);
        assert_eq!(
            connection_chains(vec!["proxy".into(), "via".into()], &node, None, false),
            ["land", "front", "via", "proxy"]
        );
        let leaf = Node {
            name: "hk".into(),
            ..Node::default()
        };
        assert_eq!(
            connection_chains(vec!["proxy".into()], &leaf, None, false),
            ["hk", "proxy"]
        );
        let route_hops = ["hk".to_owned(), "land".to_owned()];
        assert_eq!(
            connection_chains(
                vec!["proxy".into(), "hk".into()],
                &leaf,
                Some(&route_hops),
                false,
            ),
            ["land", "hk", "proxy"]
        );
        let chain_hops = ["front".to_owned(), "land".to_owned(), "exit".to_owned()];
        assert_eq!(
            connection_chains(vec!["proxy".into()], &node, Some(&chain_hops), false),
            ["exit", "land", "front", "via", "proxy"]
        );
    }

    #[test]
    fn collapsed_direct_keeps_a_same_name_exit_in_the_clash_chain() {
        let exit = Node {
            name: "direct".into(),
            outbound: OutboundConfig::Socks5(Default::default()),
            ..Node::default()
        };
        assert_eq!(
            connection_chains(vec!["proxy".into(), "direct".into()], &exit, None, true),
            ["direct", "direct", "proxy"]
        );
        assert_eq!(
            connection_chains(vec!["proxy".into(), "direct".into()], &exit, None, false),
            ["direct", "proxy"]
        );
    }
}

#[cfg(test)]
mod native_tests {
    use super::*;

    #[tokio::test]
    async fn sniff_bitmap_rechecks_software_generation_under_backend_ownership() {
        use crate::control::tests::support::test_dns_forwarder;
        let config = honk_config::parser::parse_dae_config(
            "routing {
 domain(full:bitmap.test) -> direct
 fallback: direct
}",
        )
        .unwrap();
        let router = Router::from_config(&config.routing).unwrap();
        assert!(router.domain_bitmap("bitmap.test").is_some());
        let backend = crate::ebpf::mock::MockEbpfBackend::new();
        let writes = backend.routing_map_write_counter();
        let cp = ControlPlane::new_with_dns(
            config,
            Box::new(backend),
            router,
            Arc::new(ProxyRegistry::default_resolver().unwrap()),
            test_dns_forwarder(),
        )
        .unwrap();
        let handle = cp.spawn_handle();
        let ip = "192.0.2.1".parse().unwrap();
        let guard = cp.ebpf.write().await;
        let mut stale = std::pin::pin!(handle.push_sniffed_domain_bitmap("bitmap.test", ip));
        assert!(futures::poll!(&mut stale).is_pending());
        cp.published.update_for_test(|g| g.generation += 1);
        let before = writes.load(std::sync::atomic::Ordering::Relaxed);
        drop(guard);
        stale.await;
        assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), before);
        handle.push_sniffed_domain_bitmap("bitmap.test", ip).await;
        assert_eq!(
            writes.load(std::sync::atomic::Ordering::Relaxed),
            before + 1
        );
    }

    #[tokio::test]
    async fn native_final_handoff_does_not_wait_for_router_evidence() {
        let mut config = Config::default();
        config.ensure_builtin_nodes();
        let plane = crate::control::tests::support::control_plane(config);
        let handle = plane.spawn_handle();
        handle.connection_tracker.disable_api();
        handle.connection_tracker.enable_native();
        let handoff = HandoffResult::from(RoutingHandoffEntry {
            result: RoutingResult {
                outbound: OutboundIndex::Direct as u8,
                ..Default::default()
            },
            ..Default::default()
        });
        let info = build_connection_info(
            None,
            "192.0.2.1:443".parse().unwrap(),
            "127.0.0.1:1234".parse().unwrap(),
            "tcp",
            Some(&handoff),
        );
        let published = handle.published.load();
        let _backend = handle.ebpf.write().await;
        let (decision, _) = handle.prepare_routing(
            &published,
            DialMode::Ip,
            &info,
            false,
            Some(&handoff),
            None,
            false,
        );
        assert_eq!(decision.outbound, "direct");
        assert!(decision.matched_rule.is_none());
        assert_eq!(decision.matched_rule_index, UNATTRIBUTED_RULE);
        handle.connection_tracker.disable_native();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod packet_mac_tests {
    use super::*;
    use crate::control::netstack::{CAPTURE_MEMORY, capture_scope};
    use crate::xdp::routing_input::test_peer;

    #[tokio::test]
    async fn packet_snapshot_ignores_only_nonrouting_publications() {
        let mut config = Config::default();
        config.ensure_builtin_nodes();
        let mut plane = crate::control::tests::support::control_plane(config);
        let pause = plane.pause_routing_for_test();
        let handle = plane.spawn_handle();
        for changed in [
            "diagnostics",
            "config",
            "router",
            "manager",
            "registry",
            "generation",
        ] {
            let gate = pause.write().await;
            let mut request = std::pin::pin!(handle.prepare_packet_routing_snapshot(
                None,
                "192.0.2.1:1234".parse().unwrap(),
                "198.51.100.2:443".parse().unwrap(),
                "udp",
                0,
                None,
                None,
                (false, None)
            ));
            assert!(futures::poll!(&mut request).is_pending());
            plane.published.update_for_test(|p| match changed {
                "diagnostics" => Arc::make_mut(&mut p.diagnostics)
                    .replace_provider(uuid::Uuid::new_v4(), Vec::new()),
                "config" => {
                    Arc::make_mut(&mut p.config).global.check_tolerance_ms += 1;
                }
                "router" => p.router = Arc::new(Router::from_config(&p.config.routing).unwrap()),
                "manager" => {
                    p.group_manager = Arc::new(GroupManager::new(&p.config.groups, &p.config.nodes))
                }
                "registry" => {
                    p.runtime_registry = Arc::new(
                        honk_outbound::runtime::OutboundRuntimeRegistry::build(&p.config.nodes)
                            .unwrap(),
                    )
                }
                _ => p.generation += 1,
            });
            drop(gate);
            let outcome = request.await;
            if changed == "diagnostics" {
                assert_eq!(outcome.unwrap().decision.outbound, "direct");
            } else {
                assert_eq!(
                    outcome.err().unwrap().to_string(),
                    "packet routing generation changed",
                    "{changed}"
                );
            }
        }
    }

    #[tokio::test]
    async fn sniffed_route_rejects_replaced_manager_but_accepts_diagnostics() {
        let mut config = honk_config::parser::parse_dae_config(
            "routing { domain(full:sniff.test) -> block\n fallback: direct }",
        )
        .unwrap();
        config.ensure_builtin_nodes();
        let router = Router::from_config(&config.routing).unwrap();
        let plane = ControlPlane::new_with_dns(
            config,
            Box::new(crate::ebpf::mock::MockEbpfBackend::new()),
            router,
            Arc::new(ProxyRegistry::default_resolver().unwrap()),
            crate::control::tests::support::test_dns_forwarder(),
        )
        .unwrap();
        let handle = plane.spawn_handle();
        let client = "192.0.2.1:40000".parse().unwrap();
        let destination = "198.51.100.1:443".parse().unwrap();
        let input =
            build_connection_info(Some("sniff.test".into()), destination, client, "tcp", None);
        for replace_manager in [false, true] {
            let mut snapshot = handle
                .prepare_packet_routing_snapshot(
                    None,
                    client,
                    destination,
                    "tcp",
                    0,
                    None,
                    None,
                    (false, None),
                )
                .await
                .unwrap();
            assert_eq!(snapshot.decision.outbound, "direct");
            assert!(!snapshot.final_before_sniff());
            plane.published.update_for_test(|p| {
                if replace_manager {
                    p.group_manager =
                        Arc::new(GroupManager::new(&p.config.groups, &p.config.nodes));
                } else {
                    Arc::make_mut(&mut p.diagnostics)
                        .replace_provider(uuid::Uuid::new_v4(), Vec::new());
                }
            });
            let result = handle
                .route_packet_with_sniffed(
                    &mut snapshot,
                    DialMode::DomainPlusPlus,
                    &input,
                    false,
                    (false, None),
                )
                .await;
            if replace_manager {
                assert_eq!(
                    result.err().map(|e| e.to_string()).as_deref(),
                    Some("packet routing generation changed during sniffing")
                );
            } else {
                result.unwrap();
                assert_eq!(snapshot.decision.outbound, "block");
            }
        }
    }

    #[tokio::test]
    async fn udp_initializer_and_sniff_keep_original_mac() {
        let mut config = honk_config::parser::parse_dae_config(
            "routing { mac(02:02:02:02:02:02) -> direct\n fallback: block }",
        )
        .unwrap();
        config.ensure_builtin_nodes();
        let plane = crate::control::tests::support::control_plane(config);
        let handle = plane.spawn_handle();
        let budget = honk_netstack::MemoryBudget::new(CAPTURE_MEMORY);
        let (scope, owner) = capture_scope(1280, 1, 16, &budget).unwrap();
        let client: SocketAddr = "192.0.2.1:40000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let work = scope
            .hold_udp_source(client)
            .unwrap()
            .with_peer(test_peer(1, 0, [2; 6], 7));
        let mut snapshot = handle
            .prepare_packet_routing_snapshot(
                Some(&scope),
                client,
                destination,
                "udp",
                0,
                Some(&work),
                None,
                (false, None),
            )
            .await
            .unwrap();
        assert_eq!(snapshot.decision.outbound, "direct");
        assert_eq!(snapshot.source_mac, Some([2; 6]));
        let input = build_connection_info(
            Some("example.test".into()),
            destination,
            client,
            "udp",
            None,
        );
        assert!(input.mac.is_none());
        handle
            .route_packet_with_sniffed(
                &mut snapshot,
                DialMode::DomainPlusPlus,
                &input,
                false,
                (false, None),
            )
            .await
            .unwrap();
        assert_eq!(snapshot.decision.outbound, "direct");
        drop(work);
        owner.shutdown().await;
    }
}
