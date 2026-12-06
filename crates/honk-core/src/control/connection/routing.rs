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

#[cfg(feature = "native-api")]
pub(super) const UNATTRIBUTED_RULE: u32 = u32::MAX;

#[derive(Debug)]
#[cfg_attr(not(feature = "native-api"), derive(Default))]
pub(in crate::control) struct RoutingDecision {
    pub(in crate::control) outbound: String,
    pub(in crate::control) must: bool,
    pub(in crate::control) mark: Option<u32>,
    pub(in crate::control) matched_rule: Option<(String, String)>,
    #[cfg(feature = "native-api")]
    pub(super) matched_rule_index: u32,
    #[cfg(feature = "native-api")]
    pub(in crate::control) trace_overflow: bool,
    pub(in crate::control) reroute_by_sniffed_domain: bool,
    pub(super) native_route: RouteTraceSlot,
}

#[cfg(feature = "native-api")]
const _: () = assert!(size_of::<RoutingDecision>() <= 96);

#[cfg(feature = "native-api")]
pub(super) type PreparedRoute = (RoutingDecision, u64);
#[cfg(not(feature = "native-api"))]
pub(super) type PreparedRoute = RoutingDecision;

pub(in crate::control) struct PacketRoutingSnapshot {
    pub(in crate::control) source: Option<honk_netstack::SourceContext>,
    pub(in crate::control) source_mac: Option<[u8; 6]>,
    pub(in crate::control) process: Option<crate::control::netstack::ProcessMeta>,
    pub(in crate::control) mode: super::handoff::ModeDecision,
    pub(in crate::control) mode_state: Option<crate::mode::ModeState>,
    pub(in crate::control) admission_final: bool,
    pub(in crate::control) decision: RoutingDecision,
    pub(in crate::control) config: Arc<Config>,
    pub(in crate::control) group_manager: Arc<honk_outbound::group::GroupManager>,
    pub(in crate::control) runtime: Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    #[cfg(feature = "native-api")]
    pub(in crate::control) generation: u64,
    #[cfg(feature = "native-api")]
    pub(in crate::control) catalog: Option<Arc<crate::observe::catalog::CatalogIdentity>>,
    pub(in crate::control) memory: Option<honk_netstack::MemoryReservation>,
}

impl PacketRoutingSnapshot {
    #[cfg(feature = "native-api")]
    pub(in crate::control) fn native(
        &self,
    ) -> Option<(u64, Arc<crate::observe::catalog::CatalogIdentity>)> {
        self.catalog
            .as_ref()
            .map(|catalog| (self.generation, Arc::clone(catalog)))
    }

    pub(in crate::control) fn final_before_sniff(&self) -> bool {
        self.admission_final
            || self.decision.must
            || self.decision.outbound == "block"
            || self.mode.builtin_outbound() == Some(honk_ebpf_common::OutboundIndex::Block)
    }
}

#[cfg(feature = "native-api")]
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
        domain_bitmap: Option<&honk_ebpf_common::DomainRouting>,
        #[cfg(feature = "native-api")] native: Option<(&crate::observe::Observation, u64)>,
    ) -> Self {
        #[cfg(feature = "native-api")]
        let (matched, native_route) = if let Some((native, generation)) = native {
            let observed = router.route_full_observed(
                input,
                domain_bitmap,
                crate::observe::flows::MAX_RULE_VALUES,
            );
            let rules = crate::observe::rules::observed_rule_evaluations(
                &native.instance_id,
                generation,
                router,
                &observed.rules,
            );
            let route = RouteTraceSlot::userspace(
                &native.instance_id,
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
                router.route_full_with_domain_bitmap(input, domain_bitmap),
                RouteTraceSlot::default(),
            )
        };
        #[cfg(not(feature = "native-api"))]
        let (matched, native_route) = (
            router.route_full_with_domain_bitmap(input, domain_bitmap),
            RouteTraceSlot,
        );
        let action = matched.as_ref().map_or(router.fallback(), |hit| hit.action);
        Self {
            outbound: action.outbound.clone(),
            must: action.must,
            mark: action.mark,
            #[cfg(feature = "native-api")]
            trace_overflow: false,
            #[cfg(feature = "native-api")]
            matched_rule_index: matched
                .as_ref()
                .map_or_else(|| router.route_count() as u32, |hit| hit.rule_id),
            matched_rule: matched
                .map(|hit| (hit.rule_type.to_owned(), hit.rule_payload.to_owned())),
            reroute_by_sniffed_domain: false,
            native_route,
        }
    }

    #[cfg(feature = "native-api")]
    pub(super) fn rule_traffic(&self, generation: u64) -> Option<(u64, u32)> {
        (self.matched_rule_index != UNATTRIBUTED_RULE)
            .then_some((generation, self.matched_rule_index))
    }

    #[cfg(any(test, feature = "native-api"))]
    fn action_bytes(&self) -> usize {
        self.outbound.capacity()
            + self
                .matched_rule
                .as_ref()
                .map_or(0, |(kind, payload)| kind.capacity() + payload.capacity())
    }

    #[cfg(any(test, feature = "native-api"))]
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
        #[cfg(feature = "native-api")]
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
    /// check **trusts the SNI** instead of discarding it.
    /// Falling back to IP-only would mis-route CDN IPv6 (e.g. `tracker.m-team.cc`
    /// on Cloudflare AAAA) via `dport(443) → proxy` despite
    /// `domain(keyword: m-team) → direct`.
    pub(super) async fn verify_domain_reality(
        &self,
        domain: &str,
        expected: std::net::IpAddr,
        source: std::net::SocketAddr,
    ) -> RealityOutcome {
        let dns_timeout = std::time::Duration::from_millis(
            self.config.read().await.global.dns_resolve_timeout_ms,
        );
        let resolution = self.dns_resolver.resolve_for_source(domain, source);
        crate::observe::scope_pin!(resolution);
        let resolution =
            crate::observe::flows::dns::scope_purpose("domain_verification", resolution);
        match tokio::time::timeout(dns_timeout, resolution).await {
            Ok(Ok(resolved)) => {
                match domain_reality_outcome(expected, &resolved.ipv4, &resolved.ipv6) {
                    RealityOutcome::ExactMatch => RealityOutcome::ExactMatch,
                    RealityOutcome::OtherFamilyOnly => {
                        debug!(
                            "Domain reality check: {} has no records for {}; other family present — trusting SNI (got v4={:?} v6={:?})",
                            domain, expected, resolved.ipv4, resolved.ipv6
                        );
                        RealityOutcome::OtherFamilyOnly
                    }
                    RealityOutcome::Mismatch => {
                        debug!(
                            "Domain reality check failed: {} does not resolve to {} (got {:?} {:?})",
                            domain, expected, resolved.ipv4, resolved.ipv6
                        );
                        RealityOutcome::Mismatch
                    }
                }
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
        dial_mode: DialMode,
        domain: Option<String>,
        original_dst: std::net::IpAddr,
        client_addr: std::net::SocketAddr,
    ) -> (Option<String>, bool, &'static str) {
        match (dial_mode, domain) {
            (DialMode::Domain, Some(domain)) => {
                match self
                    .verify_domain_reality(&domain, original_dst, client_addr)
                    .await
                {
                    RealityOutcome::ExactMatch => (Some(domain), true, "matched"),
                    RealityOutcome::OtherFamilyOnly => (Some(domain), true, "other_family_trusted"),
                    RealityOutcome::Mismatch => {
                        debug!(domain = %domain, destination = %original_dst,
                            "sniffed domain failed reality check; falling back to IP");
                        (None, false, "failed")
                    }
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
        scope: honk_datapath::ScopeId,
        client: SocketAddr,
        destination: SocketAddr,
        protocol: &'static str,
        dscp: u8,
        packet_source: Option<&crate::control::netstack::SourceWork>,
        gateway_process: Option<crate::control::netstack::ProcessMeta>,
        #[cfg(feature = "native-api")] (record_route, budget): (
            bool,
            Option<&Arc<honk_netstack::MemoryBudget>>,
        ),
    ) -> anyhow::Result<PacketRoutingSnapshot> {
        let config = Arc::clone(&*self.config.read().await);
        let mut input = build_connection_info(None, destination, client, protocol, None);
        input.dscp = Some(dscp);
        let process = gateway_process.or_else(|| {
            packet_source
                .and_then(|source| source.packet_input())
                .map(|(process, _)| process)
        });
        input.process_name = process.and_then(|process| process.name());
        #[cfg(target_os = "linux")]
        {
            input.mac = packet_source.and_then(crate::control::netstack::SourceWork::source_mac);
        }
        #[cfg_attr(not(feature = "native-api"), allow(unused_variables))]
        let (decision, facts, generation) = {
            let router = self.router.read().await;
            let current = self.config.read().await;
            anyhow::ensure!(
                Arc::ptr_eq(&config, &current),
                "packet routing generation changed"
            );
            let generation = self.diagnostics.read().generation;
            let facts = self.dns_controller.packet_domain_bitmap(
                scope,
                destination.ip(),
                &router,
                generation,
            )?;
            let decision = RoutingDecision::from_router(
                &router,
                &input,
                facts.bitmap.as_ref(),
                #[cfg(feature = "native-api")]
                self.native
                    .as_deref()
                    .filter(|_| record_route)
                    .map(|native| (native, generation)),
            );
            (decision, facts, generation)
        };
        #[cfg(feature = "native-api")]
        let (decision, memory) = {
            let mut decision = decision;
            let mut memory = None;
            if budget.is_some() {
                decision.fund_packet(budget, &mut memory, 0)?;
            }
            (decision, memory)
        };
        self.dns_controller.hot_fill_packet_domain(facts);
        let current = self.config.read().await;
        anyhow::ensure!(
            Arc::ptr_eq(&config, &current),
            "packet routing generation changed"
        );
        let mode_state = self.mode_state.as_ref().map(|state| state.read().clone());
        #[cfg(feature = "native-api")]
        let catalog = self.native.as_ref().map(|native| native.catalog.snapshot());
        let mode = super::handoff::mode_decision(
            mode_state.as_ref(),
            &config,
            #[cfg(feature = "native-api")]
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
            #[cfg(feature = "native-api")]
            memory,
            #[cfg(not(feature = "native-api"))]
            memory: None,
            decision,
            config,
            group_manager: self.group_manager.read().clone(),
            runtime: self.runtime_registry.read().clone(),
            #[cfg(feature = "native-api")]
            generation,
            #[cfg(feature = "native-api")]
            catalog,
        })
    }

    pub(in crate::control) async fn route_packet_with_sniffed(
        &self,
        snapshot: &mut PacketRoutingSnapshot,
        dial_mode: DialMode,
        conn_info: &ConnectionInfo,
        domain_verified: bool,
        #[cfg(feature = "native-api")] (record_route, budget): (
            bool,
            Option<&Arc<honk_netstack::MemoryBudget>>,
        ),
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
        #[cfg(feature = "native-api")]
        let (decision, generation) = self
            .prepare_routing(
                dial_mode,
                &conn_info,
                domain_verified,
                None,
                None,
                record_route && !snapshot.decision.trace_overflow,
            )
            .await;
        #[cfg(feature = "native-api")]
        {
            snapshot.generation = generation;
        }
        #[cfg(not(feature = "native-api"))]
        let decision = self
            .prepare_routing(dial_mode, &conn_info, domain_verified, None, None)
            .await;
        #[cfg(feature = "native-api")]
        {
            let fixed = snapshot.memory.as_ref().map_or(0, |m| {
                m.bytes().saturating_sub(
                    snapshot.decision.action_bytes()
                        + snapshot.decision.native_route.retained_bytes(),
                )
            });
            let overflow = snapshot.decision.trace_overflow;
            snapshot.decision = decision;
            snapshot.decision.trace_overflow = overflow;
            if budget.is_some() || snapshot.memory.is_some() {
                snapshot
                    .decision
                    .fund_packet(budget, &mut snapshot.memory, fixed)?;
            }
        }
        #[cfg(not(feature = "native-api"))]
        {
            snapshot.decision = decision;
        }
        anyhow::ensure!(
            Arc::ptr_eq(&snapshot.config, &*self.config.read().await),
            "packet routing generation changed during sniffing"
        );
        snapshot.mode = super::handoff::mode_decision(
            snapshot.mode_state.as_ref(),
            &snapshot.config,
            #[cfg(feature = "native-api")]
            snapshot.catalog.as_deref(),
            snapshot.decision.outbound.clone(),
            snapshot.decision.must,
        );
        Ok(())
    }

    pub(super) async fn prepare_routing(
        &self,
        dial_mode: DialMode,
        conn_info: &ConnectionInfo,
        domain_verified: bool,
        handoff: Option<&HandoffResult>,
        handoff_group: Option<&str>,
        #[cfg(feature = "native-api")] record_route: bool,
    ) -> PreparedRoute {
        let reroute_by_sniffed_domain = Self::should_reroute_sniffed_domain(
            dial_mode,
            conn_info.domain.as_deref(),
            domain_verified,
            handoff,
        );
        let handoff_name = |index| async move {
            match handoff_group {
                Some(name) => name.to_owned(),
                None => self.outbound_index_to_name(index).await,
            }
        };
        let kernel_route = handoff.filter(|handoff| {
            handoff.outbound != OutboundIndex::ControlPlaneRouting as u8
                && !reroute_by_sniffed_domain
        });
        if let Some(handoff) = kernel_route
            && !self.connection_tracker.needs_rule_details()
        {
            let decision = RoutingDecision {
                outbound: handoff_name(handoff.outbound).await,
                must: handoff.must != 0,
                mark: (handoff.mark != 0).then_some(handoff.mark),
                native_route: RouteTraceSlot::kernel(
                    #[cfg(feature = "native-api")]
                    record_route,
                ),
                ..Default::default()
            };
            #[cfg(feature = "native-api")]
            return (decision, 0);
            #[cfg(not(feature = "native-api"))]
            return decision;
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
        #[cfg_attr(not(feature = "native-api"), allow(unused_variables))]
        let (mut decision, rule_generation) = {
            let router = self.router.read().await;
            #[cfg(feature = "native-api")]
            let native = self
                .native
                .as_deref()
                .filter(|_| record_route && kernel_route.is_none());
            #[cfg(feature = "native-api")]
            let _config = if native.is_some() {
                Some(self.config.read().await)
            } else {
                None
            };
            #[cfg(feature = "native-api")]
            let rule_generation = self.diagnostics.read().generation;
            #[cfg(not(feature = "native-api"))]
            let rule_generation = 0u64;
            let decision = RoutingDecision::from_router(
                &router,
                &routing_conn_info,
                None,
                #[cfg(feature = "native-api")]
                native.map(|native| (native, rule_generation)),
            );
            (decision, rule_generation)
        };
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
            #[cfg(feature = "native-api")]
            {
                decision.matched_rule_index = UNATTRIBUTED_RULE;
            }
            decision.outbound = handoff_name(ho.outbound).await;
            decision.must = ho.must != 0;
            decision.mark = (ho.mark != 0).then_some(ho.mark);
            decision.native_route = RouteTraceSlot::kernel(
                #[cfg(feature = "native-api")]
                record_route,
            );
        }
        decision.reroute_by_sniffed_domain = reroute_by_sniffed_domain;
        #[cfg(feature = "native-api")]
        {
            (decision, rule_generation)
        }
        #[cfg(not(feature = "native-api"))]
        decision
    }

    /// Publish all matching domain predicates, independently of the flow's
    /// non-domain conditions. Publication failure remains health-neutral.
    pub(super) async fn push_sniffed_domain_bitmap(&self, domain: &str, dst_ip: std::net::IpAddr) {
        // Keep the same router generation until the backend write completes;
        // reload acquires these locks in this order before replacing either.
        let router = self.router.read().await;
        let Some(bitmap) = router.domain_bitmap(domain) else {
            return;
        };
        let lpm_key = crate::ebpf::maps::ip_addr_to_lpm_key(dst_ip);
        let mut ebpf = self.ebpf.write().await;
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
) -> RealityOutcome {
    match expected {
        std::net::IpAddr::V4(v4) => {
            if ipv4.iter().any(|ip| ip == &std::net::IpAddr::V4(v4)) {
                RealityOutcome::ExactMatch
            } else if ipv4.is_empty() && !ipv6.is_empty() {
                RealityOutcome::OtherFamilyOnly
            } else {
                RealityOutcome::Mismatch
            }
        }
        std::net::IpAddr::V6(v6) => {
            if ipv6.iter().any(|ip| ip == &std::net::IpAddr::V6(v6)) {
                RealityOutcome::ExactMatch
            } else if ipv6.is_empty() && !ipv4.is_empty() {
                // The m-team.cc / Cloudflare IPv6 case: client dials AAAA anycast
                // while our resolver (often Ipv4Only) only has A records.
                RealityOutcome::OtherFamilyOnly
            } else {
                RealityOutcome::Mismatch
            }
        }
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

#[cfg(all(test, feature = "native-api"))]
mod native_tests {
    use super::*;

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
        let _router = handle.router.write().await;
        let (decision, _) = tokio::time::timeout(
            Duration::from_millis(100),
            handle.prepare_routing(DialMode::Ip, &info, false, Some(&handoff), None, false),
        )
        .await
        .expect("native observation must not repeat routing");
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
    async fn tcp_syn_udp_initializer_and_sniff_keep_original_mac() {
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
        for protocol in ["tcp", "udp"] {
            let mut snapshot = handle
                .prepare_packet_routing_snapshot(
                    scope.scope(),
                    client,
                    destination,
                    protocol,
                    0,
                    Some(&work),
                    None,
                    #[cfg(feature = "native-api")]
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
                protocol,
                None,
            );
            assert!(input.mac.is_none());
            handle
                .route_packet_with_sniffed(
                    &mut snapshot,
                    DialMode::DomainPlusPlus,
                    &input,
                    false,
                    #[cfg(feature = "native-api")]
                    (false, None),
                )
                .await
                .unwrap();
            assert_eq!(snapshot.decision.outbound, "direct");
        }
        drop(work);
        owner.shutdown().await;
    }
}
