#[cfg(feature = "native-api")]
use super::observation::{ConnectionObservation, PacketRouteSlot};
use super::routing::RoutingDecision;
use crate::control::*;
use std::collections::HashMap;
#[cfg(test)]
use std::collections::HashSet;

/// Build the eBPF conntrack key for a flow: IPs as 16-byte v4-mapped
/// addresses, ports in host byte order, `l4proto` as the IANA number.
pub(crate) fn build_tuples_key(
    dst_ip: std::net::IpAddr,
    dst_port: u16,
    src_ip: std::net::IpAddr,
    src_port: u16,
    l4proto: u8,
) -> TuplesKey {
    let mut key = TuplesKey::default();
    match dst_ip {
        std::net::IpAddr::V4(ip) => {
            key.dst_ip[10] = 0xff;
            key.dst_ip[11] = 0xff;
            key.dst_ip[12..16].copy_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => key.dst_ip.copy_from_slice(&ip.octets()),
    }
    match src_ip {
        std::net::IpAddr::V4(ip) => {
            key.src_ip[10] = 0xff;
            key.src_ip[11] = 0xff;
            key.src_ip[12..16].copy_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => key.src_ip.copy_from_slice(&ip.octets()),
    }
    key.dst_port = dst_port;
    key.src_port = src_port;
    key.l4proto = l4proto;
    key
}

/// The original numeric owner survives sniffing and explicitly selected replacements.
pub(in crate::control) struct UdpGroupProof {
    slot: u8,
    generation: u64,
    plan: Arc<routing_matcher::RoutingPushPlan>,
}

impl UdpGroupProof {
    pub(super) fn name(&self) -> &str {
        self.plan
            .group_name(self.slot)
            .expect("captured UDP group slot")
    }
}

fn check_udp_group(
    manager: &GroupManager,
    routing: &routing_matcher::ActiveRoutingPlan,
    slot: u8,
    generation: u64,
    expected_name: Option<&str>,
) -> anyhow::Result<()> {
    if routing.cold_udp_group(slot, generation).is_none_or(|name| {
        expected_name.is_some_and(|expected| name != expected) || manager.group(name).is_none()
    }) {
        return Err(honk_outbound::proxy::PacketRejection::Cancelled.into());
    }
    Ok(())
}

/// Result from the eBPF routing handoff map lookup.
#[derive(Debug)]
pub(in crate::control) struct HandoffResult {
    pub(super) outbound: u8,
    pub(super) mark: u32,
    pub(super) must: u8,
    pub(super) decision_token: u32,
    pub(super) routing_generation: u64,
    pub(super) dscp: u8,
    pub(super) mac: [u8; 6],
    pub(super) pname: [u8; 16],
    pub(super) pid: u32,
    #[cfg(feature = "native-api")]
    pub(super) trace_id: u32,
    #[cfg(feature = "native-api")]
    pub(super) packet_route: PacketRouteSlot,
}

#[cfg(feature = "native-api")]
const _: () = assert!(size_of::<HandoffResult>() <= 80);
#[cfg(not(feature = "native-api"))]
const _: () = assert!(size_of::<HandoffResult>() <= 48);

impl From<RoutingHandoffEntry> for HandoffResult {
    fn from(entry: RoutingHandoffEntry) -> Self {
        Self {
            outbound: entry.result.outbound,
            mark: entry.result.mark,
            must: entry.result.must,
            decision_token: entry.result.decision_token,
            routing_generation: entry.routing_generation,
            dscp: entry.result.dscp,
            mac: entry.result.mac,
            pname: entry.result.pname,
            pid: entry.result.pid,
            #[cfg(feature = "native-api")]
            trace_id: entry.trace_id,
            #[cfg(feature = "native-api")]
            packet_route: PacketRouteSlot::failed("kernel_trace_not_captured"),
        }
    }
}

impl HandoffResult {
    #[cfg(feature = "native-api")]
    pub(in crate::control) fn captured(
        backend: &dyn crate::ebpf::EbpfBackend,
        key: &TuplesKey,
        entry: RoutingHandoffEntry,
        observation: &ConnectionObservation,
        packet_trace_id: Option<u32>,
    ) -> Self {
        let mut handoff = Self::from(entry);
        if key.l4proto == 17
            && handoff.decision_token == 0
            && packet_trace_id != Some(handoff.trace_id)
        {
            // A queued socket datagram cannot identify a later token-zero tuple incarnation.
            handoff.trace_id = 0;
            handoff.packet_route = PacketRouteSlot::failed("kernel_handoff_ambiguous");
            return handoff;
        }
        if !observation.is_recording() {
            return handoff;
        }
        match backend.capture_kernel_route(key, (&entry).into()) {
            Ok(mut capture) => {
                if key.dst_port != 53
                    && !(key.l4proto == 17
                        && honk_ebpf_common::conn::is_stateless_udp_ports(
                            key.src_port,
                            key.dst_port,
                        ))
                {
                    let state = backend.conn_state_lookup(key);
                    if !state.ok().flatten().is_some_and(|state| {
                        state.incarnation == entry.incarnation
                            && state.trace_id == entry.trace_id
                            && state.decision_token == entry.result.decision_token
                    }) {
                        capture.gap = Some("kernel_trace_conn_incarnation_mismatch");
                        capture.ambiguous = true;
                    }
                }
                handoff.packet_route = PacketRouteSlot::from_capture(Ok(capture));
            }
            Err(gap) => {
                handoff.packet_route = PacketRouteSlot::failed(gap);
            }
        }
        handoff
    }
    /// Convert the eBPF process name byte array to an optional string: bytes
    /// up to the first NUL (or the whole array), lossily decoded and trimmed.
    pub(super) fn process_name(&self) -> Option<String> {
        let end = self
            .pname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.pname.len());
        let name = String::from_utf8_lossy(&self.pname[..end]);
        let trimmed = name.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    /// Resolve the process executable path from /proc. The process may have
    /// exited between the cgroup hook and now — any failure just omits the
    /// field. Off the runtime workers: even a /proc readlink is blocking I/O.
    pub(super) async fn process_path(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        tokio::task::spawn_blocking(move || {
            std::fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        })
        .await
        .ok()
        .flatten()
    }

    pub(super) fn mac_address(&self) -> Option<[u8; 6]> {
        (self.mac != [0; 6]).then_some(self.mac)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(in crate::control) struct TcpFlowKey {
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    l4proto: u8,
}

impl TcpFlowKey {
    pub(in crate::control) fn from_tuples(tuples: &TuplesKey) -> Self {
        Self {
            src_ip: *tuples.src_ip.as_bytes(),
            dst_ip: *tuples.dst_ip.as_bytes(),
            src_port: tuples.src_port,
            dst_port: tuples.dst_port,
            l4proto: tuples.l4proto,
        }
    }

    #[cfg(test)]
    pub(in crate::control) fn from_redirect(tuple: &RedirectTuple) -> Self {
        Self {
            src_ip: *tuple.src_ip.as_bytes(),
            dst_ip: *tuple.dst_ip.as_bytes(),
            src_port: tuple.src_port,
            dst_port: tuple.dst_port,
            l4proto: tuple.l4proto,
        }
    }
}

#[derive(Default)]
pub(in crate::control) struct TcpFlowPins {
    inner: parking_lot::Mutex<HashMap<TcpFlowKey, usize>>,
}

impl TcpFlowPins {
    pub(in crate::control) fn contains(&self, tuples: &TuplesKey) -> bool {
        self.inner
            .lock()
            .contains_key(&TcpFlowKey::from_tuples(tuples))
    }

    fn retain(&self, key: TcpFlowKey) {
        *self.inner.lock().entry(key).or_default() += 1;
    }

    fn release(&self, key: TcpFlowKey) -> Option<bool> {
        let mut pins = self.inner.lock();
        let owners = pins.get_mut(&key)?;
        if *owners > 1 {
            *owners -= 1;
            Some(false)
        } else {
            pins.remove(&key);
            Some(true)
        }
    }

    #[cfg(test)]
    pub(in crate::control) fn snapshot(&self) -> HashSet<TcpFlowKey> {
        self.inner.lock().keys().copied().collect()
    }

    #[cfg(test)]
    pub(in crate::control) fn retain_for_test(&self, key: TcpFlowKey) {
        self.retain(key);
    }

    #[cfg(test)]
    pub(in crate::control) fn release_for_test(&self, key: TcpFlowKey) -> Option<bool> {
        self.release(key)
    }
}

struct LocalPin {
    pins: Arc<TcpFlowPins>,
    key: Option<TcpFlowKey>,
}

impl LocalPin {
    fn release_once(&mut self) -> anyhow::Result<()> {
        if let Some(key) = self.key.take() {
            anyhow::ensure!(
                self.pins.release(key).is_some(),
                "TCP flow lost its local pin"
            );
        }
        Ok(())
    }

    fn release(mut self) -> anyhow::Result<()> {
        self.release_once()
    }
}

impl Drop for LocalPin {
    fn drop(&mut self) {
        if let Err(error) = self.release_once() {
            error!(%error, "TCP flow pin release found no owner");
        }
    }
}

struct FlowPin {
    local: Option<LocalPin>,
    kernel: Option<crate::ebpf::TcpPin>,
}

impl FlowPin {
    fn new(pins: Arc<TcpFlowPins>, key: TcpFlowKey, kernel: crate::ebpf::TcpPin) -> Self {
        pins.retain(key);
        Self {
            local: Some(LocalPin {
                pins,
                key: Some(key),
            }),
            kernel: Some(kernel),
        }
    }

    fn release(&mut self) -> anyhow::Result<()> {
        let local = self
            .local
            .take()
            .ok_or_else(|| anyhow::anyhow!("TCP retirement lost its local pin"))
            .and_then(LocalPin::release);
        let native = self
            .kernel
            .take()
            .map(crate::ebpf::TcpPin::release)
            .unwrap_or(Ok(()));
        match (local, native) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(local), Err(native)) => {
                Err(local.context(format!("native TCP pin release also failed: {native:#}")))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }
}

#[derive(Default)]
pub(in crate::control) struct RetireAck {
    pub(in crate::control) close: Option<crate::connection_tracker::CloseCompletion>,
    pub(in crate::control) outbound: Option<crate::stats::ActiveConnectionGuard>,
}

pub(in crate::control) struct TcpFlowGuard {
    stream: Option<TcpStream>,
    pub(in crate::control) tuples: TuplesKey,
    pub(in crate::control) incarnation: u64,
    pin: FlowPin,
    retirement: Arc<crate::control::retirement_worker::RetirementPort>,
    tracker: Arc<ConnectionTracker>,
    tracker_id: Option<uuid::Uuid>,
    ack: RetireAck,
}

impl TcpFlowGuard {
    pub(in crate::control) fn new(
        stream: TcpStream,
        tuples: TuplesKey,
        incarnation: u64,
        pins: Arc<TcpFlowPins>,
        tracker: Arc<ConnectionTracker>,
        retirement: Arc<crate::control::retirement_worker::RetirementPort>,
        kernel: crate::ebpf::TcpPin,
    ) -> Self {
        let pin_key = TcpFlowKey::from_tuples(&tuples);
        Self {
            stream: Some(stream),
            tuples,
            incarnation,
            pin: FlowPin::new(pins, pin_key, kernel),
            retirement,
            tracker,
            tracker_id: None,
            ack: RetireAck::default(),
        }
    }

    pub(in crate::control) fn stream_mut(&mut self) -> &mut TcpStream {
        self.stream
            .as_mut()
            .expect("accepted socket is closed only by retirement")
    }

    /// Fully close the accepted socket while its redirect entry still exists,
    /// so the client's reply or RST reaches daens instead of the host
    /// forwarding path.
    pub(in crate::control) fn close_transport(&mut self) {
        self.stream = None;
    }

    #[cfg(test)]
    pub(in crate::control) fn track(&mut self, entry: crate::connection_tracker::ConnectionEntry) {
        assert!(
            self.tracker_id.is_none(),
            "TCP flow tracker attached more than once"
        );
        self.tracker_id = Some(self.tracker.register(entry));
    }

    pub(super) fn track_if_enabled(
        &mut self,
        make_entry: impl FnOnce() -> crate::connection_tracker::ConnectionEntry,
        owner: crate::connection_tracker::ConnectionOwner,
    ) -> Option<uuid::Uuid> {
        assert!(
            self.tracker_id.is_none(),
            "TCP flow tracker attached more than once"
        );
        if !self.tracker.is_enabled() {
            return None;
        }
        let id = self.tracker.register_owned(make_entry(), owner);
        self.tracker_id = Some(id);
        Some(id)
    }

    fn untrack(&mut self) {
        if let Some(id) = self.tracker_id.take() {
            self.tracker.remove(&id);
        }
    }

    pub(in crate::control) fn release_pin(&mut self) -> anyhow::Result<()> {
        self.pin.release()
    }

    pub(in crate::control) fn finish_retirement(mut self, success: bool) {
        let close = self.ack.close.take();
        let outbound = self.ack.outbound.take();
        drop(self);
        drop(outbound);
        if let Some(close) = close {
            close.0.finish(success);
        }
    }

    pub(in crate::control) async fn retire(mut self, ack: RetireAck) -> bool {
        self.ack = ack;
        let sender = self.retirement.sink.lock().clone();
        let Some(sender) = sender else {
            error!(?self.tuples, "TCP retirement worker is unavailable");
            return false;
        };
        // Before this admission point cancellation only drops the guard. After
        // it, the joined worker owns the socket, pins and tracker to completion.
        let Ok(permit) = sender.reserve_owned().await else {
            error!(?self.tuples, "TCP retirement worker closed admission");
            return false;
        };
        let (completion, result) = tokio::sync::oneshot::channel();
        permit.send(crate::control::retirement_worker::TcpRetirement {
            flow: self,
            completion,
        });
        result.await.unwrap_or(false)
    }
}

impl Drop for TcpFlowGuard {
    fn drop(&mut self) {
        self.untrack();
    }
}

#[derive(Clone, Debug)]
pub(in crate::control) struct ModeDecision {
    pub(in crate::control) name: String,
    pub(in crate::control) constraint: crate::control::reload::OutboundConstraint,
    #[cfg(feature = "native-api")]
    pub(in crate::control) group_id: Option<String>,
}

impl ControlPlaneHandle {
    /// `/proc/<pid>/exe` is display-only enrichment. Never hold first-packet
    /// delivery behind the blocking pool used to resolve it.
    pub(super) fn spawn_process_path_enrichment(
        &self,
        conn_id: uuid::Uuid,
        handoff: Option<&HandoffResult>,
    ) {
        let Some(pid) = handoff.map(|handoff| handoff.pid).filter(|pid| *pid != 0) else {
            return;
        };
        let tracker = Arc::clone(&self.connection_tracker);
        tokio::spawn(async move {
            if let Some(process_path) = HandoffResult::process_path(pid).await {
                tracker.update_process_path(&conn_id, process_path);
            }
        });
    }
    /// Resolve an index while the caller holds the backend read for its publication.
    pub(in crate::control) fn committed_udp_group<'a>(
        &self,
        manager: &'a GroupManager,
        index: u8,
    ) -> Option<&'a Group> {
        manager.group(self.active_routing_plan.read().plan.group_name(index)?)
    }

    #[cfg(test)]
    pub(in crate::control) fn resolve_udp_handoff_group(
        &self,
        backend: &dyn crate::ebpf::EbpfBackend,
        outbound: u8,
        supplied: u64,
    ) -> anyhow::Result<String> {
        Ok(self
            .capture_udp_group(outbound, supplied, backend.routing_policy_generation())?
            .name()
            .to_owned())
    }

    /// Capture the original slot under the backend read that verified the UDP owner.
    pub(super) fn capture_udp_group(
        &self,
        slot: u8,
        generation: u64,
        published: u64,
    ) -> anyhow::Result<UdpGroupProof> {
        let manager = self.group_manager.read();
        let routing = self.active_routing_plan.read();
        if generation > published {
            return Err(honk_outbound::proxy::PacketRejection::Cancelled.into());
        }
        check_udp_group(&manager, &routing, slot, generation, None)?;
        Ok(UdpGroupProof {
            slot,
            generation,
            plan: Arc::clone(&routing.plan),
        })
    }

    pub(super) fn revalidate_udp_group(
        &self,
        manager: &GroupManager,
        original: &UdpGroupProof,
    ) -> anyhow::Result<()> {
        // The upper bound was checked against the monotone kernel generation at capture.
        let routing = self.active_routing_plan.read();
        let expected_name = (!Arc::ptr_eq(&routing.plan, &original.plan)).then(|| original.name());
        check_udp_group(
            manager,
            &routing,
            original.slot,
            original.generation,
            expected_name,
        )
    }

    /// A staged node has no kernel group slot. Only a selected group can bind a user slot.
    #[cfg(any(feature = "legacy-tc", test))]
    pub(in crate::control) fn staged_udp_outbound(
        &self,
        config: &Config,
        manager: &GroupManager,
        name: &str,
        constraint: OutboundConstraint,
    ) -> anyhow::Result<u8> {
        match constraint {
            #[cfg(feature = "native-api")]
            OutboundConstraint::Node(_) => return Ok(OutboundIndex::ControlPlaneRouting as u8),
            #[cfg(feature = "native-api")]
            OutboundConstraint::Unavailable => anyhow::bail!("UDP selection owner is unavailable"),
            OutboundConstraint::Any => match name {
                "direct" => return Ok(OutboundIndex::Direct as u8),
                "block" => return Ok(OutboundIndex::Block as u8),
                "must_rules" => return Ok(OutboundIndex::MustRules as u8),
                "control_plane_routing" => return Ok(OutboundIndex::ControlPlaneRouting as u8),
                _ if config.nodes.iter().any(|node| node.name == name) => {
                    return Ok(OutboundIndex::ControlPlaneRouting as u8);
                }
                _ => {}
            },
            OutboundConstraint::Group => {}
        }
        let slot = self.active_routing_plan.read().plan.group_index(name);
        match (slot, manager.group(name)) {
            (Some(index), Some(_)) => Ok(index),
            (None, None) if matches!(constraint, OutboundConstraint::Any) => {
                Ok(OutboundIndex::ControlPlaneRouting as u8)
            }
            _ => anyhow::bail!("UDP selection has no committed group owner"),
        }
    }

    pub(super) async fn lookup_udp_handoff(
        &self,
        tuples: &TuplesKey,
        owner: crate::ebpf::UdpFlowOwner,
        #[cfg(feature = "native-api")] observation: &ConnectionObservation,
        #[cfg(feature = "native-api")] packet_trace_id: Option<u32>,
    ) -> anyhow::Result<(Option<HandoffResult>, Option<UdpGroupProof>)> {
        TcKernelController::require(&self.tc_kernel)?
            .verify_udp_handoff(
                tuples,
                owner,
                |slot, generation, published| self.capture_udp_group(slot, generation, published),
                #[cfg(feature = "native-api")]
                observation,
                #[cfg(feature = "native-api")]
                packet_trace_id,
            )
            .await
    }

    pub(in crate::control) async fn adopt_tcp_flow(
        &self,
        stream: TcpStream,
        tuples: TuplesKey,
        #[cfg(feature = "native-api")] observation: &ConnectionObservation,
    ) -> anyhow::Result<(TcpFlowGuard, Option<HandoffResult>)> {
        TcKernelController::require(&self.tc_kernel)?
            .adopt_tcp(
                stream,
                tuples,
                &self.retirement.pin_errors,
                |stream, incarnation, pin| {
                    TcpFlowGuard::new(
                        stream,
                        tuples,
                        incarnation,
                        Arc::clone(&self.tcp_flow_pins),
                        Arc::clone(&self.connection_tracker),
                        Arc::clone(&self.retirement),
                        pin,
                    )
                },
                #[cfg(feature = "native-api")]
                observation,
            )
            .await
    }

    pub(super) async fn outbound_index_to_name(&self, index: u8) -> String {
        match OutboundIndex::from_user(index as u32) {
            OutboundIndex::Direct => "direct".into(),
            OutboundIndex::Block => "block".into(),
            OutboundIndex::MustRules => "must_rules".into(),
            OutboundIndex::ControlPlaneRouting => "control_plane_routing".into(),
            _ => {
                let config = self.config.read().await;
                // Map user index back to the group name (same order as
                // outbound_name_to_id above).
                let user_idx = index.saturating_sub(OutboundIndex::UserBase as u8);
                config
                    .groups
                    .get(user_idx as usize)
                    .map(|g| g.name.clone())
                    .unwrap_or_else(|| config.routing.default_outbound.clone())
            }
        }
    }

    /// Apply the published mode after routing. Native Global pins a group or node
    /// identity. Legacy Global keeps the routed outbound if its name disappears.
    /// A `must` result or `block` is final in every mode.
    ///
    /// The route's rule mark survives only on a routed `direct` flow that
    /// remains `direct`.
    pub(super) async fn apply_mode_override(
        &self,
        route: &mut RoutingDecision,
        constraint: OutboundConstraint,
    ) -> ModeDecision {
        let decision = self
            .mode_override(route.outbound.clone(), route.must, constraint)
            .await;
        if matches!(constraint, OutboundConstraint::Group) {
            route.mark = None;
        }
        let replacement = (decision.name != route.outbound).then(|| decision.name.clone());
        route.apply_final_outbound(replacement);
        decision
    }

    /// Preserve exact native target identity until the selected generation is pinned.
    async fn mode_override(
        &self,
        outbound_name: String,
        must: bool,
        constraint: OutboundConstraint,
    ) -> ModeDecision {
        let mut result = ModeDecision {
            name: outbound_name,
            constraint,
            #[cfg(feature = "native-api")]
            group_id: None,
        };
        let Some(mode_state) = &self.mode_state else {
            return result;
        };
        if must || result.name == "block" {
            return result;
        }
        let state = mode_state.read().clone();
        #[cfg(feature = "native-api")]
        if state.is_native() {
            let config = self.config.read().await;
            let state = mode_state.read().clone();
            let Some(native) = &self.native else {
                result.name = "block".into();
                result.constraint = OutboundConstraint::Any;
                return result;
            };
            let catalog = native.catalog.snapshot();
            match state.native_override(&result.name, must, &config, &catalog.groups) {
                crate::mode::ModeOverride::Unchanged => {}
                crate::mode::ModeOverride::Direct => {
                    result.name = "direct".into();
                    result.constraint = OutboundConstraint::Any;
                }
                crate::mode::ModeOverride::Block => {
                    result.name = "block".into();
                    result.constraint = OutboundConstraint::Any;
                }
                crate::mode::ModeOverride::Node(id) => {
                    result.name = config
                        .nodes
                        .iter()
                        .find(|node| node.id == id)
                        .expect("validated mode target")
                        .name
                        .clone();
                    result.constraint = crate::control::reload::OutboundConstraint::Node(id);
                }
                crate::mode::ModeOverride::Group(name) => {
                    result.group_id = catalog.groups.get(&name).cloned();
                    result.constraint = OutboundConstraint::Group;
                    result.name = name;
                }
            }
            return result;
        }
        let selection = state.global_selection();
        let selection_resolvable = if state.is_global() && !selection.is_empty() {
            let config = self.config.read().await;
            matches!(selection, "direct" | "block")
                || config.groups.iter().any(|group| group.name == selection)
                || config.nodes.iter().any(|node| node.name == selection)
        } else {
            false
        };
        result.name = state.override_outbound(&result.name, false, selection_resolvable);
        if state.is_direct() || selection_resolvable || result.name == "block" {
            result.constraint = OutboundConstraint::Any;
        }
        result
    }
}

pub(in crate::control) fn mode_decision(
    state: Option<&crate::mode::ModeState>,
    config: &honk_config::Config,
    #[cfg(feature = "native-api")] catalog: Option<&crate::observe::catalog::CatalogIdentity>,
    outbound: String,
    must: bool,
) -> ModeDecision {
    let mut result = ModeDecision {
        name: outbound,
        constraint: Default::default(),
        #[cfg(feature = "native-api")]
        group_id: None,
    };
    let Some(state) = state else {
        return result;
    };
    if must || result.name == "block" {
        return result;
    }
    #[cfg(feature = "native-api")]
    if state.is_native() {
        let Some(catalog) = catalog else {
            result.name = "block".into();
            return result;
        };
        match state.native_override(&result.name, must, config, &catalog.groups) {
            crate::mode::ModeOverride::Unchanged => {}
            crate::mode::ModeOverride::Direct => result.name = "direct".into(),
            crate::mode::ModeOverride::Block => result.name = "block".into(),
            crate::mode::ModeOverride::Node(id) => {
                result.name = config
                    .nodes
                    .iter()
                    .find(|node| node.id == id)
                    .expect("validated mode target")
                    .name
                    .clone();
                result.constraint = crate::control::reload::OutboundConstraint::Node(id);
            }
            crate::mode::ModeOverride::Group(name) => {
                result.group_id = catalog.groups.get(&name).cloned();
                result.constraint = OutboundConstraint::Group;
                result.name = name;
            }
        }
        return result;
    }
    let selection = state.global_selection();
    let resolvable = state.is_global()
        && !selection.is_empty()
        && (matches!(selection, "direct" | "block")
            || config.groups.iter().any(|group| group.name == selection)
            || config.nodes.iter().any(|node| node.name == selection));
    result.name = state.override_outbound(&result.name, must, resolvable);
    result
}

#[cfg(test)]
#[path = "tcp_flow_lifecycle_tests.rs"]
mod tcp_flow_lifecycle_tests;

#[cfg(all(test, feature = "native-api"))]
#[tokio::test]
async fn native_mode_http_reports_owner_state_and_refuses_conflicting_phase() {
    use crate::control::tests::support::{canonical_socks5, control_plane};
    use crate::native_api::{NativeServer, NativeState};
    use reqwest::{Method, RequestBuilder};
    use serde_json::{Value, json};
    use std::sync::atomic::Ordering;

    async fn response(request: RequestBuilder, status: u16) -> Value {
        let reply = request.send().await.unwrap();
        let actual = reply.status().as_u16();
        let body: Value = reply.json().await.unwrap();
        assert_eq!(actual, status, "{body}");
        body
    }
    let refused = async |request, status, code: &str| {
        assert_eq!(response(request, status).await["error"]["code"], code);
    };

    const SECRET: &str = "native-mode-test-secret";
    const PATH: &str = "/api/v1/x-honk/runtime/mode";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let node = canonical_socks5(SECRET, "127.0.0.1", 1080, None);
    let mut config = Config::default();
    config.experimental.native_api.enabled = true;
    config.experimental.native_api.secret = SECRET.into();
    config.experimental.native_api.record_flows = false;
    config.experimental.native_api.listen = address.to_string();
    config.global.nfqueue_enable = false;
    config
        .nodes
        .push(canonical_socks5(SECRET, "127.0.0.1", 1081, None));
    config.nodes.push(node.clone());
    config.ensure_builtin_nodes();
    let direct_id = honk_config::config::DIRECT_NODE_ID;
    config.groups.push(Group {
        name: "Egress".into(),
        nodes: vec![direct_id],
        ..Default::default()
    });
    let mut plane = control_plane(config);
    let state = NativeState::new(
        &mut plane,
        address,
        std::time::SystemTime::now(),
        std::time::Instant::now(),
    )
    .await
    .unwrap();
    let catalog = Arc::clone(&state.observation.core.catalog);
    let group_id = catalog.snapshot().groups["Egress"].clone();
    let server = NativeServer::start(listener, Arc::new(state));
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let request = |method, path: &str| {
        http.request(method, format!("http://{address}{path}"))
            .bearer_auth(SECRET)
    };
    let get_mode = || request(Method::GET, PATH);
    let put = |body: Value| request(Method::PUT, PATH).json(&body);
    let runtime = || request(Method::GET, "/api/v1/runtime");
    let capability = async || {
        response(request(Method::GET, "/api/v1/capabilities"), 200).await["resources"]["x-honk"]["runtime_mode"].clone()
    };
    assert_eq!(
        response(runtime(), 200).await.get("mode"),
        Some(&Value::Null)
    );
    refused(get_mode(), 404, "capability_not_supported").await;

    let flags = plane.ensure_datapath_flags_coordinator().unwrap();
    let handle = plane.spawn_handle();
    let phase = plane.phase.as_ref().unwrap().clone();
    let healthy = plane.datapath_health_handle();
    let commands = plane.command_sender();
    let config = plane.config_handle();
    let backend = plane.policy_backend_handle();
    let rule = || put(json!({"mode":"rule"}));
    assert_eq!(
        capability().await,
        json!({"available":true,"writable":false})
    );
    refused(rule(), 409, "state_conflict").await;
    plane.publish_phase(EnginePhase::Running);
    refused(rule(), 503, "temporarily_unavailable").await;
    flags.initialize(false, false).await.unwrap();
    let reserved = commands.try_reserve_many(commands.max_capacity()).unwrap();
    refused(rule(), 503, "temporarily_unavailable").await;
    drop(reserved);
    let control = plane.control_client();
    let serving = tokio::spawn(async move {
        plane.serve_control_commands().await.unwrap();
        plane
    });
    let initial =
        json!({"mode":"rule","source":"config","revision":0,"writable":true,"target":null});
    assert_eq!(response(get_mode(), 200).await, initial);
    assert_eq!(
        capability().await,
        json!({"available":true,"writable":true})
    );
    let head = request(Method::HEAD, PATH).send().await.unwrap();
    assert_eq!(head.status(), 200);
    assert!(head.bytes().await.unwrap().is_empty());
    refused(
        request(Method::GET, &format!("{PATH}?extra=1")),
        400,
        "invalid_request",
    )
    .await;
    refused(
        request(Method::PUT, PATH).body("{}"),
        415,
        "unsupported_media_type",
    )
    .await;
    refused(
        request(Method::PUT, PATH)
            .header("content-type", "application/json")
            .body("{"),
        400,
        "invalid_request",
    )
    .await;
    for body in [
        json!({"mode":"rule","extra":true}),
        json!({"mode":"global","target":{"kind":"group","id":group_id,"extra":true}}),
    ] {
        refused(put(body), 400, "invalid_request").await;
    }
    for body in [
        json!({"mode":"Direct"}),
        json!({"mode":"global","target":{"kind":"node","id":"missing"}}),
        json!({"mode":"global","target":{"kind":"group","id":node.id}}),
    ] {
        refused(put(body), 422, "unsupported_value").await;
    }
    assert_eq!(response(get_mode(), 200).await, initial);
    let direct = response(put(json!({"mode":"direct"})), 200).await;
    assert_eq!(
        direct,
        json!({"mode":"direct","source":"runtime","revision":1,"writable":true,"target":null})
    );
    assert_eq!(response(runtime(), 200).await["mode"], "direct");

    for (kind, id, name, display, leaf, revision) in [
        ("group", group_id, "Egress", "Egress", direct_id, 2),
        (
            "node",
            node.id.to_string(),
            SECRET,
            "<redacted>",
            node.id,
            3,
        ),
    ] {
        let published = response(
            put(json!({"mode":"global","target":{"kind":kind,"id":id}})),
            200,
        )
        .await;
        assert_eq!(
            published,
            json!({"mode":"global","source":"runtime","revision":revision,"writable":true,"target":{"kind":kind,"id":id,"name":display,"available":true}})
        );
        assert_eq!(
            response(put(json!({"mode":"global","target":null})), 200).await,
            published
        );
        assert_eq!(response(runtime(), 200).await["mode"], "global");
        let active = Arc::clone(&*config.read().await);
        let identity = catalog.snapshot();
        let snapshot = flags.snapshot();
        let packet = |name: &str, must| {
            mode_decision(Some(&snapshot), &active, Some(&identity), name.into(), must)
        };
        for (name, must, expected) in [
            ("ordinary", false, name),
            ("ordinary", true, "ordinary"),
            ("block", false, "block"),
        ] {
            let handoff = handle
                .mode_override(name.into(), must, OutboundConstraint::Any)
                .await;
            for routed in [packet(name, must), handoff] {
                assert_eq!(
                    routed.name, expected,
                    "{kind} target, route {name}, must={must}"
                );
                if !must && name != "block" {
                    let context = crate::group::ScoreSelectionContext::aggregate(
                        honk_outbound::group::SelectionNetwork::Tcp,
                        ProbeDomain::Tcp,
                        IpVersion::V4,
                    );
                    let plan = resolve_outbound_plan_for_target(
                        &active,
                        &handle.group_manager.read(),
                        &routed.name,
                        &context,
                        routed.constraint,
                    );
                    assert_eq!(
                        plan.targets.first().map(|target| target.node.id),
                        Some(leaf)
                    );
                }
            }
        }
    }
    let pinned = response(get_mode(), 200).await;
    for conflicting in [
        EnginePhase::Starting,
        EnginePhase::Draining,
        EnginePhase::Failed,
    ] {
        phase.send_replace(conflicting);
        refused(rule(), 409, "state_conflict").await;
        assert_eq!(response(get_mode(), 200).await["writable"], false);
    }
    phase.send_replace(EnginePhase::Running);
    healthy.store(false, Ordering::Release);
    refused(rule(), 503, "temporarily_unavailable").await;
    healthy.store(true, Ordering::Release);
    backend
        .write()
        .await
        .arm_datapath_flags_write_fault(1)
        .unwrap();
    refused(rule(), 503, "temporarily_unavailable").await;
    assert_eq!(response(get_mode(), 200).await, pinned);
    let accepted = Arc::clone(&*config.read().await);
    {
        let mut active = config.write().await;
        Arc::make_mut(&mut *active)
            .nodes
            .retain(|member| member.id != node.id);
        catalog.install(&active);
    }
    let missing = response(get_mode(), 200).await;
    assert_eq!(missing["target"]["available"], false);
    assert_eq!(missing["target"]["name"], "<redacted>");
    refused(put(json!({"mode":"global"})), 422, "unsupported_value").await;
    {
        let mut active = config.write().await;
        *active = Arc::clone(&accepted);
        catalog.install(&active);
    }
    let runtime_rule = response(rule(), 200).await;
    assert_eq!(runtime_rule["mode"], "rule");
    assert_eq!(runtime_rule["source"], "runtime");
    assert_eq!(runtime_rule["revision"], 4);
    let (result, receipt) = tokio::sync::oneshot::channel();
    commands
        .send(ControlCommand::ReloadConfig {
            request_id: 1,
            config: Box::new((*accepted).clone()),
            diagnostics: Vec::new(),
            sources: None,
            expected_group_revision: None,
            result,
        })
        .await
        .unwrap();
    assert!(receipt.await.unwrap().outcome.accepted());
    let mut reset = initial;
    reset["revision"] = json!(5);
    assert_eq!(response(get_mode(), 200).await, reset);
    control.shutdown().await.unwrap();
    let _plane = serving.await.unwrap();
    refused(rule(), 503, "temporarily_unavailable").await;
    reset["writable"] = json!(false);
    assert_eq!(response(get_mode(), 200).await, reset);
    server.shutdown().await;
}

#[cfg(all(test, feature = "native-api"))]
#[test]
fn handoff_capture_follows_admission_without_changing_authority() {
    let backend = crate::ebpf::mock::MockEbpfBackend::new();
    let entry = RoutingHandoffEntry {
        result: honk_ebpf_common::RoutingResult {
            outbound: 2,
            mark: 0x42,
            must: 1,
            ..Default::default()
        },
        routing_generation: 9,
        trace_id: 31,
        ..Default::default()
    };
    for (admitted, l4proto, packet_trace_id, trace_id, gap) in [
        (false, 6, None, 31, "kernel_trace_not_captured"),
        (true, 6, None, 31, "kernel_trace_sidecar_missing"),
        (true, 17, Some(30), 0, "kernel_handoff_ambiguous"),
    ] {
        let native =
            crate::native_api::observation::NativeObservation::new(&honk_config::Config::default());
        native.core.flows.set_recording(admitted);
        let observation = ConnectionObservation::begin(
            Some(&native.core),
            if l4proto == 17 {
                crate::observe::vocab::Network::Udp
            } else {
                crate::observe::vocab::Network::Tcp
            },
            "127.0.0.1:31000".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        );
        native.core.flows.set_recording(!admitted);
        let key = TuplesKey {
            l4proto,
            ..Default::default()
        };
        let result = HandoffResult::captured(&backend, &key, entry, &observation, packet_trace_id);
        assert_eq!(result.trace_id, trace_id);
        assert!(result.packet_route.capture.is_none());
        assert_eq!(result.packet_route.capture_gap, Some(gap));
        assert_eq!(
            (
                result.outbound,
                result.mark,
                result.must,
                result.routing_generation
            ),
            (2, 0x42, 1, 9)
        );
    }
}
