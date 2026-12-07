use super::collection::{SLOW_DIAL_STREAK_MAX, TrafficVerdict};
use super::{
    AliveDialerSet, EMERGENCY_PROBE_COOLDOWN, GRACE_PERIOD, HealthSignal, IpVersion,
    MAX_PROBE_BACKOFF_FAILURES, ProbeDomain, RECOVERY_SUCCESSES_NEEDED, alive_index, probe_backoff,
    probe_failure_threshold, traffic_failure_threshold,
};
use honk_config::config::{BLOCK_NODE_ID, DIRECT_NODE_ID};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub(super) type ConnectivityCallback = dyn Fn(Option<Uuid>) + Send + Sync;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProbeChange {
    None,
    Node,
    Route,
}

impl ProbeChange {
    fn from_evidence(node_changed: bool, route_changed: bool) -> Self {
        if node_changed {
            Self::Node
        } else if route_changed {
            Self::Route
        } else {
            Self::None
        }
    }
}

impl AliveDialerSet {
    pub(super) fn notify_probe_change(
        &self,
        change: ProbeChange,
        node: Uuid,
        domain: ProbeDomain,
        family: IpVersion,
        alive: bool,
        current: impl Fn() -> bool,
    ) {
        match change {
            ProbeChange::Node => self.notify_health_change(node, domain, family, alive, current),
            ProbeChange::Route if current() => self.notify_route_change(node, family),
            _ => (),
        }
    }

    pub fn set_connectivity_callback(
        &self,
        callback: impl Fn(Option<Uuid>) + Send + Sync + 'static,
    ) {
        *self.connectivity_callback.write() = Some(std::sync::Arc::new(callback));
    }

    pub fn notify_policy_change(&self) {
        let callback = self.connectivity_callback.read().clone();
        if let Some(callback) = callback {
            callback(None);
        }
    }

    pub(super) fn notify_route_change(&self, node_id: Uuid, _family: IpVersion) {
        let callback = self.connectivity_callback.read().clone();
        if let Some(callback) = callback {
            callback(Some(node_id));
        }
    }

    fn push_ebpf(&self, node_id: Uuid, domain: ProbeDomain, ipver: IpVersion, alive: bool) {
        self.notify_health_change(node_id, domain, ipver, alive, || true);
    }

    pub(super) fn notify_routed_udp_change(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
        role: super::UdpHopRole,
        alive: bool,
        is_current: impl Fn() -> bool,
    ) {
        if !is_current() {
            return;
        }
        let callback = self.routed_udp_connectivity_callback.read().clone();
        if let Some(callback) = callback {
            callback(node_id, domain, ipver);
        }
        if !alive && is_current() {
            let callback = self.routed_udp_death_callback.read().clone();
            if let Some(callback) = callback
                && is_current()
                && self.routed_udp_retirable(node_id, domain, ipver, role)
            {
                callback(node_id, domain, ipver, role);
            }
        }
    }

    pub(super) fn routed_udp_retirable(
        &self,
        id: Uuid,
        domain: ProbeDomain,
        family: IpVersion,
        role: super::UdpHopRole,
    ) -> bool {
        domain != ProbeDomain::Tcp
            && (match role {
                super::UdpHopRole::Framing => !self.routed_udp_node_available(id, domain, family),
                super::UdpHopRole::Carrier => !self.udp_carrier_available(id, domain, family),
            })
            && !self.udp_sibling_alive_in(id, domain, family, role)
    }

    pub(super) fn notify_health_change(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
        alive: bool,
        is_current: impl Fn() -> bool,
    ) {
        let should_notify =
            || is_current() && self.store.is_alive_for(node_id, domain, ipver) == alive;
        if !should_notify() {
            return;
        }
        // Callers notify only on a flip, so this logs once per transition.
        let name = self.node_name(node_id);
        if alive {
            tracing::info!(
                "Node '{}' revived (domain={:?}, ipver={:?})",
                name,
                domain,
                ipver
            );
        } else {
            tracing::warn!(
                "Node '{}' marked dead (domain={:?}, ipver={:?})",
                name,
                domain,
                ipver
            );
        }
        let resolver = self.outbound_resolver.read().clone();
        let outbound = resolver.map_or(Some(0), |resolve| resolve(node_id));
        let ebpf_callback = self.ebpf_callback.read().clone();
        if let (Some(outbound), Some(cb)) = (outbound, ebpf_callback)
            && should_notify()
        {
            cb(node_id, outbound, domain as u32, ipver as u32, alive);
        }
        if !alive && should_notify() && !self.udp_sibling_explicitly_alive(node_id, domain) {
            let cb = self.death_callback.read().clone();
            if let Some(cb) = cb
                && should_notify()
            {
                cb(node_id, &name);
            }
        }
    }

    /// Whether the sibling UDP domain (the one that did not just die) has
    /// recorded, currently-alive state — the node is still carrying UDP
    /// traffic despite this domain's death.
    fn udp_sibling_explicitly_alive(&self, node_id: Uuid, dead: ProbeDomain) -> bool {
        [IpVersion::V4, IpVersion::V6]
            .into_iter()
            .any(|v| self.udp_sibling_alive_in(node_id, dead, v, super::UdpHopRole::Framing))
    }

    fn udp_sibling_alive_in(
        &self,
        node_id: Uuid,
        dead: ProbeDomain,
        family: IpVersion,
        role: super::UdpHopRole,
    ) -> bool {
        let sibling = match dead {
            ProbeDomain::DataUdp => ProbeDomain::DnsUdp,
            ProbeDomain::DnsUdp => ProbeDomain::DataUdp,
            ProbeDomain::Tcp => return false,
        };
        if role == super::UdpHopRole::Carrier {
            return self.udp_carrier_available(node_id, sibling, family)
                && self.routed_udp_hop_proven(node_id, sibling, family, role);
        }
        let sibling_idx = alive_index(sibling, family);
        let (alive, sampled) = {
            let states = self.store.states.read();
            match states.get(&node_id) {
                Some(node) => (
                    node[sibling_idx].alive && node.routed_udp_available(sibling, sibling_idx),
                    node.has_sample(sibling_idx),
                ),
                None => (true, false),
            }
        };
        alive && (sampled || self.routed_udp_node_proven(node_id, sibling, family))
    }

    #[cfg(test)]
    pub(super) fn mark_alive_for(&self, node_id: Uuid, domain: ProbeDomain, ipver: IpVersion) {
        self.mark_alive_for_latency(node_id, domain, ipver, Duration::ZERO);
    }

    #[cfg(test)]
    pub(super) fn mark_alive_for_latency(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
        latency: Duration,
    ) {
        let change = self.apply_probe_success(node_id, domain, ipver, latency, true);
        self.notify_probe_change(change, node_id, domain, ipver, true, || true);
    }

    pub(super) fn is_in_grace_period(&self, node_id: Uuid) -> bool {
        self.node_registered_at
            .read()
            .get(&node_id)
            .map(|t| t.elapsed() < GRACE_PERIOD)
            .unwrap_or(false)
    }

    pub fn apply_signal(&self, signal: HealthSignal) {
        use HealthSignal::*;
        match signal {
            ProbeSuccess(id, domain, family, elapsed) => {
                let change = self.apply_probe_success(id, domain, family, elapsed, false);
                self.notify_probe_change(change, id, domain, family, true, || true);
            }
            ProbeFailure(id, domain, family)
            | TrafficFailure(id, domain, family)
            | ForceDown(id, domain, family)
            | TrafficFailureEpisode(id, domain, family, _)
            | BareDialFailure(id, domain, family, _) => {
                let episode = match signal {
                    TrafficFailureEpisode(.., ep) => Some(ep),
                    BareDialFailure(.., ep) => ep,
                    _ => None,
                };
                let Some(change) = self.apply_failure(
                    id,
                    domain,
                    family,
                    matches!(signal, ForceDown(..)),
                    !matches!(signal, ProbeFailure(..)),
                    None,
                    episode,
                ) else {
                    return;
                };
                let dial = matches!(signal, BareDialFailure(..));
                if dial {
                    self.record_dial_failure(id, domain, family);
                }
                self.notify_probe_change(change, id, domain, family, false, || true);
                if dial {
                    self.notify_check_tcp(id);
                }
            }
            TrafficSuccess(id, domain, family) => {
                if let Some(notify) = self.settle_available_traffic(id, domain, family) {
                    notify();
                }
            }
            DialFailureStrike(id, domain, family) => {
                if id != DIRECT_NODE_ID && id != BLOCK_NODE_ID {
                    self.store
                        .get_or_create_collection(id, alive_index(domain, family))
                        .record_dial_failure();
                }
            }
        }
    }

    /// Apply a projected bare-node [`crate::HealthEffect`] without routing through Score.
    pub fn apply_bare_health_effect(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        family: IpVersion,
        effect: crate::HealthEffect,
    ) {
        match effect {
            crate::HealthEffect::None => {}
            crate::HealthEffect::TrafficSuccess => {
                self.apply_signal(HealthSignal::TrafficSuccess(node_id, domain, family));
            }
            crate::HealthEffect::TrafficFailure { episode: Some(ep) } => {
                self.apply_signal(HealthSignal::TrafficFailureEpisode(
                    node_id, domain, family, ep,
                ));
            }
            crate::HealthEffect::TrafficFailure { episode: None } => {
                self.apply_signal(HealthSignal::TrafficFailure(node_id, domain, family));
            }
        }
    }

    pub(super) fn apply_probe_success(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
        latency: Duration,
        immediate: bool,
    ) -> ProbeChange {
        let idx = alive_index(domain, ipver);
        let (revived, alive, first) = self.store.with_node_state(node_id, |node| {
            let e = &mut node[idx];
            let was = e.alive;
            if !was && !immediate {
                e.consecutive_successes += 1;
                e.consecutive_failures = 0;
                e.traffic_failures = 0;
            }
            if was || immediate || e.consecutive_successes >= RECOVERY_SUCCESSES_NEEDED {
                e.reset_on_success();
            } else {
                tracing::debug!(%node_id, ?domain, ?ipver, successes = e.consecutive_successes, "Node recovery pending");
            }
            (!was && e.alive, e.alive, node.record_sample(idx))
        });
        if alive && (!immediate || !latency.is_zero()) {
            self.store
                .get_or_create_collection(node_id, idx)
                .mark_available(latency);
        }
        ProbeChange::from_evidence(revived, first)
    }

    pub(super) fn mark_routed_unavailable_state(
        &self,
        node_id: Uuid,
        family: IpVersion,
        event: u64,
    ) -> bool {
        self.apply_failure(
            node_id,
            ProbeDomain::Tcp,
            family,
            false,
            true,
            Some(event),
            None,
        ) == Some(ProbeChange::Node)
    }

    /// A replay is not an accepted failure, even if neither would change liveness.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_failure(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
        force: bool,
        is_traffic: bool,
        routed_event: Option<u64>,
        episode: Option<u64>,
    ) -> Option<ProbeChange> {
        // Builtins are not candidates: direct failures reflect local egress and
        // block refusals are policy working; keep liveness verdicts suppressed.
        if node_id == DIRECT_NODE_ID || node_id == BLOCK_NODE_ID {
            return Some(ProbeChange::None);
        }
        let idx = alive_index(domain, ipver);
        let grace = !force && self.is_in_grace_period(node_id);
        let threshold = if is_traffic {
            traffic_failure_threshold(domain)
        } else {
            probe_failure_threshold(domain)
        };
        let (changed, first) = self.store.with_node_state(node_id, |node| {
            let e = &mut node[idx];
            if let Some(ep) = episode {
                if ep <= e.last_traffic_failure_episode {
                    return None;
                }
                e.last_traffic_failure_episode = ep;
            }
            // Grace suppresses liveness penalties, not the first real dial's ranking evidence.
            if grace {
                return Some((false, node.record_sample(idx)));
            }
            let was = e.alive;
            e.consecutive_successes = 0;
            if force {
                e.consecutive_failures = threshold;
                e.traffic_failures = threshold;
                e.alive = false;
            } else if is_traffic {
                e.traffic_failures += 1;
                if e.traffic_failures >= threshold {
                    e.alive = false;
                }
            } else {
                e.consecutive_failures += 1;
                e.cooldown_until = Instant::now()
                    + probe_backoff(
                        self.base_cooldown,
                        self.max_cooldown,
                        e.consecutive_failures,
                    );
                if e.consecutive_failures >= MAX_PROBE_BACKOFF_FAILURES {
                    e.stopped = true;
                }
                if e.consecutive_failures >= threshold {
                    e.alive = false;
                }
            }
            let changed = was && !e.alive;
            if changed || force {
                e.route_down_at = routed_event.unwrap_or(0);
            }
            Some((changed, node.record_sample(idx)))
        })?;
        if !is_traffic && !grace {
            // Probe counters own liveness/cooldown; ranking strikes are reserved for real dial failures.
            self.store
                .get_or_create_collection(node_id, idx)
                .mark_probe_unavailable();
        }
        Some(ProbeChange::from_evidence(
            changed && !force,
            first || changed,
        ))
    }

    /// Apply the traffic sample now and defer callbacks until the caller releases its guards.
    pub fn settle_available_traffic(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> Option<impl FnOnce() + '_> {
        let idx = alive_index(domain, ipver);
        // A real dial success breaks the consecutive dial-failure streak —
        // even when the state is clean and nothing else needs updating.
        if let Some(arr) = self.store.collections.read().get(&node_id) {
            arr[idx].reset_dial_fail_streak();
        }
        if self
            .store
            .states
            .read()
            .get(&node_id)
            .is_some_and(|states| states[idx].is_clean_alive())
        {
            return None;
        }
        let was_alive = self.store.with_state(node_id, idx, |e| {
            let was = e.alive;
            e.reset_on_success();
            was
        });
        (!was_alive).then_some(move || self.push_ebpf(node_id, domain, ipver, true))
    }

    fn notify_emergency_probe(
        &self,
        last_seen: &parking_lot::Mutex<std::collections::HashMap<Uuid, Instant>>,
        node_id: Uuid,
    ) {
        let now = Instant::now();
        let mut last = last_seen.lock();
        if last
            .get(&node_id)
            .is_some_and(|prev| now.duration_since(*prev) < EMERGENCY_PROBE_COOLDOWN)
        {
            return;
        }
        last.insert(node_id, now);
        drop(last);
        self.trigger_probe(node_id);
    }

    pub fn notify_check_tcp(&self, node_id: Uuid) {
        self.notify_emergency_probe(&self.last_emergency_tcp, node_id);
    }

    pub fn notify_check_dns_udp(&self, node_id: Uuid) {
        self.notify_emergency_probe(&self.last_emergency_udp, node_id);
    }

    /// Whether the node carries pending failure strikes in this domain (kept for frozen `clash_api`).
    pub fn is_failure_demoted(&self, node_id: Uuid, domain: ProbeDomain, ipver: IpVersion) -> bool {
        self.store.is_failure_demoted(node_id, domain, ipver)
    }

    /// Most recent real (non-synthetic) probe sample (kept for frozen `clash_api`).
    pub fn get_last_real_sample(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> Option<(Duration, std::time::SystemTime)> {
        self.store.get_last_real_sample(node_id, domain, ipver)
    }

    /// Record a dial-failure strike (kept for frozen `clash_api`).
    pub fn record_dial_failure(&self, node_id: Uuid, domain: ProbeDomain, ipver: IpVersion) {
        self.apply_signal(HealthSignal::DialFailureStrike(node_id, domain, ipver));
    }

    /// Feed one real proxied dial's wall-clock latency; returns `true` once per slow-streak demotion.
    pub fn report_dial_latency(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
        elapsed: Duration,
    ) -> bool {
        if node_id == DIRECT_NODE_ID || node_id == BLOCK_NODE_ID {
            return false;
        }
        let coll = self
            .store
            .get_or_create_collection(node_id, alive_index(domain, ipver));
        match coll.record_traffic_latency(elapsed) {
            TrafficVerdict::Slow => {
                if coll.bump_slow_streak() >= SLOW_DIAL_STREAK_MAX {
                    coll.reset_slow_streak();
                    coll.mark_unavailable();
                    true
                } else {
                    false
                }
            }
            TrafficVerdict::Fast | TrafficVerdict::Warmup => {
                coll.reset_slow_streak();
                false
            }
        }
    }
}
