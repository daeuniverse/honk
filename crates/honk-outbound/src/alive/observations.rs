use super::{AliveDialerSet, IpVersion, ManualDelay, ProbeDomain, RegisteredNode, Registrations};
use crate::runtime::{NodeRuntime, OutboundRuntimeRegistry};
use honk_config::{node::Node, types::NodeProtocol};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};
use uuid::Uuid;

/// Timing captured at the successful exchange, before retries or cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeMeasurement {
    pub latency: Duration,
    pub observed_at: SystemTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthTransport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthPurpose {
    Data,
    Dns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthMeasurement {
    TcpConnect,
    HttpHeaders,
    DnsRoundTrip,
    QuicHandshake,
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthWarmth {
    Cold,
    Warm,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Healthy,
    Unavailable,
}

/// One completed probe, independent of routing hysteresis and latency ranking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthObservation {
    pub transport: HealthTransport,
    pub purpose: HealthPurpose,
    pub measurement: HealthMeasurement,
    pub ip_version: IpVersion,
    pub warmth: HealthWarmth,
    pub state: HealthState,
    pub latency: Option<Duration>,
    pub observed_at: SystemTime,
    pub error: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
pub struct GroupProbeContext {
    pub group_id: Uuid,
    pub member_id: Uuid,
}

/// Registration and group-target identity captured before a probe starts.
#[derive(Debug, Clone)]
pub struct ProbeTicket {
    node: Uuid,
    registration: Option<Arc<RegisteredNode>>,
    manual_delay: Option<Arc<()>>,
    direct_removals: u64,
    group_epoch: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupHealthObservation {
    pub group_id: Uuid,
    pub member_id: Uuid,
    pub node_id: Uuid,
    pub observation: HealthObservation,
    stability: StabilityWindow,
}

impl GroupHealthObservation {
    pub fn stability(&self) -> ProbeStability {
        self.stability.report()
    }
}

pub struct UrlProbeMember {
    pub tag: String,
    pub leaf: Uuid,
    pub native: Option<GroupProbeContext>,
}

/// Per-key probe statistics. Only the latency averages are hidden on failure.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HealthAverages {
    /// Halving average `(prev + sample) / 2`, the formula URLTest ranks by.
    pub moving: Option<Duration>,
    /// Arithmetic mean of the newest `AVG_WINDOW` successful probes, fewer while warming up.
    pub avg10: Option<Duration>,
    pub stability: ProbeStability,
}

const AVG_WINDOW: usize = 10;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbeStability {
    pub attempts: u8,
    pub successes: u8,
    pub jitter: Option<Duration>,
}

impl HealthAverages {
    pub const WINDOW: u8 = AVG_WINDOW as u8;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StabilityWindow {
    outcome_bits: u16,
    outcome_count: u8,
    recent_rtt: [Duration; 2],
}

impl StabilityWindow {
    fn fold(&mut self, observation: HealthObservation) {
        self.outcome_count = (self.outcome_count + 1).min(HealthAverages::WINDOW);
        self.outcome_bits = (self.outcome_bits << 1) & ((1 << AVG_WINDOW) - 1);
        if let (HealthState::Healthy, Some(rtt)) = (observation.state, observation.latency) {
            self.outcome_bits |= 1;
            self.recent_rtt = [self.recent_rtt[1], rtt];
        }
    }

    fn report(&self) -> ProbeStability {
        let successes = self.outcome_bits.count_ones() as u8;
        ProbeStability {
            attempts: self.outcome_count,
            successes,
            jitter: (successes >= 2).then(|| self.recent_rtt[1].abs_diff(self.recent_rtt[0])),
        }
    }
}

/// Fed only by native probe observations, never by the legacy restored/traffic collections.
pub(super) struct LatencyAverages {
    moving: Option<Duration>,
    recent: [ProbeMeasurement; AVG_WINDOW],
    count: usize,
}

impl Default for LatencyAverages {
    fn default() -> Self {
        Self {
            moving: None,
            recent: [ProbeMeasurement {
                observed_at: SystemTime::UNIX_EPOCH,
                latency: Duration::ZERO,
            }; AVG_WINDOW],
            count: 0,
        }
    }
}

impl LatencyAverages {
    fn fold(&mut self, observation: HealthObservation) {
        let (HealthState::Healthy, Some(latency)) = (observation.state, observation.latency) else {
            return;
        };
        self.moving = Some(self.moving.map_or(latency, |moving| (moving + latency) / 2));
        self.recent[self.count % AVG_WINDOW] = ProbeMeasurement {
            observed_at: observation.observed_at,
            latency,
        };
        self.count += 1;
    }

    fn report(&self, stability: ProbeStability) -> HealthAverages {
        let filled = self.count.min(AVG_WINDOW);
        HealthAverages {
            moving: self.moving,
            avg10: (filled > 0).then(|| {
                self.recent[..filled]
                    .iter()
                    .map(|sample| sample.latency)
                    .sum::<Duration>()
                    / filled as u32
            }),
            stability,
        }
    }

    fn history(&self) -> Vec<ProbeMeasurement> {
        let filled = self.count.min(AVG_WINDOW);
        let start = if self.count > AVG_WINDOW {
            self.count % AVG_WINDOW
        } else {
            0
        };
        let (newer, older) = self.recent[..filled].split_at(start);
        let mut history = Vec::with_capacity(filled);
        history.extend_from_slice(older);
        history.extend_from_slice(newer);
        history
    }
}

pub(super) struct RetainedHealth {
    observation: HealthObservation,
    averages: LatencyAverages,
    stability: StabilityWindow,
}

impl RetainedHealth {
    fn sample(&self) -> (HealthObservation, HealthAverages) {
        let stability = self.stability.report();
        let averages = if self.observation.state == HealthState::Healthy {
            self.averages.report(stability)
        } else {
            HealthAverages {
                stability,
                ..Default::default()
            }
        };
        (self.observation, averages)
    }
}

const GROUP_SAMPLES: usize = 4096;

#[derive(Default)]
pub(super) struct HealthHistory {
    nodes: HashMap<Uuid, Vec<RetainedHealth>>,
    groups: Vec<GroupHealthObservation>,
    /// Second-chance marks parallel to `groups`: an accepted update marks its key,
    /// and a full table replaces the first unmarked key from `group_hand`, clearing
    /// marks as it passes. A hit stays as cheap as a lookup and eviction is
    /// amortized O(1); keeping the marks apart leaves each row at its natural size.
    group_recent: Vec<bool>,
    group_hand: usize,
    epoch: Option<Uuid>,
}

/// An earlier wall time is a stale completion, unless the retained sample is
/// itself in the future: the clock stepped back since it was taken.
fn stale(
    observed_at: SystemTime,
    retained_at: SystemTime,
    now: impl FnOnce() -> SystemTime,
) -> bool {
    observed_at < retained_at && retained_at <= now()
}

impl HealthHistory {
    // ponytail: at most 4096 fixed-size group tuples; add an index only if probe cost warrants it.
    fn record_group(&mut self, mut sample: GroupHealthObservation) -> bool {
        let hit = self.groups.iter().position(|old| {
            old.group_id == sample.group_id
                && old.member_id == sample.member_id
                && old.observation.same_key(&sample.observation)
        });
        let advance = if let Some(index) = hit {
            let previous = &self.groups[index];
            if stale(
                sample.observation.observed_at,
                previous.observation.observed_at,
                SystemTime::now,
            ) {
                return false;
            }
            if previous.node_id == sample.node_id {
                sample.stability = previous.stability;
                sample.observation.observed_at != previous.observation.observed_at
            } else {
                true
            }
        } else {
            true
        };
        if advance {
            sample.stability.fold(sample.observation);
        }
        match hit {
            Some(index) => {
                self.groups[index] = sample;
                self.group_recent[index] = true;
            }
            None if self.groups.len() < GROUP_SAMPLES => {
                self.groups.push(sample);
                self.group_recent.push(false);
            }
            None => {
                let mut at = self.group_hand % GROUP_SAMPLES;
                while std::mem::take(&mut self.group_recent[at]) {
                    at = (at + 1) % GROUP_SAMPLES;
                }
                self.groups[at] = sample;
                self.group_hand = at + 1;
            }
        }
        true
    }

    fn clear_groups(&mut self) {
        self.groups.clear();
        self.group_recent.clear();
    }

    pub(super) fn remove_node(&mut self, node: Uuid) {
        self.nodes.remove(&node);
        self.remove_group_rows(|id| *id == node);
    }

    pub(super) fn remove_nodes(&mut self, removed: impl Fn(&Uuid) -> bool) {
        self.nodes.retain(|id, _| !removed(id));
        self.remove_group_rows(removed);
    }

    /// Dropping rows shifts indices, so the marks restart; they only bias replacement.
    fn remove_group_rows(&mut self, removed: impl Fn(&Uuid) -> bool) {
        self.groups.retain(|sample| !removed(&sample.node_id));
        self.group_recent.clear();
        self.group_recent.resize(self.groups.len(), false);
    }
}

impl HealthObservation {
    pub fn probe(
        domain: ProbeDomain,
        measurement: HealthMeasurement,
        ip_version: IpVersion,
        latency: Option<Duration>,
        observed_at: SystemTime,
    ) -> Self {
        Self {
            transport: if domain == ProbeDomain::Tcp {
                HealthTransport::Tcp
            } else {
                HealthTransport::Udp
            },
            purpose: if domain == ProbeDomain::DnsUdp {
                HealthPurpose::Dns
            } else {
                HealthPurpose::Data
            },
            measurement,
            ip_version,
            warmth: if measurement == HealthMeasurement::TcpConnect {
                HealthWarmth::Cold
            } else {
                HealthWarmth::Unknown
            },
            state: if latency.is_some() {
                HealthState::Healthy
            } else {
                HealthState::Unavailable
            },
            latency,
            observed_at,
            error: latency.is_none().then_some("probe_failed"),
        }
    }

    /// Out of line so the group scan keeps its two ids in registers; inlined, the
    /// key bytes spill them and the 4096-row scan slows by about a quarter.
    #[inline(never)]
    fn same_key(&self, other: &Self) -> bool {
        self.transport == other.transport
            && self.purpose == other.purpose
            && self.measurement == other.measurement
            && self.ip_version == other.ip_version
            && self.warmth == other.warmth
    }
}

impl ManualDelay {
    fn new(owner: &Arc<NodeRuntime>) -> Self {
        Self {
            owner: Arc::downgrade(owner),
            ticket: Arc::new(()),
            sample: None,
            superseded_legacy: None,
        }
    }

    fn belongs_to(&self, runtime: &Arc<NodeRuntime>) -> bool {
        std::ptr::eq(self.owner.as_ptr(), Arc::as_ptr(runtime))
    }

    fn record(
        &mut self,
        measurement: ProbeMeasurement,
        legacy: Option<(Duration, SystemTime)>,
        now: SystemTime,
    ) {
        if self
            .sample
            .is_some_and(|last| stale(measurement.observed_at, last.observed_at, || now))
        {
            return;
        }
        if legacy != self.superseded_legacy {
            self.superseded_legacy = legacy.filter(|(_, at)| *at > now);
        }
        self.sample = Some(measurement);
    }
}

impl AliveDialerSet {
    /// Allocate retention only for an enabled native listener.
    pub fn enable_health_history(&self) {
        self.store
            .health_observations
            .write()
            .get_or_insert_with(|| HealthHistory {
                epoch: Some(Uuid::new_v4()),
                ..Default::default()
            });
    }

    pub fn probe_ticket(&self, node: Uuid) -> ProbeTicket {
        self.probe_ticket_locked(node, &self.registered.read())
    }

    fn probe_ticket_locked(&self, node: Uuid, registered: &Registrations) -> ProbeTicket {
        ProbeTicket {
            node,
            registration: registered.nodes.get(&node).cloned(),
            manual_delay: None,
            direct_removals: if node == honk_config::config::DIRECT_NODE_ID {
                self.direct_removals.load(Ordering::Relaxed)
            } else {
                0
            },
            group_epoch: self.health_epoch(),
        }
    }

    /// Capture a scalar Clash request against its published physical leaf. An
    /// ephemeral URL-test runtime cannot authorize a new history entry.
    pub fn clash_node_ticket(
        &self,
        node: &Node,
        current: &Arc<OutboundRuntimeRegistry>,
    ) -> ProbeTicket {
        let ticket = self.probe_ticket(node.id);
        if ticket.registration.is_some()
            || matches!(
                node.protocol(),
                NodeProtocol::Direct | NodeProtocol::Block | NodeProtocol::Chain
            )
        {
            return ticket;
        }
        let Some(runtime) = current.get_ref(&node.id).filter(|r| r.matches_config(node)) else {
            return ticket;
        };
        let mut registered = self.registered.write();
        let mut ticket = self.probe_ticket_locked(node.id, &registered);
        if self
            .runtime_registry
            .get()
            .and_then(|load| load())
            .is_none_or(|r| !r.retains_dial_path(current, &node.id))
        {
            return ticket;
        }
        if ticket.registration.is_none() {
            let slot = registered
                .manual_delays
                .entry(node.id)
                .or_insert_with(|| ManualDelay::new(runtime));
            if !slot.belongs_to(runtime) {
                *slot = ManualDelay::new(runtime);
            }
            ticket.manual_delay = Some(Arc::clone(&slot.ticket));
        }
        ticket
    }

    /// The scalar Clash history may also contain a restored or traffic sample.
    pub fn clash_node_latency(
        &self,
        node: Uuid,
        current: &OutboundRuntimeRegistry,
    ) -> Option<(Duration, SystemTime)> {
        let registered = self.registered.read();
        let legacy = self.get_last_real_sample(node, ProbeDomain::Tcp, IpVersion::V4);
        if let Some(slot) = registered.manual_delays.get(&node)
            && let Some(sample) = slot.sample
            && current
                .get_ref(&node)
                .is_some_and(|runtime| slot.belongs_to(runtime))
            && (legacy == slot.superseded_legacy
                || legacy.is_none_or(|(_, at)| at <= sample.observed_at))
        {
            return Some((sample.latency, sample.observed_at));
        }
        legacy
    }

    /// A retained node keeps its delay evidence across an unrelated reload.
    /// Both its physical dial path and its health registration must still match.
    pub fn record_urltest_latency(
        &self,
        generation: &Arc<crate::runtime::OutboundRuntimeRegistry>,
        ticket: &ProbeTicket,
        measurement: ProbeMeasurement,
    ) {
        if let Some(captured) = &ticket.manual_delay {
            let mut registered = self.registered.write();
            let Some(current) = self.runtime_registry.get().and_then(|load| load()) else {
                return;
            };
            if let Some(slot) = registered.manual_delays.get_mut(&ticket.node)
                && Arc::ptr_eq(captured, &slot.ticket)
                && let Some(runtime) = current.get_ref(&ticket.node)
                && slot.belongs_to(runtime)
            {
                let legacy =
                    self.get_last_real_sample(ticket.node, ProbeDomain::Tcp, IpVersion::V4);
                slot.record(measurement, legacy, SystemTime::now());
            }
            return;
        }
        let current = || {
            let registered =
                self.lock_probe_registration(ticket.node, ticket.registration.as_ref())?;
            let runtime = self.runtime_registry.get()?()?;
            if !runtime.retains_dial_path(generation, &ticket.node) {
                return None;
            }
            if ticket.node == honk_config::config::DIRECT_NODE_ID
                && self.direct_removals.load(Ordering::Relaxed) != ticket.direct_removals
            {
                return None;
            }
            Some(registered)
        };
        let Some(authority) = current() else {
            return;
        };
        let domain = ProbeDomain::Tcp;
        let family = IpVersion::V4;
        let revived = self.apply_probe_success(ticket.node, domain, family, measurement.latency);
        drop(authority);
        self.notify_probe_change(revived, ticket.node, domain, family, true, || {
            current().is_some()
        });
    }

    fn lock_probe_registration(
        &self,
        node: Uuid,
        captured: Option<&Arc<RegisteredNode>>,
    ) -> Option<parking_lot::RwLockReadGuard<'_, Registrations>> {
        let registered = self.registered.read();
        (Self::same_registration(registered.nodes.get(&node), captured)
            && (captured.is_some() || node == honk_config::config::DIRECT_NODE_ID))
            .then_some(registered)
    }

    /// Retain the exact typed sample, without changing legacy liveness or latency.
    /// All native probes require the captured target epoch to remain current.
    pub fn complete_probe(
        &self,
        ticket: &ProbeTicket,
        context: Option<GroupProbeContext>,
        observation: HealthObservation,
    ) -> bool {
        let Some(epoch) = ticket.group_epoch else {
            return false;
        };
        match context {
            Some(context) => self.record_group_health_observation(
                ticket.node,
                ticket.registration.as_ref(),
                context,
                epoch,
                observation,
            ),
            None => self.retain_health_observation(
                ticket.node,
                ticket.registration.as_ref(),
                Some(epoch),
                observation,
            ),
        }
    }

    /// Read completed global checks only; custom group targets remain separate.
    pub fn health_observations(&self, node: Uuid) -> Vec<HealthObservation> {
        Self::project_health(
            self.store.health_observations.read().as_ref(),
            node,
            |entry| entry.observation,
        )
    }

    /// Like [`Self::health_observations`], with each key's averages while it is healthy.
    pub fn health_samples(&self, node: Uuid) -> Vec<(HealthObservation, HealthAverages)> {
        Self::project_health(
            self.store.health_observations.read().as_ref(),
            node,
            RetainedHealth::sample,
        )
    }

    /// Compact reports in selection order from one read of the observation store.
    pub fn health_samples_batch(
        &self,
        nodes: impl Iterator<Item = Uuid>,
    ) -> Vec<Vec<(HealthObservation, HealthAverages)>> {
        let retained = self.store.health_observations.read();
        nodes
            .map(|node| Self::project_health(retained.as_ref(), node, RetainedHealth::sample))
            .collect()
    }

    /// Detail-only: the recent successful exchanges for each key, oldest first.
    pub fn health_samples_with_history(
        &self,
        node: Uuid,
    ) -> Vec<(HealthObservation, HealthAverages, Vec<ProbeMeasurement>)> {
        Self::project_health(
            self.store.health_observations.read().as_ref(),
            node,
            |entry| {
                let (observation, averages) = entry.sample();
                (observation, averages, entry.averages.history())
            },
        )
    }

    fn project_health<T>(
        retained: Option<&HealthHistory>,
        node: Uuid,
        project: impl Fn(&RetainedHealth) -> T,
    ) -> Vec<T> {
        retained
            .and_then(|observations| observations.nodes.get(&node))
            .map_or_else(Vec::new, |entries| entries.iter().map(project).collect())
    }

    pub(super) fn record_health_observation(
        &self,
        node: Uuid,
        registration: Option<&Arc<RegisteredNode>>,
        observation: HealthObservation,
    ) {
        self.retain_health_observation(node, registration, None, observation);
    }

    fn retain_health_observation(
        &self,
        node: Uuid,
        registration: Option<&Arc<RegisteredNode>>,
        required_epoch: Option<Uuid>,
        observation: HealthObservation,
    ) -> bool {
        let Some(_registered) = self.lock_probe_registration(node, registration) else {
            return false;
        };
        let mut retained = self.store.health_observations.write();
        let Some(retained) = retained.as_mut() else {
            return false;
        };
        if required_epoch.is_some_and(|epoch| retained.epoch != Some(epoch)) {
            return false;
        }
        // The enum-only key bounds retention independently of probe targets.
        let observations = retained.nodes.entry(node).or_default();
        if let Some(previous) = observations
            .iter_mut()
            .find(|old| old.observation.same_key(&observation))
        {
            if stale(
                observation.observed_at,
                previous.observation.observed_at,
                SystemTime::now,
            ) {
                return false;
            }
            // A replay at the same instant must not weigh twice.
            if observation.observed_at != previous.observation.observed_at {
                previous.stability.fold(observation);
                previous.averages.fold(observation);
            }
            previous.observation = observation;
        } else {
            let mut stability = StabilityWindow::default();
            stability.fold(observation);
            let mut averages = LatencyAverages::default();
            averages.fold(observation);
            observations.push(RetainedHealth {
                observation,
                averages,
                stability,
            });
        }
        true
    }

    pub fn group_health_observations(&self, group: Uuid) -> Vec<GroupHealthObservation> {
        self.store
            .health_observations
            .read()
            .as_ref()
            .map_or_else(Vec::new, |retained| {
                retained
                    .groups
                    .iter()
                    .filter(|sample| sample.group_id == group)
                    .copied()
                    .collect()
            })
    }

    pub(super) fn health_epoch(&self) -> Option<Uuid> {
        self.store
            .health_observations
            .read()
            .as_ref()
            .and_then(|retained| retained.epoch)
    }

    /// Invalidate at accepted configuration publication, before asynchronous
    /// cleanup can leave old probe targets beside the newly published catalog.
    /// Capture resumes only after `sync_group_check_urls` installs accepted targets.
    pub fn invalidate_group_health_observations(&self) {
        if let Some(retained) = self.store.health_observations.write().as_mut() {
            retained.epoch = None;
            retained.clear_groups();
        }
    }

    pub(super) fn reset_group_health_observations(&self) {
        if let Some(retained) = self.store.health_observations.write().as_mut() {
            retained.epoch = Some(Uuid::new_v4());
            retained.clear_groups();
        }
    }

    pub(super) fn advance_probe_epoch(&self) {
        if let Some(retained) = self.store.health_observations.write().as_mut()
            && retained.epoch.is_some()
        {
            retained.epoch = Some(Uuid::new_v4());
        }
    }

    pub(super) fn record_group_health_observation(
        &self,
        node: Uuid,
        registration: Option<&Arc<RegisteredNode>>,
        context: GroupProbeContext,
        epoch: Uuid,
        observation: HealthObservation,
    ) -> bool {
        let Some(_registered) = self.lock_probe_registration(node, registration) else {
            return false;
        };
        let mut retained = self.store.health_observations.write();
        let Some(retained) = retained
            .as_mut()
            .filter(|retained| retained.epoch == Some(epoch))
        else {
            return false;
        };
        let sample = GroupHealthObservation {
            group_id: context.group_id,
            member_id: context.member_id,
            node_id: node,
            observation,
            stability: StabilityWindow::default(),
        };
        retained.record_group(sample)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clash_manual_delay_stays_ahead_of_the_same_restored_sample_after_clock_catches_up() {
        let node = Node::from_share_link("socks5://127.0.0.1:1080#measured").unwrap();
        let set = AliveDialerSet::new();
        let published = OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
            .unwrap()
            .into_shared();
        set.bind_test_registry(&published);
        let generation = published.read().clone();
        let ticket = set.clash_node_ticket(&node, &generation);
        let at = |seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        let ms = Duration::from_millis;
        set.store().restore_latency(node.id, ms(394), at(20));
        let legacy = set.get_last_real_sample(node.id, ProbeDomain::Tcp, IpVersion::V4);
        let manual = ProbeMeasurement {
            latency: ms(17),
            observed_at: at(10),
        };
        set.registered
            .write()
            .manual_delays
            .get_mut(&node.id)
            .unwrap()
            .record(manual, legacy, at(11));

        // Both wall times are now in the past. Reads must honor the decision made at 11.
        let displayed = || set.clash_node_latency(node.id, &published.read());
        assert_eq!(displayed(), Some((ms(17), at(10))));
        let later = ProbeMeasurement {
            latency: ms(19),
            observed_at: at(12),
        };
        set.record_urltest_latency(&generation, &ticket, later);
        assert_eq!(displayed(), Some((ms(19), at(12))));

        // A different real sample may legitimately have the same wall time.
        set.store().restore_latency(node.id, ms(225), at(20));
        assert_eq!(displayed(), Some((ms(225), at(20))));
    }

    #[test]
    fn clash_display_slots_require_a_matching_published_runtime_and_prune_without_reads() {
        let node = Node::from_share_link("socks5://127.0.0.1:1080#measured").unwrap();
        let set = AliveDialerSet::new();
        let build = || OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap();
        let published = build().into_shared();
        let mut missing = node.clone();
        missing.id = Uuid::new_v4();
        let mut changed = node.clone();
        changed.tags.push("other-owner".into());
        for unadmitted in [missing, changed] {
            let ticket = set.clash_node_ticket(&unadmitted, &published.read());
            assert!(ticket.manual_delay.is_none());
        }
        assert!(set.registered.read().manual_delays.is_empty());

        set.bind_test_registry(&published);
        let generation = published.read().clone();
        let ticket = set.clash_node_ticket(&node, &generation);
        let newer = ProbeMeasurement {
            latency: Duration::from_millis(17),
            observed_at: SystemTime::UNIX_EPOCH + Duration::from_secs(2),
        };
        let older = ProbeMeasurement {
            latency: Duration::from_millis(31),
            observed_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
        };
        set.record_urltest_latency(&generation, &ticket, newer);
        set.record_urltest_latency(&generation, &ticket, older);
        let first = (newer.latency, newer.observed_at);
        assert_eq!(
            set.clash_node_latency(node.id, &published.read()),
            Some(first)
        );
        *published.write() = Arc::new(build());
        assert_eq!(set.clash_node_latency(node.id, &published.read()), None);
        let after_swap = ProbeMeasurement {
            observed_at: SystemTime::now(),
            ..older
        };
        set.record_urltest_latency(&generation, &ticket, after_swap);
        let kept = set.registered.read().manual_delays[&node.id]
            .sample
            .unwrap();
        assert_eq!((kept.latency, kept.observed_at), first);

        let pending = set.clash_node_ticket(&node, &published.read());
        assert!(pending.manual_delay.is_some());
        set.sync_registrations_retaining_delays(HashMap::new(), |_| false);
        assert!(set.registered.read().manual_delays.is_empty());
    }

    fn sample() -> HealthObservation {
        HealthObservation::probe(
            ProbeDomain::DnsUdp,
            HealthMeasurement::DnsRoundTrip,
            IpVersion::V4,
            Some(Duration::from_millis(1)),
            SystemTime::UNIX_EPOCH + Duration::from_secs(1),
        )
    }

    #[test]
    fn averages_follow_healthy_probes_only() {
        let set = AliveDialerSet::new();
        let node = Uuid::from_u128(1);
        set.enable_health_history();
        set.register_node(node, "node".into(), Some("127.0.0.1:1".into()));
        let at = |second| SystemTime::UNIX_EPOCH + Duration::from_secs(second);
        let probe = |latency: Option<u64>, second| {
            HealthObservation::probe(
                ProbeDomain::Tcp,
                HealthMeasurement::TcpConnect,
                IpVersion::V4,
                latency.map(Duration::from_millis),
                at(second),
            )
        };
        let record = |observation| {
            let ticket = set.probe_ticket(node);
            assert!(set.complete_probe(&ticket, None, observation));
        };
        let averages = || set.health_samples(node)[0].1;
        let ms = |value| Some(Duration::from_millis(value));

        record(probe(Some(100), 1));
        assert_eq!((averages().moving, averages().avg10), (ms(100), ms(100)));
        record(probe(Some(200), 2));
        assert_eq!((averages().moving, averages().avg10), (ms(150), ms(150)));

        let ticket = set.probe_ticket(node);
        assert!(set.complete_probe(&ticket, None, probe(Some(900), 2)));
        assert_eq!(averages().avg10, ms(150), "same-instant replay weighs once");
        assert!(!set.complete_probe(&ticket, None, probe(Some(900), 1)));

        record(probe(None, 3));
        assert_eq!(
            (averages().moving, averages().avg10),
            (None, None),
            "unavailable hides averages"
        );
        record(probe(Some(300), 4));
        assert_eq!(
            averages().avg10,
            ms(200),
            "failure leaves the window untouched"
        );

        for second in 5..15 {
            record(probe(Some(10), second));
        }
        assert_eq!(averages().avg10, ms(10), "only the newest ten count");
    }

    #[test]
    fn stability_counts_failed_rounds_and_expires_successes() {
        let mut window = StabilityWindow::default();
        let tick = |n, rtt: Option<u64>| {
            HealthObservation::probe(
                ProbeDomain::Tcp,
                HealthMeasurement::HttpHeaders,
                IpVersion::V4,
                rtt.map(Duration::from_micros),
                SystemTime::UNIX_EPOCH + Duration::from_secs(n),
            )
        };
        assert_eq!(window.report().attempts, 0);
        window.fold(tick(1, Some(7000)));
        window.fold(tick(2, None));
        assert_eq!(
            window.report(),
            ProbeStability {
                attempts: 2,
                successes: 1,
                jitter: None
            }
        );
        window.fold(tick(3, Some(2250)));
        assert_eq!(
            window.report(),
            ProbeStability {
                attempts: 3,
                successes: 2,
                jitter: Some(Duration::from_micros(4750))
            }
        );
        for n in 4..=11 {
            window.fold(tick(n, None));
        }
        assert_eq!(
            window.report(),
            ProbeStability {
                attempts: 10,
                successes: 1,
                jitter: None
            }
        );
        window.fold(tick(12, None));
        window.fold(tick(13, None));
        assert_eq!(
            window.report(),
            ProbeStability {
                attempts: 10,
                successes: 0,
                jitter: None
            }
        );
    }

    #[test]
    fn group_stability_restarts_on_leaf_switch_and_slot_eviction() {
        let mut history = HealthHistory::default();
        let group = Uuid::from_u128(1);
        let row = |member, node, sec| GroupHealthObservation {
            group_id: group,
            member_id: Uuid::from_u128(member),
            node_id: Uuid::from_u128(node),
            observation: HealthObservation {
                observed_at: SystemTime::UNIX_EPOCH + Duration::from_secs(sec),
                ..sample()
            },
            stability: StabilityWindow::default(),
        };
        for sec in 1..=2 {
            assert!(history.record_group(row(0, 1, sec)));
        }
        assert_eq!(history.groups[0].stability().attempts, 2);
        assert!(history.record_group(row(0, 2, 3)));
        assert_eq!(history.groups[0].stability().attempts, 1);
        assert_eq!(history.groups[0].stability().jitter, None);
        for member in 1..=2 * GROUP_SAMPLES as u128 {
            assert!(history.record_group(row(member, 1, 4)));
        }
        assert!(
            history
                .groups
                .iter()
                .all(|entry| entry.member_id != Uuid::nil())
        );
        assert!(history.record_group(row(0, 2, 5)));
        let fresh = history
            .groups
            .iter()
            .find(|entry| entry.member_id.is_nil())
            .unwrap();
        assert_eq!(
            fresh.stability(),
            ProbeStability {
                attempts: 1,
                successes: 1,
                jitter: None
            }
        );
    }

    #[test]
    fn successful_history_wraps_in_order_and_ignores_failure_replay_and_expired_ticket() {
        let set = AliveDialerSet::new();
        let node = honk_config::config::DIRECT_NODE_ID;
        set.enable_health_history();
        let ticket = set.probe_ticket(node);
        let observation = |n: u64| HealthObservation {
            observed_at: SystemTime::UNIX_EPOCH + Duration::from_secs(n),
            latency: Some(Duration::from_millis(n)),
            ..sample()
        };
        for n in 1..=11 {
            assert!(set.complete_probe(&ticket, None, observation(n)));
        }
        assert!(set.complete_probe(
            &ticket,
            None,
            HealthObservation {
                state: HealthState::Unavailable,
                ..observation(12)
            }
        ));
        assert!(set.complete_probe(&ticket, None, observation(12)));
        set.invalidate_group_health_observations();
        set.sync_group_check_urls(&[]);
        assert!(!set.complete_probe(&ticket, None, observation(13)));
        let (_, averages, history) = set.health_samples_with_history(node).pop().unwrap();
        assert_eq!(averages.avg10, Some(Duration::from_micros(6500)));
        let expected = (2..=11)
            .map(|n| ProbeMeasurement {
                observed_at: observation(n).observed_at,
                latency: Duration::from_millis(n),
            })
            .collect::<Vec<_>>();
        assert_eq!(history, expected);
    }

    #[test]
    fn native_ticket_rejects_missing_removed_and_replaced_registration() {
        let set = AliveDialerSet::new();
        let node = Uuid::from_u128(1);
        set.enable_health_history();
        let missing = set.probe_ticket(node);
        assert!(!set.complete_probe(&missing, None, sample()));
        set.register_node(node, "node".into(), Some("127.0.0.1:1".into()));
        assert!(!set.complete_probe(&missing, None, sample()));
        let ticket = set.probe_ticket(node);
        assert!(set.complete_probe(&ticket, None, sample()));
        set.register_node(node, "node".into(), Some("127.0.0.1:1".into()));
        let context = GroupProbeContext {
            group_id: Uuid::from_u128(2),
            member_id: node,
        };
        assert!(!set.complete_probe(&ticket, None, sample()));
        assert!(!set.complete_probe(&ticket, Some(context), sample()));
        let replacement = set.probe_ticket(node);
        assert!(set.complete_probe(&replacement, Some(context), sample()));
        set.remove_node(node);
        assert!(!set.complete_probe(&replacement, None, sample()));
        assert!(!set.complete_probe(&replacement, Some(context), sample()));
        assert!(set.health_observations(node).is_empty());
        assert!(set.group_health_observations(context.group_id).is_empty());
    }

    #[test]
    fn native_ticket_rejects_invalidated_group_epoch_and_older_samples() {
        let set = AliveDialerSet::new();
        let node = Uuid::from_u128(1);
        set.register_node(node, "node".into(), Some("127.0.0.1:1".into()));
        let disabled = set.probe_ticket(node);
        assert!(!set.complete_probe(&disabled, None, sample()));
        set.enable_health_history();
        let context = GroupProbeContext {
            group_id: Uuid::from_u128(2),
            member_id: node,
        };
        assert!(!set.complete_probe(&disabled, Some(context), sample()));
        let ticket = set.probe_ticket(node);
        assert!(set.complete_probe(&ticket, Some(context), sample()));
        set.invalidate_group_health_observations();
        let invalidated = set.probe_ticket(node);
        assert!(!set.complete_probe(&ticket, Some(context), sample()));
        assert!(!set.complete_probe(&invalidated, Some(context), sample()));
        set.sync_group_check_urls(&[]);
        assert!(!set.complete_probe(&ticket, Some(context), sample()));
        assert!(!set.complete_probe(&invalidated, Some(context), sample()));
        assert!(set.group_health_observations(context.group_id).is_empty());
        let current = set.probe_ticket(node);
        assert!(set.complete_probe(&current, Some(context), sample()));
        assert!(set.complete_probe(&current, None, sample()));
        let older = HealthObservation {
            observed_at: SystemTime::UNIX_EPOCH,
            ..sample()
        };
        assert!(!set.complete_probe(&current, Some(context), older));
        assert!(!set.complete_probe(&current, None, older));
        assert_eq!(set.health_observations(node), [sample()]);
        assert_eq!(
            set.group_health_observations(context.group_id)[0].observation,
            sample()
        );
    }

    #[test]
    fn a_backward_clock_step_does_not_freeze_retention() {
        let set = AliveDialerSet::new();
        let node = Uuid::from_u128(1);
        set.enable_health_history();
        set.register_node(node, "node".into(), Some("127.0.0.1:1".into()));
        let context = GroupProbeContext {
            group_id: Uuid::from_u128(2),
            member_id: node,
        };
        let at = |observed_at, latency| HealthObservation {
            observed_at,
            latency: Some(Duration::from_millis(latency)),
            ..sample()
        };
        let before_step = at(SystemTime::now() + Duration::from_secs(3600), 100);
        let ticket = set.probe_ticket(node);
        assert!(set.complete_probe(&ticket, Some(context), before_step));
        assert!(set.complete_probe(&ticket, None, before_step));
        let after_step = at(SystemTime::now(), 200);
        assert!(set.complete_probe(&ticket, Some(context), after_step));
        assert!(set.complete_probe(&ticket, None, after_step));
        let replay = at(after_step.observed_at, 200);
        assert!(set.complete_probe(&ticket, Some(context), replay));
        assert!(set.complete_probe(&ticket, None, replay));
        assert_eq!(set.health_observations(node), [after_step]);
        assert_eq!(
            set.group_health_observations(context.group_id)[0].observation,
            after_step
        );
        let averages = set.health_samples(node)[0].1;
        let expected = Some(Duration::from_millis(150));
        assert_eq!((averages.moving, averages.avg10), (expected, expected));
        let stability = ProbeStability {
            attempts: 2,
            successes: 2,
            jitter: Some(Duration::from_millis(100)),
        };
        assert_eq!(averages.stability, stability);
        assert_eq!(
            set.group_health_observations(context.group_id)[0].stability(),
            stability
        );
    }

    #[test]
    fn native_global_ticket_rejects_reloaded_targets_without_changing_periodic_writes() {
        for node in [Uuid::from_u128(1), honk_config::config::DIRECT_NODE_ID] {
            let set = AliveDialerSet::new();
            if node != honk_config::config::DIRECT_NODE_ID {
                set.register_node(node, "node".into(), Some("127.0.0.1:1".into()));
            }
            let disabled = set.probe_ticket(node);
            set.enable_health_history();
            assert!(!set.complete_probe(&disabled, None, sample()));
            let ticket = set.probe_ticket(node);
            assert!(set.complete_probe(&ticket, None, sample()));
            set.invalidate_group_health_observations();
            let invalidated = set.probe_ticket(node);
            let newer = HealthObservation {
                observed_at: sample().observed_at + Duration::from_secs(1),
                ..sample()
            };
            assert!(!set.complete_probe(&ticket, None, newer));
            assert!(!set.complete_probe(&invalidated, None, newer));
            assert_eq!(set.health_observations(node), [sample()]);
            let registration = set.registered.read().nodes.get(&node).cloned();
            set.record_health_observation(node, registration.as_ref(), newer);
            assert_eq!(set.health_observations(node), [newer]);
            set.sync_group_check_urls(&[]);
            assert!(!set.complete_probe(&ticket, None, newer));
            assert!(!set.complete_probe(&invalidated, None, newer));
            let current = set.probe_ticket(node);
            assert!(set.complete_probe(&current, None, newer));
        }
    }

    #[test]
    fn native_completion_keeps_typed_keys_out_of_legacy_latency() {
        let set = AliveDialerSet::new();
        let node = Uuid::from_u128(1);
        set.enable_health_history();
        set.register_node(node, "node".into(), Some("127.0.0.1:1".into()));
        let ticket = set.probe_ticket(node);
        let context = GroupProbeContext {
            group_id: Uuid::from_u128(2),
            member_id: node,
        };
        let samples = [
            sample(),
            HealthObservation {
                transport: HealthTransport::Tcp,
                ..sample()
            },
            HealthObservation {
                purpose: HealthPurpose::Data,
                ..sample()
            },
            HealthObservation {
                warmth: HealthWarmth::Warm,
                ..sample()
            },
            HealthObservation::probe(
                ProbeDomain::Tcp,
                HealthMeasurement::TcpConnect,
                IpVersion::V4,
                Some(Duration::ZERO),
                sample().observed_at,
            ),
            HealthObservation::probe(
                ProbeDomain::Tcp,
                HealthMeasurement::HttpHeaders,
                IpVersion::V4,
                Some(Duration::from_millis(2)),
                sample().observed_at,
            ),
        ];
        for observation in samples {
            assert!(set.complete_probe(&ticket, None, observation));
            assert!(set.complete_probe(&ticket, Some(context), observation));
        }
        assert_eq!(set.health_observations(node), samples);
        let retained = set.group_health_observations(context.group_id);
        assert_eq!(
            retained
                .iter()
                .map(|sample| sample.observation)
                .collect::<Vec<_>>(),
            samples
        );
        for domain in [ProbeDomain::Tcp, ProbeDomain::DnsUdp, ProbeDomain::DataUdp] {
            assert_eq!(
                set.store().get_last_latency(node, domain, IpVersion::V4),
                None
            );
        }
    }

    #[test]
    fn native_direct_completion_preserves_duplicate_member_associations() {
        let set = AliveDialerSet::new();
        set.enable_health_history();
        let node = honk_config::config::DIRECT_NODE_ID;
        let ticket = set.probe_ticket(node);
        let group_id = Uuid::from_u128(1);
        assert!(set.complete_probe(&ticket, None, sample()));
        for member_id in [Uuid::from_u128(2), Uuid::from_u128(3)] {
            let context = GroupProbeContext {
                group_id,
                member_id,
            };
            assert!(set.complete_probe(&ticket, Some(context), sample()));
        }
        let retained = set.group_health_observations(group_id);
        assert_eq!(
            retained
                .iter()
                .map(|sample| sample.member_id)
                .collect::<Vec<_>>(),
            [Uuid::from_u128(2), Uuid::from_u128(3)]
        );
        assert!(retained.iter().all(|sample| sample.node_id == node));
        let block = set.probe_ticket(honk_config::config::BLOCK_NODE_ID);
        assert!(!set.complete_probe(&block, None, sample()));
    }
}
