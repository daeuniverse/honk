//! Three-temperature health storage and closed [`HealthSignal`] mutation contract.

use super::collection::DialerCollection;
use super::{
    ALIVE_STATES_PER_NODE, IpVersion, ProbeDomain, alive_index, observations, route_health,
};
use crate::shared_error::{EpisodeFence, next_episode};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[inline]
const fn slot_bit(idx: usize) -> u8 {
    1u8 << idx
}

const UDP_SAMPLED_MASK: u8 = slot_bit(ProbeDomain::DnsUdp as usize * IpVersion::count())
    | slot_bit(ProbeDomain::DnsUdp as usize * IpVersion::count() + 1)
    | slot_bit(ProbeDomain::DataUdp as usize * IpVersion::count())
    | slot_bit(ProbeDomain::DataUdp as usize * IpVersion::count() + 1);

/// Isolates hot lock words and atomics onto dedicated 64-byte cache lines so
/// concurrent readers do not self-invalidate adjacent map metadata or atomics.
#[repr(align(64))]
pub(super) struct CachePadded<T>(pub(super) T);

pub(super) type PaddedRwLock<T> = CachePadded<RwLock<CachePadded<T>>>;
pub(super) type NodeCollections = HashMap<Uuid, [Arc<DialerCollection>; ALIVE_STATES_PER_NODE]>;

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

#[derive(Debug, Clone)]
pub(super) struct UrlProbeState {
    pub(super) alive: bool,
    pub(super) consecutive_failures: u32,
    pub(super) consecutive_successes: u32,
    pub(super) cooldown_until: Instant,
}

impl UrlProbeState {
    pub(super) fn new() -> Self {
        Self {
            alive: true,
            consecutive_failures: 0,
            consecutive_successes: 0,
            cooldown_until: Instant::now(),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct PerProtocolState {
    pub(super) alive: bool,
    pub(super) consecutive_failures: u32,
    pub(super) consecutive_successes: u32,
    pub(super) traffic_failures: u32,
    /// Confirmed TCP traffic down edge from the routed outcome owner; zero otherwise.
    pub(super) route_down_at: u64,
    pub(super) traffic_episodes: EpisodeFence,
    pub(super) cooldown_until: Instant,
    /// Deep backoff stays visible until revival, even while confirmation is due.
    pub(super) stopped: bool,
}

impl PerProtocolState {
    pub(super) fn reset_on_success(&mut self) {
        if !self.alive {
            self.traffic_episodes.fence_recovery(next_episode());
        }
        self.alive = true;
        self.consecutive_failures = 0;
        self.consecutive_successes = 0;
        self.traffic_failures = 0;
        self.route_down_at = 0;
        self.stopped = false;
        self.cooldown_until = Instant::now();
    }

    pub(super) fn is_clean_alive(&self) -> bool {
        self.alive
            && self.consecutive_failures == 0
            && self.consecutive_successes == 0
            && self.traffic_failures == 0
            && !self.stopped
    }

    pub(super) fn new() -> Self {
        Self {
            alive: true,
            consecutive_failures: 0,
            consecutive_successes: 0,
            traffic_failures: 0,
            route_down_at: 0,
            traffic_episodes: EpisodeFence::default(),
            cooldown_until: Instant::now(),
            stopped: false,
        }
    }
}

impl Default for PerProtocolState {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) fn fresh_states() -> NodeStates {
    NodeStates {
        protocols: std::array::from_fn(|_| PerProtocolState::new()),
        route_tcp: Default::default(),
        route_udp: None,
        sampled_mask: 0,
    }
}

pub(super) struct NodeStates {
    pub(super) protocols: [PerProtocolState; ALIVE_STATES_PER_NODE],
    pub(super) route_tcp: [route_health::Evidence; IpVersion::count()],
    pub(super) route_udp: Option<
        Box<[route_health::RoutedUdpNode; (ALIVE_STATES_PER_NODE - IpVersion::count()) * 2]>,
    >,
    /// One bit per `(ProbeDomain, IpVersion)` slot indicating whether any sample was recorded.
    pub(super) sampled_mask: u8,
}

impl NodeStates {
    /// Record a sample on `idx`; returns `true` iff this is the first sample on a UDP slot
    /// (superseding inherited TCP liveness for UDP selection).
    #[inline]
    pub(super) fn record_sample(&mut self, idx: usize) -> bool {
        let bit = slot_bit(idx);
        let first_udp_sample = idx >= IpVersion::count() && (self.sampled_mask & bit) == 0;
        self.sampled_mask |= bit;
        first_udp_sample
    }

    #[inline]
    pub(super) fn has_sample(&self, idx: usize) -> bool {
        self.sampled_mask & slot_bit(idx) != 0
    }

    #[inline]
    pub(super) fn has_udp_sample(&self) -> bool {
        self.sampled_mask & UDP_SAMPLED_MASK != 0
    }
}

impl std::ops::Index<usize> for NodeStates {
    type Output = PerProtocolState;

    fn index(&self, index: usize) -> &Self::Output {
        &self.protocols[index]
    }
}

impl std::ops::IndexMut<usize> for NodeStates {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.protocols[index]
    }
}

/// Closed health mutation signal applied to [`super::AliveDialerSet`] / [`HealthStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthSignal {
    ProbeSuccess(Uuid, ProbeDomain, IpVersion, Duration),
    ProbeFailure(Uuid, ProbeDomain, IpVersion),
    TrafficSuccess(Uuid, ProbeDomain, IpVersion),
    TrafficFailure(Uuid, ProbeDomain, IpVersion),
    TrafficFailureEpisode(Uuid, ProbeDomain, IpVersion, u64),
    /// A bare setup failure also feeds dial ranking when its episode is first admitted.
    BareDialFailure(Uuid, ProbeDomain, IpVersion, Option<u64>),
    ForceDown(Uuid, ProbeDomain, IpVersion),
    DialFailureStrike(Uuid, ProbeDomain, IpVersion),
}

/// Three-temperature health state store owned by [`super::AliveDialerSet`].
pub struct HealthStore {
    // Hot tier: cache-line-isolated liveness/sample state, latency collections,
    // idle generation counter, and custom-URL probe tables.
    pub(super) states: PaddedRwLock<HashMap<Uuid, NodeStates>>,
    pub(super) collections: PaddedRwLock<NodeCollections>,
    pub(super) idle_generation: CachePadded<AtomicU64>,
    pub(super) url_states: RwLock<HashMap<(String, String), UrlProbeState>>,
    pub(super) url_collections: RwLock<HashMap<(String, String), Arc<DialerCollection>>>,
    // Warm tier: ordered route health and fast negative UDP fault hint.
    pub(super) route_health: RwLock<route_health::RouteHealth>,
    pub(super) udp_faults: AtomicBool,
    // Cold tier: lazily allocated native probe observation history.
    pub(super) health_observations: RwLock<Option<observations::HealthHistory>>,
}

const _: () = {
    assert!(std::mem::align_of::<PaddedRwLock<HashMap<Uuid, NodeStates>>>() >= 64);
    assert!(std::mem::size_of::<PaddedRwLock<HashMap<Uuid, NodeStates>>>() >= 128);
    assert!(std::mem::size_of::<PaddedRwLock<NodeCollections>>() >= 128);
    assert!(std::mem::align_of::<CachePadded<AtomicU64>>() >= 64);
    assert!(ALIVE_STATES_PER_NODE <= 8);
};

impl HealthStore {
    pub(super) fn new() -> Self {
        Self {
            states: CachePadded(RwLock::new(CachePadded(HashMap::new()))),
            collections: CachePadded(RwLock::new(CachePadded(HashMap::new()))),
            idle_generation: CachePadded(AtomicU64::new(0)),
            url_states: RwLock::new(HashMap::new()),
            url_collections: RwLock::new(HashMap::new()),
            route_health: RwLock::default(),
            udp_faults: AtomicBool::new(false),
            health_observations: RwLock::new(None),
        }
    }

    pub(super) fn with_node_state<F, R>(&self, node_id: Uuid, f: F) -> R
    where
        F: FnOnce(&mut NodeStates) -> R,
    {
        let mut states = self.states.write();
        let entry = states.entry(node_id).or_insert_with(fresh_states);
        f(entry)
    }

    pub(super) fn read_state(&self, node_id: Uuid, idx: usize) -> PerProtocolState {
        self.states
            .read()
            .get(&node_id)
            .map(|s| s[idx].clone())
            .unwrap_or_default()
    }

    pub(super) fn get_or_create_collection(
        &self,
        node_id: Uuid,
        idx: usize,
    ) -> Arc<DialerCollection> {
        let mut cols = self.collections.write();
        let arr = cols
            .entry(node_id)
            .or_insert_with(|| std::array::from_fn(|_| Arc::new(DialerCollection::new())));
        Arc::clone(&arr[idx])
    }

    pub fn is_alive_for(&self, id: Uuid, domain: ProbeDomain, ipver: IpVersion) -> bool {
        let idx = alive_index(domain, ipver);
        self.states
            .read()
            .get(&id)
            .is_none_or(|s| s[idx].alive && s.routed_udp_available(domain, idx))
    }

    /// Optimistic only until the first TCP result. An unmeasured family
    /// cannot hide a failure on the only family the node supports.
    pub fn tcp_alive_any_measured(&self, id: Uuid) -> bool {
        self.states.read().get(&id).is_none_or(|slots| {
            let mask = slots.sampled_mask & 0b11;
            mask == 0 || (mask & 1 != 0 && slots[0].alive) || (mask & 2 != 0 && slots[1].alive)
        })
    }

    pub fn has_probe_sample(&self, id: Uuid, domain: ProbeDomain, ipver: IpVersion) -> bool {
        self.states
            .read()
            .get(&id)
            .is_some_and(|s| s.has_sample(alive_index(domain, ipver)))
    }

    /// Returns `(consecutive_failures, traffic_failures)` from existing hot-table state.
    pub fn failure_counts(&self, id: Uuid, domain: ProbeDomain, ipver: IpVersion) -> (u32, u32) {
        let idx = alive_index(domain, ipver);
        self.states.read().get(&id).map_or((0, 0), |s| {
            (s[idx].consecutive_failures, s[idx].traffic_failures)
        })
    }

    pub fn latency_sample_count(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> usize {
        let idx = alive_index(domain, ipver);
        self.collections
            .read()
            .get(&node_id)
            .map_or(0, |arr| arr[idx].latencies.count())
    }

    pub fn has_udp_state(&self, node_id: Uuid) -> bool {
        self.states
            .read()
            .get(&node_id)
            .is_some_and(NodeStates::has_udp_sample)
    }

    pub fn is_probe_stopped(&self, node_id: Uuid, domain: ProbeDomain, ipver: IpVersion) -> bool {
        let idx = alive_index(domain, ipver);
        self.states
            .read()
            .get(&node_id)
            .is_some_and(|s| s[idx].stopped)
    }

    pub fn get_moving_average(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> Option<Duration> {
        let idx = alive_index(domain, ipver);
        let cols = self.collections.read();
        let coll = cols.get(&node_id).map(|arr| &arr[idx])?;
        let ma = coll.moving_average_duration();
        (ma > Duration::ZERO).then_some(ma)
    }

    pub fn is_failure_demoted(&self, node_id: Uuid, domain: ProbeDomain, ipver: IpVersion) -> bool {
        let idx = alive_index(domain, ipver);
        let cols = self.collections.read();
        cols.get(&node_id)
            .is_some_and(|arr| arr[idx].is_failure_demoted())
    }

    pub fn get_last_latency(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> Option<Duration> {
        let idx = alive_index(domain, ipver);
        let cols = self.collections.read();
        let coll = cols.get(&node_id).map(|arr| &arr[idx])?;
        coll.latencies.last()
    }

    pub fn get_last_real_sample(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> Option<(Duration, std::time::SystemTime)> {
        let idx = alive_index(domain, ipver);
        let cols = self.collections.read();
        let coll = cols.get(&node_id).map(|arr| &arr[idx])?;
        coll.latencies.last_real_sample().map(|s| (s.latency, s.at))
    }

    pub fn restore_latency(&self, node_id: Uuid, latency: Duration, at: std::time::SystemTime) {
        let idx = alive_index(ProbeDomain::Tcp, IpVersion::V4);
        self.get_or_create_collection(node_id, idx)
            .restore_sample(latency, at);
    }

    pub fn latency_snapshot(&self) -> Vec<(Uuid, Duration, std::time::SystemTime)> {
        let idx = alive_index(ProbeDomain::Tcp, IpVersion::V4);
        let cols = self.collections.read();
        cols.iter()
            .filter_map(|(node, arr)| {
                arr[idx]
                    .latencies
                    .last_real_sample()
                    .map(|sample| (*node, sample.latency, sample.at))
            })
            .collect()
    }
}
