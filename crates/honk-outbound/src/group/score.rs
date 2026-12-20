mod flow;
mod model;
mod pressure;
pub(in crate::group) mod selection;
#[cfg(test)]
mod tests;
mod verification;
pub(crate) mod wave;

use super::{
    Candidate, GroupManager, IpVersion, MAX_GROUP_DEPTH, ProbeDomain, ScoreSelectionEntry,
    ScoreSelectionPlan, SelectionEffects, SelectionNetwork, SelectionPlanMode, UniqueCandidateIds,
    removed_unique_candidates, unique_candidate_ids,
};
pub(in crate::group) use flow::PoolBinding;
pub use flow::{ScoreFlow, ScoreRoute, SpeculativeIneligible, SpeculativeScore};
use lru::LruCache;
pub(in crate::group) use model::HOT_MAX;
pub use model::Score;
use parking_lot::Mutex;
pub(in crate::group) use pressure::TransportQualitySource;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use uuid::Uuid;
pub use verification::*;

/// A normalized business target used only as an in-memory score key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ScoreTarget {
    Domain { host: Arc<str>, port: u16 },
    Socket(SocketAddr),
}

impl ScoreTarget {
    fn hash(seed: u64, bytes: &[u8]) -> u64 {
        bytes
            .iter()
            .fold(seed, |h, &b| (h ^ u64::from(b)).wrapping_mul(1099511628211))
    }
    fn host_key(&self) -> u64 {
        let seed = 14695981039346656037;
        match self {
            Self::Domain { host, .. } => Self::hash(seed, host.as_bytes()),
            Self::Socket(addr) => match addr.ip() {
                std::net::IpAddr::V4(a) => Self::hash(seed ^ 4, &a.octets()),
                std::net::IpAddr::V6(a) => Self::hash(seed ^ 6, &a.octets()),
            },
        }
    }
    fn endpoint_key(&self, f: IpVersion) -> u64 {
        let port = match self {
            Self::Domain { port, .. } => *port,
            Self::Socket(a) => a.port(),
        };
        Self::hash(self.host_key() ^ f as u64, &port.to_be_bytes())
    }
    pub fn domain(host: &str, port: u16) -> Self {
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        Self::Domain {
            host: host.into(),
            port,
        }
    }
}

impl From<SocketAddr> for ScoreTarget {
    fn from(value: SocketAddr) -> Self {
        Self::Socket(value)
    }
}

/// Business-target scoring dimensions plus the independent proxy-health
/// dimensions used to form the alive candidate set.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ScoreSelectionContext {
    pub network: SelectionNetwork,
    pub probe_domain: ProbeDomain,
    pub target_family: Option<IpVersion>,
    pub health_family: IpVersion,
    pub target: Option<ScoreTarget>,
}

impl ScoreSelectionContext {
    /// Context for traffic without a trustworthy business target (warm-up
    /// and preconnect). Feedback updates aggregate state only.
    pub fn aggregate(
        network: SelectionNetwork,
        probe_domain: ProbeDomain,
        health_family: IpVersion,
    ) -> Self {
        Self {
            network,
            probe_domain,
            target_family: None,
            health_family,
            target: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoreAttribution {
    pub group: String,
    pub node_id: Uuid,
}

/// Compact terminal result; formatted error strings never enter score state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreOutcome {
    Success,
    Timeout,
    Io(io::ErrorKind),
    TargetFailure,
    /// This business failed without identifying a fault in the selected leaf or final target.
    RouteFailure,
    NodeFailure,
    SharedNodeFailure(u64),
    Rejected,
    Cancelled,
    Shutdown,
    Other,
}

impl ScoreOutcome {
    pub fn from_error(error: &anyhow::Error) -> Self {
        crate::fault::FaultOrigin::from_error(error, crate::fault::FaultPhase::PostSetupNoReply)
            .to_score_outcome()
    }

    pub fn from_io_error(error: &io::Error) -> Self {
        crate::fault::FaultOrigin::from_cause(error, crate::fault::FaultPhase::PostSetupNoReply)
            .to_score_outcome()
    }

    /// A failure of the proxy carrier, whether one flow or several flows report it.
    pub fn is_node_failure(self) -> bool {
        matches!(self, Self::NodeFailure | Self::SharedNodeFailure(_))
    }
}

#[derive(Debug, Default)]
pub(super) struct ScoreAuthority {
    pub(in crate::group) active: AtomicBool,
    pub(in crate::group) health_changed: Option<std::sync::Weak<tokio::sync::Notify>>,
}
impl ScoreAuthority {
    pub(super) fn notify_health_changed(&self) {
        if let Some(n) = self
            .health_changed
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
        {
            n.notify_waiters();
        }
    }
}
pub(super) type Shards = [Arc<Mutex<Score>>; 2];

#[derive(Default)]
pub struct ScoreRegistry {
    current: Mutex<Option<Published>>,
    starts: AtomicU64,
}
struct Published {
    owner: Arc<ScoreAuthority>,
    groups: HashMap<String, (Shards, Vec<ProbePath>)>,
    nodes: HashMap<Uuid, honk_config::node::Node>,
}

#[derive(PartialEq, Eq)]
struct ProbePath {
    group: String,
    url: Option<String>,
    children: Vec<String>,
    final_member: Option<String>,
    exit: Option<Uuid>,
}
impl ScoreRegistry {
    pub fn root_business_starts(&self) -> u64 {
        self.starts.load(Ordering::Relaxed)
    }
    pub(super) fn shards(&self, group: &str) -> Shards {
        self.current
            .lock()
            .as_ref()
            .and_then(|g| g.groups.get(group))
            .map(|(s, _)| s.clone())
            .unwrap_or_else(|| {
                [SelectionNetwork::Tcp, SelectionNetwork::Udp]
                    .map(|n| Arc::new(Mutex::new(Score::new(n, []))))
            })
    }
}
impl GroupManager {
    pub(in crate::group) fn shard(
        &self,
        name: &str,
        network: SelectionNetwork,
    ) -> Option<&Arc<Mutex<Score>>> {
        Some(&self.groups.get(name)?.score.as_ref()?[network.slot()])
    }
    pub fn score_state(&self) -> Arc<ScoreRegistry> {
        self.score_state.clone()
    }
    pub fn publish_score_membership(&self) {
        let mut current = self.score_state.current.lock();
        *current = Some(self.stage_score_membership(current.as_ref()));
        self.score_authority.active.store(true, Ordering::Release);
        drop(current);
        self.publish_probe_pools();
    }

    // The first physical hop shares a carrier failure domain across ports and chains.
    fn score_cluster<'a>(&'a self, mut node: &'a honk_config::node::Node) -> Option<u64> {
        use honk_config::types::NodeProtocol;
        let mut visited = HashSet::new();
        while node.protocol() == NodeProtocol::Chain {
            if !visited.insert(node.id) {
                return None;
            }
            node = self.nodes.get(node.resolved_chain_hops()?.first()?)?;
        }
        if matches!(node.protocol(), NodeProtocol::Direct | NodeProtocol::Block) {
            return None;
        }
        let host = if node.host.is_empty() {
            node.address.as_str()
        } else {
            node.host.as_str()
        };
        let host = if let Some(bracketed) = host.strip_prefix('[') {
            bracketed.split_once(']')?.0
        } else if let Some((name, port)) = host.split_once(':')
            && !port.contains(':')
        {
            name
        } else {
            host
        };
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return None;
        }
        let key = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => ScoreTarget::Socket(SocketAddr::new(ip.to_canonical(), 0)),
            Err(_) => ScoreTarget::domain(host, 0),
        };
        Some(key.host_key())
    }

    fn stage_score_membership(&self, current: Option<&Published>) -> Published {
        self.score_authority.active.store(false, Ordering::Release);
        if let Some(old) = current {
            for (name, (shards, _)) in &old.groups {
                if self.groups.get(name).is_none_or(|g| g.score.is_none()) {
                    for shard in shards {
                        let mut s = shard.lock();
                        s.owner = None;
                        s.retired = true;
                    }
                }
            }
        }
        let now = Instant::now();
        let mut groups = HashMap::new();
        for g in self.groups.values() {
            let Some(shards) = &g.score else { continue };
            let name = &g.group.name;
            let leaves = self.reachable_leaf_nodes_in_group(name);
            // The reachable walk emits unique direct members first, in declaration order.
            let direct: HashSet<_> = g.group.nodes.iter().copied().collect();
            let direct: Arc<[Uuid]> = leaves
                .iter()
                .map(|n| n.id)
                .take_while(|id| direct.contains(id))
                .collect();
            let mut shape = Vec::new();
            let mut visit = vec![name.as_str()];
            while let Some(n) = visit.pop() {
                if shape.iter().any(|path: &ProbePath| path.group == n) {
                    continue;
                }
                if let Some(g) = self.groups.get(n) {
                    shape.push(ProbePath {
                        group: n.to_owned(),
                        url: g.group.check_url.clone(),
                        children: g.group.groups.clone(),
                        final_member: g.group.final_outbound.clone(),
                        exit: self.group_exit(n),
                    });
                    visit.extend(g.group.groups.iter().map(String::as_str));
                    if let Some(f) = g.group.final_outbound.as_deref() {
                        visit.push(f);
                    }
                }
            }
            let unchanged = |id: &Uuid| {
                current.is_some_and(|old| {
                    old.nodes
                        .get(id)
                        .zip(self.nodes.get(id))
                        .is_some_and(|(a, b)| a.semantic_eq(b))
                })
            };
            let retained = |id: &Uuid| {
                unchanged(id)
                    && self.nodes[id]
                        .resolved_chain_hops()
                        .is_none_or(|hops| hops.iter().all(unchanged))
            };
            let same_routes =
                current
                    .and_then(|old| old.groups.get(name))
                    .is_some_and(|(_, old)| {
                        old == &shape && shape.iter().filter_map(|p| p.exit.as_ref()).all(retained)
                    });
            let members: Vec<_> = leaves
                .into_iter()
                .map(|n| (n.id, same_routes && retained(&n.id), self.score_cluster(n)))
                .collect();
            for shard in shards {
                let mut s = shard.lock();
                s.reset_epoch();
                s.owner = Some(self.score_authority.clone());
                s.retired = false;
                s.dial_only = g.group.idle_timeout == Some(0);
                s.reload(members.iter().copied(), now);
                if s.direct != direct {
                    s.direct = direct.clone();
                    s.restart_cold();
                }
            }
            groups.insert(name.clone(), (shards.clone(), shape));
        }
        // All old scopes now have their final incarnation or retirement verdict before cutover.
        if let Some(old) = current {
            old.owner.active.store(false, Ordering::Release);
        }
        Published {
            owner: self.score_authority.clone(),
            groups,
            nodes: self.nodes.clone(),
        }
    }

    fn score_shards(&self) -> impl Iterator<Item = &Arc<Mutex<Score>>> {
        self.groups
            .values()
            .filter_map(|g| g.score.as_ref())
            .flatten()
    }
    pub fn notify_network_change(&self) {
        let now = Instant::now();
        for shard in self.score_shards() {
            let mut s = shard.lock();
            if s.current(&self.score_authority) {
                s.network_changed(now);
            }
        }
    }

    pub fn score_reason_snapshot(&self) -> Vec<ScoreReasonGroupSnapshot> {
        let mut rows: Vec<_> = self
            .groups
            .values()
            .filter_map(|g| {
                let s = g.score.as_ref()?;
                let tcp = s[0].lock().counts;
                let udp = s[1].lock().counts;
                Some(ScoreReasonGroupSnapshot {
                    name: g.group.name.clone(),
                    tcp,
                    udp,
                })
            })
            .collect();
        rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        rows
    }
    pub fn score_cache_snapshot(&self) -> ScoreCacheSnapshot {
        let mut c = ScoreCacheSnapshot::default();
        for s in self.score_shards() {
            let s = s.lock();
            let (len, evicted) = s.occupancy();
            c.exact_cells += len;
            c.exact_evictions += evicted;
            c.aggregate_cells += s.members.len();
        }
        c
    }
}
