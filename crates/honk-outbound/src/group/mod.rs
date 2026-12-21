//! Selector and LoadBalance resolve independently per network. Score, URLTest
//! and Fallback can prefer the TCP choice among eligible UDP candidates.
//! A sole TCP leaf with no `final` remains a last resort.
//!
//! UDP forwarding candidates need protocol/configuration capability before health
//! filtering. A capable node with both UDP probe domains explicitly dead remains
//! excluded even when TCP is alive; capable unprobed nodes inherit TCP liveness.
//! Built-in block remains a terminal action, not a forwarding capability.
//!
//! Groups nest (sing-box style): `Group.groups` lists sub-group tags whose
//! own current selection contributes one member candidate each (the leaf
//! node the sub-group's policy picks). Every policy's pick therefore
//! resolves recursively to a single leaf node — the dial path stays
//! authoritative. Member-facing APIs report tags (node names + sub-group
//! tags); leaf-facing APIs (`leaf_node_names_in_group`,
//! `delay_test_members`) expand sub-groups to the real nodes underneath.
//!
//! `GroupManager` is the facade: it owns the group/node tables and the
//! selection pipeline entry points below. The internals are split by
//! responsibility — `resolver` (group-graph expansion and member/leaf
//! introspection), `filter` (capability and liveness), `policy` (per-policy
//! picks and latency ranking), `state` (selection caches and callbacks).

use honk_config::group::{Group, GroupPolicy};
use honk_config::node::Node;
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use crate::alive::{AliveDialerSet, IpVersion, ProbeDomain};

use state::{SelectorState, SelectorStorage, UrlTestSelections};

pub use resolver::GroupSelection;
pub use score::{
    Score, ScoreAttribution, ScoreBudgetCounters, ScoreCacheSnapshot, ScoreChallenger,
    ScoreEvidenceBasis, ScoreEvidenceQuestion, ScoreFlow, ScoreMemberCoverage,
    ScoreMemberTelemetry, ScoreOutcome, ScoreReasonCounters, ScoreReasonGroupSnapshot,
    ScoreRegistry, ScoreRelation, ScoreRoute, ScoreRuntimeTelemetry, ScoreSelectionContext,
    ScoreSwitchEvent, ScoreSwitchReason, ScoreTarget, ScoreValidationAction,
    ScoreVerificationCounters, ScoreVerificationSnapshot, ScoreVerificationState, ScoreWaitReason,
    SpeculativeIneligible, SpeculativeScore,
};
#[cfg(test)]
pub use state::SelectorChoices;
pub use state::{
    InterruptCallback, PersistCallback, SelectedProbeWake, SelectorChangeCallback, SelectorError,
    SelectorMember, SelectorNetworks, SelectorUpdate,
};

/// Maximum nesting depth for group → sub-group resolution, shared with
/// config validation and connectivity. Construction-time cycle breaking
/// keeps the group graph acyclic; this bound (plus the per-resolution
/// visited set) is defense in depth against pathological configs.
pub use honk_config::group::MAX_GROUP_DEPTH;

/// Network dimension of group selection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SelectionNetwork {
    Tcp,
    Udp,
}

impl SelectionNetwork {
    /// Map a health-check probe domain onto the selection network: TCP
    /// stays TCP; both UDP probe domains share the single UDP selection.
    pub fn from_probe_domain(domain: ProbeDomain) -> Self {
        match domain {
            ProbeDomain::Tcp => SelectionNetwork::Tcp,
            ProbeDomain::DnsUdp | ProbeDomain::DataUdp => SelectionNetwork::Udp,
        }
    }

    const fn slot(self) -> usize {
        match self {
            Self::Tcp => 0,
            Self::Udp => 1,
        }
    }
}

/// Provenance of a group selection plan.
///
/// The mode is explicit because one surviving candidate does not make a cold
/// URLTest selection authoritative: callers must preserve the selection
/// policy rather than infer it from `nodes.len()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionPlanMode {
    /// Selector, LoadBalance, Fallback, and warm URLTest have already chosen
    /// their one authoritative leaf.
    Authoritative,
    /// A top-level URLTest group has no usable measurement and may prepare
    /// its ordered eligible leaves with UDP staggering.
    ColdUrlTest,
}

/// Concrete leaf nodes plus the selection provenance that produced them.
#[derive(Debug, Clone)]
pub struct SelectionPlan<'a> {
    pub mode: SelectionPlanMode,
    pub nodes: Vec<&'a Node>,
}
#[derive(Clone)]
pub struct ScoreSelectionEntry<'a> {
    /// The configured node to dial, or a route's leaf.
    pub node: &'a Node,
    /// The route through group exits, when `node` dials as its leaf.
    pub route: Option<Box<honk_config::route::Route>>,
    pub collapse: ExitCollapse,
    pub feedback: Option<ScoreRoute>,
    /// Selected groups from outermost to innermost, followed by the selected member name.
    pub selection_chain: Vec<String>,
    /// Owners of traversed group-valued finals and the node-valued final of a routed UDP plan.
    /// Only the manager that selected this path can validate its final edges.
    pub final_owners: Vec<String>,
}

#[derive(Clone)]
pub struct ScoreSelectionPlan<'a> {
    pub mode: SelectionPlanMode,
    pub health_family: IpVersion,
    pub entries: Vec<ScoreSelectionEntry<'a>>,
    pub observation: Option<Arc<observation::SelectionObservation>>,
}

/// Whether resolving a selection may update group state or must only observe
/// it. Peek is deliberately threaded through nested policies so warm-up
/// discovery shares production semantics without advancing selection state.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectionEffects {
    Apply,
    Peek,
    ApplyWithHealthFallback,
    PeekWithHealthFallback,
    /// Internal full-view preflight; derive Score membership without committing it.
    Preview,
    PreviewWithHealthFallback,
}

impl SelectionEffects {
    fn applies(self) -> bool {
        matches!(self, Self::Apply | Self::ApplyWithHealthFallback)
    }

    fn prepares_score(self) -> bool {
        self.applies() || matches!(self, Self::Preview | Self::PreviewWithHealthFallback)
    }

    fn peek(self) -> Self {
        match self {
            Self::Preview | Self::PreviewWithHealthFallback => self,
            _ if self.health_fallback() => Self::PeekWithHealthFallback,
            _ => Self::Peek,
        }
    }

    fn health_fallback(self) -> bool {
        matches!(
            self,
            Self::ApplyWithHealthFallback
                | Self::PeekWithHealthFallback
                | Self::PreviewWithHealthFallback
        )
    }
}

/// Display tags may be shared by distinct nodes; retain the concrete member.
#[derive(Clone, Copy)]
pub enum GroupMember<'a> {
    Node(&'a Node),
    Group(&'a Group),
}

impl<'a> GroupMember<'a> {
    fn tag(self) -> &'a str {
        match self {
            Self::Node(node) => &node.name,
            Self::Group(group) => &group.name,
        }
    }

    fn identity(self) -> SelectorMember {
        match self {
            Self::Node(node) => SelectorMember::Node(node.id),
            Self::Group(group) => SelectorMember::Group(group.name.clone()),
        }
    }
}

/// A leaf and its immediate member path, independent of display-name collisions.
#[derive(Debug, Clone)]
struct Candidate<'a> {
    trace_row: Option<u8>,
    child_trace: (std::ops::Range<u8>, bool),
    /// `None` is a direct member; a subgroup may resolve to the same physical leaf.
    via: Option<&'a Group>,
    /// Leaf node that would actually be dialed.
    node: &'a Node,
    attribution: Vec<(&'a str, score::PoolBinding, bool)>,
    selection_chain: Vec<&'a str>,
    /// Whether a group on `selection_chain` has an exit. Without one the
    /// candidate dials its leaf, and no exit check has to look it up.
    exit_on_path: bool,
    ephemeral_pick: bool,
    final_owners: Vec<&'a str>,
}

#[derive(Clone, Copy, Default)]
enum ScorePin {
    #[default]
    Unpinned,
    Node(uuid::Uuid),
    Subgroup,
}

#[derive(Clone, Copy, Default)]
enum PoolPreferred {
    #[default]
    None,
    Admit(uuid::Uuid),
    Retain(uuid::Uuid),
    Defer(uuid::Uuid),
}

#[derive(Clone, Copy, Default)]
struct ScoreView<'a, 'node> {
    origins: &'a [Candidate<'node>],
    health_filtered: Option<&'a UniqueCandidateIds>,
    withdrawn: &'a [&'a str],
    tcp_fallback: score::selection::TcpFallbackMode,
    retry: bool,
    relay: bool,
    canonical: bool,
    commit_affinity_only: bool,
    preferred: Option<uuid::Uuid>,
    pinned_via: Option<&'node str>,
}

impl<'a> Candidate<'a> {
    fn direct(node: &'a Node) -> Self {
        Self {
            trace_row: None,
            child_trace: Default::default(),
            via: None,
            node,
            attribution: Vec::new(),
            selection_chain: vec![node.name.as_str()],
            exit_on_path: false,
            ephemeral_pick: false,
            final_owners: Vec::new(),
        }
    }

    fn matches_leaf(&self, id: uuid::Uuid, via: Option<&str>) -> bool {
        self.node.id == id && via.is_none_or(|v| self.via.is_some_and(|g| g.name == v))
    }

    fn sample<'t>(
        &self,
        trace: Option<&'t mut GroupTrace>,
    ) -> (&'a str, Option<&'t mut observation::CandidateFacts>) {
        (
            self.tag(),
            trace.and_then(GroupTrace::row).and_then(|row| {
                Some(&mut row.candidates.get_mut(usize::from(self.trace_row?))?.facts)
            }),
        )
    }

    fn member(&self) -> GroupMember<'a> {
        match self.via {
            Some(group) => GroupMember::Group(group),
            None => GroupMember::Node(self.node),
        }
    }

    fn tag(&self) -> &'a str {
        self.member().tag()
    }
}

enum UniqueCandidateIds {
    Single(uuid::Uuid),
    Multiple(HashSet<uuid::Uuid>),
}

impl UniqueCandidateIds {
    fn contains(&self, node: uuid::Uuid) -> bool {
        match self {
            Self::Single(id) => *id == node,
            Self::Multiple(ids) => ids.contains(&node),
        }
    }

    fn len(&self) -> u64 {
        match self {
            Self::Single(_) => 1,
            Self::Multiple(ids) => ids.len() as u64,
        }
    }
}

fn unique_candidate_ids(candidates: &[Candidate<'_>]) -> Option<UniqueCandidateIds> {
    let mut ids = candidates.iter().map(|candidate| candidate.node.id);
    let first = ids.next()?;
    let mut multiple = None;
    for id in ids.filter(|id| *id != first) {
        multiple
            .get_or_insert_with(|| HashSet::from([first]))
            .insert(id);
    }
    Some(match multiple {
        Some(ids) => UniqueCandidateIds::Multiple(ids),
        None => UniqueCandidateIds::Single(first),
    })
}

fn removed_unique_candidates(
    mut before: UniqueCandidateIds,
    after: &[Candidate<'_>],
) -> Option<UniqueCandidateIds> {
    match &mut before {
        UniqueCandidateIds::Single(id) => {
            if after.iter().any(|candidate| candidate.node.id == *id) {
                return None;
            }
        }
        UniqueCandidateIds::Multiple(ids) => {
            for candidate in after {
                ids.remove(&candidate.node.id);
            }
            if ids.is_empty() {
                return None;
            }
        }
    }
    Some(before)
}

/// A group as this manager selects through it: its cycle-cut copy,
/// whether selection from it can produce a route (`Exits::build`), and its
/// lazily cached lock-free idle-activity slot.
struct ManagedGroup {
    score: Option<score::Shards>,
    group: Group,
    routes: bool,
    udp_chain: bool,
    udp_root: Option<Arc<str>>,
    idle_activity: std::sync::OnceLock<Arc<crate::alive::IdleActivitySlot>>,
}

impl std::borrow::Borrow<Group> for ManagedGroup {
    fn borrow(&self) -> &Group {
        &self.group
    }
}

impl std::borrow::BorrowMut<Group> for ManagedGroup {
    fn borrow_mut(&mut self) -> &mut Group {
        &mut self.group
    }
}

pub struct GroupManager {
    groups: HashMap<String, ManagedGroup>,
    /// Node lookup by UUID.
    nodes: HashMap<uuid::Uuid, Node>,
    node_order: Vec<uuid::Uuid>,
    /// Alive / health tracking (may be None in tests).
    alive_set: Option<Arc<AliveDialerSet>>,
    /// Per-group URLTest selection cache, split by network (TCP/UDP).
    urltest_cache: RwLock<HashMap<String, UrlTestSelections>>,
    /// Per-group TCP/UDP round-robin counters for LoadBalance.
    lb_counters: HashMap<String, [AtomicUsize; 2]>,
    /// Per-group TCP/UDP Fallback pins.
    fallback_cache: RwLock<HashMap<String, [Option<String>; 2]>>,
    /// One publication barrier for both Selector networks and their revision.
    selector_choice: RwLock<SelectorStorage>,
    /// Per-group rate limiter for the sole TCP leaf's last-resort warning.
    last_resort_log: RwLock<HashMap<String, Instant>>,
    /// Invoked on selector choice changes (cache.db persistence hook).
    persist_callback: RwLock<Option<PersistCallback>>,
    /// Wakes the generation-owned selector warm coordinator.
    selector_change_callback: RwLock<Option<SelectorChangeCallback>>,
    /// Invoked on selection changes for groups with interrupt_connections.
    interrupt_callback: RwLock<Option<InterruptCallback>>,
    score_state: Arc<ScoreRegistry>,
    score_authority: Arc<score::ScoreAuthority>,
    transport_quality: RwLock<Vec<score::TransportQualitySource>>,
    /// Exit edges, only when some group has an `exit`.
    exits: Option<Box<exit::Exits>>,
    /// Exact UDP health also applies to these nodes when dialed independently.
    udp_evidence_nodes: Box<[uuid::Uuid]>,
}

impl GroupManager {
    pub fn new(groups: &[Group], nodes: &[Node]) -> Self {
        Self::with_alive_set(groups, nodes, None)
    }

    pub fn with_alive_set(
        groups: &[Group],
        nodes: &[Node],
        alive_set: Option<Arc<AliveDialerSet>>,
    ) -> Self {
        let score_state = Arc::new(ScoreRegistry::default());
        let manager = Self::with_alive_set_and_score_state(groups, nodes, alive_set, score_state);
        manager.publish_score_membership();
        manager
    }

    pub fn with_alive_set_and_score_state(
        groups: &[Group],
        nodes: &[Node],
        alive_set: Option<Arc<AliveDialerSet>>,
        score_state: Arc<ScoreRegistry>,
    ) -> Self {
        let mut managed: HashMap<String, ManagedGroup> = groups
            .iter()
            .map(|group| {
                let entry = ManagedGroup {
                    score: (group.policy == GroupPolicy::Score)
                        .then(|| score_state.shards(&group.name)),
                    group: group.clone(),
                    routes: false,
                    udp_chain: false,
                    udp_root: None,
                    idle_activity: std::sync::OnceLock::new(),
                };
                (group.name.clone(), entry)
            })
            .collect();
        honk_config::group_graph::cut_cycles(&mut managed);
        for g in groups {
            if g.check_url.is_some() && g.policy == GroupPolicy::Selector {
                tracing::warn!(
                    "group '{}': check_url is ignored on Selector groups (sing-box parity: it is a urltest option)",
                    g.name
                );
            }
        }
        let exits = exit::Exits::build(groups, nodes, &mut managed);
        let has_chains = nodes
            .iter()
            .any(|node| node.resolved_chain_hops().is_some());
        let selector_choice = RwLock::new(SelectorStorage::new(exits.is_some() || has_chains));
        let score_authority = Arc::new(score::ScoreAuthority {
            active: std::sync::atomic::AtomicBool::new(false),
            health_changed: alive_set.as_ref().map(|a| a.health_changed_notify()),
        });
        let mut manager = Self {
            exits,
            udp_evidence_nodes: Box::default(),
            groups: managed,
            nodes: nodes.iter().map(|n| (n.id, n.clone())).collect(),
            node_order: nodes.iter().map(|node| node.id).collect(),
            alive_set,
            urltest_cache: RwLock::new(HashMap::new()),
            lb_counters: groups
                .iter()
                .map(|group| {
                    (
                        group.name.clone(),
                        std::array::from_fn(|_| AtomicUsize::new(0)),
                    )
                })
                .collect(),
            fallback_cache: RwLock::new(HashMap::new()),
            selector_choice,
            last_resort_log: RwLock::new(HashMap::new()),
            persist_callback: RwLock::new(None),
            selector_change_callback: RwLock::new(None),
            interrupt_callback: RwLock::new(None),
            score_state,
            score_authority,
            transport_quality: RwLock::new(Vec::new()),
        };
        if has_chains {
            for group in groups {
                let udp_chain = manager.any_udp_leaf_in_group(&group.name, |node| {
                    node.resolved_chain_hops().is_some() && manager.node_carries_udp(node)
                });
                if let Some(entry) = manager.groups.get_mut(&group.name) {
                    entry.udp_chain = udp_chain;
                }
            }
        }
        if has_chains || manager.has_exits() {
            for entry in manager
                .groups
                .values_mut()
                .filter(|entry| entry.routes || entry.udp_chain)
            {
                entry.udp_root = Some(Arc::from(entry.group.name.as_str()));
            }
            let mut dependencies = HashSet::new();
            for node in nodes {
                if let Some(hops) = node.resolved_chain_hops()
                    && manager.node_carries_udp(node)
                {
                    dependencies.insert(node.id);
                    dependencies.extend(hops.iter().copied());
                }
            }
            for group in manager.groups.values().filter(|entry| entry.routes) {
                manager.visit_route_health_dependencies(&group.group.name, |id| {
                    dependencies.insert(id);
                    false
                });
            }
            let mut dependencies: Vec<_> = dependencies.into_iter().collect();
            dependencies.sort_unstable();
            manager.udp_evidence_nodes = dependencies.into_boxed_slice();
        }
        manager
    }

    /// Select a single node from a group (TCP, IPv4).
    pub fn select_node(&self, name: &str) -> Option<&Node> {
        self.select_node_for_domain(name, ProbeDomain::Tcp, IpVersion::V4)
    }

    /// Select one eligible node, or a sole TCP leaf as the last resort.
    pub fn select_node_for_domain(
        &self,
        group_name: &str,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> Option<&Node> {
        let entry = self.groups.get(group_name)?;
        let group = &entry.group;
        // The overwhelmingly common selector has only direct members. Avoid
        // constructing its transient candidate/visited vectors; nested
        // groups still take the guarded recursive path below.
        if !entry.routes
            && group.policy == GroupPolicy::Selector
            && group.groups.is_empty()
            && group.final_outbound.is_none()
        {
            return self.pick_direct_selector(group, domain, ipver).or_else(|| {
                self.last_resort_tcp_leaf(group, domain, SelectionEffects::Apply, None)
            });
        }
        let mut visited = Vec::with_capacity(MAX_GROUP_DEPTH);
        self.pick_in_group_entry(
            entry,
            domain,
            ipver,
            &mut visited,
            0,
            SelectionEffects::Apply,
        )
    }

    /// Select candidate node(s) for dialing, retaining the legacy Vec API.
    ///
    /// New callers that must distinguish a cold URLTest plan from a
    /// single-candidate authoritative pick should use
    /// [`Self::selection_plan_for_domain`] instead; vector length is not
    /// provenance (liveness filtering can leave one cold candidate).
    pub fn select_nodes_in_order_for_domain(
        &self,
        group_name: &str,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> Vec<&Node> {
        self.selection_plan_for_domain(group_name, domain, ipver)
            .nodes
    }

    /// Resolve the top-level group's concrete leaves and retain whether its
    /// policy made an authoritative choice or remains a cold URLTest plan.
    ///
    /// Nested groups contribute only their own current leaf through
    /// [`Self::flatten_candidates`]; a nested cold URLTest therefore never
    /// contaminates the caller's provenance. Only this requested top-level
    /// URLTest can return [`SelectionPlanMode::ColdUrlTest`].
    pub fn selection_plan_for_domain(
        &self,
        group_name: &str,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> SelectionPlan<'_> {
        self.selection_plan_for_domain_with_effects(
            group_name,
            domain,
            ipver,
            SelectionEffects::Apply,
        )
    }

    /// Resolve a selection plan without changing group activity, caches,
    /// round-robin cursors, persistence, or connection interruption state.
    /// This is used by UDP warm-up discovery, which must observe the exact
    /// next production plan without itself becoming traffic.
    pub fn peek_selection_plan_for_domain(
        &self,
        group_name: &str,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> SelectionPlan<'_> {
        self.selection_plan_for_domain_with_effects(
            group_name,
            domain,
            ipver,
            SelectionEffects::Peek,
        )
    }

    /// A diagnostic may dial only an unambiguous, fully composed TCP target.
    pub fn peek_tcp_target(&self, name: &str, family: IpVersion) -> Option<OwnedTarget> {
        let entry = self.groups.get(name)?;
        let network = SelectionNetwork::Tcp;
        let context = ScoreSelectionContext::aggregate(network, ProbeDomain::Tcp, family);
        let selector = self.selector_choice.read();
        let rules = score::selection::ScoreSelectionRules {
            cold_urltest: true,
            routes: entry.routes,
            selector: Some(&selector),
            ..Default::default()
        };
        let (_, candidates) = self.selection_candidates_for_entry(
            &entry.group,
            Some(&entry.idle_activity),
            &context,
            (&mut Vec::new(), None),
            0,
            SelectionEffects::Peek,
            rules,
        );
        let [candidate] = candidates.as_slice() else {
            return None;
        };
        let (_, groups) = candidate.selection_chain.split_last()?;
        for &tag in groups {
            let group = self.groups.get(tag)?;
            if self
                .selector_member_in(&group.group, network, &selector)
                .is_some()
            {
                continue;
            }
            match group.group.policy {
                GroupPolicy::LoadBalance => return None,
                GroupPolicy::URLTest if tag != name => {
                    let (_, choices) = self.selection_candidates_for_entry(
                        &group.group,
                        Some(&group.idle_activity),
                        &context,
                        (&mut Vec::new(), None),
                        0,
                        SelectionEffects::Peek,
                        rules,
                    );
                    if choices.len() != 1 {
                        return None;
                    }
                }
                _ => {}
            }
        }
        let target = if entry.routes {
            self.routed_chain(candidate, network)?
        } else {
            Target::node(candidate.node)
        };
        let collapse = target.collapse(candidate.node, candidate.exit_on_path);
        let mut owned = self.own_target(target);
        owned.collapse = collapse;
        Some(owned)
    }

    fn selection_plan_for_domain_with_effects(
        &self,
        group_name: &str,
        domain: ProbeDomain,
        ipver: IpVersion,
        effects: SelectionEffects,
    ) -> SelectionPlan<'_> {
        let Some(entry) = self.groups.get(group_name) else {
            return SelectionPlan {
                mode: SelectionPlanMode::Authoritative,
                nodes: vec![],
            };
        };
        self.selection_plan_for_group(entry, domain, ipver, effects)
    }

    // An out-of-line call added about 25 instructions to a direct Selector plan.
    #[inline(always)]
    fn selection_plan_for_group<'a>(
        &'a self,
        entry: &'a ManagedGroup,
        domain: ProbeDomain,
        ipver: IpVersion,
        effects: SelectionEffects,
    ) -> SelectionPlan<'a> {
        let group = &entry.group;
        let routes = entry.routes;
        let network = SelectionNetwork::from_probe_domain(domain);
        if !routes
            && group.policy == GroupPolicy::Selector
            && group.groups.is_empty()
            && group.final_outbound.is_none()
        {
            return SelectionPlan {
                mode: SelectionPlanMode::Authoritative,
                nodes: self
                    .pick_direct_selector(group, domain, ipver)
                    .or_else(|| self.last_resort_tcp_leaf(group, domain, effects, None))
                    .into_iter()
                    .collect(),
            };
        }
        let context = ScoreSelectionContext::aggregate(network, domain, ipver);
        let (mode, candidates) = self.selection_candidates_for_entry(
            group,
            Some(&entry.idle_activity),
            &context,
            (&mut Vec::new(), None),
            0,
            effects,
            score::selection::ScoreSelectionRules {
                cold_urltest: true,
                routes,
                ..Default::default()
            },
        );
        SelectionPlan {
            mode,
            nodes: candidates
                .into_iter()
                .map(|candidate| candidate.node)
                .collect(),
        }
    }

    /// Get the group's policy.
    pub fn get_group_policy(&self, name: &str) -> Option<GroupPolicy> {
        self.groups.get(name).map(|entry| entry.group.policy)
    }

    /// Get the `final_outbound` fallback name, if configured.
    pub fn get_final_outbound(&self, group_name: &str) -> Option<String> {
        self.groups
            .get(group_name)
            .and_then(|entry| entry.group.final_outbound.clone())
    }

    /// Standalone manager publication keeps the runtime registry. A surviving
    /// manual delay must still describe the configured physical leaf.
    pub fn retains_manual_delay(
        &self,
        id: &uuid::Uuid,
        runtimes: &crate::runtime::OutboundRuntimeRegistry,
    ) -> bool {
        self.nodes.get(id).is_some_and(|node| {
            runtimes
                .get_ref(id)
                .is_some_and(|runtime| runtime.matches_config(node))
        })
    }

    /// First declared node with this display name; finals and API lookups agree
    /// with config order. Sub-group tags and unknown names yield `None`.
    pub fn node_by_name(&self, name: &str) -> Option<&Node> {
        self.node_order
            .iter()
            .filter_map(|id| self.nodes.get(id))
            .find(|node| node.name == name)
    }

    /// Alive UDP leaves ordered by preference, then latency, capped at
    /// `limit`. Used by the periodic UDP warm coordinator to pre-dial the
    /// top-N leaves per group after each probe cycle. Peek semantics: no
    /// activity marks, no cache writes.
    pub fn ranked_udp_leaves(
        &self,
        group_name: &str,
        ipver: IpVersion,
        limit: usize,
    ) -> Vec<&Node> {
        if limit == 0 {
            return Vec::new();
        }
        let Some(entry) = self.groups.get(group_name) else {
            return Vec::new();
        };
        self.ranked_udp_leaves_in_group(
            &entry.group,
            entry.routes,
            ipver,
            limit,
            &mut Vec::new(),
            0,
        )
    }

    /// `routes` is the root's: when selection from it can produce no route,
    /// no group under it has an exit to check.
    fn ranked_udp_leaves_in_group<'a>(
        &'a self,
        group: &'a Group,
        routes: bool,
        ipver: IpVersion,
        limit: usize,
        visited: &mut Vec<&'a str>,
        depth: usize,
    ) -> Vec<&'a Node> {
        if depth >= MAX_GROUP_DEPTH || visited.contains(&group.name.as_str()) {
            return Vec::new();
        }
        let mut candidates = self.flatten_candidates(
            group,
            ProbeDomain::DataUdp,
            ipver,
            visited,
            depth,
            SelectionEffects::Peek,
        );
        let affinity = group.tcp_udp_affinity
            && matches!(
                group.policy,
                GroupPolicy::Score | GroupPolicy::URLTest | GroupPolicy::Fallback
            );
        let selected = (routes || affinity)
            .then(|| self.selector_member(group, SelectionNetwork::Udp))
            .flatten();
        if let Some(member) = selected {
            candidates.retain(|c| Self::same_member(member, c.member()));
        }
        if routes {
            candidates.retain(|candidate| {
                let path = candidate
                    .selection_chain
                    .split_last()
                    .map_or(&[][..], |(_, path)| path);
                self.udp_warm_dials_leaf(
                    candidate.node,
                    path.iter()
                        .rev()
                        .copied()
                        .chain(std::iter::once(group.name.as_str()))
                        .chain(visited.iter().rev().copied()),
                )
            });
        }
        let len = self.filter_alive_candidates(
            &mut candidates,
            ProbeDomain::DataUdp,
            ipver,
            group,
            (visited, None),
            score::selection::ScoreSelectionRules {
                routes,
                ..Default::default()
            },
        );
        candidates.truncate(len);
        if candidates.is_empty() {
            return match self.final_member(group) {
                Some(GroupMember::Node(node)) => {
                    let available =
                        self.is_node_selectable_for_domain(node.id, ProbeDomain::DataUdp, ipver)
                            && (!routes
                                || self.udp_warm_dials_leaf(
                                    node,
                                    std::iter::once(group.name.as_str())
                                        .chain(visited.iter().rev().copied()),
                                ));
                    available.then_some(node).into_iter().collect()
                }
                Some(GroupMember::Group(final_group)) => {
                    visited.push(group.name.as_str());
                    let leaves = self.ranked_udp_leaves_in_group(
                        final_group,
                        routes,
                        ipver,
                        limit,
                        visited,
                        depth + 1,
                    );
                    visited.pop();
                    leaves
                }
                None => Vec::new(),
            };
        }
        let mut ordered = self.order_by_latency(
            candidates,
            SelectionNetwork::Udp,
            ipver,
            (group.check_url.as_deref(), None),
        );
        if selected.is_none() {
            let preferred = if let Some(udp) = self.shard(&group.name, SelectionNetwork::Udp) {
                let (id, via) = self.score_tcp_affinity_target(group, &ordered, None);
                let s = udp.lock();
                if s.current(&self.score_authority) {
                    ordered.sort_by_key(|c| {
                        s.members.get(&c.node.id).is_some_and(|m| m.data_udp_failed)
                    });
                    id.filter(|&id| s.affinity_ready(id, Instant::now()))
                        .and_then(|id| ordered.iter().position(|c| c.matches_leaf(id, via)))
                } else {
                    None
                }
            } else if affinity {
                self.member_affinity(group, &ordered, None, ipver)
                    .map(|(i, _)| i)
            } else {
                None
            };
            if let Some(index) = preferred {
                ordered[..=index].rotate_right(1);
            }
        }
        ordered.into_iter().take(limit).map(|c| c.node).collect()
    }

    /// The node's UDP ranking latency (DataUDP, then DNS-UDP;
    /// `Duration::MAX` when unmeasured). The warm coordinator re-ranks its
    /// merged per-group candidate lists by this to enforce its process-wide
    /// cap on the globally fastest leaves.
    pub fn udp_latency(&self, node: &Node, ipver: IpVersion) -> Duration {
        self.node_latency(node, SelectionNetwork::Udp, ipver, None, (&node.name, None))
    }
}

mod exit;
mod filter;
pub mod observation;
use observation::GroupTrace;
mod policy;
mod resolver;
pub(crate) mod score;
mod state;
mod target;

pub use target::{DialKey, ExitCollapse, OwnedTarget, RoutedTarget, Target};

#[cfg(test)]
mod tests;
