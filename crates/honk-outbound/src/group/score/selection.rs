use crate::alive::RouteHealthRevision;
use crate::group::observation::GroupTrace;
use crate::group::{
    DialKey, Group, GroupMember, GroupPolicy, PoolPreferred, ScoreView, SelectorState, Target,
};

use super::*;

pub(in crate::group) struct ExcludedScoreLeaf<'a> {
    node_id: Uuid,
    final_owners: &'a [String],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::group) enum TcpFallbackMode {
    #[default]
    Standard,
    NoFallback,
    TrippedFallback,
}

struct SavedChildren<'g> {
    parents: [Option<&'g str>; MAX_GROUP_DEPTH],
    sole: bool,
    rows: Vec<Candidate<'g>>,
}

#[derive(Default)]
pub(in crate::group) struct ChildPicks<'g> {
    first: Option<SavedChildren<'g>>,
    rest: Vec<SavedChildren<'g>>,
    decisions: Vec<crate::group::observation::GroupDecision>,
    trace_base: usize,
}

#[derive(Clone, Copy)]
pub(in crate::group) struct ScoreSelectionRules<'a, 'g> {
    pub(in crate::group) tcp_fallback: TcpFallbackMode,
    pub(in crate::group) children: Option<&'a std::cell::RefCell<ChildPicks<'g>>>,
    pub(in crate::group) cold_urltest: bool,
    pub(in crate::group) relay: bool,
    pub(in crate::group) excluded: Option<&'a ExcludedScoreLeaf<'a>>,
    pub(in crate::group) allow_tripped_retry: bool,
    pub(in crate::group) selector: Option<&'a SelectorState>,
    /// The root group's `routes`: false when no group the root reaches has
    /// an exit, so nested levels skip their exit checks. True when unknown.
    pub(in crate::group) routes: bool,
    /// The packet dialer accepts configured nodes and single-hop collapses.
    pub(in crate::group) node_targets_only: bool,
    /// Preserve the ordinary walk's first family during packet DNS fallback.
    pub(in crate::group) packet_initial_family: Option<IpVersion>,
    /// Follow the sole leaf only on the root's authorized last-resort walk.
    pub(in crate::group) sole_leaf: bool,
}

impl Default for ScoreSelectionRules<'_, '_> {
    fn default() -> Self {
        Self {
            tcp_fallback: TcpFallbackMode::Standard,
            children: None,
            cold_urltest: false,
            relay: false,
            excluded: None,
            allow_tripped_retry: false,
            selector: None,
            routes: true,
            node_targets_only: false,
            packet_initial_family: None,
            sole_leaf: false,
        }
    }
}

impl<'g> ScoreSelectionRules<'_, 'g> {
    // Both the root fallback and a nested final must preview the same ordinary IPv4 path.
    fn v4_preflight(
        mut self,
        ctx: &ScoreSelectionContext,
        effects: SelectionEffects,
    ) -> Option<(ScoreSelectionContext, SelectionEffects, Self)> {
        if ctx.health_family != IpVersion::V6
            || !(effects.health_fallback()
                || !self.node_targets_only && self.packet_initial_family.is_some())
        {
            return None;
        }
        let mut ipv4 = ctx.clone();
        ipv4.health_family = IpVersion::V4;
        self.relay = false;
        self.tcp_fallback = TcpFallbackMode::NoFallback;
        self.children = None;
        let effects = if effects.prepares_score() {
            SelectionEffects::Preview
        } else {
            effects.peek()
        };
        Some((ipv4, effects, self))
    }

    // A failed parent lends its original candidate buffer; a successful pick keeps no replay state.
    fn save_children(self, parents: &[&'g str], group: &'g str, mut rows: Vec<Candidate<'g>>) {
        if self.tcp_fallback == TcpFallbackMode::Standard
            && let Some(cache) = self.children
            && rows.iter().any(|c| c.via.is_some())
        {
            // A fallback must reselect a calibration pick and cannot earn relay credit.
            rows.retain_mut(|c| {
                if c.via.is_none() {
                    return false;
                }
                for (_, binding, _) in &mut c.attribution {
                    match binding {
                        PoolBinding::Relay(Some(_)) => return false,
                        PoolBinding::Relay(None) => *binding = PoolBinding::Member,
                        _ => {}
                    }
                }
                true
            });
            if rows.is_empty() {
                return;
            }
            let mut path = [None; MAX_GROUP_DEPTH];
            for (slot, name) in path.iter_mut().zip(parents.iter().copied().chain([group])) {
                *slot = Some(name);
            }
            let batch = SavedChildren {
                parents: path,
                sole: self.sole_leaf,
                rows,
            };
            let mut saved = cache.borrow_mut();
            if saved.first.is_none() {
                saved.first = Some(batch);
            } else {
                saved.rest.push(batch);
            }
        }
    }
}

impl GroupManager {
    /// Connectivity admission for exit routes and UDP-capable configured chains.
    /// Preview avoids Score membership changes, counters and trial reservations.
    pub fn routed_group_available(
        &self,
        group_name: &str,
        domain: ProbeDomain,
        family: IpVersion,
    ) -> Option<bool> {
        let entry = self.groups.get(group_name)?;
        let network = SelectionNetwork::from_probe_domain(domain);
        let udp = network == SelectionNetwork::Udp;
        if !(entry.routes || udp && self.group_has_udp_chain(group_name)) {
            return None;
        }
        let selector = if udp {
            self.route_plan_snapshot(group_name, network).0
        } else {
            None
        };
        let available = |health_family| {
            let context = ScoreSelectionContext::aggregate(network, domain, health_family);
            let (_, candidates) = self.selection_candidates_for_target(
                &entry.group,
                &context,
                (&mut Vec::new(), None),
                0,
                SelectionEffects::Preview,
                ScoreSelectionRules {
                    selector: selector.as_deref(),
                    routes: entry.routes,
                    ..Default::default()
                },
            );
            !candidates.is_empty()
        };
        Some(available(family) || (family == IpVersion::V6 && available(IpVersion::V4)))
    }

    fn capture_dial_plan<'a>(
        &'a self,
        group_name: &str,
        context: &ScoreSelectionContext,
        select: impl FnOnce(Option<&SelectorState>, Option<&mut GroupTrace>) -> ScoreSelectionPlan<'a>,
    ) -> (ScoreSelectionPlan<'a>, RouteHealthRevision) {
        let (selector, revision) = self.route_plan_snapshot(group_name, context.network);
        let mut trace = crate::runtime::flow_observation::current().map(|_| GroupTrace::default());
        let mut plan = select(selector.as_deref(), trace.as_mut());
        plan.observation = trace.map(|trace| Arc::new(trace.captured));
        (plan, revision)
    }

    /// Each candidate and its health-family fallback use the Selector state named by the revision.
    pub fn dial_plan_for_target(
        &self,
        group_name: &str,
        context: &ScoreSelectionContext,
        original: Option<&ScoreRoute>,
    ) -> (ScoreSelectionPlan<'_>, RouteHealthRevision) {
        self.dial_plan_with_routes(group_name, context, original, false, false)
    }

    #[cfg(test)]
    pub(crate) fn dial_plan_aggregate(
        &self,
        group_name: &str,
        network: SelectionNetwork,
        domain: ProbeDomain,
        family: IpVersion,
    ) -> (ScoreSelectionPlan<'_>, RouteHealthRevision) {
        let context = ScoreSelectionContext::aggregate(network, domain, family);
        self.dial_plan_for_target(group_name, &context, None)
    }

    /// Select a target for a packet dialer that can open only a node's own transport.
    pub fn node_packet_dial_plan(
        &self,
        group_name: &str,
        context: &ScoreSelectionContext,
        original: Option<&ScoreRoute>,
    ) -> (ScoreSelectionPlan<'_>, RouteHealthRevision) {
        self.dial_plan_with_routes(group_name, context, original, true, false)
    }

    pub fn dial_plan_with_routes(
        &self,
        group_name: &str,
        context: &ScoreSelectionContext,
        original: Option<&ScoreRoute>,
        node_targets_only: bool,
        speculative: bool,
    ) -> (ScoreSelectionPlan<'_>, RouteHealthRevision) {
        self.resolve_plan(
            group_name,
            context,
            original,
            node_targets_only,
            speculative,
            false,
        )
    }
    pub fn relay_plan(
        &self,
        group: &str,
        ctx: &ScoreSelectionContext,
    ) -> (ScoreSelectionPlan<'_>, RouteHealthRevision) {
        self.resolve_plan(group, ctx, None, false, false, true)
    }
    fn resolve_plan(
        &self,
        group_name: &str,
        context: &ScoreSelectionContext,
        original: Option<&ScoreRoute>,
        node_targets_only: bool,
        speculative: bool,
        relay: bool,
    ) -> (ScoreSelectionPlan<'_>, RouteHealthRevision) {
        let node_targets_only = node_targets_only && context.network == SelectionNetwork::Udp;
        self.capture_dial_plan(group_name, context, |selector, mut trace| {
            let rules = ScoreSelectionRules {
                selector,
                node_targets_only,
                packet_initial_family: node_targets_only.then_some(context.health_family),
                relay: relay && context.network == SelectionNetwork::Tcp,
                ..Default::default()
            };
            let mut select = |ctx, effects| {
                self.selection_plan_for_target_with_effects(
                    group_name,
                    ctx,
                    effects,
                    original,
                    (rules, trace.as_deref_mut()),
                )
            };
            use SelectionEffects::*;
            let effects = if speculative {
                PreviewWithHealthFallback
            } else {
                ApplyWithHealthFallback
            };
            let plan = select(context, effects);
            if !plan.entries.is_empty() || context.health_family != IpVersion::V6 {
                return plan;
            }
            let mut fallback = context.clone();
            fallback.health_family = IpVersion::V4;
            select(&fallback, if speculative { Preview } else { Apply })
        })
    }

    /// URLTest alternatives and the revision used for this retry round.
    pub fn urltest_retry_dial_plan(
        &self,
        group_name: &str,
        context: &ScoreSelectionContext,
        original: Option<&ScoreRoute>,
    ) -> (ScoreSelectionPlan<'_>, RouteHealthRevision) {
        self.capture_dial_plan(group_name, context, |selector, mut trace| {
            let Some(entry) = self.groups.get(group_name) else {
                if let Some(t) = trace.as_deref_mut() {
                    t.captured.truncated = true;
                };
                return ScoreSelectionPlan {
                    mode: SelectionPlanMode::Authoritative,
                    health_family: context.health_family,
                    entries: Vec::new(),
                    observation: None,
                };
            };
            let group = &entry.group;
            let pinned = group.policy == GroupPolicy::URLTest
                && self
                    .plan_selector_member(group, context.network, selector)
                    .is_some();
            if group.policy != GroupPolicy::URLTest || pinned {
                return GroupTrace::decision(
                    trace.as_deref_mut(),
                    group,
                    context.health_family,
                    SelectionEffects::Peek,
                    |trace| {
                        if let Some(d) = trace.and_then(GroupTrace::row) {
                            d.reason = if pinned { "pinned" } else { "not_urltest" };
                        };
                        self.score_selection_plan(
                            Vec::new(),
                            SelectionPlanMode::Authoritative,
                            context,
                            original,
                            entry.routes,
                        )
                    },
                );
            }
            GroupTrace::decision(
                trace,
                group,
                context.health_family,
                SelectionEffects::Peek,
                |mut trace| {
                    let mut visited = Vec::new();
                    let (mut candidates, _) = self.flatten_candidates_for_target(
                        group,
                        context,
                        (&mut visited, trace.as_deref_mut()),
                        0,
                        SelectionEffects::Peek,
                        ScoreSelectionRules {
                            routes: entry.routes,
                            selector,
                            ..Default::default()
                        },
                    );
                    let len = self.filter_alive_candidates(
                        &mut candidates,
                        context.probe_domain,
                        context.health_family,
                        group,
                        (&[], trace.as_deref_mut()),
                        ScoreSelectionRules {
                            routes: entry.routes,
                            ..Default::default()
                        },
                    );
                    candidates.truncate(len);
                    if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
                        d.metric = Some("sorting_latency");
                        d.tolerance_ms = None;
                        d.reason = "retry_candidates_pending";
                    };
                    let candidates = self.order_by_latency(
                        candidates,
                        context.network,
                        context.health_family,
                        (group.check_url.as_deref(), trace),
                    );
                    let root_has_exit = group.exit.is_some();
                    let mut keys = [DialKey::Node(Uuid::nil()); 3];
                    let limit = keys.len();
                    let mut accepted = 0;
                    let targets = candidates
                        .into_iter()
                        .filter_map(|mut candidate| {
                            if root_has_exit {
                                candidate.selection_chain.insert(0, group.name.as_str());
                                candidate.exit_on_path = true;
                            }
                            let (node, route) = if entry.routes {
                                self.compose_candidate_route(&candidate, context.network)?
                            } else {
                                (candidate.node, None)
                            };
                            let key = DialKey::of(node, route.as_ref());
                            if keys[..accepted].contains(&key) {
                                return None;
                            }
                            keys[accepted] = key;
                            accepted += 1;
                            if !root_has_exit {
                                candidate.selection_chain.insert(0, group.name.as_str());
                            }
                            let target = Target {
                                node,
                                route: route.map(Box::new),
                            };
                            Some((candidate, target))
                        })
                        .take(limit);
                    self.score_selection_plan_from_targets(
                        targets,
                        SelectionPlanMode::Authoritative,
                        context,
                        original,
                    )
                },
            )
        })
    }

    /// Resolve one different Score-owned TCP leaf without opening a new final edge.
    /// `final_owners` must come from the failed entry resolved by this manager.
    pub fn score_retry_plan_for_target(
        &self,
        group_name: &str,
        context: &ScoreSelectionContext,
        failed_node: Uuid,
        final_owners: &[String],
        original: &ScoreRoute,
    ) -> ScoreSelectionPlan<'_> {
        self.score_retry_dial_plan(group_name, context, failed_node, final_owners, original)
            .0
    }

    /// Score replacement and the revision used for its new selection.
    pub fn score_retry_dial_plan(
        &self,
        group_name: &str,
        context: &ScoreSelectionContext,
        failed_node: Uuid,
        final_owners: &[String],
        original: &ScoreRoute,
    ) -> (ScoreSelectionPlan<'_>, RouteHealthRevision) {
        self.capture_dial_plan(group_name, context, |selector, trace| {
            let excluded = ExcludedScoreLeaf {
                node_id: failed_node,
                final_owners,
            };
            let mut plan = self.selection_plan_for_target_with_effects(
                group_name,
                context,
                SelectionEffects::Apply,
                Some(original),
                (
                    ScoreSelectionRules {
                        excluded: Some(&excluded),
                        allow_tripped_retry: original.is_tripped_fallback(),
                        selector,
                        ..Default::default()
                    },
                    trace,
                ),
            );
            plan.entries.retain(|entry| entry.feedback.is_some());
            plan
        })
    }

    pub(super) fn score_selection_plan<'a>(
        &'a self,
        candidates: Vec<Candidate<'a>>,
        mode: SelectionPlanMode,
        context: &ScoreSelectionContext,
        original: Option<&ScoreRoute>,
        routes: bool,
    ) -> ScoreSelectionPlan<'a> {
        let targets = candidates.into_iter().filter_map(|candidate| {
            let target = if routes {
                self.routed_chain(&candidate, context.network)?
            } else {
                debug_assert!(self.dials_its_leaf(&candidate, context.network));
                Target::node(candidate.node)
            };
            Some((candidate, target))
        });
        self.score_selection_plan_from_targets(targets, mode, context, original)
    }

    fn score_selection_plan_from_targets<'a>(
        &'a self,
        targets: impl Iterator<Item = (Candidate<'a>, Target<'a>)>,
        mode: SelectionPlanMode,
        context: &ScoreSelectionContext,
        original: Option<&ScoreRoute>,
    ) -> ScoreSelectionPlan<'a> {
        let mut origin = original.map(ScoreRoute::original_id);
        // Filtered plans have no exact size, but their candidate count bounds the allocation.
        let mut entries = Vec::with_capacity(targets.size_hint().1.unwrap_or_default());
        entries.extend(targets.map(|(candidate, target)| {
            let feedback = self.score_route(
                candidate.attribution.into_iter(),
                candidate.node.id,
                context,
                &mut origin,
            );
            let selection_chain = candidate
                .selection_chain
                .into_iter()
                .map(str::to_owned)
                .collect();
            ScoreSelectionEntry {
                node: target.node,
                collapse: target.collapse(candidate.node, candidate.exit_on_path),
                route: target.route,
                feedback,
                selection_chain,
                final_owners: candidate
                    .final_owners
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            }
        }));
        ScoreSelectionPlan {
            mode,
            health_family: context.health_family,
            observation: None,
            entries,
        }
    }

    /// Target-aware, candidate-safe plan with attribution captured during
    /// recursive selection rather than recovered from the selected NodeId.
    pub fn selection_plan_for_target(
        &self,
        group_name: &str,
        context: &ScoreSelectionContext,
    ) -> ScoreSelectionPlan<'_> {
        self.capture_dial_plan(group_name, context, |selector, trace| {
            self.selection_plan_for_target_with_effects(
                group_name,
                context,
                SelectionEffects::Apply,
                None,
                (
                    ScoreSelectionRules {
                        selector,
                        ..Default::default()
                    },
                    trace,
                ),
            )
        })
        .0
    }

    fn selection_plan_for_target_with_effects<'g>(
        &'g self,
        group_name: &str,
        context: &ScoreSelectionContext,
        effects: SelectionEffects,
        original: Option<&ScoreRoute>,
        (rules, mut trace): (ScoreSelectionRules<'_, 'g>, Option<&mut GroupTrace>),
    ) -> ScoreSelectionPlan<'g> {
        let Some(entry) = self.groups.get(group_name) else {
            if let Some(t) = trace.as_deref_mut() {
                t.captured.truncated = true;
            };
            return self.score_selection_plan(
                Vec::new(),
                SelectionPlanMode::Authoritative,
                context,
                original,
                false,
            );
        };
        let (mode, candidates) = self.selection_candidates_for_entry(
            &entry.group,
            Some(&entry.idle_activity),
            context,
            (&mut Vec::new(), trace),
            0,
            effects,
            ScoreSelectionRules {
                cold_urltest: rules.excluded.is_none(),

                routes: entry.routes,
                node_targets_only: rules.node_targets_only && entry.routes,
                packet_initial_family: rules.packet_initial_family.filter(|_| entry.routes),
                ..rules
            },
        );
        self.score_selection_plan(candidates, mode, context, original, entry.routes)
    }

    pub(in crate::group) fn selection_candidates_for_target<'a>(
        &'a self,
        group: &'a Group,
        context: &ScoreSelectionContext,
        (visited, trace): (&mut Vec<&'a str>, Option<&mut GroupTrace>),
        depth: usize,
        effects: SelectionEffects,
        rules: ScoreSelectionRules<'_, 'a>,
    ) -> (SelectionPlanMode, Vec<Candidate<'a>>) {
        self.selection_candidates_for_entry(
            group,
            None,
            context,
            (visited, trace),
            depth,
            effects,
            rules,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::group) fn selection_candidates_for_entry<'a>(
        &'a self,
        group: &'a Group,
        idle_activity: Option<&'a std::sync::OnceLock<Arc<crate::alive::IdleActivitySlot>>>,
        context: &ScoreSelectionContext,
        (visited, mut trace): (&mut Vec<&'a str>, Option<&mut GroupTrace>),
        depth: usize,
        effects: SelectionEffects,
        rules: ScoreSelectionRules<'_, 'a>,
    ) -> (SelectionPlanMode, Vec<Candidate<'a>>) {
        if depth != 0
            || context.network != SelectionNetwork::Tcp
            || (rules.excluded.is_some() && !rules.allow_tripped_retry)
            || rules.tcp_fallback != TcpFallbackMode::Standard
        {
            return self.selection_candidates_once(
                (group, idle_activity),
                context,
                (visited, trace),
                depth,
                effects,
                rules,
            );
        }
        let children = std::cell::RefCell::new(ChildPicks::default());
        let rules = ScoreSelectionRules {
            children: Some(&children),
            ..rules
        };
        let cp = trace.as_deref().map(GroupTrace::checkpoint);
        let first = self.selection_candidates_once(
            (group, idle_activity),
            context,
            (visited, trace.as_deref_mut()),
            depth,
            effects,
            rules,
        );
        if !first.1.is_empty() {
            return first;
        }
        if let Some((ipv4, preflight, view)) = rules.v4_preflight(context, effects)
            && !self
                .selection_candidates_once(
                    (group, idle_activity),
                    &ipv4,
                    (visited, None),
                    depth,
                    preflight,
                    view,
                )
                .1
                .is_empty()
        {
            return first;
        }
        if let (Some(t), Some(cp)) = (trace.as_deref_mut(), cp) {
            let mut saved = children.borrow_mut();
            saved.trace_base = cp.decisions_len;
            saved.decisions = t.restore(cp);
        }
        self.selection_candidates_once(
            (group, idle_activity),
            context,
            (visited, trace),
            depth,
            effects,
            ScoreSelectionRules {
                tcp_fallback: TcpFallbackMode::TrippedFallback,
                ..rules
            },
        )
    }

    fn selection_candidates_once<'a>(
        &'a self,
        (group, idle_activity): (
            &'a Group,
            Option<&'a std::sync::OnceLock<Arc<crate::alive::IdleActivitySlot>>>,
        ),
        context: &ScoreSelectionContext,
        (visited, trace): (&mut Vec<&'a str>, Option<&mut GroupTrace>),
        depth: usize,
        effects: SelectionEffects,
        rules: ScoreSelectionRules<'_, 'a>,
    ) -> (SelectionPlanMode, Vec<Candidate<'a>>) {
        GroupTrace::decision(trace, group, context.health_family, effects, |mut trace| {
            if depth >= MAX_GROUP_DEPTH || visited.contains(&group.name.as_str()) {
                if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
                    d.reason = "resolution_limit";
                };
                return (SelectionPlanMode::Authoritative, Vec::new());
            }
            // Offering none when no route through the exit can carry UDP,
            // before any policy runs, lets a parent pick a UDP-capable sibling.
            if context.network == SelectionNetwork::Udp
                && group.exit.is_some()
                && !self.exit_offers_udp(group, visited)
            {
                if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
                    d.reason = "exit_without_udp";
                };
                return (SelectionPlanMode::Authoritative, Vec::new());
            }
            let (mut mode, mut candidates, mut ordinary) = self.normal_candidates_for_target(
                group,
                idle_activity,
                context,
                (visited, trace.as_deref_mut()),
                depth,
                effects,
                rules,
            );
            if candidates.is_empty()
                && let Some(member) = self.final_member(group)
                && rules.excluded.is_none_or(|excluded| {
                    matches!(member, GroupMember::Group(_))
                        && excluded.final_owners.contains(&group.name)
                })
            {
                ordinary = false;
                if let Some((ipv4, preflight, view)) = rules.v4_preflight(context, effects)
                    && !GroupTrace::decision(
                        trace.as_deref_mut(),
                        group,
                        ipv4.health_family,
                        preflight,
                        |trace| {
                            self.normal_candidates_for_target(
                                group,
                                idle_activity,
                                &ipv4,
                                (visited, trace),
                                depth,
                                preflight,
                                view,
                            )
                        },
                    )
                    .1
                    .is_empty()
                {
                    if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
                        d.reason = "health_family_fallback";
                    }
                    return (mode, candidates);
                }
                match member {
                    GroupMember::Node(node) => {
                        let routed = self.has_exits() && rules.routes;
                        let eligible = if routed && context.probe_domain != ProbeDomain::Tcp {
                            self.leaf_route_available(
                                node,
                                group,
                                visited,
                                context.probe_domain,
                                Some(context.health_family),
                                rules.node_targets_only,
                            )
                        } else {
                            matches!(
                                node.protocol(),
                                honk_config::types::NodeProtocol::Direct
                                    | honk_config::types::NodeProtocol::Block
                            ) || self.is_node_selectable_for_domain(
                                node.id,
                                context.probe_domain,
                                context.health_family,
                            )
                        };
                        if let Some(t) = trace.as_deref_mut() {
                            t.member(member, Some(node), Some(eligible), "final_eligibility");
                        };
                        if eligible {
                            mode = SelectionPlanMode::Authoritative;
                            candidates.push(Candidate {
                                final_owners: if context.network == SelectionNetwork::Udp
                                    && (node.chain_hops().is_some() || rules.routes)
                                {
                                    vec![group.name.as_str()]
                                } else {
                                    Vec::new()
                                },
                                ..Candidate::direct(node)
                            });
                        }
                    }
                    GroupMember::Group(final_group) => {
                        visited.push(group.name.as_str());
                        (mode, candidates) = self.selection_candidates_for_target(
                            final_group,
                            context,
                            (visited, trace.as_deref_mut()),
                            depth + 1,
                            effects,
                            ScoreSelectionRules {
                                relay: false,
                                sole_leaf: false,
                                ..rules
                            },
                        );
                        visited.pop();
                        for candidate in &mut candidates {
                            candidate.via = Some(final_group);
                            candidate.final_owners.insert(0, group.name.as_str());
                        }
                        if candidates.is_empty() {
                            if let Some(t) = trace.as_deref_mut() {
                                t.member(member, None, Some(false), "final_empty");
                            };
                        } else {
                            for candidate in &candidates {
                                if let Some(t) = trace.as_deref_mut() {
                                    t.member(
                                        candidate.member(),
                                        Some(candidate.node),
                                        Some(true),
                                        "final_candidate",
                                    );
                                };
                            }
                        }
                    }
                }
                if context.probe_domain == ProbeDomain::Tcp && self.has_exits() && rules.routes {
                    candidates.retain(|candidate| {
                        candidate.via.is_some()
                            || self.leaf_route_available(
                                candidate.node,
                                group,
                                visited,
                                context.probe_domain,
                                Some(context.health_family),
                                rules.node_targets_only,
                            )
                    });
                }
                if mode == SelectionPlanMode::ColdUrlTest && !candidates.is_empty() {
                    if let Some(t) = trace.as_deref_mut() {
                        if let Some(d) = t.row() {
                            d.reason = "final_candidates_pending";
                        }
                        t.chosen(None);
                    };
                } else {
                    if let Some(t) = trace {
                        if let Some(d) = t.row() {
                            d.reason = if candidates.is_empty() {
                                "final_unavailable"
                            } else {
                                "final_selected"
                            };
                        }
                        t.chosen(candidates.first());
                    };
                }
            }
            for candidate in &mut candidates {
                if !ordinary && group.policy == GroupPolicy::Score {
                    candidate
                        .attribution
                        .insert(0, (group.name.as_str(), PoolBinding::Exempt, false));
                }
                candidate.selection_chain.insert(0, group.name.as_str());
                candidate.exit_on_path |= group.exit.is_some();
            }
            (mode, candidates)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn normal_candidates_for_target<'a>(
        &'a self,
        group: &'a Group,
        idle_activity: Option<&'a std::sync::OnceLock<Arc<crate::alive::IdleActivitySlot>>>,
        context: &ScoreSelectionContext,
        (visited, mut trace): (&mut Vec<&'a str>, Option<&mut GroupTrace>),
        depth: usize,
        effects: SelectionEffects,
        rules: ScoreSelectionRules<'_, 'a>,
    ) -> (SelectionPlanMode, Vec<Candidate<'a>>, bool) {
        let selected_member = self.plan_selector_member(group, context.network, rules.selector);
        if let Some(member) = selected_member
            && let Some(t) = trace.as_deref_mut()
        {
            t.previous(member);
        };
        // A pinned automatic group chooses exactly like a Selector.
        let policy = if selected_member.is_some() {
            GroupPolicy::Selector
        } else {
            group.policy
        };
        if effects.applies()
            && rules.tcp_fallback != TcpFallbackMode::TrippedFallback
            && policy != GroupPolicy::Selector
        {
            self.mark_used(&group.name, idle_activity);
        }
        let ordinary_score = policy == GroupPolicy::Score;
        let (mut candidates, withdrawn) = if policy == GroupPolicy::Selector
            && let Some(GroupMember::Group(subgroup)) = selected_member
        {
            // Apply must reach the chosen child even when its committed readonly view is empty.
            visited.push(group.name.as_str());
            let candidate = self.pick_candidate_for_target(
                subgroup,
                context,
                (visited, trace.as_deref_mut()),
                depth + 1,
                effects,
                ScoreSelectionRules {
                    // A pin changes the pick, not the configured policy's scope.
                    relay: rules.relay
                        && group.policy == GroupPolicy::Selector
                        && group.exit.is_none()
                        && group.check_url.is_none(),
                    ..rules
                },
            );
            visited.pop();
            if candidate.is_none()
                && let Some(t) = trace.as_deref_mut()
            {
                t.member(
                    GroupMember::Group(subgroup),
                    None,
                    Some(false),
                    "empty_member",
                );
            };
            (
                candidate
                    .into_iter()
                    .map(|mut candidate| {
                        candidate.via = Some(subgroup);
                        candidate
                    })
                    .collect(),
                Vec::new(),
            )
        } else {
            self.flatten_candidates_for_target(
                group,
                context,
                (visited, trace.as_deref_mut()),
                depth,
                effects,
                rules,
            )
        };
        let before_filter = (!rules.node_targets_only
            && effects.prepares_score()
            && group.policy == GroupPolicy::Score
            && self.score_authority.active.load(Ordering::Acquire))
        .then(|| unique_candidate_ids(&candidates))
        .flatten();
        let len = self.filter_alive_candidates(
            &mut candidates,
            context.probe_domain,
            context.health_family,
            group,
            (visited, trace.as_deref_mut()),
            rules,
        );
        let rows = &candidates[..len];
        let health_filtered =
            before_filter.and_then(|before| removed_unique_candidates(before, rows));
        if effects.applies()
            && rules.tcp_fallback != TcpFallbackMode::TrippedFallback
            && let Some(filtered) = &health_filtered
            && let Some(shard) = self.shard(&group.name, context.network)
        {
            let mut s = shard.lock();
            if s.current(&self.score_authority) {
                s.counts.dead_filtered += filtered.len();
            }
        }
        if rows.is_empty() {
            let candidate = (rules.excluded.is_none()
                && (!rules.routes || !self.has_exits() || depth == 0 || rules.sole_leaf))
                .then(|| {
                    self.last_resort_candidate_for_target(
                        group,
                        context,
                        (visited, trace.as_deref_mut()),
                        depth,
                        effects,
                        rules,
                    )
                })
                .flatten();
            let candidate = candidate.filter(|candidate| {
                !rules.routes
                    || !self.has_exits()
                    || candidate.via.is_some()
                    || self.leaf_route_available(
                        candidate.node,
                        group,
                        visited,
                        context.probe_domain,
                        None,
                        rules.node_targets_only,
                    )
            });
            let candidate = candidate.and_then(|candidate| {
                if ordinary_score {
                    let picked = self.choose_hot(
                        std::slice::from_ref(&candidate),
                        ScoreView {
                            origins: std::slice::from_ref(&candidate),
                            tcp_fallback: rules.tcp_fallback,
                            retry: rules.excluded.is_some(),

                            ..Default::default()
                        },
                        group,
                        context,
                        (effects, trace.as_deref_mut()),
                        |_, _| false,
                    );
                    if picked.is_none()
                        && candidate.via.is_some()
                        && rules.children.is_some()
                        && rules.tcp_fallback == TcpFallbackMode::Standard
                    {
                        ScoreSelectionRules {
                            sole_leaf: true,
                            ..rules
                        }
                        .save_children(
                            visited,
                            &group.name,
                            vec![candidate],
                        );
                    }
                    picked
                } else {
                    Some(candidate)
                }
            });
            let mode =
                if candidate.is_none() && rules.cold_urltest && policy == GroupPolicy::URLTest {
                    SelectionPlanMode::ColdUrlTest
                } else {
                    SelectionPlanMode::Authoritative
                };
            if let Some(t) = trace.as_deref_mut() {
                if let Some(d) = t.row() {
                    d.reason = if candidate.is_some() {
                        "sole_tcp_leaf_last_resort"
                    } else {
                        "no_eligible_candidate"
                    };
                }
                t.chosen(candidate.as_ref());
            };
            if candidate.is_none() {
                rules.save_children(visited, &group.name, candidates);
                return (mode, Vec::new(), ordinary_score);
            }
            candidates.clear();
            candidates.extend(candidate);
            return (mode, candidates, ordinary_score);
        }
        let affinity = if context.network == SelectionNetwork::Udp
            && matches!(policy, GroupPolicy::URLTest | GroupPolicy::Fallback)
        {
            self.member_affinity(group, rows, rules.selector, context.health_family)
        } else {
            None
        };
        if rules.cold_urltest
            && policy == GroupPolicy::URLTest
            && affinity.is_none()
            && !rows.iter().any(|candidate| {
                self.node_latency(
                    candidate.node,
                    context.network,
                    context.health_family,
                    group.check_url.as_deref(),
                    candidate.sample(trace.as_deref_mut()),
                ) != Duration::MAX
            })
        {
            if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
                d.metric = Some("sorting_latency");
                d.tolerance_ms = None;
                d.reason = "cold_candidates_pending";
            };
            candidates.truncate(len);
            // Keep the full race, but lead with the incumbent within its tier.
            let lead = self.pick_urltest(
                &candidates,
                group,
                context.network,
                context.health_family,
                None,
                (SelectionEffects::Peek, None),
            );
            if let Some(i) = candidates
                .iter()
                .position(|c| Self::same_member(c.member(), lead.member()))
            {
                candidates[..=i].rotate_right(1);
            }
            if let Some(d) = trace.and_then(GroupTrace::row) {
                d.ordered(&mut candidates);
            }
            return (SelectionPlanMode::ColdUrlTest, candidates, false);
        }
        let pin_effects = if rules.node_targets_only {
            effects.peek()
        } else {
            effects
        };
        let candidate = match policy {
            GroupPolicy::Selector => {
                if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
                    d.reason = "selector_choice";
                };
                selected_member.and_then(|member| Self::pick_selector(rows, member))
            }
            GroupPolicy::URLTest => Some(self.pick_urltest(
                rows,
                group,
                context.network,
                context.health_family,
                affinity,
                (pin_effects, trace.as_deref_mut()),
            )),
            GroupPolicy::LoadBalance => {
                let index = self.pick_load_balance(
                    rows,
                    group,
                    context.network,
                    (effects, trace.as_deref_mut()),
                );
                Some(candidates.swap_remove(index))
            }
            GroupPolicy::Fallback => {
                let index = self.pick_fallback(
                    rows,
                    group,
                    context.network,
                    affinity,
                    (pin_effects, trace.as_deref_mut()),
                );
                Some(candidates.swap_remove(index))
            }
            GroupPolicy::Score => {
                let (preferred, pinned_via) = if context.network == SelectionNetwork::Udp {
                    self.score_tcp_affinity_target(group, rows, rules.selector)
                } else {
                    (None, None)
                };
                let mut view = ScoreView {
                    origins: rows,
                    health_filtered: health_filtered.as_ref(),
                    withdrawn: &withdrawn,
                    tcp_fallback: rules.tcp_fallback,
                    retry: rules.excluded.is_some(),
                    // A Selector rechecks global TCP health, not the child's URL.
                    relay: rules.relay
                        && group.exit.is_none()
                        && (depth == 0 || group.check_url.is_none())
                        && rules.excluded.is_none()
                        && rules.tcp_fallback == TcpFallbackMode::Standard,
                    preferred,
                    pinned_via,
                    ..Default::default()
                };
                let mut pool_effects = effects;
                let mut pool_context = context;
                let bootstrap;
                if rules.node_targets_only {
                    let (cold, missing) =
                        self.shard(&group.name, context.network)
                            .map_or((false, false), |s| {
                                let s = s.lock();
                                (
                                    s.hot.is_empty(),
                                    preferred.is_some_and(|p| {
                                        !s.contains(p)
                                            && s.members
                                                .get(&p)
                                                .is_some_and(|m| m.promotable(Instant::now()))
                                    }),
                                )
                            });
                    // The packet view cannot admit a representative absent from ordinary UDP.
                    let warm = !cold
                        && missing
                        && effects.applies()
                        && !view.retry
                        && context.probe_domain == ProbeDomain::DataUdp
                        && rules
                            .packet_initial_family
                            .is_none_or(|f| f == context.health_family)
                        && preferred.is_some_and(|p| {
                            rows.iter().any(|r| r.node.id == p)
                                && (context.health_family == IpVersion::V4
                                    || self.preferred_v4_data_available(
                                        group,
                                        context,
                                        (p, pinned_via),
                                        (visited, depth),
                                        rules,
                                    ))
                        });
                    bootstrap = (cold || warm).then(|| {
                        self.packet_score_bootstrap(
                            group,
                            context,
                            (visited, trace.as_deref_mut()),
                            depth,
                            rules,
                        )
                    });
                    let ordinary = bootstrap.as_ref().filter(|(_, origins)| {
                        cold || preferred.is_some_and(|p| origins.iter().any(|r| r.node.id == p))
                    });
                    if let Some((ctx, origins)) = ordinary {
                        pool_context = ctx;
                        view.origins = origins;
                    }
                    view.tcp_fallback = TcpFallbackMode::NoFallback;
                    view.commit_affinity_only = effects.applies() && !cold && ordinary.is_none();
                    pool_effects = if effects.applies() && ordinary.is_some() {
                        SelectionEffects::Apply
                    } else {
                        SelectionEffects::Peek
                    };
                }
                view.canonical = pool_context.probe_domain == ProbeDomain::DataUdp
                    && pool_context.health_family == IpVersion::V4;
                self.choose_hot(
                    rows,
                    view,
                    group,
                    context,
                    (pool_effects, trace.as_deref_mut()),
                    |p, hint| {
                        self.preferred_v4_data_available(
                            group,
                            pool_context,
                            (p, hint),
                            (visited, depth),
                            ScoreSelectionRules {
                                node_targets_only: false,
                                ..rules
                            },
                        )
                    },
                )
            }
        };
        if let Some(t) = trace.as_deref_mut() {
            t.chosen(candidate.as_ref());
        };
        if candidate.is_none()
            && let Some(d) = trace.and_then(GroupTrace::row)
        {
            d.reason = "selected_member_unavailable";
        };
        if candidate.is_none() {
            rules.save_children(visited, &group.name, candidates);
            return (SelectionPlanMode::Authoritative, Vec::new(), ordinary_score);
        }
        candidates.clear();
        candidates.extend(candidate);
        (SelectionPlanMode::Authoritative, candidates, ordinary_score)
    }

    fn preferred_v4_data_available<'a>(
        &'a self,
        group: &'a Group,
        context: &ScoreSelectionContext,
        (id, hint): (Uuid, Option<&str>),
        (ancestors, depth): (&[&'a str], usize),
        rules: ScoreSelectionRules<'_, 'a>,
    ) -> bool {
        let domain = ProbeDomain::DataUdp;
        let family = IpVersion::V4;
        let routed = rules.routes && self.has_exits();
        if !routed && !self.is_node_selectable_for_domain(id, domain, family) {
            return false;
        }
        if group.nodes.contains(&id)
            && let Some(leaf) = self.nodes.get(&id)
            && (!routed
                || self.leaf_route_available(
                    leaf,
                    group,
                    ancestors,
                    domain,
                    Some(family),
                    rules.node_targets_only,
                ))
        {
            return true;
        }
        if group.groups.is_empty() || depth + 1 >= MAX_GROUP_DEPTH {
            return false;
        }
        let mut visited = ancestors.to_vec();
        visited.push(&group.name);
        let v4 = ScoreSelectionContext {
            probe_domain: domain,
            health_family: family,
            ..context.clone()
        };
        let preview = ScoreSelectionRules {
            relay: false,
            cold_urltest: false,
            tcp_fallback: TcpFallbackMode::NoFallback,
            children: None,
            packet_initial_family: None,
            sole_leaf: false,
            ..rules
        };
        let children = group.groups.iter().map(String::as_str);
        hint.into_iter()
            .filter(|h| group.groups.iter().any(|n| n == *h))
            .chain(children.filter(|n| Some(*n) != hint))
            .any(|name| {
                let Some(child) = self.groups.get(name) else {
                    return false;
                };
                self.selection_candidates_once(
                    (&child.group, None),
                    &v4,
                    (&mut visited, None),
                    depth + 1,
                    SelectionEffects::Preview,
                    preview,
                )
                .1
                .iter()
                .any(|c| c.node.id == id)
            })
    }

    fn packet_score_bootstrap<'a>(
        &'a self,
        group: &'a Group,
        context: &ScoreSelectionContext,
        (visited, mut trace): (&mut Vec<&'a str>, Option<&mut GroupTrace>),
        depth: usize,
        rules: ScoreSelectionRules<'_, 'a>,
    ) -> (ScoreSelectionContext, Vec<Candidate<'a>>) {
        let mut ordinary = context.clone();
        ordinary.probe_domain = ProbeDomain::DataUdp;
        ordinary.health_family = rules.packet_initial_family.unwrap_or(context.health_family);
        let rules = ScoreSelectionRules {
            relay: false,
            node_targets_only: false,
            ..rules
        };
        let mut collect = |context: &ScoreSelectionContext| {
            GroupTrace::decision(
                trace.as_deref_mut(),
                group,
                context.health_family,
                SelectionEffects::Preview,
                |mut trace| {
                    let (mut candidates, _) = self.flatten_candidates_for_target(
                        group,
                        context,
                        (visited, trace.as_deref_mut()),
                        depth,
                        SelectionEffects::Preview,
                        rules,
                    );
                    let len = self.filter_alive_candidates(
                        &mut candidates,
                        context.probe_domain,
                        context.health_family,
                        group,
                        (visited, trace),
                        rules,
                    );
                    candidates.truncate(len);
                    candidates
                },
            )
        };
        let mut candidates = collect(&ordinary);
        if candidates.is_empty() && ordinary.health_family == IpVersion::V6 {
            ordinary.health_family = IpVersion::V4;
            candidates = collect(&ordinary);
        }
        (ordinary, candidates)
    }

    fn last_resort_candidate_for_target<'a>(
        &'a self,
        group: &'a Group,
        context: &ScoreSelectionContext,
        (visited, mut trace): (&mut Vec<&'a str>, Option<&mut GroupTrace>),
        depth: usize,
        effects: SelectionEffects,
        rules: ScoreSelectionRules<'_, 'a>,
    ) -> Option<Candidate<'a>> {
        if depth >= MAX_GROUP_DEPTH || visited.contains(&group.name.as_str()) {
            return None;
        }
        let selected_member =
            match self.plan_selector_member(group, context.network, rules.selector) {
                None if group.policy == GroupPolicy::Selector => return None,
                selected_member => selected_member,
            };
        let node =
            self.last_resort_tcp_leaf(group, context.probe_domain, effects, rules.selector)?;
        if group.nodes.contains(&node.id)
            && selected_member.is_none_or(
                |member| matches!(member, GroupMember::Node(selected) if selected.id == node.id),
            )
        {
            return Some(Candidate::direct(node));
        }

        visited.push(group.name.as_str());
        let candidate = group.groups.iter().find_map(|tag| {
            if selected_member.is_some_and(
                |member| !matches!(member, GroupMember::Group(selected) if selected.name == *tag),
            ) {
                return None;
            }
            let sub_entry = self.groups.get(tag)?;
            let subgroup = &sub_entry.group;
            self.pick_candidate_for_entry(
                (subgroup, tag),
                Some(&sub_entry.idle_activity),
                context,
                (visited, trace.as_deref_mut()),
                depth + 1,
                effects,
                ScoreSelectionRules {
                    relay: false,
                    sole_leaf: true,
                    ..rules
                },
            )
            .filter(|candidate| candidate.node.id == node.id)
            .map(|mut candidate| {
                candidate.via = Some(subgroup);
                candidate
            })
        });
        visited.pop();
        candidate
    }

    pub(in crate::group) fn pick_candidate_for_target<'a>(
        &'a self,
        group: &'a Group,
        context: &ScoreSelectionContext,
        (visited, trace): (&mut Vec<&'a str>, Option<&mut GroupTrace>),
        depth: usize,
        effects: SelectionEffects,
        rules: ScoreSelectionRules<'_, 'a>,
    ) -> Option<Candidate<'a>> {
        self.pick_candidate_for_entry(
            (group, &group.name),
            None,
            context,
            (visited, trace),
            depth,
            effects,
            rules,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::group) fn pick_candidate_for_entry<'a>(
        &'a self,
        (group, edge): (&'a Group, &'a str),
        idle_activity: Option<&'a std::sync::OnceLock<Arc<crate::alive::IdleActivitySlot>>>,
        context: &ScoreSelectionContext,
        (visited, mut trace): (&mut Vec<&'a str>, Option<&mut GroupTrace>),
        depth: usize,
        effects: SelectionEffects,
        rules: ScoreSelectionRules<'_, 'a>,
    ) -> Option<Candidate<'a>> {
        if rules.tcp_fallback == TcpFallbackMode::TrippedFallback
            && let Some(cache) = rules.children
        {
            let mut saved = cache.borrow_mut();
            let ChildPicks { first, rest, .. } = &mut *saved;
            let found = first.iter_mut().chain(rest).find_map(|batch| {
                if batch.sole != rules.sole_leaf
                    || !batch
                        .parents
                        .iter()
                        .copied()
                        .flatten()
                        .eq(visited.iter().copied())
                {
                    return None;
                }
                let i = batch
                    .rows
                    .iter()
                    .position(|c| std::ptr::eq(c.selection_chain[0], edge))?;
                Some(batch.rows.swap_remove(i))
            });
            if let Some(c) = found {
                if let Some(t) = trace {
                    let (r, partial) = &c.child_trace;
                    t.replay(
                        &saved.decisions[usize::from(r.start) - saved.trace_base
                            ..usize::from(r.end) - saved.trace_base],
                        *partial,
                    );
                }
                return Some(c);
            }
        }
        let start = trace
            .as_deref()
            .map_or(0, |t| t.captured.decisions.len() as u8);
        let mut candidate = self
            .selection_candidates_for_entry(
                group,
                idle_activity,
                context,
                (visited, trace.as_deref_mut()),
                depth,
                effects,
                ScoreSelectionRules {
                    cold_urltest: false,
                    ..rules
                },
            )
            .1
            .into_iter()
            .next()?;
        // Equal subgroup names can occupy distinct configured edges and consume different round-robin picks.
        candidate.selection_chain[0] = edge;
        if let Some(t) = trace {
            candidate.child_trace = (
                start..t.captured.decisions.len() as u8,
                t.captured.truncated,
            );
        }
        Some(candidate)
    }

    pub(in crate::group) fn flatten_candidates_for_target<'a>(
        &'a self,
        group: &'a Group,
        context: &ScoreSelectionContext,
        (visited, mut trace): (&mut Vec<&'a str>, Option<&mut GroupTrace>),
        depth: usize,
        effects: SelectionEffects,
        rules: ScoreSelectionRules<'_, 'a>,
    ) -> (Vec<Candidate<'a>>, Vec<&'a str>) {
        if depth >= MAX_GROUP_DEPTH || visited.contains(&group.name.as_str()) {
            return (Vec::new(), Vec::new());
        }
        visited.push(group.name.as_str());
        // Only the serving Selector or pinned member may advance nested policy
        // state.
        let sub_effects = if effects.applies()
            && (group.policy == GroupPolicy::Selector
                || self
                    .plan_selector_member(group, context.network, rules.selector)
                    .is_some())
        {
            effects.peek()
        } else {
            effects
        };
        let mut candidates: Vec<_> = group
            .nodes
            .iter()
            .filter_map(|id| {
                let Some(node) = self.nodes.get(id) else {
                    if let Some(t) = trace.as_deref_mut() {
                        t.captured.truncated = true;
                    }
                    return None;
                };
                if rules
                    .excluded
                    .is_some_and(|excluded| node.id == excluded.node_id)
                {
                    if let Some(t) = trace.as_deref_mut() {
                        t.member(
                            GroupMember::Node(node),
                            Some(node),
                            Some(false),
                            "retry_excluded",
                        );
                    }
                    return None;
                }
                Some(node)
            })
            .map(Candidate::direct)
            .collect();
        let mut withdrawn = Vec::new();
        for tag in &group.groups {
            let Some(sub_entry) = self.groups.get(tag.as_str()) else {
                if let Some(t) = trace.as_deref_mut() {
                    t.captured.truncated = true;
                };
                continue;
            };
            let subgroup = &sub_entry.group;
            if let Some(mut candidate) = self.pick_candidate_for_entry(
                (subgroup, tag),
                Some(&sub_entry.idle_activity),
                context,
                (visited, trace.as_deref_mut()),
                depth + 1,
                sub_effects,
                ScoreSelectionRules {
                    relay: false,
                    ..rules
                },
            ) {
                candidate.via = Some(subgroup);
                candidates.push(candidate);
            } else {
                if let Some(t) = trace.as_deref_mut() {
                    t.member(
                        GroupMember::Group(subgroup),
                        None,
                        Some(false),
                        "empty_member",
                    );
                };
                if !rules.node_targets_only
                    && effects.prepares_score()
                    && group.policy == GroupPolicy::Score
                    && rules.excluded.is_none()
                {
                    // A full child resolution is authoritative; a retry-only absence is not.
                    withdrawn.push(subgroup.name.as_str());
                }
            }
        }
        visited.pop();
        (candidates, withdrawn)
    }

    /// Inspect the ordinary aggregate choice without reserving validation work.
    /// An evaluated pool in backoff has coverage but no selected member.
    pub fn score_verification_for_network(
        &self,
        group_name: &str,
        network: SelectionNetwork,
    ) -> Option<(Option<String>, ScoreVerificationSnapshot)> {
        self.score_verification(group_name, network, &mut HashMap::new())
    }

    fn score_verification(
        &self,
        group_name: &str,
        network: SelectionNetwork,
        positions: &mut HashMap<Uuid, usize>,
    ) -> Option<(Option<String>, ScoreVerificationSnapshot)> {
        let entry = self.groups.get(group_name)?;
        let group = &entry.group;
        if group.policy != GroupPolicy::Score {
            return None;
        }
        let context = Self::aggregate_score_context(network);
        let (mut candidates, _) = self.flatten_candidates_for_target(
            group,
            &context,
            (&mut Vec::new(), None),
            0,
            SelectionEffects::Peek,
            ScoreSelectionRules {
                routes: entry.routes,
                ..Default::default()
            },
        );
        let len = self.filter_alive_candidates(
            &mut candidates,
            context.probe_domain,
            context.health_family,
            group,
            (&[], None),
            ScoreSelectionRules {
                routes: entry.routes,
                ..Default::default()
            },
        );
        candidates.truncate(len);
        if candidates.is_empty() {
            return None;
        }
        let udp = network == SelectionNetwork::Udp && group.tcp_udp_affinity;
        let udp_pin = udp.then(|| self.selector_member(group, network)).flatten();
        let (preferred, pinned_via) = if udp && udp_pin.is_none() {
            self.score_tcp_affinity_target(group, &candidates, None)
        } else {
            (None, None)
        };
        let s = self.shard(group_name, network)?.lock();
        if !s.current(&self.score_authority) {
            return None;
        }
        let now = Instant::now();
        let pool = if s.hot.is_empty() {
            s.pool(
                ScoreView {
                    origins: &candidates,
                    pinned_via,
                    ..Default::default()
                },
                preferred.map_or(PoolPreferred::None, PoolPreferred::Admit),
                now,
            )
        } else {
            std::borrow::Cow::Borrowed(s.hot.as_slice())
        };
        let (hot, len) = s.request_keys(&pool, &candidates, &context, now);
        let (id, used) = s.rank_with_preferred(&hot[..len], &context, now, preferred);
        let selected = match (udp_pin, id) {
            (Some(pin), _) => Some(
                candidates
                    .iter()
                    .find(|c| Self::same_member(c.member(), pin))?,
            ),
            (None, Some(id)) => Some(
                candidates
                    .iter()
                    .find(|c| c.matches_leaf(id, pinned_via.filter(|_| used)))?,
            ),
            (None, None) if len == 0 => return None,
            (None, None) => None,
        };
        let mut members: Vec<ScoreMemberCoverage> = Vec::new();
        for c in &candidates {
            let row = *positions.entry(c.node.id).or_insert_with(|| {
                let pos = members.len();
                let m = s.members.get(&c.node.id);
                let evaluated = hot[..len].contains(&c.node.id);
                let excluded = m.is_some_and(|m| !m.closed());
                members.push(ScoreMemberCoverage {
                    node_id: c.node.id,
                    via_groups: Vec::new(),
                    evaluated,
                    pending: false,
                    usable: m.is_some_and(|m| m.replied) && !excluded,
                    excluded,
                    question: if excluded {
                        ScoreEvidenceQuestion::Recovery
                    } else {
                        ScoreEvidenceQuestion::None
                    },
                });
                pos
            });
            if let Some(via) = c.via
                && !members[row].via_groups.contains(&via.name)
            {
                members[row].via_groups.push(via.name.clone());
            }
        }
        let (next_action, question, wait_reason) = if selected.is_none() {
            (
                ScoreValidationAction::Backoff,
                ScoreEvidenceQuestion::Recovery,
                ScoreWaitReason::Backoff,
            )
        } else {
            (
                ScoreValidationAction::None,
                ScoreEvidenceQuestion::None,
                ScoreWaitReason::None,
            )
        };
        Some((
            selected.map(|c| c.tag().to_owned()),
            ScoreVerificationSnapshot {
                state: if selected
                    .and_then(|c| s.members.get(&c.node.id))
                    .is_some_and(|m| m.replied)
                {
                    ScoreVerificationState::ObservedUsable
                } else {
                    ScoreVerificationState::Provisional
                },
                next_action,
                question,
                wait_reason,
                challengers: Vec::new(),
                candidate_count: members.len(),
                evaluated_count: len,
                pending_count: 0,
                members,
                health_family: context.health_family,
                network,
                target_family: None,
                target_specific: false,
            },
        ))
    }

    /// Read retained switch and member evidence even when neither network has an eligible winner.
    pub fn score_runtime_telemetry(&self, group_name: &str, now: Instant) -> ScoreRuntimeTelemetry {
        let mut report = ScoreRuntimeTelemetry::default();
        let Some((nodes, shards)) = self
            .groups
            .get(group_name)
            .and_then(|g| Some((&g.group.nodes, g.score.as_ref()?)))
        else {
            return report;
        };
        let networks = [SelectionNetwork::Tcp, SelectionNetwork::Udp];
        report.verification = networks.into_iter().find_map(|net| {
            self.score_verification(group_name, net, &mut report.positions)
                .map(|(_, v)| v)
        });
        // Coverage occupies the first positions; append configured leaves filtered out of ranking.
        for &id in nodes {
            let next = report.positions.len();
            report.positions.entry(id).or_insert(next);
        }
        report.members.resize(report.positions.len(), None);
        let report_net = report
            .verification
            .as_ref()
            .map_or(SelectionNetwork::Tcp, |v| v.network);
        for (net, shard) in networks.into_iter().zip(shards) {
            let s = shard.lock();
            report.budgets[net.slot()] = s.budget_counters();
            if s.current(&self.score_authority) {
                s.project_telemetry(&mut report, report_net, now);
            }
        }
        report
    }

    pub fn score_verification_counters(
        &self,
        group: &str,
        network: SelectionNetwork,
    ) -> ScoreVerificationCounters {
        self.shard(group, network)
            .map(|s| s.lock().coverage)
            .unwrap_or_default()
    }
    pub fn score_budget_counters(
        &self,
        group: &str,
        network: SelectionNetwork,
    ) -> ScoreBudgetCounters {
        self.shard(group, network)
            .map(|s| s.lock().budget_counters())
            .unwrap_or_default()
    }

    fn aggregate_score_context(network: SelectionNetwork) -> ScoreSelectionContext {
        ScoreSelectionContext::aggregate(
            network,
            match network {
                SelectionNetwork::Tcp => ProbeDomain::Tcp,
                SelectionNetwork::Udp => ProbeDomain::DataUdp,
            },
            IpVersion::V4,
        )
    }

    /// Aggregate winner used by display/control surfaces.
    pub fn get_score_selection_for_network(
        &self,
        group_name: &str,
        network: SelectionNetwork,
    ) -> Option<String> {
        let entry = self.groups.get(group_name)?;
        let context = Self::aggregate_score_context(network);
        let mut visited = Vec::new();
        self.pick_candidate_for_target(
            &entry.group,
            &context,
            (&mut visited, None),
            0,
            SelectionEffects::Peek,
            ScoreSelectionRules {
                routes: entry.routes,
                ..Default::default()
            },
        )
        .map(|candidate| candidate.tag().to_owned())
    }
}

#[test]
fn child_replay_skips_calibration_picks_and_strips_relay_credit() {
    let leaf = honk_config::node::Node::default();
    let group = Group::default();
    let cache = std::cell::RefCell::new(ChildPicks::default());
    let rules = ScoreSelectionRules {
        children: Some(&cache),
        ..Default::default()
    };
    let rows = [Some(7), None].map(|token| {
        let mut c = Candidate::direct(&leaf);
        c.via = Some(&group);
        c.attribution
            .push(("child", PoolBinding::Relay(token), false));
        c
    });
    rules.save_children(&[], "root", rows.into());
    let saved = cache.borrow();
    let replay = &saved.first.as_ref().unwrap().rows;
    assert_eq!(replay.len(), 1, "calibration pick must be resolved again");
    assert_eq!(
        replay[0].attribution,
        [("child", PoolBinding::Member, false)]
    );
}
