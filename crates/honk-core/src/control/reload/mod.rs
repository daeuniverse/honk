use super::*;
use honk_outbound::alive::RouteHealthRevision;
use honk_outbound::group::{
    OwnedTarget, ScoreRoute, ScoreSelectionEntry, ScoreSelectionPlan, Target,
};
mod connectivity;
mod dns;
mod fingerprint;
mod policy;
mod subscription;
pub(crate) mod transaction;
mod warm;
pub(in crate::control) use warm::WarmTask;

pub(in crate::control) use fingerprint::{
    declaring_sources_replaced, dns_routing_state_reusable, effective_config_unchanged,
    routing_state_reusable, subscription_nodes_unchanged,
};
pub(crate) use policy::{LogFiles, StartupDowngrades, restart_required_fields};
#[cfg(test)]
pub(in crate::control) use policy::{RestartField, restart_required_changes};

#[cfg(test)]
pub(in crate::control) use warm::{
    SelectorWarmResources, run_udp_warm_dispatches, selector_warm_candidates, udp_warm_candidates,
    warm_selector_candidate,
};

#[cfg(test)]
pub(in crate::control) use subscription::config_with_subscription_nodes;

pub(in crate::control) use connectivity::{
    OutboundHealthIndex, build_outbound_id_map, extend_route_health_dependencies,
    group_check_url_registrations, group_connectivity_snapshot, group_datapath_alive,
    health_registrations, idle_group_registrations, initial_route_connectivity,
    install_interrupt_callback, install_selector_warm_callback, open_group_connectivity,
    publish_group_connectivity, publish_group_probe_state,
};
#[cfg(test)]
pub(in crate::control) use connectivity::{interrupt_captured_owners, sync_health_check_nodes};

#[derive(Clone, Copy, Debug, Default)]
pub(in crate::control) enum OutboundConstraint {
    #[default]
    Any,
    Group,
    Node(uuid::Uuid),
    Unavailable,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedCandidate {
    pub(crate) target: OwnedTarget,
    pub(crate) feedback: Option<ScoreRoute>,
    pub(crate) selection_chain: Vec<String>,
    pub(super) final_owners: Vec<String>,
}

impl ResolvedCandidate {
    pub(crate) fn from_entry(manager: &GroupManager, entry: ScoreSelectionEntry<'_>) -> Self {
        let mut target = manager.own_target(Target {
            node: entry.node,
            route: entry.route,
        });
        target.collapse = entry.collapse;
        Self {
            target,
            feedback: entry.feedback,
            selection_chain: entry.selection_chain,
            final_owners: entry.final_owners,
        }
    }

    pub(super) fn unscored(target: OwnedTarget) -> Self {
        Self {
            selection_chain: vec![target.node.name.clone()],
            target,
            feedback: None,
            final_owners: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ResolvedScorePlan {
    pub(super) mode: honk_outbound::group::SelectionPlanMode,
    pub(super) candidates: Vec<ResolvedCandidate>,
    pub(super) health_family: IpVersion,
    pub(super) route_revision: RouteHealthRevision,
    pub(super) observation: Option<Arc<honk_outbound::group::observation::SelectionObservation>>,
}

fn own_score_plan(
    group_manager: &GroupManager,
    (plan, route_revision): (ScoreSelectionPlan<'_>, RouteHealthRevision),
) -> ResolvedScorePlan {
    ResolvedScorePlan {
        mode: plan.mode,
        candidates: plan
            .entries
            .into_iter()
            .map(|entry| ResolvedCandidate::from_entry(group_manager, entry))
            .collect(),
        health_family: plan.health_family,
        route_revision,
        observation: plan.observation,
    }
}

pub(super) fn resolve_urltest_retry_dial_plan(
    group_manager: &GroupManager,
    outbound_name: &str,
    context: &honk_outbound::group::ScoreSelectionContext,
    original: Option<&honk_outbound::group::ScoreRoute>,
) -> ResolvedScorePlan {
    own_score_plan(
        group_manager,
        group_manager.urltest_retry_dial_plan(outbound_name, context, original),
    )
}

pub(super) fn resolve_score_retry_plan_for_target(
    group_manager: &GroupManager,
    outbound_name: &str,
    context: &honk_outbound::group::ScoreSelectionContext,
    failed_node: uuid::Uuid,
    final_owners: &[String],
    original: &honk_outbound::group::ScoreRoute,
) -> ResolvedScorePlan {
    own_score_plan(
        group_manager,
        group_manager.score_retry_dial_plan(
            outbound_name,
            context,
            failed_node,
            final_owners,
            original,
        ),
    )
}

pub(super) fn resolve_outbound_plan_for_target(
    config: &Config,
    group_manager: &GroupManager,
    outbound_name: &str,
    context: &honk_outbound::group::ScoreSelectionContext,
    constraint: OutboundConstraint,
) -> ResolvedScorePlan {
    if matches!(constraint, OutboundConstraint::Group) {
        return resolve_group_outbound_plan_for_target(group_manager, outbound_name, context);
    }
    let authoritative = |node: Option<Node>, health_family, route_revision| ResolvedScorePlan {
        mode: honk_outbound::group::SelectionPlanMode::Authoritative,
        candidates: node
            .into_iter()
            .map(|node| ResolvedCandidate::unscored(OwnedTarget::node(node)))
            .collect(),
        health_family,
        route_revision,
        observation: None,
    };
    if match constraint {
        OutboundConstraint::Unavailable => true,
        OutboundConstraint::Node(id) => !config.nodes.iter().any(|node| node.id == id),
        OutboundConstraint::Any | OutboundConstraint::Group => false,
    } {
        return authoritative(None, context.health_family, RouteHealthRevision::default());
    }
    if matches!(constraint, OutboundConstraint::Any)
        && let Some(node) = config.builtin_node(outbound_name)
    {
        return authoritative(
            Some(node),
            context.health_family,
            RouteHealthRevision::default(),
        );
    }
    if let Some(node) = config.nodes.iter().find(|node| match constraint {
        OutboundConstraint::Any => node.name == outbound_name,
        OutboundConstraint::Group => false,
        OutboundConstraint::Node(id) => node.id == id,
        OutboundConstraint::Unavailable => false,
    }) {
        let health_family = if group_manager.is_node_selectable_for_domain(
            node.id,
            context.probe_domain,
            context.health_family,
        ) {
            Some(context.health_family)
        } else if context.health_family == IpVersion::V6
            && group_manager.is_node_selectable_for_domain(
                node.id,
                context.probe_domain,
                IpVersion::V4,
            )
        {
            Some(IpVersion::V4)
        } else {
            None
        };
        let revision = if context.network == honk_outbound::group::SelectionNetwork::Udp
            && node.protocol() == NodeProtocol::Chain
            && health_family.is_some()
        {
            group_manager.udp_node_revision(node)
        } else {
            RouteHealthRevision::default()
        };
        return authoritative(
            health_family.map(|_| node.clone()),
            health_family.unwrap_or(context.health_family),
            revision,
        );
    }
    if !config
        .groups
        .iter()
        .any(|group| group.name == outbound_name)
    {
        return authoritative(
            Some(Config::builtin_direct_node()),
            context.health_family,
            RouteHealthRevision::default(),
        );
    }
    resolve_group_outbound_plan_for_target(group_manager, outbound_name, context)
}

pub(super) fn resolve_group_outbound_plan_for_target(
    group_manager: &GroupManager,
    group_name: &str,
    context: &honk_outbound::group::ScoreSelectionContext,
) -> ResolvedScorePlan {
    own_score_plan(
        group_manager,
        group_manager.dial_plan_for_target(group_name, context, None),
    )
}
