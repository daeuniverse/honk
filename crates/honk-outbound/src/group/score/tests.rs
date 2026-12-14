use super::*;
use honk_config::group::{Group, GroupPolicy};
use honk_config::node::Node;
mod attribution;
mod exit_retry;
mod pool_admission;
mod selection;
mod simulation;

fn node(name: &str) -> Node {
    Node {
        id: Uuid::new_v5(&honk_config::node::NODE_ID_NAMESPACE, name.as_bytes()),
        name: name.into(),
        ..Default::default()
    }
}

fn group(name: &str, nodes: &[Node]) -> Group {
    Group {
        id: Uuid::new_v4(),
        name: name.into(),
        policy: GroupPolicy::Score,
        nodes: nodes.iter().map(|node| node.id).collect(),
        ..Default::default()
    }
}

fn group_with_children(name: &str, nodes: &[Node], groups: &[&str]) -> Group {
    Group {
        id: Uuid::new_v4(),
        name: name.into(),
        policy: GroupPolicy::Score,
        nodes: nodes.iter().map(|node| node.id).collect(),
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        ..Default::default()
    }
}

fn selector_with_children(name: &str, nodes: &[Node], groups: &[&str]) -> Group {
    Group {
        policy: GroupPolicy::Selector,
        ..group_with_children(name, nodes, groups)
    }
}

fn context(host: &str, family: IpVersion) -> ScoreSelectionContext {
    ScoreSelectionContext {
        network: SelectionNetwork::Tcp,
        probe_domain: ProbeDomain::Tcp,
        target_family: Some(family),
        health_family: IpVersion::V4,
        target: Some(ScoreTarget::domain(host, 443)),
    }
}
