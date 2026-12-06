//! Process-local group identities bound to a configuration revision.

use std::{collections::HashMap, sync::Arc};

use honk_config::{
    Config,
    group::{Group, GroupPolicy},
};
use honk_outbound::group::{GroupManager, GroupMember, SelectionNetwork};
use parking_lot::RwLock;
use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(crate) struct CatalogIdentity {
    pub(crate) revision: String,
    pub(crate) groups: HashMap<String, String>,
}

impl CatalogIdentity {
    pub(crate) fn group_name(&self, group_id: &str) -> Option<&str> {
        self.groups
            .iter()
            .find(|(_, id)| id.as_str() == group_id)
            .map(|(name, _)| name.as_str())
    }
}

pub(crate) struct Catalog {
    identity: RwLock<Arc<CatalogIdentity>>,
}

impl Catalog {
    pub(crate) fn new(config: &Config) -> Self {
        Self {
            identity: RwLock::new(Self::prepare_identity(config, None)),
        }
    }

    #[cfg(test)]
    pub(crate) fn install(&self, config: &Config) {
        self.install_prepared(self.prepare(config));
    }

    pub(crate) fn prepare(&self, config: &Config) -> Arc<CatalogIdentity> {
        Self::prepare_identity(config, Some(&self.identity.read()))
    }

    /// The configuration publisher installs the same identity bound to its DNS runtime.
    pub(crate) fn install_prepared(&self, identity: Arc<CatalogIdentity>) {
        *self.identity.write() = identity;
    }

    fn prepare_identity(
        config: &Config,
        previous: Option<&Arc<CatalogIdentity>>,
    ) -> Arc<CatalogIdentity> {
        let effective = GroupManager::effective_groups(&config.groups);
        let revision = config_revision(config, &effective);
        if let Some(identity) = previous.filter(|id| id.revision == revision) {
            return Arc::clone(identity);
        }
        let groups = effective
            .keys()
            .map(|name| {
                let id = previous
                    .and_then(|id| id.groups.get(name))
                    .cloned()
                    .unwrap_or_else(|| Uuid::new_v4().to_string());
                (name.clone(), id)
            })
            .collect();
        Arc::new(CatalogIdentity { revision, groups })
    }

    pub(crate) fn snapshot(&self) -> Arc<CatalogIdentity> {
        self.identity.read().clone()
    }
}

/// The URL a group's health check probes; later comma entries are literal
/// fallback addresses, not part of the URL.
pub(crate) fn check_url(group: &Group) -> Option<String> {
    honk_config::check::decode_health_http_target(group.check_url.as_deref()?)
        .ok()
        .map(|target| probed_url(&target))
}

/// A single check URL in the form GET reports and PATCH writes.
pub(crate) fn normalized_check_url(value: &str) -> Option<String> {
    honk_config::check::decode_http_check_target(value, false)
        .ok()
        .map(|target| probed_url(&target))
}

fn probed_url(target: &honk_config::check::HttpCheckTarget) -> String {
    format!(
        "{}://{}{}",
        if target.is_https() { "https" } else { "http" },
        target.authority(),
        target.request_target()
    )
}

/// Only URLTest switches on latency; other policies have no tolerance to report,
/// and a URLTest group that sets none inherits `global.check_tolerance`.
pub(crate) fn tolerance(group: &Group) -> Option<u64> {
    (group.policy == honk_config::group::GroupPolicy::URLTest && group.own.tolerance)
        .then_some(group.tolerance)
}

/// Null when the group leaves it to the default.
pub(crate) fn interrupt_connections(group: &Group) -> Option<bool> {
    group
        .own
        .interrupt_connections
        .then_some(group.interrupt_connections)
}

pub(crate) fn revision_for(config: &Config) -> String {
    config_revision(config, &GroupManager::effective_groups(&config.groups))
}

fn config_revision(config: &Config, groups: &HashMap<String, Group>) -> String {
    let nodes: HashMap<_, _> = config.nodes.iter().map(|node| (node.id, node)).collect();
    let mut ordered: Vec<_> = groups.values().collect();
    ordered.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    let mut hash = DigestWriter(Sha256::new());
    let rows = ordered.iter().copied().map(|g| {
        let mut filters: Vec<_> = g.filters.iter().collect();
        filters.sort_unstable();
        filters.dedup();
        (
            &g.name,
            &g.icon,
            g.policy.as_str(),
            Array(
                g.nodes
                    .iter()
                    .filter_map(|id| nodes.get(id).map(|n| (n.id, &n.name))),
            ),
            Array(g.groups.iter().filter(|name| groups.contains_key(*name))),
            filters,
            &g.default,
            &g.final_outbound,
            &g.exit,
            check_url(g),
            g.check_interval,
            tolerance(g),
            g.idle_timeout,
            interrupt_connections(g),
        )
    });
    serde_json::to_writer(&mut hash, &Array(rows)).expect("catalog values serialize");
    crate::configuration::encode_digest(&hash.0.finalize())
}

struct Array<I>(I);
impl<I: Iterator<Item: Serialize> + Clone> Serialize for Array<I> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.clone())
    }
}

struct DigestWriter(Sha256);
impl std::io::Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn member_id(member: GroupMember<'_>, identity: &CatalogIdentity) -> Option<String> {
    match member {
        GroupMember::Node(node) => Some(node.id.to_string()),
        GroupMember::Group(group) => identity.groups.get(&group.name).cloned(),
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SelectionSource {
    Override,
    Runtime,
    Health,
    Policy,
}

#[derive(Debug, Serialize)]
pub(crate) struct MemberSelection {
    pub(crate) member_id: String,
    resolved_leaf_node_id: Option<String>,
    source: SelectionSource,
}

#[derive(Debug, Serialize)]
pub(crate) struct RuntimeSelection {
    tcp: Option<MemberSelection>,
    udp: Option<MemberSelection>,
}

/// A group's current `{tcp, udp}` selections, `null` where none is formed.
pub(crate) fn runtime_selection(
    manager: &GroupManager,
    identity: &CatalogIdentity,
    group_name: &str,
) -> RuntimeSelection {
    let group = manager.group(group_name);
    let [tcp, udp] = [SelectionNetwork::Tcp, SelectionNetwork::Udp]
        .map(|n| group.and_then(|g| selection(manager, g, n, identity)));
    RuntimeSelection { tcp, udp }
}

pub(crate) fn selection(
    manager: &GroupManager,
    group: &Group,
    network: SelectionNetwork,
    identity: &CatalogIdentity,
) -> Option<MemberSelection> {
    let choice = manager.peek_selection(&group.name, network)?;
    Some(MemberSelection {
        member_id: member_id(choice.member, identity)?,
        resolved_leaf_node_id: choice.leaf.map(|node| node.id.to_string()),
        source: match group.policy {
            _ if manager.has_override(&group.name, network) => SelectionSource::Override,
            GroupPolicy::Selector => SelectionSource::Runtime,
            GroupPolicy::URLTest => SelectionSource::Health,
            _ => SelectionSource::Policy,
        },
    })
}

#[cfg(test)]
pub(crate) mod tests;
