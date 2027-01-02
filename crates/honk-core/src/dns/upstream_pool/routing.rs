use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use honk_config::node::Node;
use honk_config::types::{DnsProtocol, NodeProtocol};
use honk_outbound::alive::{IpVersion, ProbeDomain, RouteHealthRevision, RouteHealthStamp};
use honk_outbound::group::{
    GroupManager, OwnedTarget, ScoreRoute, ScoreSelectionContext, ScoreSelectionEntry, ScoreTarget,
    SelectionNetwork,
};
use honk_outbound::proxy::PacketRejection;
use honk_outbound::runtime::flow_observation;
use tracing::debug;

use super::UpstreamPool;
use super::entries::UpstreamEntry;
use crate::dns::transport::{RouteExchange, RouteFailures, TcpRouteExchange};
use crate::observe::flows::dns as observation;
use crate::observe::vocab::RoutingSource;
use crate::routing::ConnectionInfo;

fn policy_block(reason: &'static str) -> anyhow::Error {
    crate::observe::flows::dns::decision("rejected", Some("policy_block"));
    anyhow::Error::new(PacketRejection::Policy).context(reason)
}

impl UpstreamEntry {
    pub(super) fn check_explicit_block(&self) -> anyhow::Result<()> {
        if self
            .outbound
            .as_deref()
            .is_some_and(|tag| tag.eq_ignore_ascii_case("block"))
        {
            return Err(policy_block(
                "DNS upstream outbound 'block' rejected the dial",
            ));
        }
        Ok(())
    }
}

pub(super) struct DnsDialRoute {
    pub(super) target: SocketAddr,
    /// The selected node or route; `None` dials direct.
    /// Keep two full proxy configurations out of the executor's per-attempt future.
    pub(super) node: Option<Box<OwnedTarget>>,
    pub(super) feedback: Option<ScoreRoute>,
    pub(super) score_retry: Option<ScoreRetryContext>,
    pub(super) observation: Option<crate::observe::flows::record::OutboundAttempt>,
    health: Option<SelectedRouteHealth>,
}

pub(super) struct ScoreRetryContext {
    manager: Arc<GroupManager>,
    group: String,
    health_family: IpVersion,
    final_owners: Vec<String>,
    routing_source: RoutingSource,
    evaluation_id: Option<String>,
}

struct SelectedRouteHealth {
    manager: Arc<GroupManager>,
    group: String,
    family: IpVersion,
    revision: RouteHealthRevision,
}

impl DnsDialRoute {
    pub(super) fn has_route_health(&self) -> bool {
        self.health.is_some()
    }

    pub(super) fn report_failure(
        &self,
        error: &anyhow::Error,
        stamp: Option<RouteHealthStamp>,
        failures: &mut RouteFailures,
    ) {
        if let Some(stamp) = stamp
            && let Some(RouteExchange::Tcp(mut tcp)) =
                self.route_exchange(DnsProtocol::Tcp, failures)
        {
            tcp.report_failure(error, stamp);
        }
    }

    pub(super) fn route_exchange<'a>(
        &'a self,
        protocol: DnsProtocol,
        reported_failures: &'a mut RouteFailures,
    ) -> Option<RouteExchange<'a>> {
        let target = self.node.as_deref()?;
        let Some(health) = self.health.as_ref() else {
            return (target.uses_route_evidence()
                || matches!(protocol, DnsProtocol::Quic | DnsProtocol::H3)
                    && target.node.resolved_chain_hops().is_some())
            .then_some(RouteExchange::Packet(target));
        };
        Some(RouteExchange::Tcp(TcpRouteExchange {
            manager: &health.manager,
            group: &health.group,
            family: health.family,
            revision: health.revision,
            target,
            reported_failures,
        }))
    }
}

#[derive(Default)]
struct SelectedLeaf {
    node: Option<OwnedTarget>,
    feedback: Option<ScoreRoute>,
    health: Option<SelectedRouteHealth>,
    path: observation::SelectionPath,
    final_owners: Vec<String>,
}

impl SelectedLeaf {
    fn explicit(node: &Node) -> anyhow::Result<Self> {
        if node.protocol() == NodeProtocol::Block {
            return Err(policy_block("DNS upstream outbound selected block"));
        }
        Ok(Self {
            node: Some(OwnedTarget::node(node.clone())),
            ..Self::default()
        })
    }

    fn from_entry(
        manager: &Arc<GroupManager>,
        group: &str,
        mut entry: ScoreSelectionEntry<'_>,
        network: SelectionNetwork,
        family: IpVersion,
        revision: RouteHealthRevision,
        selections: &[crate::observe::flows::record::Selection],
    ) -> Self {
        let final_owners = std::mem::take(&mut entry.final_owners);
        let selected = crate::control::reload::ResolvedCandidate::from_entry(manager, entry);
        let dialed = selected.target;
        Self {
            path: observation::selection_path(
                selections,
                &selected.selection_chain,
                &dialed,
                family,
            ),
            health: (network == SelectionNetwork::Tcp && dialed.uses_route_evidence()).then(|| {
                SelectedRouteHealth {
                    manager: Arc::clone(manager),
                    group: group.to_owned(),
                    family,
                    revision,
                }
            }),
            node: Some(dialed),
            feedback: selected.feedback,
            final_owners,
        }
    }

    fn into_route(
        self,
        target: SocketAddr,
        outbound: &str,
        routing_source: RoutingSource,
        evaluation_id: Option<String>,
        retry_manager: Option<&Arc<GroupManager>>,
    ) -> DnsDialRoute {
        let score_retry = match (retry_manager, &self.feedback) {
            (Some(manager), Some(score)) if score.context().network == SelectionNetwork::Tcp => {
                Some(ScoreRetryContext {
                    manager: Arc::clone(manager),
                    group: outbound.to_owned(),
                    health_family: score.context().health_family,
                    final_owners: self.final_owners,
                    routing_source,
                    evaluation_id: evaluation_id.clone(),
                })
            }
            _ => None,
        };
        DnsDialRoute {
            observation: observation::outbound_evidence(
                outbound,
                routing_source,
                evaluation_id,
                self.node.as_ref(),
                target,
                self.path,
            ),
            target,
            node: self.node.map(Box::new),
            feedback: self.feedback,
            health: self.health,
            score_retry,
        }
    }
}

pub(super) fn target_context(entry: &UpstreamEntry, target: SocketAddr) -> ScoreSelectionContext {
    // Health gate and score bucket follow the carrier the dial actually
    // exercises: proxied udp:// is pooled TCP-DNS (never real UDP through
    // the node), while DoQ/DoH3 run QUIC over the leaf's PacketTransport.
    // Direct dials never reach this context.
    let (network, probe_domain) = match entry.protocol {
        DnsProtocol::Udp => (SelectionNetwork::Tcp, ProbeDomain::Tcp),
        DnsProtocol::Quic | DnsProtocol::H3 => (SelectionNetwork::Udp, ProbeDomain::DataUdp),
        DnsProtocol::Tcp | DnsProtocol::Tls | DnsProtocol::Https => {
            (SelectionNetwork::Tcp, ProbeDomain::Tcp)
        }
    };
    let family = if target.is_ipv4() {
        IpVersion::V4
    } else {
        IpVersion::V6
    };
    ScoreSelectionContext {
        network,
        probe_domain,
        target_family: Some(family),
        health_family: family,
        target: Some(if entry.endpoint.host.parse::<IpAddr>().is_ok() {
            ScoreTarget::from(target)
        } else {
            ScoreTarget::domain(&entry.endpoint.host, target.port())
        }),
    }
}

fn select_group_leaf_for_target(
    group_manager: &Arc<GroupManager>,
    outbound: &str,
    entry: &UpstreamEntry,
    target: SocketAddr,
    original: Option<&ScoreRoute>,
    speculative: bool,
) -> anyhow::Result<Option<SelectedLeaf>> {
    if group_manager.get_group_policy(outbound).is_none() {
        return Ok(None);
    }
    let context = target_context(entry, target);
    let select = || {
        group_manager.dial_plan_with_routes(
            outbound,
            &context,
            original,
            matches!(entry.protocol, DnsProtocol::Quic | DnsProtocol::H3),
            speculative,
        )
    };
    let (plan, revision) = match flow_observation::current() {
        Some(observer) => observer.sync_scope(select),
        None => select(),
    };
    let selections = observation::selection_evaluated(plan.observation.as_deref());
    let family = plan.health_family;
    let Some(selected) = plan.entries.into_iter().next() else {
        if speculative {
            return Err(honk_outbound::group::SpeculativeIneligible.into());
        }
        return Ok(None);
    };
    if selected.node.protocol() == NodeProtocol::Block {
        return Err(policy_block("DNS outbound group selected block"));
    }
    Ok(Some(SelectedLeaf::from_entry(
        group_manager,
        outbound,
        selected,
        context.network,
        family,
        revision,
        &selections,
    )))
}

impl UpstreamPool {
    pub(super) fn resolve_score_retry_route(
        &self,
        entry: &UpstreamEntry,
        failed: &DnsDialRoute,
        original: &ScoreRoute,
    ) -> anyhow::Result<Option<DnsDialRoute>> {
        if !original.is_current() {
            return Err(PacketRejection::Cancelled.into());
        }
        let (Some(retry), Some(failed_target)) = (&failed.score_retry, &failed.node) else {
            return Ok(None);
        };
        let mut context = target_context(entry, failed.target);
        context.health_family = retry.health_family;
        let select = || {
            retry.manager.score_retry_dial_plan(
                &retry.group,
                &context,
                failed_target.selected_member().0,
                &retry.final_owners,
                original,
            )
        };
        let (plan, revision) = match flow_observation::current() {
            Some(observer) => observer.sync_scope(select),
            None => select(),
        };
        let selections = observation::selection_evaluated(plan.observation.as_deref());
        for candidate in plan.entries {
            if candidate.node.protocol() == NodeProtocol::Block {
                continue;
            }
            let leaf = SelectedLeaf::from_entry(
                &retry.manager,
                &retry.group,
                candidate,
                context.network,
                plan.health_family,
                revision,
                &selections,
            );
            if leaf
                .node
                .as_ref()
                .is_some_and(|dialed| dialed.key() != failed_target.key())
            {
                return Ok(Some(leaf.into_route(
                    failed.target,
                    &retry.group,
                    retry.routing_source,
                    retry.evaluation_id.clone(),
                    None,
                )));
            }
        }
        Ok(None)
    }

    fn resolve_outbound_for_target(
        &self,
        outbound: &str,
        entry: &UpstreamEntry,
        target: SocketAddr,
        original: Option<&ScoreRoute>,
        manager: Option<&Arc<GroupManager>>,
        speculative: bool,
    ) -> anyhow::Result<SelectedLeaf> {
        if outbound.eq_ignore_ascii_case("direct") {
            return Ok(SelectedLeaf::default());
        }

        if let Some(group_manager) = manager {
            if let Some(selected) = select_group_leaf_for_target(
                group_manager,
                outbound,
                entry,
                target,
                original,
                speculative,
            )? {
                return Ok(selected);
            }
            if group_manager.get_group_policy(outbound).is_some() {
                return Ok(SelectedLeaf::default());
            }
        }

        if let Some(node) = self.nodes.iter().find(|node| node.name == outbound) {
            return SelectedLeaf::explicit(node);
        }
        // Only a GroupManager routes through an exit, so without one an exit
        // group resolves to no node rather than to its bare first member.
        if self.published.get().is_none()
            && let Some(group) = self.groups.iter().find(|group| group.name == outbound)
            && group.exit.is_none()
            && let Some(node) = group
                .nodes
                .iter()
                .find_map(|id| self.nodes.iter().find(|node| node.id == *id))
        {
            return SelectedLeaf::explicit(node);
        }
        debug!("DNS outbound '{}' resolved to no node", outbound);
        Ok(SelectedLeaf::default())
    }
    #[cfg(test)]
    pub(super) async fn resolve_dial_route(
        &self,
        entry: &UpstreamEntry,
    ) -> anyhow::Result<DnsDialRoute> {
        let target = self.resolve_upstream_addr(entry).await?;
        self.resolve_dial_route_for_address(entry, target, None, false)
            .await
    }

    pub(super) async fn resolve_dial_route_for_address(
        &self,
        entry: &UpstreamEntry,
        target: SocketAddr,
        original: Option<&ScoreRoute>,
        speculative: bool,
    ) -> anyhow::Result<DnsDialRoute> {
        entry.check_explicit_block()?;
        let pinned_groups = self.group_manager_snapshot.read().clone();
        let pinned_router = entry
            .outbound
            .is_none()
            .then(|| self.traffic_router_snapshot.read().clone())
            .flatten();
        let live = self
            .published
            .get()
            .filter(|_| {
                (entry.outbound.is_none() && pinned_router.is_none())
                    || (pinned_groups.is_none()
                        && !entry
                            .outbound
                            .as_deref()
                            .is_some_and(|tag| tag.eq_ignore_ascii_case("direct")))
            })
            .map(|handle| {
                handle
                    .upgrade()
                    .ok_or(honk_outbound::proxy::PacketRejection::Cancelled)
            })
            .transpose()?;
        let manager = pinned_groups
            .as_ref()
            .or_else(|| live.as_ref().map(|g| &g.group_manager));
        let retry_manager = manager.filter(|_| !speculative);
        if let Some(tag) = entry.outbound.as_deref() {
            let selected = self.resolve_outbound_for_target(
                tag,
                entry,
                target,
                original,
                manager,
                speculative,
            )?;
            if selected.node.is_none() && !tag.eq_ignore_ascii_case("direct") {
                crate::observe::flows::dns::decision("rejected", Some("no_available_outbound"));
                anyhow::bail!("DNS upstream outbound '{tag}' has no available node");
            }
            debug!(
                "DNS dial leaf (forced -> {}): {:?}",
                tag,
                selected
                    .node
                    .as_ref()
                    .map(|target| target.node.name.as_str())
            );
            return Ok(selected.into_route(
                target,
                tag,
                RoutingSource::Forced,
                None,
                retry_manager,
            ));
        }

        let host_is_ip = entry.endpoint.host.parse::<IpAddr>().is_ok();
        let protocol = match entry.protocol {
            DnsProtocol::Udp | DnsProtocol::Quic | DnsProtocol::H3 => "udp",
            DnsProtocol::Tcp | DnsProtocol::Tls | DnsProtocol::Https => "tcp",
        };
        let connection = ConnectionInfo {
            domain: (!host_is_ip).then(|| entry.endpoint.host.clone()),
            dst_ip: target.ip(),
            dst_port: target.port(),
            src_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            src_port: 0,
            protocol,
            process_name: None,
            mac: None,
            dscp: None,
        };
        #[cfg(test)]
        {
            let pause = self.routing_pause.lock().take();
            if let Some((entered, release)) = pause {
                entered.notify_one();
                release.notified().await;
            }
        }
        let router = pinned_router
            .as_ref()
            .or_else(|| live.as_ref().map(|g| &g.router));
        let (outbound_name, evaluation_id) = if let Some(router) = router {
            crate::observe::flows::dns::route_upstream(router, &connection)
        } else {
            debug!("DNS dial leaf (no traffic router): direct");
            return Ok(SelectedLeaf::default().into_route(
                target,
                "direct",
                RoutingSource::Builtin,
                None,
                None,
            ));
        };
        debug!(
            "DNS dial route: {} {}:{} (host={}) l4={} → outbound '{}'",
            entry.endpoint.host,
            target.ip(),
            target.port(),
            entry.endpoint.host,
            protocol,
            outbound_name
        );
        if outbound_name.eq_ignore_ascii_case("block") {
            return Err(policy_block("DNS dial route selected block"));
        }
        if outbound_name.eq_ignore_ascii_case("direct") {
            return Ok(SelectedLeaf::default().into_route(
                target,
                &outbound_name,
                RoutingSource::Evaluation,
                evaluation_id,
                None,
            ));
        }
        let selected = self.resolve_outbound_for_target(
            &outbound_name,
            entry,
            target,
            original,
            manager,
            speculative,
        )?;
        if selected.node.is_none() {
            crate::observe::flows::dns::decision("rejected", Some("no_available_outbound"));
            anyhow::bail!(
                "DNS dial route selected outbound '{outbound_name}' but no leaf node is available"
            );
        }
        debug!(
            "DNS dial leaf (routed via {}): {:?}",
            outbound_name,
            selected
                .node
                .as_ref()
                .map(|target| target.node.name.as_str())
        );
        Ok(selected.into_route(
            target,
            &outbound_name,
            RoutingSource::Evaluation,
            evaluation_id,
            retry_manager,
        ))
    }

    #[cfg(test)]
    pub(super) async fn resolve_dial_leaf(
        &self,
        entry: &UpstreamEntry,
    ) -> anyhow::Result<Option<Node>> {
        Ok(self
            .resolve_dial_route(entry)
            .await?
            .node
            .map(|target| target.node))
    }

    #[cfg(test)]
    pub(crate) async fn selected_dial_context_for_test(
        &self,
        upstream: &str,
        target: SocketAddr,
    ) -> anyhow::Result<crate::dns::transport::DialContext> {
        let entry = &self.entries[upstream];
        let route = self
            .resolve_dial_route_for_address(entry, target, None, false)
            .await?;
        self.dial_context(entry, route.node.as_deref(), route.target)
    }
}
