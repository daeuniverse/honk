use crate::observe::meter::CoreFlowMeter;
use std::{error::Error, sync::Arc};

use honk_outbound::{
    alive::{
        AliveDialerSet, IpVersion, ProbeDomain, RouteHealthRevision, UdpBareReply, UdpHopRole,
        UdpProofOutcome, UdpRouteAdmission,
    },
    group::{ExitCollapse, GroupManager, OwnedTarget, ScoreOutcome},
    proxy::DialFailureScope,
    runtime::OutboundRuntimeRegistry,
};

pub(in crate::control) struct UdpTrafficEvidence {
    manager: Arc<GroupManager>,
    generation: Arc<OutboundRuntimeRegistry>,
    kind: EvidenceKind,
}

enum EvidenceKind {
    Route {
        admission: UdpRouteAdmission,
        leaf_hops: usize,
        collapse: ExitCollapse,
    },
    Bare(UdpBareReply),
}

impl UdpTrafficEvidence {
    pub(in crate::control) fn capture_route(
        manager: &Arc<GroupManager>,
        generation: &Arc<OutboundRuntimeRegistry>,
        target: &OwnedTarget,
        selection_chain: &[String],
        final_owners: &[String],
        revision: RouteHealthRevision,
        family: IpVersion,
    ) -> Option<Self> {
        let admission = manager.capture_udp_route(
            target,
            selection_chain,
            final_owners,
            revision,
            ProbeDomain::DataUdp,
            family,
        )?;
        let leaf_hops = match target.route() {
            Some(route) => route.leaf_hops(),
            None => target.node.resolved_chain_hops().map_or(
                usize::from(target.collapse == ExitCollapse::Member),
                <[_]>::len,
            ),
        };
        Some(Self {
            manager: Arc::clone(manager),
            generation: Arc::clone(generation),
            kind: EvidenceKind::Route {
                admission,
                leaf_hops,
                collapse: target.collapse,
            },
        })
    }

    pub(in crate::control) fn capture_bare(
        manager: &Arc<GroupManager>,
        generation: &Arc<OutboundRuntimeRegistry>,
        node: uuid::Uuid,
        family: IpVersion,
    ) -> Option<Self> {
        let proof = manager.capture_udp_bare_reply(node, family)?;
        Some(Self {
            manager: Arc::clone(manager),
            generation: Arc::clone(generation),
            kind: EvidenceKind::Bare(proof),
        })
    }

    pub(in crate::control) fn is_route(&self) -> bool {
        matches!(self.kind, EvidenceKind::Route { .. })
    }

    pub(in crate::control) fn current(&self) -> bool {
        match &self.kind {
            EvidenceKind::Route { admission, .. } => {
                !self.generation.is_shutdown() && self.manager.udp_route_current(admission)
            }
            EvidenceKind::Bare(_) => true,
        }
    }

    pub(in crate::control) fn publish_score(
        evidence: Option<&Self>,
        reporter: &CoreFlowMeter,
        publish: impl FnOnce(&CoreFlowMeter),
    ) {
        if let Some(Self {
            manager,
            generation,
            kind: EvidenceKind::Route { admission, .. },
        }) = evidence
        {
            manager.with_udp_score_authority(admission, |current| {
                if current && !generation.is_shutdown() {
                    publish(reporter);
                } else {
                    reporter.discard();
                }
            });
        } else {
            publish(reporter);
        }
    }

    pub(super) fn depends_on(
        &self,
        node: uuid::Uuid,
        domain: ProbeDomain,
        family: IpVersion,
        role: UdpHopRole,
    ) -> bool {
        if self.generation.is_shutdown() {
            return false;
        }
        let depends = match &self.kind {
            EvidenceKind::Route { admission, .. } => {
                admission.depends_on(node, domain, family, role)
            }
            EvidenceKind::Bare(proof) => proof.depends_on(node, domain, family, role),
        };
        depends && self.manager.udp_hop_down(node, domain, family, role)
    }

    pub(in crate::control) fn report_failure(&self, error: &(dyn Error + 'static)) {
        if let EvidenceKind::Route { admission, .. } = &self.kind
            && !self.generation.is_shutdown()
        {
            self.manager.report_udp_route_failure(admission, error);
        }
    }

    pub(super) fn settle_reply<'a>(
        evidence: Option<&'a Self>,
        alive: &'a AliveDialerSet,
        node: uuid::Uuid,
        family: IpVersion,
    ) -> impl FnOnce() + 'a {
        use UdpProofOutcome::*;
        let heartbeat = || alive.settle_available_traffic(node, ProbeDomain::DataUdp, family);
        let proof = match evidence {
            None => AlreadyConsumed(heartbeat()),
            Some(e) => match &e.kind {
                EvidenceKind::Bare(proof) => e.manager.settle_udp_bare_reply(
                    proof,
                    || !e.generation.is_shutdown(),
                    heartbeat,
                ),
                EvidenceKind::Route { admission, .. } if !e.generation.is_shutdown() => e
                    .manager
                    .settle_udp_route_reply(admission)
                    .map_or(Stale, Applied),
                _ => Stale,
            },
        };
        move || match proof {
            Applied(notifications) => notifications.notify(),
            AlreadyConsumed(Some(notify)) => notify(),
            AlreadyConsumed(None) | Stale => (),
        }
    }

    pub(in crate::control) fn score_failure(
        &self,
        outcome: ScoreOutcome,
        scope: DialFailureScope,
    ) -> ScoreOutcome {
        let EvidenceKind::Route {
            leaf_hops,
            collapse,
            ..
        } = self.kind
        else {
            return outcome;
        };
        honk_outbound::fault::score_dial_failure(outcome, scope, collapse, Some(leaf_hops))
    }
}
