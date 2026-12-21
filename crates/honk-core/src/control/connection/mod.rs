pub(in crate::control) fn score_runtime_outcome(
    generation: &honk_outbound::runtime::OutboundRuntimeRegistry,
    error: &anyhow::Error,
) -> crate::group::ScoreOutcome {
    if generation.is_shutdown() {
        crate::group::ScoreOutcome::Shutdown
    } else {
        crate::group::ScoreOutcome::from_error(error)
    }
}
fn overall_dial_timeout(connect_timeout: std::time::Duration) -> std::time::Duration {
    connect_timeout
        .saturating_mul(4)
        .max(std::time::Duration::from_secs(10))
}

pub(in crate::control) fn report_dial_failure_origin_if_current(
    generation: &honk_outbound::runtime::OutboundRuntimeRegistry,
    alive_set: &honk_outbound::alive::AliveDialerSet,
    node_id: uuid::Uuid,
    domain: honk_outbound::alive::ProbeDomain,
    ipver: honk_outbound::alive::IpVersion,
    error: &anyhow::Error,
) {
    if generation.is_shutdown() {
        return;
    }
    let origin = honk_outbound::FaultOrigin::from_error(error, honk_outbound::FaultPhase::PreSetup);
    if let honk_outbound::HealthEffect::TrafficFailure { episode } = origin.bare_health_effect() {
        alive_set.apply_signal(honk_outbound::alive::HealthSignal::BareDialFailure(
            node_id, domain, ipver, episode,
        ));
    }
}

pub(in crate::control) mod handoff;
#[cfg(test)]
pub(super) use handoff::TcpFlowKey;
pub(super) use handoff::TcpFlowPins;
pub(crate) use handoff::build_tuples_key;

mod context;

pub(in crate::control) mod observation;

#[cfg(all(feature = "embedded", packet_datapath))]
pub(super) use context::is_virtual_dns_ip;
pub(super) use context::{ConnectionGuard, ControlPlaneHandle};

mod tcp;
pub(super) use tcp::BareTcp;
#[cfg(all(test, feature = "rprx"))]
pub(crate) use tcp::relay_kernel_fixture;

mod udp;
pub(super) use udp::log_udp_blocked;

pub(in crate::control) mod routing;

#[cfg(test)]
pub(in crate::control) use routing::{RealityOutcome, domain_reality_outcome};
