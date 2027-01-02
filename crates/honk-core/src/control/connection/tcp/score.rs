use super::*;
use honk_outbound::group::DialKey;

pub(super) fn tcp_relay_score_outcome(error: &anyhow::Error) -> crate::group::ScoreOutcome {
    if error.is::<relay::ClientIoError>() {
        crate::group::ScoreOutcome::Cancelled
    } else {
        crate::group::ScoreOutcome::from_error(error)
    }
}

pub(super) fn tcp_score_context(
    target: SocketAddr,
    domain: Option<&str>,
    health_family: IpVersion,
) -> crate::group::ScoreSelectionContext {
    let target_family = if target.is_ipv6() {
        IpVersion::V6
    } else {
        IpVersion::V4
    };
    crate::group::ScoreSelectionContext {
        network: SelectionNetwork::Tcp,
        probe_domain: ProbeDomain::Tcp,
        target_family: Some(target_family),
        health_family,
        target: Some(match domain {
            Some(domain) => crate::group::ScoreTarget::domain(domain, target.port()),
            None => target.into(),
        }),
    }
}

/// Keep the first row for each dial path, in selection order. TCP uses at most three.
pub(super) fn retain_tcp_candidates(
    rows: &mut Vec<ResolvedCandidate>,
    limit: usize,
    excluded: Option<DialKey>,
) {
    let mut kept = 0;
    for i in 0..rows.len() {
        let key = rows[i].target.key();
        if Some(key) == excluded || rows[..kept].iter().any(|row| row.target.key() == key) {
            continue;
        }
        rows.swap(kept, i);
        kept += 1;
        if kept == limit {
            break;
        }
    }
    rows.truncate(kept);
}

pub(super) fn timeout_started_score_reporters(
    reporters: Vec<(crate::observe::meter::CoreFlowMeter, bool)>,
    shutdown: bool,
) {
    for (reporter, routed) in reporters {
        reporter.finish(if shutdown {
            crate::group::ScoreOutcome::Shutdown
        } else if routed {
            crate::group::ScoreOutcome::RouteFailure
        } else {
            crate::group::ScoreOutcome::Timeout
        });
    }
}

pub(super) const COLD_URLTEST_STAGGER: Duration = Duration::from_millis(200);

pub(super) fn tcp_release(index: usize, cold: bool) -> Duration {
    if cold {
        COLD_URLTEST_STAGGER * index as u32
    } else {
        Duration::ZERO
    }
}
