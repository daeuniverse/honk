//! Only admitted recording or Score feedback needs live transfer accounting.

use std::sync::Arc;

use honk_outbound::group::ScoreReporter;
use honk_outbound::proxy::PacketRejection;
use honk_outbound::{AmbiguousKind, FaultOrigin, LocalRefusal};

use super::flows::FlowGuard;
use super::flows::record::FlowError;

pub(crate) const fn flow_error_from_origin(origin: FaultOrigin) -> Option<FlowError> {
    match origin {
        FaultOrigin::Clean { .. } => None,
        FaultOrigin::ClientDisconnect | FaultOrigin::Shutdown => Some(FlowError::Cancelled),
        FaultOrigin::PolicyBlock => Some(FlowError::PolicyBlock),
        FaultOrigin::LocalRefusal {
            kind: LocalRefusal::Packet(PacketRejection::Cancelled),
        } => Some(FlowError::Cancelled),
        FaultOrigin::LocalRefusal { .. } => Some(FlowError::LocalRefusal),
        FaultOrigin::TargetFault => Some(FlowError::TargetFault),
        FaultOrigin::Ambiguous {
            kind: AmbiguousKind::Timeout,
            ..
        } => Some(FlowError::DialTimeout),
        FaultOrigin::RouteFault { .. }
        | FaultOrigin::NodeFault { .. }
        | FaultOrigin::Ambiguous { .. } => Some(FlowError::DialFailed),
    }
}

#[derive(Clone)]
pub(crate) struct CoreFlowMeter {
    pub(crate) score: Option<ScoreReporter>,
    flow: Option<Arc<FlowGuard>>,
}

impl CoreFlowMeter {
    pub(crate) fn assemble(
        score: Option<ScoreReporter>,
        flow: Option<Arc<FlowGuard>>,
    ) -> Option<Self> {
        (score.is_some() || flow.is_some()).then_some(Self { score, flow })
    }

    pub(crate) fn accepted_send(&self) {
        if let Some(flow) = &self.flow {
            flow.accepted_send();
        }
    }

    pub(crate) fn transfer(&self, upload: u64, download: u64) {
        if let Some(score) = &self.score {
            if upload != 0 {
                score.tx(upload);
            }
            if download != 0 {
                score.rx(download);
            }
        }
        if upload != 0 {
            self.accepted_send();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_outbound::group::ExitCollapse;
    use honk_outbound::group::ScoreOutcome;
    use honk_outbound::proxy::DialFailureScope;
    use honk_outbound::{FaultPhase, HealthEffect};
    use std::time::{Duration, Instant};

    // Kept off the relay path until an observer consumes directional samples.
    #[derive(Debug, PartialEq, Eq)]
    struct DirectionalRate {
        tx_bps: Option<u64>,
        rx_bps: Option<u64>,
    }

    struct ByteWindow {
        window_start: Instant,
        tx: u64,
        rx: u64,
    }

    impl ByteWindow {
        fn new(now: Instant) -> Self {
            Self {
                window_start: now,
                tx: 0,
                rx: 0,
            }
        }

        fn record(&mut self, tx: u64, rx: u64, now: Instant) -> Option<DirectionalRate> {
            self.tx = self.tx.saturating_add(tx);
            self.rx = self.rx.saturating_add(rx);
            self.try_flush(now)
        }

        fn try_flush(&mut self, now: Instant) -> Option<DirectionalRate> {
            const MIN_THROUGHPUT_BYTES: u64 = 65_536;
            let elapsed = now.saturating_duration_since(self.window_start);
            if elapsed < Duration::from_secs(1) || self.tx.max(self.rx) < MIN_THROUGHPUT_BYTES {
                return None;
            }
            let nanos = elapsed.as_nanos();
            let rate = |bytes: u64| {
                (bytes >= MIN_THROUGHPUT_BYTES).then(|| {
                    let bps = (u128::from(bytes) * 1_000_000_000) / nanos;
                    u64::try_from(bps).unwrap_or(u64::MAX)
                })
            };
            let sample = DirectionalRate {
                tx_bps: rate(self.tx),
                rx_bps: rate(self.rx),
            };
            *self = Self::new(now);
            Some(sample)
        }
    }

    #[test]
    fn byte_window_size_and_directional_thresholds() {
        assert_eq!(
            std::mem::size_of::<ByteWindow>(),
            std::mem::size_of::<Instant>() + 16
        );
        let t0 = Instant::now();
        let mut window = ByteWindow::new(t0);
        // Combined TX+RX >= 64KiB must NOT trigger when neither direction hits 64KiB.
        assert_eq!(
            window.record(40_000, 40_000, t0 + Duration::from_secs(2)),
            None
        );
        // Sub-second duration must NOT trigger even above 64KiB.
        let mut fast = ByteWindow::new(t0);
        assert_eq!(
            fast.record(100_000, 0, t0 + Duration::from_millis(500)),
            None
        );
        // Single-direction >= 64KiB at >= 1s reports only the active direction.
        let sample = fast
            .record(0, 0, t0 + Duration::from_secs(1))
            .expect("directional window flushes");
        assert_eq!(sample.tx_bps, Some(100_000));
        assert_eq!(sample.rx_bps, None);
        // Window resets cleanly so terminal totals are never re-added.
        assert_eq!(fast.try_flush(t0 + Duration::from_secs(2)), None);
    }

    #[test]
    fn lazy_meter_is_none_for_unrecorded_non_score_flows() {
        assert!(CoreFlowMeter::assemble(None, None).is_none());
    }

    #[test]
    fn nine_variant_fault_origin_projects_symmetrically() {
        assert_eq!(
            FaultOrigin::Clean { had_reply: false }.bare_health_effect(),
            HealthEffect::None
        );
        assert_eq!(
            FaultOrigin::Clean { had_reply: true }.bare_health_effect(),
            HealthEffect::TrafficSuccess
        );
        assert_eq!(
            flow_error_from_origin(FaultOrigin::TargetFault),
            Some(FlowError::TargetFault)
        );
        assert_eq!(
            FaultOrigin::TargetFault.to_score_outcome(),
            ScoreOutcome::TargetFailure
        );
        assert_eq!(
            FaultOrigin::TargetFault.bare_health_effect(),
            HealthEffect::None
        );
        let hol = FaultOrigin::LocalRefusal {
            kind: LocalRefusal::SlowConsumerHol,
        };
        assert_eq!(hol.to_score_outcome(), ScoreOutcome::Rejected);
        assert_eq!(hol.bare_health_effect(), HealthEffect::None);
        assert_eq!(flow_error_from_origin(hol), Some(FlowError::LocalRefusal));

        let shared = FaultOrigin::NodeFault { episode: Some(42) };
        assert_eq!(
            shared.to_score_outcome(),
            ScoreOutcome::SharedNodeFailure(42)
        );
        assert_eq!(
            shared.bare_health_effect(),
            HealthEffect::TrafficFailure { episode: Some(42) }
        );
        assert_eq!(flow_error_from_origin(shared), Some(FlowError::DialFailed));

        let route = FaultOrigin::RouteFault {
            scope: DialFailureScope::Hop(1),
            collapse: ExitCollapse::None,
        };
        assert_eq!(route.to_score_outcome(), ScoreOutcome::RouteFailure);
        assert_eq!(route.bare_health_effect(), HealthEffect::None);

        let timeout = FaultOrigin::Ambiguous {
            phase: FaultPhase::PreSetup,
            kind: AmbiguousKind::Timeout,
        };
        assert_eq!(timeout.to_score_outcome(), ScoreOutcome::Timeout);
        assert_eq!(
            flow_error_from_origin(timeout),
            Some(FlowError::DialTimeout)
        );
        assert_eq!(
            timeout.bare_health_effect(),
            HealthEffect::TrafficFailure { episode: None }
        );

        assert_eq!(
            FaultOrigin::ClientDisconnect.to_score_outcome(),
            ScoreOutcome::Cancelled
        );
        assert_eq!(
            FaultOrigin::Shutdown.to_score_outcome(),
            ScoreOutcome::Shutdown
        );
        assert_eq!(
            flow_error_from_origin(FaultOrigin::PolicyBlock),
            Some(FlowError::PolicyBlock)
        );
    }
}
