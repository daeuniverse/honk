//! Only admitted recording or Score feedback needs live transfer accounting.

use std::sync::Arc;

use honk_outbound::group::{ScoreFlow, ScoreOutcome, ScoreRoute};
use honk_outbound::proxy::PacketRejection;
use honk_outbound::{AmbiguousKind, FaultOrigin, LocalRefusal};
use parking_lot::Mutex;
use std::time::{Duration, Instant};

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

struct Progress {
    flow: Option<ScoreFlow>,
    setup: Option<Instant>,
    first_tx: Option<Instant>,
    last_rx: Option<Instant>,
    had_reply: bool,
    window: ByteWindow,
    sampled: bool,
}
#[derive(Clone)]
pub struct CoreFlowMeter {
    score: Option<Arc<Mutex<Progress>>>,
    flow: Option<Arc<FlowGuard>>,
}
impl CoreFlowMeter {
    pub(crate) fn admit(route: &ScoreRoute) -> Result<Self, PacketRejection> {
        let now = Instant::now();
        let flow = route.admit(now)?;
        Ok(Self {
            score: Some(Arc::new(Mutex::new(Progress {
                flow: Some(flow),
                setup: None,
                first_tx: None,
                last_rx: None,
                had_reply: false,
                window: ByteWindow::new(now),
                sampled: false,
            }))),
            flow: None,
        })
    }
    pub(crate) fn assemble(score: Option<Self>, flow: Option<Arc<FlowGuard>>) -> Option<Self> {
        if let Some(mut meter) = score {
            meter.flow = flow;
            Some(meter)
        } else {
            flow.map(|flow| Self {
                score: None,
                flow: Some(flow),
            })
        }
    }
    #[cfg(test)]
    pub(crate) fn confirmed_reply(&self) -> bool {
        self.score.as_ref().is_some_and(|p| p.lock().had_reply)
    }
    pub(crate) fn has_score(&self) -> bool {
        self.score.is_some()
    }
    pub(crate) fn origin(&self) -> ScoreRoute {
        self.score
            .as_ref()
            .unwrap()
            .lock()
            .flow
            .as_ref()
            .unwrap()
            .origin()
    }
    pub(crate) fn accepted_send(&self) {
        if let Some(f) = &self.flow {
            f.accepted_send();
        }
    }
    pub(crate) fn setup_succeeded(&self) {
        if let Some(p) = &self.score {
            p.lock().setup.get_or_insert_with(Instant::now);
        }
    }
    pub(crate) fn fresh_dial(&self, rtt: Duration) {
        if let Some(p) = &self.score
            && let Some(f) = &p.lock().flow
        {
            f.fresh_dial(rtt, Instant::now());
        }
    }
    pub(crate) fn tx(&self, n: u64) {
        self.transfer(n, 0);
    }
    pub(crate) fn rx(&self, n: u64) {
        self.transfer(0, n);
    }
    pub(crate) fn transfer(&self, tx: u64, rx: u64) {
        if self.has_score() && (tx != 0 || rx != 0) {
            self.transfer_at(tx, rx, Instant::now());
        }
        if tx != 0 {
            self.accepted_send();
        }
    }
    pub(crate) fn transfer_at(&self, tx: u64, rx: u64, now: Instant) {
        if let Some(p) = &self.score {
            p.lock().transfer(tx, rx, None, now);
        }
    }
    pub(crate) fn tx_completed(&self, tx: u64, start: Instant) {
        if let Some(p) = &self.score {
            let mut p = p.lock();
            p.transfer(tx, 0, Some(start), Instant::now());
        }
    }
    pub(crate) fn finish(&self, outcome: ScoreOutcome) {
        let Some(s) = &self.score else { return };
        let mut p = s.lock();
        let now = Instant::now();
        p.flush(0, 0, now);
        if let Some(f) = p.flow.take() {
            f.finish(outcome, p.setup.is_some(), p.had_reply, now);
        }
    }
    pub(crate) fn discard(&self) {
        if let Some(s) = &self.score {
            s.lock().flow.take();
        }
    }
}
impl Progress {
    fn transfer(&mut self, tx: u64, rx: u64, start: Option<Instant>, now: Instant) {
        let Some(f) = &self.flow else { return };
        if rx > 0 {
            self.last_rx = Some(now);
        }
        let first = tx > 0 && self.first_tx.is_none();
        let valid_start = start.filter(|s| *s <= now);
        if first {
            self.first_tx = Some(valid_start.unwrap_or(now));
        }
        let reply = if rx > 0 && self.first_tx.is_some_and(|at| at <= now) {
            Some(now)
        } else if first {
            valid_start.and_then(|s| self.last_rx.filter(|at| s <= *at && *at <= now))
        } else {
            None
        };
        if !self.had_reply
            && let Some(at) = reply
            && self.setup.is_some_and(|setup| setup <= at)
        {
            self.had_reply = true;
            f.replied(at);
        }
        self.flush(tx, rx, now);
    }
    fn flush(&mut self, tx: u64, rx: u64, now: Instant) {
        if let Some(f) = &self.flow
            && self.setup.is_some()
            && let Some(sample) = self.window.record(tx, rx, now)
        {
            f.rate([sample.tx_bps, sample.rx_bps], !self.sampled, now);
            self.sampled = true;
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
