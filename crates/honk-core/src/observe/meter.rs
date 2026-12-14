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

const MIN_THROUGHPUT_BYTES: u64 = 65_536;
const MIN_WINDOW: Duration = Duration::from_secs(1);
const HALF_WINDOW: Duration = Duration::from_millis(500);
const MIN_HALF_BYTES: u64 = 4096;
const MIN_PROGRESS_BYTES: u64 = 1024;
const MAX_IDLE_GAP: Duration = Duration::from_secs(2);
const MAX_WINDOW: Duration = Duration::from_secs(8);

#[derive(Clone, Copy)]
struct DirWindow {
    start: Instant,
    last_bulk: Instant,
    max_gap: Duration,
    since_bulk: u64,
    head: u64,
    tail: u64,
    pending: Option<(u64, Instant)>,
}

impl DirWindow {
    fn seed(bytes: u64, now: Instant, pending: Option<(u64, Instant)>) -> Self {
        Self {
            start: now,
            last_bulk: now,
            max_gap: Duration::ZERO,
            since_bulk: if bytes < MIN_PROGRESS_BYTES { bytes } else { 0 },
            head: bytes,
            tail: 0,
            pending,
        }
    }

    fn total(&self) -> u64 {
        self.head.saturating_add(self.tail)
    }

    fn is_bulk_active(&self, now: Instant) -> bool {
        let total = self.total();
        now.saturating_duration_since(self.last_bulk) <= MAX_IDLE_GAP
            && (total >= MIN_THROUGHPUT_BYTES
                || total >= MIN_HALF_BYTES
                    && now.saturating_duration_since(self.start) < MIN_WINDOW)
    }

    fn record(&mut self, bytes: u64, now: Instant) -> Option<u64> {
        if bytes == 0 {
            return None;
        }
        let gap = now.saturating_duration_since(self.last_bulk);
        let age = now.saturating_duration_since(self.start);
        if self.total() == 0
            || now >= self.last_bulk
                && (gap > MAX_IDLE_GAP
                    || age > MAX_WINDOW
                    || age >= HALF_WINDOW && self.head < MIN_HALF_BYTES)
        {
            *self = Self::seed(bytes, now, self.pending);
            return None;
        }
        self.since_bulk = self.since_bulk.saturating_add(bytes);
        if self.since_bulk >= MIN_PROGRESS_BYTES {
            self.last_bulk = self.last_bulk.max(now);
            self.max_gap = self.max_gap.max(gap);
            self.since_bulk = 0;
        }
        let part = if age < HALF_WINDOW {
            &mut self.head
        } else {
            &mut self.tail
        };
        *part = part.saturating_add(bytes);
        let elapsed = self.last_bulk.saturating_duration_since(self.start);
        let total = self.total();
        if elapsed < MIN_WINDOW {
            return None;
        }
        if total < MIN_THROUGHPUT_BYTES {
            if elapsed >= MAX_WINDOW {
                *self = Self::seed(bytes, now, self.pending);
            }
            return None;
        }
        // Two bursts separated by a pause aren't sustained traffic.
        if self.max_gap.saturating_mul(2) > elapsed {
            return None;
        }
        if self.tail < total / 8 {
            *self = Self::seed(bytes, now, self.pending);
            return None;
        }
        let rate = u128::from(total) * 1_000_000_000 / elapsed.as_nanos();
        *self = Self::seed(0, self.last_bulk, self.pending);
        Some(u64::try_from(rate).unwrap_or(u64::MAX))
    }
}

struct ByteWindow([DirWindow; 2]);

impl ByteWindow {
    fn new(now: Instant) -> Self {
        Self([DirWindow::seed(0, now, None); 2])
    }

    fn record(&mut self, tx: u64, rx: u64, now: Instant) -> Option<[Option<u64>; 2]> {
        if tx == 0 && rx == 0 {
            return None;
        }
        let [up, down] = &mut self.0;
        let rates = [up.record(tx, now), down.record(rx, now)];
        if rates == [None; 2] && up.pending.is_none() && down.pending.is_none() {
            return None;
        }
        self.pair(rates, now)
    }

    fn pair(&mut self, mut rates: [Option<u64>; 2], now: Instant) -> Option<[Option<u64>; 2]> {
        for i in 0..2 {
            let peer = &self.0[1 - i];
            let wait = rates[1 - i].is_none() && peer.pending.is_none() && peer.is_bulk_active(now);
            let pending = &mut self.0[i].pending;
            if let Some(rate) = rates[i] {
                // A second completed window must not wait again for a silent peer.
                if pending.take().is_none() && wait {
                    *pending = Some((rate, now));
                    return None;
                }
            } else if let Some((rate, _)) =
                pending.take_if(|(_, at)| !wait || now.saturating_duration_since(*at) >= MIN_WINDOW)
            {
                rates[i] = Some(rate);
            }
        }
        (rates != [None; 2]).then_some(rates)
    }
}

struct Progress {
    flow: Option<ScoreFlow>,
    setup: Option<Instant>,
    dial_open: Option<Duration>,
    empty_fin: Option<bool>,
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
                dial_open: None,
                empty_fin: None,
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
    pub(crate) fn setup_succeeded_tcp(&self, elapsed: Duration, fresh: bool) {
        if let Some(p) = &self.score {
            let mut p = p.lock();
            p.setup = Some(Instant::now());
            p.dial_open = fresh.then_some(elapsed);
            p.empty_fin = Some(false);
        }
    }
    pub(crate) fn upstream_eof(&self) {
        if let Some(p) = &self.score {
            let mut p = p.lock();
            p.empty_fin = p
                .empty_fin
                .map(|_| p.first_tx.is_some() && p.last_rx.is_none());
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
            p.lock().transfer(tx, rx, (tx != 0, rx != 0), None, now);
        }
    }
    pub(crate) fn datagram_rx(&self, rx: u64) {
        if let Some(p) = &self.score {
            let now = Instant::now();
            p.lock().transfer(0, rx, (false, true), None, now);
        }
    }
    pub(crate) fn datagram_tx(&self, tx: u64, start: Option<Instant>) {
        if let Some(p) = &self.score {
            p.lock()
                .transfer(tx, 0, (true, false), start, Instant::now());
        }
    }
    pub(crate) fn finish(&self, outcome: ScoreOutcome) {
        let Some(s) = &self.score else { return };
        let mut p = s.lock();
        let now = Instant::now();
        if let Some(f) = p.flow.take() {
            let fin = outcome == ScoreOutcome::Success && p.empty_fin == Some(true);
            let idle = outcome == ScoreOutcome::Timeout
                && f.network() == honk_outbound::group::SelectionNetwork::Udp;
            if (fin || idle) && p.setup.is_some() && p.first_tx.is_some() && p.last_rx.is_none() {
                f.unanswered(now);
            } else {
                f.finish(outcome, p.setup.is_some(), p.had_reply, now);
            }
        }
    }
    pub(crate) fn discard(&self) {
        self.finish(ScoreOutcome::Shutdown);
    }
}
impl Progress {
    fn transfer(
        &mut self,
        tx: u64,
        rx: u64,
        (sent, received): (bool, bool),
        start: Option<Instant>,
        now: Instant,
    ) {
        let Some(f) = &self.flow else { return };
        if received {
            self.last_rx = Some(now);
        }
        let first = sent && self.first_tx.is_none();
        let valid_start = start.filter(|s| *s <= now);
        if first {
            self.first_tx = Some(valid_start.unwrap_or(now));
        }
        let reply = if received && self.first_tx.is_some_and(|at| at <= now) {
            Some(now)
        } else if first {
            valid_start.and_then(|s| self.last_rx.filter(|at| s <= *at && *at <= now))
        } else {
            None
        };
        if !self.had_reply
            && let Some(at) = reply
            && let Some(setup) = self.setup.filter(|s| *s <= at)
        {
            self.had_reply = true;
            let post = at.saturating_duration_since(self.first_tx.unwrap_or(at).max(setup));
            f.replied_timed(at, self.dial_open.map(|d| d.saturating_add(post)));
        }
        if self.setup.is_some()
            && let Some(sample) = self.window.record(tx, rx, now)
            && (self.dial_open.is_some() || !f.is_calibration())
        {
            f.rate(sample, !self.sampled, now);
            self.sampled = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::group::{Group, GroupPolicy};
    use honk_config::node::Node;
    use honk_outbound::alive::{IpVersion, ProbeDomain};
    use honk_outbound::group::{
        ExitCollapse, GroupManager, ScoreSelectionContext, ScoreSwitchReason, SelectionNetwork,
    };
    use honk_outbound::proxy::DialFailureScope;
    use honk_outbound::{FaultPhase, HealthEffect};
    use uuid::Uuid;

    const K: u64 = 1024;

    #[test]
    fn byte_window_size_and_directional_thresholds() {
        assert_eq!(size_of::<ByteWindow>(), 2 * size_of::<DirWindow>());
        assert!(size_of::<ByteWindow>() <= 256);
        let start = Instant::now();
        let mut w = ByteWindow::new(start);
        for ms in [0, 500, 1000] {
            assert_eq!(
                w.record(16 * K, 16 * K, start + Duration::from_millis(ms)),
                None
            );
        }
        let mut w = ByteWindow::new(start);
        let t = start + Duration::from_secs(60);
        assert_eq!(w.record(100 * K, 0, t), None);
        assert_eq!(w.record(16 * K, 0, t + HALF_WINDOW), None);
        assert_eq!(
            w.record(16 * K, 0, t + MIN_WINDOW),
            Some([Some(132 * K), None])
        );
        assert_eq!(w.record(0, 0, t + MAX_WINDOW), None);
        assert_eq!(w.0[0].total(), 0);
    }

    #[test]
    fn sustained_record_rates_use_the_observed_span() {
        for (bytes, micros, blocks, expected) in [
            (16 * K, 1_600_000, 4, 13_653),
            (16 * K, 800_000, 4, 27_306),
            (64 * K, 1_600_000, 3, 61_440),
            (64 * K, 312_500, 5, 262_144),
        ] {
            let t = Instant::now();
            let mut w = ByteWindow::new(t);
            for i in 0..blocks {
                let rate = w.record(0, bytes, t + Duration::from_micros(i * micros));
                assert_eq!(
                    rate,
                    (i + 1 == blocks).then_some([None, Some(expected)]),
                    "step {i}, gap {micros}"
                );
            }
        }
    }

    #[test]
    fn bursts_heartbeats_and_small_tails_are_not_bulk_samples() {
        let t = Instant::now();
        for events in [
            &[(0, 800 * K), (500, 150 * K), (2490, 1)][..],
            &[(0, 400 * K), (1800, 60 * K)],
            &[(0, 100 * K), (600, 4 * K), (1200, 4 * K)],
        ] {
            let mut w = ByteWindow::new(t);
            for &(ms, n) in events {
                assert_eq!(
                    w.record(n, 0, t + Duration::from_millis(ms)),
                    None,
                    "{events:?}"
                );
            }
        }
        let mut w = ByteWindow::new(t);
        w.record(32 * K, 100 * K, t);
        w.record(0, 100 * K, t + Duration::from_millis(50));
        for i in 1..9 {
            assert_eq!(w.record(1, 0, t + Duration::from_millis(i * 400)), None);
        }
        assert_eq!(w.record(33 * K, 0, t + Duration::from_millis(3600)), None);
        assert_eq!(w.0[0].total(), 33 * K + 1);
        let mut w = ByteWindow::new(t);
        for i in 0..=600 {
            assert_eq!(w.record(K, 0, t + Duration::from_millis(i * 200)), None);
        }
    }

    #[test]
    fn bulk_clock_never_rewinds_and_expiry_keeps_the_boundary_block() {
        let t = Instant::now();
        let mut w = ByteWindow::new(t);
        for ms in [0, 2000, 1600, 4000, 6000, 8000] {
            assert_eq!(w.record(4 * K, 0, t + Duration::from_millis(ms)), None);
            if ms == 1600 {
                assert_eq!(w.0[0].last_bulk, t + Duration::from_secs(2));
            }
        }
        assert_eq!(w.0[0].start, t + MAX_WINDOW);
        assert_eq!(w.0[0].total(), 4 * K);
        let mut w = ByteWindow::new(t);
        for ms in [0, 1700, 3400, 5100, 6800, 8500] {
            assert_eq!(w.record(8 * K, 0, t + Duration::from_millis(ms)), None);
        }
        assert_eq!(w.0[0].total(), 8 * K);
    }

    #[test]
    fn pending_expires_on_real_progress_only() {
        let t = Instant::now();
        for (peer, waits) in [(4095, false), (4096, true), (64 * K, true)] {
            let mut w = ByteWindow::new(t);
            w.record(32 * K, 0, t);
            w.record(16 * K, 0, t + HALF_WINDOW);
            w.record(0, peer, t + Duration::from_millis(900));
            let tx = Some([Some(64 * K), None]);
            assert_eq!(
                w.record(16 * K, 0, t + MIN_WINDOW),
                if waits { None } else { tx }
            );
            if waits {
                assert_eq!(w.record(0, 0, t + MIN_WINDOW * 2), None);
                assert_eq!(w.record(1, 0, t + MIN_WINDOW * 2), tx);
                assert_eq!(w.record(1, 0, t + MIN_WINDOW * 2), None);
            }
        }
    }

    #[test]
    fn second_ready_window_cannot_starve_behind_a_silent_peer() {
        let t = Instant::now();
        for reverse in [false, true] {
            let mut w = ByteWindow::new(t);
            let mut send = |ms, n, m| {
                let (tx, rx) = if reverse { (m, n) } else { (n, m) };
                w.record(tx, rx, t + Duration::from_millis(ms))
            };
            for (ms, n, m) in [
                (0, 32 * K, 0),
                (500, 16 * K, 0),
                (750, 0, 64 * K),
                (1000, 16 * K, 0),
                (1001, 64 * K, 0),
                (1501, 64 * K, 0),
            ] {
                assert_eq!(send(ms, n, m), None);
            }
            let sample = send(2001, 64 * K, 0).unwrap();
            assert_eq!(sample[usize::from(reverse)], Some(192 * K));
            assert_eq!(sample[usize::from(!reverse)], None);
        }
    }

    fn score_pair() -> (GroupManager, [Uuid; 2], ScoreSelectionContext) {
        let ids = [1, 2].map(Uuid::from_u128);
        let nodes = ids.map(|id| Node {
            id,
            name: id.to_string(),
            ..Default::default()
        });
        let g = Group {
            name: "test".into(),
            nodes: ids.to_vec(),
            policy: GroupPolicy::Score,
            idle_timeout: Some(0),
            ..Default::default()
        };
        let gm = GroupManager::new(&[g], &nodes);
        let ctx = ScoreSelectionContext::aggregate(
            SelectionNetwork::Tcp,
            ProbeDomain::Tcp,
            IpVersion::V4,
        );
        assert_eq!(
            gm.selection_plan_for_target("test", &ctx).entries[0]
                .node
                .id,
            ids[0]
        );
        for (id, ms) in ids.into_iter().zip([10, 40]) {
            let meter = admitted(&gm, id, &ctx);
            meter.fresh_dial(Duration::from_millis(ms));
            meter.finish(ScoreOutcome::Cancelled);
        }
        (gm, ids, ctx)
    }

    fn admitted(gm: &GroupManager, id: Uuid, ctx: &ScoreSelectionContext) -> CoreFlowMeter {
        let route = gm.score_route_for_group("test", id, ctx.clone()).unwrap();
        let meter = CoreFlowMeter::admit(&route).unwrap();
        meter.setup_succeeded();
        meter
    }

    #[test]
    fn discard_and_shutdown_release_shared_half_open_meter_without_penalty() {
        let (manager, [id, _], ctx) = score_pair();
        let route = || {
            manager
                .score_route_for_group("test", id, ctx.clone())
                .unwrap()
        };
        let old = Instant::now() - Duration::from_secs(301);
        for _ in 0..3 {
            route()
                .admit(old)
                .unwrap()
                .finish(ScoreOutcome::NodeFailure, false, false, old);
        }
        for _ in 0..3 {
            let meter = CoreFlowMeter::admit(&route()).unwrap();
            let other = meter.clone();
            meter.discard();
            other.finish(ScoreOutcome::NodeFailure);
        }
        for _ in 0..2 {
            route().admit(Instant::now()).unwrap().finish(
                ScoreOutcome::Success,
                true,
                true,
                Instant::now(),
            );
        }
        assert_eq!(
            manager
                .score_runtime_telemetry("test", Instant::now())
                .member(id)
                .1
                .unwrap()
                .fail_streak,
            0
        );
    }

    #[test]
    fn paired_single_direction_callbacks_never_start_a_slow_trial() {
        for offsets in [[(0, 0), (0, 0)], [(0, 50), (10, 60)]] {
            let (gm, [a, _], ctx) = score_pair();
            let flows = offsets.map(|_| admitted(&gm, a, &ctx));
            let start = Instant::now();
            for (flow, (tx_start, offset)) in flows.iter().zip(offsets) {
                let mut block = 0;
                for i in 0..479 {
                    let ms = offset + (999 - offset) * i / 478;
                    while block <= 5 && tx_start + block * 160 <= ms {
                        flow.transfer_at(
                            16 * K,
                            0,
                            start + Duration::from_millis(tx_start + block * 160),
                        );
                        block += 1;
                    }
                    flow.transfer_at(0, 64 * K, start + Duration::from_millis(ms));
                }
                flow.transfer_at(16 * K, 0, start + Duration::from_millis(tx_start + 1001));
            }
            assert_eq!(gm.score_reason_snapshot()[0].tcp.ordinary_switch, 0);
            for (flow, (_, offset)) in flows.iter().zip(offsets) {
                let progress = flow.score.as_ref().unwrap();
                assert!(!progress.lock().sampled);
                assert_eq!(
                    progress.lock().window.0[0].pending.unwrap().0,
                    112 * K * 1000 / 1001
                );
                flow.transfer_at(0, 64 * K, start + Duration::from_millis(1005 + offset));
                assert!(progress.lock().sampled);
                assert!(progress.lock().window.0[0].pending.is_none());
            }
            let view = gm.score_runtime_telemetry("test", start + Duration::from_secs(2));
            assert_eq!(
                view.member(a).1.unwrap().sustained_bps,
                [
                    Some((112 * K * 1000 / 1001) * 8),
                    Some((480 * 64 * K * 1000 / 1005) * 8)
                ]
            );
            assert_eq!(gm.score_reason_snapshot()[0].tcp.ordinary_switch, 0);
        }
    }

    #[test]
    fn two_unpaired_slow_flows_still_escape() {
        for (bytes, gap, blocks) in [
            (16 * K, 1_600_000, 4),
            (16 * K, 800_000, 4),
            (64 * K, 1_600_000, 3),
            (64 * K, 312_500, 5),
        ] {
            let (gm, [a, b], ctx) = score_pair();
            let start = Instant::now();
            for i in 0..2 {
                let flow = admitted(&gm, a, &ctx);
                for j in 0..blocks {
                    flow.transfer_at(bytes, 0, start + Duration::from_micros(j * gap));
                }
                assert_eq!(gm.score_reason_snapshot()[0].tcp.ordinary_switch, i);
            }
            assert_eq!(
                gm.score_runtime_telemetry("test", start + MAX_WINDOW)
                    .last_switch
                    .unwrap()
                    .reason,
                ScoreSwitchReason::SlowEscape
            );
            assert_eq!(
                gm.selection_plan_for_target("test", &ctx).entries[0]
                    .node
                    .id,
                b
            );
        }
    }

    #[test]
    fn empty_udp_and_finish_never_release_pending() {
        for empty_udp in [false, true] {
            let (gm, [a, _], mut ctx) = score_pair();
            if empty_udp {
                ctx.network = SelectionNetwork::Udp;
                ctx.probe_domain = ProbeDomain::DataUdp;
            }
            let meter = admitted(&gm, a, &ctx);
            let start = Instant::now() - Duration::from_secs(4);
            meter.score.as_ref().unwrap().lock().setup = Some(start);
            for (ms, tx, rx) in [
                (0, 32 * K, 0),
                (500, 16 * K, 0),
                (750, 0, 64 * K),
                (1000, 16 * K, 0),
            ] {
                meter.transfer_at(tx, rx, start + Duration::from_millis(ms));
            }
            let progress = meter.score.as_ref().unwrap();
            assert!(progress.lock().window.0[0].pending.is_some());
            if empty_udp {
                meter.datagram_tx(0, Some(start));
                meter.datagram_rx(0);
                assert!(progress.lock().window.0[0].pending.is_some());
                assert!(meter.confirmed_reply());
            }
            meter.finish(ScoreOutcome::Cancelled);
            assert!(!progress.lock().sampled);
            assert_eq!(
                gm.score_runtime_telemetry("test", Instant::now())
                    .member(a)
                    .1
                    .unwrap()
                    .sustained_bps,
                [None, None]
            );
        }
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
    #[test]
    fn live_relay_dial_open_includes_handshake_not_idle_or_ready() {
        for mode in ["cold", "ready", "legacy", "idle", "mixed"] {
            let (gm, [a, b], mut ctx) = score_pair();
            ctx.target_family = Some(IpVersion::V4);
            for round in 0..4 {
                for host in ["cdn.example", "api.example"] {
                    ctx.target = Some(honk_outbound::group::ScoreTarget::domain(host, 443));
                    let route = gm.score_route_for_group("test", a, ctx.clone()).unwrap();
                    let meter = CoreFlowMeter::admit(&route).unwrap();
                    let (open, post) = match (mode, round) {
                        ("mixed", 3) => (15, 320),
                        ("mixed", _) => (220, 220),
                        ("idle", _) | (_, 0..=2) => (15, 150),
                        _ => (550, 150),
                    };
                    if mode == "legacy" && round == 3 {
                        meter.setup_succeeded();
                    } else {
                        meter.setup_succeeded_tcp(
                            Duration::from_millis(open),
                            mode != "ready" || round < 3,
                        );
                    }
                    let tx = Instant::now()
                        + Duration::from_secs(if mode == "idle" && round == 3 { 10 } else { 0 });
                    meter.transfer_at(1, 0, tx);
                    meter.transfer_at(0, 1, tx + Duration::from_millis(post));
                    meter.transfer_at(0, 10, tx + Duration::from_secs(2));
                    assert!(meter.confirmed_reply());
                    meter.finish(ScoreOutcome::Success);
                }
            }
            let pick = gm.selection_plan_for_target("test", &ctx).entries[0]
                .node
                .id;
            assert_eq!(
                pick,
                if mode == "cold" { b } else { a },
                "only comparable 550+150 ms replies escape: {mode}"
            );
        }
    }

    #[test]
    fn live_zero_reply_requires_tx_before_fin_and_no_greeting() {
        for case in [
            "upstream", "client", "late", "greeting", "discard", "reply", "refused",
        ] {
            let (gm, [a, b], mut ctx) = score_pair();
            ctx.target_family = Some(IpVersion::V6);
            for i in 0..3 {
                ctx.target = Some(honk_outbound::group::ScoreTarget::domain(
                    &format!("s{i}"),
                    443,
                ));
                let route = gm.score_route_for_group("test", a, ctx.clone()).unwrap();
                let m = CoreFlowMeter::admit(&route).unwrap();
                m.setup_succeeded_tcp(Duration::from_millis(50), true);
                if case == "greeting" {
                    m.rx(1);
                }
                if case == "late" {
                    m.upstream_eof();
                }
                m.tx(1);
                if case == "reply" {
                    m.rx(1);
                }
                if !matches!(case, "client" | "late") {
                    m.upstream_eof();
                }
                if case == "discard" {
                    m.clone().discard();
                }
                m.finish(if case == "refused" {
                    ScoreOutcome::TargetFailure
                } else {
                    ScoreOutcome::Success
                });
            }
            ctx.target = Some(honk_outbound::group::ScoreTarget::domain("new", 443));
            let pick = gm.selection_plan_for_target("test", &ctx).entries[0]
                .node
                .id;
            assert_eq!(
                pick,
                if case == "upstream" { b } else { a },
                "causal clean EOF: {case}"
            );
        }
    }

    #[test]
    fn empty_udp_timeout_is_unanswered_but_zero_stream_progress_is_not_a_datagram() {
        for (tx, reply) in [(0, false), (1, false), (0, true)] {
            let (gm, [a, b], mut ctx) = score_pair();
            ctx.network = SelectionNetwork::Udp;
            ctx.probe_domain = ProbeDomain::DataUdp;
            ctx.target_family = Some(IpVersion::V6);
            assert_eq!(
                gm.selection_plan_for_target("test", &ctx).entries[0]
                    .node
                    .id,
                a
            );
            for i in 0..3 {
                ctx.target = Some(honk_outbound::group::ScoreTarget::domain(
                    &format!("host-{i}"),
                    443,
                ));
                let m = admitted(&gm, a, &ctx);
                m.datagram_tx(tx, None);
                m.rx(0);
                assert!(!m.confirmed_reply());
                if reply {
                    m.datagram_rx(0);
                    assert!(m.confirmed_reply());
                }
                m.finish(if reply {
                    ScoreOutcome::Success
                } else {
                    ScoreOutcome::Timeout
                });
            }
            ctx.target = Some(honk_outbound::group::ScoreTarget::domain("other", 443));
            assert_eq!(
                gm.selection_plan_for_target("test", &ctx).entries[0]
                    .node
                    .id,
                if reply { a } else { b },
                "unanswered UDP tx={tx} reply={reply}"
            );
        }
    }
}
