//! Only admitted recording or Score feedback needs live transfer accounting.

use std::sync::Arc;
#[cfg(packet_datapath)]
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use honk_outbound::group::{ScoreFlow, ScoreOutcome, ScoreRoute, SelectionNetwork};
use honk_outbound::proxy::PacketRejection;
use honk_outbound::{AmbiguousKind, FaultOrigin, LocalRefusal};
use parking_lot::Mutex;
use std::time::{Duration, Instant};

use super::flows::FlowGuard;
use super::flows::record::FlowError;
use super::vocab::{ConnectionMilestone, ConnectionState};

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

// Bound unsolicited greetings while the first send is pending to one shared RX batch.
const EARLY_RX_LIMIT: usize = 16;
const MIN_THROUGHPUT_BYTES: u64 = 65_536;
const MIN_WINDOW: Duration = Duration::from_secs(1);
const HALF_WINDOW: Duration = Duration::from_millis(500);
const MIN_HALF_BYTES: u64 = 4096;
const MIN_PROGRESS_BYTES: u64 = 1024;
const MAX_IDLE_GAP: Duration = Duration::from_secs(2);
const MAX_WINDOW: Duration = Duration::from_secs(8);

#[derive(Clone, Copy)]
pub(crate) struct DirWindow {
    start: Instant,
    last_bulk: Instant,
    max_gap: Duration,
    since_bulk: u64,
    head: u64,
    tail: u64,
}

impl DirWindow {
    pub(crate) fn seed(bytes: u64, now: Instant) -> Self {
        Self {
            start: now,
            last_bulk: now,
            max_gap: Duration::ZERO,
            since_bulk: if bytes < MIN_PROGRESS_BYTES { bytes } else { 0 },
            head: bytes,
            tail: 0,
        }
    }

    fn total(&self) -> u64 {
        self.head.saturating_add(self.tail)
    }

    pub(crate) fn record(&mut self, bytes: u64, now: Instant) -> Option<u64> {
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
            *self = Self::seed(bytes, now);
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
                *self = Self::seed(bytes, now);
            }
            return None;
        }
        // Two bursts separated by a pause aren't sustained traffic.
        if self.max_gap.saturating_mul(2) > elapsed {
            return None;
        }
        if self.tail < total / 8 {
            *self = Self::seed(bytes, now);
            return None;
        }
        *self = Self::seed(0, self.last_bulk);
        Some(Self::rate(total, elapsed))
    }

    fn rate(total: u64, elapsed: Duration) -> u64 {
        u64::try_from(u128::from(total) * 1_000_000_000 / elapsed.as_nanos()).unwrap_or(u64::MAX)
    }
}

// Each single writer appends under its enclosing progress sequence. Zero byte
// watermarks are unused slots; replay oldest first, independent of wake cadence.
#[cfg(packet_datapath)]
pub(crate) const RATE_HISTORY: usize = (MAX_WINDOW.as_secs() / MIN_WINDOW.as_secs()) as usize;

#[cfg(packet_datapath)]
pub(crate) struct RateHistory<const N: usize> {
    next: AtomicU64,
    slots: [[AtomicU64; N]; RATE_HISTORY],
}

#[cfg(packet_datapath)]
impl<const N: usize> Default for RateHistory<N> {
    fn default() -> Self {
        Self {
            next: 0.into(),
            slots: std::array::from_fn(|_| std::array::from_fn(|_| 0.into())),
        }
    }
}

#[cfg(packet_datapath)]
impl<const N: usize> RateHistory<N> {
    pub(crate) fn push(&self, sample: [u64; N]) {
        let next = self.next.load(Relaxed) as usize;
        for (field, value) in self.slots[next].iter().zip(sample) {
            field.store(value, Relaxed);
        }
        self.next.store(((next + 1) % RATE_HISTORY) as u64, Relaxed);
    }

    pub(crate) fn snapshot(&self) -> [[u64; N]; RATE_HISTORY] {
        let next = self.next.load(Relaxed) as usize;
        std::array::from_fn(|i| {
            self.slots[(next + i) % RATE_HISTORY]
                .each_ref()
                .map(|v| v.load(Relaxed))
        })
    }
}

#[cfg(packet_datapath)]
pub(crate) type DownloadRates = RateHistory<3>;
#[cfg(packet_datapath)]
pub(crate) type DownloadSnapshot = [[u64; 3]; RATE_HISTORY];

fn record([up, down]: &mut [DirWindow; 2], tx: u64, rx: u64, now: Instant) -> [Option<u64>; 2] {
    [up.record(tx, now), down.record(rx, now)]
}

struct Progress {
    flow: Option<ScoreFlow>,
    setup: Option<Instant>,
    dial_open: Option<Duration>,
    empty_fin: Option<bool>,
    first_tx: Option<Instant>,
    greeting_left: u64,
    upstream_rx_at: Option<Instant>,
    received: bool,
    reply_at: Option<Instant>,
    early_rx: Vec<Instant>,
    window: [DirWindow; 2],
}
#[derive(Clone)]
pub struct CoreFlowMeter {
    score: Option<Arc<Mutex<Progress>>>,
    flow: Option<Arc<FlowGuard>>,
}
impl crate::relay::TransferObserver for CoreFlowMeter {
    fn upstream_read(&self, bytes: u64, at: Instant) -> bool {
        let Some(score) = &self.score else {
            return false;
        };
        let mut p = score.lock();
        if p.flow.is_none() || p.reply_at.is_some() || p.upstream_rx_at.is_some() {
            return false;
        }
        if p.first_tx.is_some_and(|tx| tx <= at) && p.setup.is_some_and(|setup| setup <= at) {
            p.upstream_rx_at = Some(at);
            false
        } else {
            // In-order delivery only needs the size of the outstanding greeting prefix.
            p.greeting_left = p.greeting_left.saturating_add(bytes);
            true
        }
    }

    fn uploaded_at(&self, bytes: u64, at: Instant) {
        self.transfer_at(bytes, 0, at);
        self.accepted_send();
    }

    fn transferred(&self, upload: u64, download: u64) {
        if upload == 0 && download == 0 {
            self.upstream_eof();
        } else {
            self.transfer(upload, download);
        }
    }
}
impl CoreFlowMeter {
    pub(crate) fn admit(route: &ScoreRoute) -> Result<Self, PacketRejection> {
        let now = Instant::now();
        let flow = route.admit(now)?;
        Ok(Self {
            score: Some(Arc::new(Mutex::new(Progress::new(flow, now)))),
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
        self.score
            .as_ref()
            .is_some_and(|p| p.lock().reply_at.is_some())
    }
    pub(crate) fn records_flow(&self) -> bool {
        self.flow.is_some()
    }
    pub(crate) fn has_score(&self) -> bool {
        self.score.is_some()
    }
    pub(crate) fn origin(&self) -> ScoreRoute {
        let progress = self.score.as_ref().unwrap().lock();
        progress.flow.as_ref().unwrap().origin()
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
    pub(crate) fn first_response(&self) {
        if let Some(flow) = &self.flow
            && flow.first_reply()
        {
            flow.transition(
                ConnectionState::Active,
                "response_received",
                ConnectionMilestone::FirstReply,
                Some(true),
            );
        }
    }
    pub(crate) fn upstream_eof(&self) {
        if let Some(p) = &self.score {
            let mut p = p.lock();
            p.empty_fin = p.empty_fin.map(|_| p.first_tx.is_some() && !p.received);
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
    #[cfg(packet_datapath)]
    pub(crate) fn direct_progress(
        &self,
        first_tx: Option<Instant>,
        rx: u64,
        reply: Option<Instant>,
        rates: impl Iterator<Item = (usize, u64, Instant)>,
    ) {
        let Some(score) = &self.score else { return };
        let mut p = score.lock();
        if let Some(at) = first_tx {
            p.progress(0, (true, false), None, at);
        }
        p.received |= rx != 0;
        if let Some(at) = reply {
            p.progress(rx, (false, true), None, at);
        }
        for (dir, rate, at) in rates {
            p.emit(dir, rate, at);
        }
    }

    #[cfg(packet_datapath)]
    pub(crate) fn remote_download(
        &self,
        previous: u64,
        accepted: u64,
        first: Instant,
        last: Instant,
        snapshot: DownloadSnapshot,
    ) {
        let Some(score) = &self.score else { return };
        let mut p = score.lock();
        if p.flow.is_none() || p.setup.is_none() || accepted <= previous {
            return;
        }
        p.progress(
            accepted - previous,
            (false, true),
            (previous == 0).then_some(first),
            last,
        );
        for [end, nanos, rate] in snapshot {
            if end > previous {
                p.emit(1, rate, first + Duration::from_nanos(nanos));
            }
        }
    }
    pub(crate) fn datagram_rx(&self, rx: u64) {
        self.datagram(0, rx, false, None);
    }
    pub(crate) fn datagram_tx(&self, tx: u64, start: Option<Instant>) {
        self.datagram(tx, 0, true, start);
    }
    fn datagram(&self, tx: u64, rx: u64, sent: bool, start: Option<Instant>) {
        if let Some(p) = &self.score {
            let now = Instant::now();
            p.lock().transfer(tx, rx, (sent, !sent), start, now);
        }
    }
    pub(crate) fn finish(&self, outcome: ScoreOutcome) {
        let Some(s) = &self.score else { return };
        let mut p = s.lock();
        let now = Instant::now();
        if let Some(f) = p.flow.take() {
            let fin = outcome == ScoreOutcome::Success && p.empty_fin == Some(true);
            let idle = outcome == ScoreOutcome::Timeout && f.network() == SelectionNetwork::Udp;
            if (fin || idle) && p.setup.is_some() && p.first_tx.is_some() && !p.received {
                f.unanswered(now);
            } else {
                f.finish(outcome, p.setup.is_some(), p.reply_at.is_some(), now);
            }
        }
    }
    pub(crate) fn discard(&self) {
        self.finish(ScoreOutcome::Shutdown);
    }
}
impl Progress {
    fn new(flow: ScoreFlow, now: Instant) -> Self {
        Self {
            flow: Some(flow),
            setup: None,
            dial_open: None,
            empty_fin: None,
            first_tx: None,
            greeting_left: 0,
            upstream_rx_at: None,
            received: false,
            reply_at: None,
            early_rx: Vec::new(),
            window: [DirWindow::seed(0, now); 2],
        }
    }
    fn transfer(
        &mut self,
        tx: u64,
        rx: u64,
        (sent, received): (bool, bool),
        start: Option<Instant>,
        now: Instant,
    ) {
        self.progress(rx, (sent, received), start, now);
        if self.flow.is_some() && self.setup.is_some() {
            let rates = record(&mut self.window, tx, rx, now);
            for (dir, rate) in rates.into_iter().enumerate() {
                if let Some(rate) = rate {
                    self.emit(dir, rate, now);
                }
            }
        }
    }

    fn progress(
        &mut self,
        rx: u64,
        (sent, received): (bool, bool),
        start: Option<Instant>,
        now: Instant,
    ) {
        let Some(f) = &self.flow else { return };
        self.received |= received;
        let first = sent && self.first_tx.is_none();
        let start = start.filter(|s| *s <= now);
        if first {
            self.first_tx = Some(start.unwrap_or(now));
        }
        let Some(setup) = self.setup else { return };
        if self.reply_at.is_none() {
            let greeting = rx.min(self.greeting_left);
            self.greeting_left -= greeting;
            let reply = if received && (rx == 0 || rx > greeting) {
                // A read is evidence only once delivered. Throughput still uses write time.
                let at = self.upstream_rx_at.take().or(start).unwrap_or(now);
                if self.first_tx.is_none() && f.network() == SelectionNetwork::Udp && at >= setup {
                    if self.early_rx.len() == EARLY_RX_LIMIT {
                        self.early_rx.remove(0);
                    }
                    self.early_rx.push(at);
                }
                Some(at)
            } else if first {
                let pending = std::mem::take(&mut self.early_rx);
                // An RX stamped after commit can acquire this lock before TX.
                let anchor = self.first_tx.unwrap().max(setup);
                pending.into_iter().filter(|&at| at >= anchor).min()
            } else {
                None
            };
            if let (Some(at), Some(tx)) = (reply, self.first_tx)
                && at >= tx.max(setup)
            {
                self.reply_at = Some(at);
                let post = at - tx.max(setup);
                f.replied_timed(at, self.dial_open.map(|d| d.saturating_add(post)));
            }
        }
    }

    fn emit(&self, dir: usize, rate: u64, at: Instant) {
        if let Some(f) = &self.flow
            && self.setup.is_some()
            && (self.dial_open.is_some() || !f.is_calibration())
        {
            f.rate_dir(dir, rate, at);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::relay::TransferObserver;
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
        assert_eq!(size_of::<[DirWindow; 2]>(), 2 * size_of::<DirWindow>());
        assert!(size_of::<[DirWindow; 2]>() <= 256);
        let t = Instant::now();
        for (tx, rx, delay, expected) in [
            ([16, 16, 16], 16, 0, None),
            ([100, 16, 16], 0, 60, Some(132 * K)),
        ] {
            let mut w = [DirWindow::seed(0, t); 2];
            let start = t + Duration::from_secs(delay);
            for (n, dt, rate) in [
                (tx[0], Duration::ZERO, None),
                (tx[1], HALF_WINDOW, None),
                (tx[2], MIN_WINDOW, expected),
            ] {
                assert_eq!(record(&mut w, n * K, rx * K, start + dt), [rate, None]);
            }
            if expected.is_some() {
                assert_eq!(record(&mut w, 0, 0, start + MAX_WINDOW), [None; 2]);
                assert_eq!(w[0].total(), 0);
            }
        }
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
            let mut w = [DirWindow::seed(0, t); 2];
            for i in 0..blocks {
                let rate = record(&mut w, 0, bytes, t + Duration::from_micros(i * micros));
                assert_eq!(
                    rate,
                    [None, (i + 1 == blocks).then_some(expected)],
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
            let mut w = [DirWindow::seed(0, t); 2];
            for &(ms, n) in events {
                let observed = record(&mut w, n, 0, t + Duration::from_millis(ms));
                assert_eq!(observed, [None; 2], "{events:?}");
            }
        }
        let mut w = [DirWindow::seed(0, t); 2];
        record(&mut w, 32 * K, 100 * K, t);
        record(&mut w, 0, 100 * K, t + Duration::from_millis(50));
        for i in 1..9 {
            let observed = record(&mut w, 1, 0, t + Duration::from_millis(i * 400));
            assert_eq!(observed, [None; 2]);
        }
        let observed = record(&mut w, 33 * K, 0, t + Duration::from_millis(3600));
        assert_eq!(observed, [None; 2]);
        assert_eq!(w[0].total(), 33 * K + 1);
        let mut w = [DirWindow::seed(0, t); 2];
        for i in 0..=600 {
            let observed = record(&mut w, K, 0, t + Duration::from_millis(i * 200));
            assert_eq!(observed, [None; 2]);
        }
    }

    #[test]
    fn bulk_clock_never_rewinds_and_expiry_keeps_the_boundary_block() {
        let t = Instant::now();
        let mut w = [DirWindow::seed(0, t); 2];
        for ms in [0, 2000, 1600, 4000, 6000, 8000] {
            let observed = record(&mut w, 4 * K, 0, t + Duration::from_millis(ms));
            assert_eq!(observed, [None; 2]);
            if ms == 1600 {
                assert_eq!(w[0].last_bulk, t + Duration::from_secs(2));
            }
        }
        assert_eq!(w[0].start, t + MAX_WINDOW);
        assert_eq!(w[0].total(), 4 * K);
        let mut w = [DirWindow::seed(0, t); 2];
        for ms in [0, 1700, 3400, 5100, 6800, 8500] {
            let observed = record(&mut w, 8 * K, 0, t + Duration::from_millis(ms));
            assert_eq!(observed, [None; 2]);
        }
        assert_eq!(w[0].total(), 8 * K);
    }

    pub(crate) fn winner(gm: &GroupManager, ctx: &ScoreSelectionContext) -> Uuid {
        gm.selection_plan_for_target("test", ctx).entries[0].node.id
    }

    pub(crate) fn reply_delay(meter: &CoreFlowMeter) -> Option<Duration> {
        let p = meter.score.as_ref()?.lock();
        Some(p.reply_at? - p.first_tx?)
    }

    pub(crate) fn score_pair() -> (GroupManager, [Uuid; 2], ScoreSelectionContext) {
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
        assert_eq!(winner(&gm, &ctx), ids[0]);
        for (id, ms) in ids.into_iter().zip([10, 40]) {
            let meter = admitted(&gm, id, &ctx);
            meter.fresh_dial(Duration::from_millis(ms));
            meter.finish(ScoreOutcome::Cancelled);
        }
        (gm, ids, ctx)
    }

    pub(crate) fn admitted(
        gm: &GroupManager,
        id: Uuid,
        ctx: &ScoreSelectionContext,
    ) -> CoreFlowMeter {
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
                flow.finish(ScoreOutcome::Success);
                assert_eq!(gm.score_reason_snapshot()[0].tcp.ordinary_switch, i);
            }
            assert_eq!(
                gm.score_runtime_telemetry("test", start + MAX_WINDOW)
                    .last_switch
                    .unwrap()
                    .reason,
                ScoreSwitchReason::SlowEscape
            );
            assert_eq!(winner(&gm, &ctx), b);
        }
    }

    #[test]
    fn upstream_rx_excludes_client_write_stall_from_ttfb() {
        let (gm, [id, _], ctx) = score_pair();
        let meter = admitted(&gm, id, &ctx);
        meter.setup_succeeded_tcp(Duration::ZERO, true);
        let tx = Instant::now();
        let read = tx + Duration::from_millis(20);
        let delivered = read + Duration::from_millis(800);
        meter.transfer_at(1, 0, tx);
        assert!(!meter.upstream_read(32, read));
        let state = meter.score.as_ref().unwrap();
        assert!(!meter.confirmed_reply());
        assert_eq!(state.lock().window[1].total(), 0);
        meter.transfer_at(0, 20, delivered);
        meter.transfer_at(0, 12, delivered + Duration::from_millis(1));
        let p = state.lock();
        assert_eq!(p.reply_at, Some(read));
        assert_eq!(p.window[1].start, delivered);
        assert_eq!(p.window[1].total(), 32);
    }

    #[test]
    fn server_first_greeting_tail_never_confirms_a_reply() {
        let (gm, [id, _], ctx) = score_pair();
        for split in [false, true] {
            let meter = admitted(&gm, id, &ctx);
            meter.setup_succeeded_tcp(Duration::ZERO, true);
            let base = Instant::now();
            let at = |ms| base + Duration::from_millis(ms);
            assert!(meter.upstream_read(2, at(0)));
            meter.transfer_at(0, if split { 1 } else { 2 }, at(1));
            meter.transfer_at(1, 0, at(10));
            if split {
                meter.transfer_at(0, 1, at(11));
                assert!(!meter.confirmed_reply(), "greeting tail is not a response");
            }
            assert!(!meter.upstream_read(1, at(30)));
            assert!(!meter.confirmed_reply());
            meter.transfer_at(0, 1, at(830));
            let p = meter.score.as_ref().unwrap().lock();
            assert_eq!(p.reply_at, Some(at(30)));
            let observed = p.window[1].total();
            assert_eq!(observed, 1, "weak greeting head resets after half a second");
        }
    }

    #[cfg(packet_datapath)]
    #[test]
    fn delayed_remote_download_rejects_isolated_bursts_and_keeps_sustained_rates() {
        for (count, bytes, gap, publish_at, expected) in [
            (2, 32 * K, 1200, 2, None),
            (11, 8 * K, 100, 10, Some(88 * K * 8)),
            (11, 8 * K, 100, 11, Some(88 * K * 8)),
            (11, 8 * K, 100, 1, Some(88 * K * 8)),
            (4, 32 * K, 400, 4, Some(109_226 * 8)),
        ] {
            let (gm, [id, _], ctx) = score_pair();
            let meter = admitted(&gm, id, &ctx);
            let tx = Instant::now();
            meter.transfer_at(1, 0, tx);
            let first = tx + Duration::from_millis(20);
            let mut window = DirWindow::seed(0, first);
            let rates = DownloadRates::default();
            let mut previous = 0;
            for i in 1..=count {
                let now = first + Duration::from_millis((i - 1) * gap);
                let accepted = i * bytes;
                if let Some(rate) = window.record(bytes, now) {
                    rates.push([accepted, (now - first).as_nanos() as u64, rate]);
                }
                if i % publish_at == 0 || i == count {
                    meter.remote_download(previous, accepted, first, now, rates.snapshot());
                    previous = accepted;
                    assert_eq!(meter.score.as_ref().unwrap().lock().reply_at, Some(first));
                }
            }
            let last = first + Duration::from_millis((count - 1) * gap);
            assert_eq!(previous, count * bytes);
            assert_eq!(
                gm.score_runtime_telemetry("test", last)
                    .member(id)
                    .1
                    .unwrap()
                    .sustained_bps,
                [None, expected],
                "{count} x {bytes} B, gap={gap}, cadence={publish_at}"
            );
            meter.remote_download(previous, previous, first, last, rates.snapshot());
            assert_eq!(
                gm.score_runtime_telemetry("test", last)
                    .member(id)
                    .1
                    .unwrap()
                    .sustained_bps,
                [None, expected]
            );
        }
    }

    #[test]
    fn delayed_datagram_commit_uses_earliest_qualified_rx() {
        let (gm, [id, _], mut ctx) = score_pair();
        ctx.network = SelectionNetwork::Udp;
        ctx.probe_domain = ProbeDomain::DataUdp;
        for (start, arrivals, expected) in [
            (Some(10), &[9, 12, 18][..], Some(12)),
            (Some(10), &[21], Some(21)),
            (None, &[21], Some(21)),
            (Some(22), &[12], None),
            (None, &[19], None),
            (Some(10), &[9], None),
        ] {
            let meter = admitted(&gm, id, &ctx);
            let mut p = meter.score.as_ref().unwrap().lock();
            let base = p.setup.unwrap();
            let at = |ms| base + Duration::from_millis(ms);
            for &rx in arrivals {
                p.transfer(0, 0, (false, true), None, at(rx));
                assert_eq!(p.reply_at, None);
            }
            p.transfer(0, 0, (true, false), start.map(at), at(20));
            assert_eq!(
                p.reply_at,
                expected.map(at),
                "start={start:?}, rx={arrivals:?}"
            );
            if let Some(first) = expected {
                p.transfer(0, 1, (false, true), None, at(21));
                assert_eq!(p.reply_at, Some(at(first)));
            }
        }
    }

    #[test]
    fn early_rx_overflow_keeps_the_first_post_greeting_candidate() {
        let (gm, [id, _], mut ctx) = score_pair();
        ctx.network = SelectionNetwork::Udp;
        ctx.probe_domain = ProbeDomain::DataUdp;
        let meter = admitted(&gm, id, &ctx);
        let mut p = meter.score.as_ref().unwrap().lock();
        let base = p.setup.unwrap();
        let at = |ms| base + Duration::from_millis(ms);
        for ms in 1..=17 {
            p.transfer(0, 1, (false, true), None, at(ms));
        }
        assert_eq!(p.early_rx.len(), EARLY_RX_LIMIT);
        p.transfer(1, 0, (true, false), Some(at(16)), at(20));
        assert_eq!(p.reply_at, Some(at(16)));
        assert!(p.early_rx.is_empty());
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
        let observed = flow_error_from_origin(FaultOrigin::TargetFault);
        assert_eq!(observed, Some(FlowError::TargetFault));
        let observed = FaultOrigin::TargetFault.to_score_outcome();
        assert_eq!(observed, ScoreOutcome::TargetFailure);
        let observed = FaultOrigin::TargetFault.bare_health_effect();
        assert_eq!(observed, HealthEffect::None);
        let hol = FaultOrigin::LocalRefusal {
            kind: LocalRefusal::SlowConsumerHol,
        };
        assert_eq!(hol.to_score_outcome(), ScoreOutcome::Rejected);
        assert_eq!(hol.bare_health_effect(), HealthEffect::None);
        assert_eq!(flow_error_from_origin(hol), Some(FlowError::LocalRefusal));

        let shared = FaultOrigin::NodeFault { episode: Some(42) };
        let observed = shared.to_score_outcome();
        assert_eq!(observed, ScoreOutcome::SharedNodeFailure(42));
        let observed = shared.bare_health_effect();
        assert_eq!(observed, HealthEffect::TrafficFailure { episode: Some(42) });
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
        let observed = flow_error_from_origin(timeout);
        assert_eq!(observed, Some(FlowError::DialTimeout));
        let observed = timeout.bare_health_effect();
        assert_eq!(observed, HealthEffect::TrafficFailure { episode: None });

        let observed = FaultOrigin::ClientDisconnect.to_score_outcome();
        assert_eq!(observed, ScoreOutcome::Cancelled);
        let observed = FaultOrigin::Shutdown.to_score_outcome();
        assert_eq!(observed, ScoreOutcome::Shutdown);
        let observed = flow_error_from_origin(FaultOrigin::PolicyBlock);
        assert_eq!(observed, Some(FlowError::PolicyBlock));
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
            let pick = winner(&gm, &ctx);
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
            let pick = winner(&gm, &ctx);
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
            assert_eq!(winner(&gm, &ctx), a);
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
                winner(&gm, &ctx),
                if reply { a } else { b },
                "unanswered UDP tx={tx} reply={reply}"
            );
        }
    }
    #[test]
    fn empty_udp_and_finish_never_create_a_window() {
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
            let totals = || {
                meter
                    .score
                    .as_ref()
                    .unwrap()
                    .lock()
                    .window
                    .map(|w| w.total())
            };
            assert_eq!(totals(), [0, 64 * K]);
            if empty_udp {
                meter.datagram_tx(0, Some(start));
                meter.datagram_rx(0);
                assert!(meter.confirmed_reply());
            }
            meter.finish(ScoreOutcome::Cancelled);
            assert_eq!(totals(), [0, 64 * K]);
            if !empty_udp {
                assert_eq!(
                    gm.score_runtime_telemetry("test", Instant::now())
                        .member(a)
                        .1
                        .unwrap()
                        .sustained_bps,
                    [Some(64 * K * 8), None]
                );
            }
        }
    }
}
