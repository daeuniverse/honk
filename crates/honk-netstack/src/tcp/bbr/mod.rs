//! BBRv3 (draft-ietf-ccwg-bbr-07). Bytes, bytes/s and nanoseconds from the stack epoch.
//! Gains are percentages. Only a flow that selects BBR owns this state.

mod loss;
mod probe;
#[cfg(test)]
mod tests;

use std::time::Duration;

use super::cc::{CcAck, initial_window};
use super::recovery::State;

const SECOND: u64 = 1_000_000_000;
const MS: u64 = SECOND / 1000;
const EXTRA_ROUNDS: usize = 10;
const LOSS_SCALE: u32 = 1_000_000;
const BASE_LOSS_THRESH_PPM: u32 = 20_000;
const MAX_AMBIENT_LOSS_PPM: u32 = 50_000;
const MAX_AMBIENT_SAMPLE_PPM: u32 = 80_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Startup,
    Drain,
    Down,
    Cruise,
    Refill,
    Up,
    ProbeRtt,
}

impl Mode {
    // §5.6.1: derive both gains from one state; they cannot drift on undo or idle exit.
    fn gains(self) -> (u32, u32) {
        match self {
            Self::Startup => (277, 200),
            Self::Drain => (50, 200),
            Self::Down => (90, 200),
            Self::Cruise | Self::Refill => (100, 200),
            Self::Up => (125, 225),
            Self::ProbeRtt => (100, 50),
        }
    }

    fn probe_bw(self) -> bool {
        matches!(self, Self::Down | Self::Cruise | Self::Refill | Self::Up)
    }
}

#[derive(Clone, Copy)]
struct Bounds {
    bw_shortterm: u64,
    inflight_shortterm: u32,
    inflight_longterm: u32,
}

impl Bounds {
    const UNBOUNDED: Self = Self {
        bw_shortterm: u64::MAX,
        inflight_shortterm: u32::MAX,
        inflight_longterm: u32::MAX,
    };

    fn reset_short_term(&mut self) {
        self.bw_shortterm = u64::MAX;
        self.inflight_shortterm = u32::MAX;
    }
}

pub struct Bbr {
    mode: Mode,
    pub(super) cwnd: u32,
    pub(super) pacing_rate: u64,
    mss: u32,
    sack: bool,
    // Two probe cycles, not two RTTs. Only non-app-limited feedback ages the window.
    max_bw: [u64; 2],
    min_rtt: u64,
    min_stamp: u64,
    next_round: u64,
    bounds: Bounds,
    full_bw: u64,
    plateau_rounds: u8,
    filled: bool,
    drain_rounds: u8,
    extra: [u32; EXTRA_ROUNDS],
    extra_start: u64,
    extra_delivered: u64,

    random: u32,
    probe_at: u64,
    rounds_since_probe: u8,
    up_rounds: u8,
    up_acked: u32,
    up_per_inc: u32,
    check_probe_loss: bool,
    stopping: bool,
    too_high: bool,
    precautionary: bool,
    probe_rtt_cwnd: u32,
    probe_rtt_done: u64,
    probe_rtt_round: bool,
    idle_restart: bool,

    loss_round: u64,
    loss_events: u8,
    round_lost: u32,
    ambient_loss_ppm: u32,
    round_min_rtt: u64,
    bw_latest: u64,
    inflight_latest: u32,
    recovery: State,
    prior_cwnd: u32,
    undo: Bounds,
    undo_mode: Option<Mode>,
}

fn percent(bytes: u32, gain: u32) -> u32 {
    (u64::from(bytes) * u64::from(gain) / 100).min(u64::from(u32::MAX)) as u32
}

fn volume(rate: u64, ns: u64) -> u64 {
    (u128::from(rate) * u128::from(ns) / u128::from(SECOND)).min(u128::from(u64::MAX)) as u64
}

fn rtt_ns(d: Duration) -> u64 {
    d.as_nanos().clamp(1, u128::from(u64::MAX)) as u64
}

impl Bbr {
    pub(super) fn new(mss: u32, seed: u32) -> Self {
        let mut b = Self {
            mode: Mode::Startup,
            cwnd: 0,
            pacing_rate: 0,
            mss,
            sack: false,
            max_bw: [0; 2],
            min_rtt: u64::MAX,
            min_stamp: 0,
            next_round: 0,
            bounds: Bounds::UNBOUNDED,
            full_bw: 0,
            plateau_rounds: 0,
            filled: false,
            drain_rounds: 0,
            extra: [0; EXTRA_ROUNDS],
            extra_start: 0,
            extra_delivered: 0,
            random: seed.max(1),
            probe_at: 0,
            rounds_since_probe: 0,
            up_rounds: 0,
            up_acked: 0,
            up_per_inc: 0,
            check_probe_loss: false,
            stopping: false,
            too_high: false,
            precautionary: false,
            probe_rtt_cwnd: u32::MAX,
            probe_rtt_done: 0,
            probe_rtt_round: false,
            idle_restart: false,
            loss_round: 0,
            loss_events: 0,
            round_lost: 0,
            ambient_loss_ppm: 0,
            round_min_rtt: u64::MAX,
            bw_latest: 0,
            inflight_latest: 0,
            recovery: State::Open,
            prior_cwnd: 0,
            undo: Bounds::UNBOUNDED,
            undo_mode: None,
        };
        b.reinit_mss(mss);
        b
    }

    pub(super) fn reinit_mss(&mut self, mss: u32) {
        self.mss = mss;
        self.cwnd = self.initial();
        self.init_rate();
    }

    pub(super) fn established(&mut self, now: u64, srtt: Option<Duration>, sack: bool) {
        self.sack = sack;
        self.min_stamp = now;
        self.extra_start = now;
        if let Some(rtt) = srtt {
            self.min_rtt = rtt_ns(rtt);
            self.init_rate();
        }
    }

    // BBR does not use ssthresh. Expose the Startup boundary to the TCP stats API.
    pub(super) fn ssthresh(&self) -> u32 {
        if self.filled { self.cwnd } else { u32::MAX }
    }

    fn initial(&self) -> u32 {
        initial_window(self.mss).max(self.min_pipe())
    }

    fn min_pipe(&self) -> u32 {
        4 * self.mss
    }

    fn init_rate(&mut self) {
        let rtt = if self.min_rtt == u64::MAX {
            MS
        } else {
            self.min_rtt
        };
        self.pacing_rate =
            (u64::from(self.initial()) * u64::from(Mode::Startup.gains().0) * (SECOND / 100) / rtt)
                .max(1);
    }

    fn max_bw(&self) -> u64 {
        self.max_bw[0].max(self.max_bw[1])
    }

    pub(super) fn bw(&self) -> u64 {
        self.max_bw().min(self.bounds.bw_shortterm)
    }

    fn bdp_of(&self, bw: u64, gain: u32) -> u32 {
        if self.min_rtt == u64::MAX {
            return self.initial();
        }
        let bytes = volume(bw, self.min_rtt);
        (bytes.saturating_mul(u64::from(gain)) / 100).min(u64::from(u32::MAX)) as u32
    }

    fn bdp(&self, gain: u32) -> u32 {
        self.bdp_of(self.bw(), gain)
    }

    fn target(&self) -> u32 {
        self.cwnd.min(self.bdp(100))
    }

    fn rate(&self, gain: u32) -> u64 {
        let rate = u128::from(self.bw()) * u128::from(gain) * 99 / 10_000;
        rate.clamp(1, u128::from(u64::MAX)) as u64
    }

    pub(super) fn send_quantum(rate: u64, mss: u32) -> u32 {
        ((rate / 1000).min(64 * 1024) as u32).max(2 * mss)
    }

    fn quantize(&self, bytes: u32) -> u32 {
        let budget = 3 * Self::send_quantum(self.pacing_rate, self.mss);
        let cap = bytes.max(budget).max(self.min_pipe());
        if self.mode == Mode::Up {
            cap.saturating_add(2 * self.mss)
        } else {
            cap
        }
    }

    fn ack_aggregation(&mut self, now: u64, acked: u32, round: bool, bw: u64) {
        let mut expected = volume(bw, now.saturating_sub(self.extra_start));
        if self.extra_delivered <= expected {
            self.extra_start = now;
            self.extra_delivered = 0;
            expected = 0;
        }
        self.extra_delivered = self.extra_delivered.saturating_add(u64::from(acked));
        let extra = (self.extra_delivered - expected).min(u64::from(self.cwnd)) as u32;
        if round {
            if self.filled {
                self.extra.rotate_right(1);
            } else {
                self.extra[1] = self.extra[0];
            }
            self.extra[0] = 0;
        }
        self.extra[0] = self.extra[0].max(extra);
    }

    fn set_cwnd(&mut self, ack: &CcAck) {
        let acked = ack.sample.acked_sacked;
        let extra = *self.extra.iter().max().unwrap();
        let max_inflight = self.quantize(self.bdp(self.mode.gains().1).saturating_add(extra));
        if self.filled {
            self.cwnd = self.cwnd.saturating_add(acked).min(max_inflight);
        } else if self.cwnd < max_inflight || ack.path.delivered < u64::from(self.initial()) {
            self.cwnd = self.cwnd.saturating_add(acked);
        }
        self.bound_cwnd();
    }

    // Restores can run without a subsequent data ACK (DSACK, idle restart).
    fn bound_cwnd(&mut self) {
        let cap = match self.mode {
            Mode::Startup => u32::MAX,
            Mode::Cruise => self.headroom(),
            Mode::ProbeRtt => self.headroom().min(self.probe_window()),
            _ => self.bounds.inflight_longterm,
        };
        self.cwnd = self
            .cwnd
            .min(cap)
            .min(self.bounds.inflight_shortterm)
            .max(self.min_pipe());
    }

    /// §5.2.3. No delivery means no new round, including duplicate ACKs and timer losses.
    /// Returns whether the sampler should mark a ProbeRTT bubble.
    pub(super) fn on_ack(&mut self, ack: &CcAck) -> bool {
        let rs = &ack.sample;
        let now = ack.path.now_ns;
        let delivered = ack.path.delivered;
        self.mss = ack.path.mss;
        if rs.acked_sacked == 0 {
            return false;
        }
        let bw = self.bw();
        // Reject compression against this ACK's effective propagation delay, not
        // TCP's lifetime minimum. A shorter path must be usable on the same ACK.
        let expired = now.saturating_sub(self.min_stamp) > 10 * SECOND;
        let rtt = rs.rtt.map(rtt_ns);
        let floor = match rtt {
            Some(ns) if expired => ns,
            Some(ns) => ns.min(self.min_rtt),
            None => self.min_rtt,
        };
        let floor = if floor == u64::MAX { 0 } else { floor };
        let rate = rs.rate_with_floor(u128::from(floor)).unwrap_or(0);
        let round = rs.prior_delivered >= self.next_round;
        if round {
            self.next_round = delivered;
            self.rounds_since_probe = self.rounds_since_probe.saturating_add(1);
        }
        if let Some(ns) = rtt {
            self.round_min_rtt = self.round_min_rtt.min(ns);
        }
        if rate >= self.max_bw() || !rs.is_app_limited {
            self.max_bw[0] = self.max_bw[0].max(rate);
        }
        let loss_round = self.congestion_signals(ack, rate, rtt, floor);
        self.ack_aggregation(now, rs.acked_sacked, round, bw);
        self.update_phase(ack, rate, round, loss_round);
        let probing = self.update_rtt(ack, round, rtt, expired);
        self.idle_restart = false;
        if loss_round {
            self.bw_latest = rate;
            self.inflight_latest = rs.delivered.min(u64::from(u32::MAX)) as u32;
            self.loss_events = 0;
            self.round_lost = 0;
            self.round_min_rtt = u64::MAX;
        }
        let rate = self.rate(self.mode.gains().0);
        if self.bw() != 0 && (self.filled || rate > self.pacing_rate) {
            self.pacing_rate = rate;
        }
        self.set_cwnd(ack);
        probing
    }

    #[cfg(feature = "fuzz-checks")]
    pub(super) fn check(&self, recovery: State) {
        assert_eq!(self.recovery, recovery);
        assert!(self.mss > 0 && self.mss <= u32::from(u16::MAX));
        assert!(
            self.cwnd >= self.min_pipe() || (self.recovery == State::Loss && self.cwnd >= self.mss)
        );
        assert!(self.pacing_rate > 0);
        assert!(self.bw() <= self.max_bw() && self.bw() <= self.bounds.bw_shortterm);
        assert!(self.bdp(50) <= self.bdp(100));
        assert!(self.headroom() <= self.bounds.inflight_longterm.max(self.min_pipe()));
        assert!(self.up_rounds <= 30);
        assert!(self.ambient_loss_ppm <= MAX_AMBIENT_LOSS_PPM);
        assert!(!self.precautionary || self.stopping);
        assert!(self.mode != Mode::Up || (self.up_per_inc > 0 && self.check_probe_loss));
        assert!(self.mode == Mode::ProbeRtt || self.filled == (self.mode != Mode::Startup));
        assert!(
            (self.filled && self.mode != Mode::Drain)
                || (!self.check_probe_loss
                    && !self.precautionary
                    && !self.stopping
                    && !self.too_high)
        );
        assert!(matches!(
            self.mode.gains(),
            (277 | 50 | 90 | 100, 200) | (125, 225) | (100, 50)
        ));
    }
}
