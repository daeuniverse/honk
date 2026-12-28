//! Loss-round accounting and spurious recovery (§5.5.10–11). A loss may precede
//! recovery entry, and RACK can declare it without an ACK.

use super::{
    BASE_LOSS_THRESH_PPM, Bbr, LOSS_SCALE, MAX_AMBIENT_LOSS_PPM, MAX_AMBIENT_SAMPLE_PPM, Mode,
    SECOND, State, percent, rtt_ns,
};
use crate::tcp::cc::{CcAck, CcEvent};
use crate::tcp::sent::{APP_LIMITED, Lost};

impl Bbr {
    pub(super) fn save_cwnd(&mut self) {
        self.prior_cwnd = if self.recovery == State::Open && self.mode != Mode::ProbeRtt {
            self.cwnd
        } else {
            self.prior_cwnd.max(self.cwnd)
        };
    }

    pub(in crate::tcp) fn save_state(&mut self) {
        if self.recovery == State::Open {
            self.save_undo();
        }
    }

    pub(in crate::tcp) fn save_undo(&mut self) {
        self.save_cwnd();
        self.undo = self.bounds;
        self.undo_mode = None;
    }

    fn note_loss(&mut self, delivered: u64) {
        if self.loss_events == 0 {
            self.loss_round = delivered;
            self.round_lost = 0;
            self.round_min_rtt = u64::MAX;
        }
        self.loss_events = self.loss_events.saturating_add(1);
    }

    /// Maximum lost bytes in `flight` consistent with BBR's 2% queue-pressure budget or
    /// the 3-sigma upper bound of the learned ambient non-congestive loss rate.
    fn loss_threshold_bytes(&self, flight: u32) -> u32 {
        let base = u128::from(flight / 50);
        if self.ambient_loss_ppm == 0 {
            return base as u32;
        }
        let scale = u128::from(LOSS_SCALE);
        let p = u128::from(self.ambient_loss_ppm);
        let expected = u128::from(flight) * p / scale;
        let var_bytes =
            u128::from(self.mss) * u128::from(flight) * p * (scale - p) / (scale * scale);
        let sigma = var_bytes.isqrt();
        let mut thresh = base.max(expected.saturating_add(3 * sigma));
        let queued = self.min_rtt != u64::MAX
            && self.round_min_rtt != u64::MAX
            && self.round_min_rtt > self.min_rtt.saturating_add(self.min_rtt / 8);
        if !queued && self.ambient_loss_ppm >= BASE_LOSS_THRESH_PPM / 2 && flight >= self.min_pipe()
        {
            thresh = thresh.max(u128::from(self.mss));
        }
        thresh.min(u128::from(u32::MAX)) as u32
    }

    pub(super) fn inflight_too_high(&self, lost: u32, flight: u32) -> bool {
        (lost != 0 && !self.sack) || lost > self.loss_threshold_bytes(flight)
    }

    pub(in crate::tcp) fn lost_packet(&mut self, now: u64, delivered: u64, loss: Lost<'_>) {
        self.note_loss(delivered);
        self.round_lost = self.round_lost.saturating_add(loss.size);
        let tx = loss.packet.tx_in_flight;
        if !self.check_probe_loss || !self.inflight_too_high(loss.lost, tx) {
            return;
        }
        self.too_high = true;
        self.check_probe_loss = false;
        if loss.packet.flags & APP_LIMITED == 0 {
            // Solve (lost_prev + prefix) / (flight_prev + prefix) = thresh.
            let flight = tx.saturating_sub(loss.size);
            let lost = loss.lost.saturating_sub(loss.size);
            let prefix = if self.ambient_loss_ppm == 0 {
                flight.saturating_sub(lost.saturating_mul(50)) / 49
            } else {
                let scale = u128::from(LOSS_SCALE);
                let thresh_ppm = u128::from(BASE_LOSS_THRESH_PPM)
                    .saturating_add(u128::from(self.ambient_loss_ppm))
                    .min(scale - 1);
                let num =
                    (u128::from(flight) * thresh_ppm).saturating_sub(u128::from(lost) * scale);
                (num / (scale - thresh_ppm)).min(u128::from(u32::MAX)) as u32
            };
            self.bounds.inflight_longterm =
                (flight + prefix.min(loss.size)).max(percent(self.target(), 70));
        }
        if self.mode == Mode::Up {
            self.undo_mode.get_or_insert(Mode::Up);
            self.start_down(now, delivered);
        } else {
            // Late probe feedback: undo clears too_high without restarting Refill.
            self.undo_mode.get_or_insert(Mode::Down);
        }
    }

    pub(super) fn startup_loss(&self, ack: &CcAck, loss_round: bool) -> bool {
        let fast = self.recovery == State::Recovery || ack.was_recovery;
        fast && loss_round
            && self.loss_events != 0
            && (!self.sack || self.loss_events >= 6)
            && self.inflight_too_high(ack.sample.lost, ack.sample.tx_in_flight)
    }

    pub(super) fn congestion_signals(
        &mut self,
        ack: &CcAck,
        rate: u64,
        rtt: Option<u64>,
        min_rtt: u64,
    ) -> bool {
        let rs = &ack.sample;
        self.bw_latest = self.bw_latest.max(rate);
        self.inflight_latest = self
            .inflight_latest
            .max(rs.delivered.min(u64::from(u32::MAX)) as u32);
        if rs.prior_delivered < self.loss_round {
            return false;
        }
        let round_delivered = ack.path.delivered.saturating_sub(self.loss_round);
        self.loss_round = ack.path.delivered;
        let round_total = round_delivered
            .max(u64::from(self.inflight_latest))
            .saturating_add(u64::from(self.round_lost))
            .min(u64::from(u32::MAX)) as u32;
        let round_rtt = if self.round_min_rtt != u64::MAX {
            self.round_min_rtt
        } else {
            rtt.unwrap_or_else(|| rtt_ns(ack.srtt))
        };
        let queue_limit = min_rtt.saturating_add(min_rtt / 8);
        let queue_present = min_rtt != 0 && round_rtt > queue_limit;
        let mut ambient_only = false;
        if self.filled
            && self.sack
            && self.recovery != State::Loss
            && matches!(self.mode, Mode::Cruise | Mode::Down)
            && round_total >= self.min_pipe()
        {
            if self.loss_events == 0 {
                if !queue_present {
                    self.ambient_loss_ppm = self.ambient_loss_ppm * 3 / 4;
                }
            } else {
                let cwnd_rate = if min_rtt != 0 {
                    (u128::from(self.cwnd) * u128::from(SECOND) / u128::from(min_rtt))
                        .min(u128::from(u64::MAX)) as u64
                } else {
                    u64::MAX
                };
                let expected_rate = self.rate(100).min(cwnd_rate);
                let rate_consistent = self.bw_latest > 0
                    && expected_rate > 0
                    && u128::from(self.bw_latest) * 100 >= u128::from(expected_rate) * 80;
                if !queue_present {
                    let sample_ppm = (u128::from(self.round_lost) * u128::from(LOSS_SCALE)
                        / u128::from(round_total))
                    .min(u128::from(LOSS_SCALE)) as u32;
                    if sample_ppm <= MAX_AMBIENT_SAMPLE_PPM && rate_consistent {
                        let clamped = sample_ppm.min(MAX_AMBIENT_LOSS_PPM);
                        self.ambient_loss_ppm = (self.ambient_loss_ppm * 3 + clamped) / 4;
                        if !self.inflight_too_high(self.round_lost, round_total) {
                            ambient_only = true;
                        }
                    }
                } else if self.mode == Mode::Down
                    && self.ambient_loss_ppm > 0
                    && rate_consistent
                    && !self.inflight_too_high(self.round_lost, round_total)
                {
                    ambient_only = true;
                }
            }
        }
        if self.loss_events != 0
            && !ambient_only
            && !matches!(self.mode, Mode::Startup | Mode::Refill | Mode::Up)
        {
            let bw = if self.bounds.bw_shortterm == u64::MAX {
                self.max_bw()
            } else {
                self.bounds.bw_shortterm
            };
            let flight = if self.bounds.inflight_shortterm == u32::MAX {
                self.cwnd
            } else {
                self.bounds.inflight_shortterm
            };
            self.bounds.bw_shortterm = self.bw_latest.max((u128::from(bw) * 7 / 10) as u64);
            self.bounds.inflight_shortterm = self.inflight_latest.max(percent(flight, 70));
        }
        true
    }

    pub(in crate::tcp) fn enter_recovery(&mut self, path: &CcEvent, newly_lost: u32) {
        if path.state == State::Open {
            // A tail probe repaired the loss without a scoreboard mark or recovery episode.
            self.note_loss(path.delivered);
            self.round_lost = self.round_lost.saturating_add(self.mss);
            return;
        }
        if newly_lost == 0 {
            self.save_state();
        }
        self.recovery = path.state;
        self.mss = path.mss;
        // §5.6.4.4: only RTO sets a one-segment allowance. Fast recovery keeps
        // the model window even when many ACKs arrive before the next TX pull.
        if path.state == State::Loss {
            self.cwnd = path.in_flight.saturating_add(self.mss);
        }
    }

    pub(in crate::tcp) fn exit_recovery(&mut self) {
        self.recovery = State::Open;
        self.cwnd = self.cwnd.max(self.prior_cwnd);
        self.bound_cwnd();
    }

    pub(in crate::tcp) fn undo(&mut self, delivered: u64) {
        // A duplicate ACK may undo the reduction before TCP reaches recover.
        // Only Recovery::finish ends the episode.
        self.cwnd = self.cwnd.max(self.prior_cwnd);
        self.loss_events = 0;
        self.round_lost = 0;
        self.round_min_rtt = u64::MAX;
        self.reset_plateau(0);
        self.bounds.bw_shortterm = self.bounds.bw_shortterm.max(self.undo.bw_shortterm);
        self.bounds.inflight_shortterm = self
            .bounds
            .inflight_shortterm
            .max(self.undo.inflight_shortterm);
        self.bounds.inflight_longterm = self
            .bounds
            .inflight_longterm
            .max(self.undo.inflight_longterm);
        match self.undo_mode.take() {
            Some(Mode::Startup) => {
                self.filled = false;
                self.check_probe_loss = false;
                self.stopping = false;
                self.precautionary = false;
                self.too_high = false;
                self.extra[2..].fill(0);
                if self.mode != Mode::ProbeRtt {
                    self.mode = Mode::Startup;
                }
            }
            Some(Mode::Up) => {
                self.too_high = false;
                if !matches!(self.mode, Mode::Up | Mode::ProbeRtt) {
                    self.start_refill(delivered);
                }
            }
            Some(Mode::Down) => self.too_high = false,
            _ => {}
        }
        self.bound_cwnd();
    }
}
