//! Loss-round accounting and spurious recovery (§5.5.10–11). A loss may precede
//! recovery entry, and RACK can declare it without an ACK.

use super::{Bbr, Mode, State, percent};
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
        }
        self.loss_events = self.loss_events.saturating_add(1);
    }

    pub(super) fn inflight_too_high(&self, lost: u32, flight: u32) -> bool {
        lost > flight / 50 || (lost != 0 && !self.sack)
    }

    pub(in crate::tcp) fn lost_packet(&mut self, now: u64, delivered: u64, loss: Lost<'_>) {
        self.note_loss(delivered);
        let tx = loss.packet.tx_in_flight;
        if !self.check_probe_loss || !self.inflight_too_high(loss.lost, tx) {
            return;
        }
        self.too_high = true;
        self.check_probe_loss = false;
        if loss.packet.flags & APP_LIMITED == 0 {
            // Solve (lost_prev + prefix) / (flight_prev + prefix) = 1/50.
            let flight = tx.saturating_sub(loss.size);
            let lost = loss.lost.saturating_sub(loss.size);
            let prefix = flight.saturating_sub(lost.saturating_mul(50)) / 49;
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

    pub(super) fn congestion_signals(&mut self, ack: &CcAck, rate: u64) -> bool {
        let rs = &ack.sample;
        self.bw_latest = self.bw_latest.max(rate);
        self.inflight_latest = self
            .inflight_latest
            .max(rs.delivered.min(u64::from(u32::MAX)) as u32);
        if rs.prior_delivered < self.loss_round {
            return false;
        }
        self.loss_round = ack.path.delivered;
        if self.loss_events != 0 && !matches!(self.mode, Mode::Startup | Mode::Refill | Mode::Up) {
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
