//! Acceleration, draining and the two independent probe clocks (§5.3–5.4).

use super::{Bbr, MS, Mode, SECOND, percent};
use crate::tcp::cc::CcAck;

impl Bbr {
    pub(super) fn reset_plateau(&mut self, rate: u64) {
        self.full_bw = rate;
        self.plateau_rounds = 0;
    }

    pub(super) fn update_phase(&mut self, ack: &CcAck, rate: u64, round: bool, loss_round: bool) {
        let rs = &ack.sample;
        let now = ack.path.now_ns;
        let pipe = ack.path.in_flight;
        let delivered = ack.path.delivered;
        if matches!(self.mode, Mode::Startup | Mode::Up) && round && !rs.is_app_limited && rate > 0
        {
            if u128::from(rate) * 4 >= u128::from(self.full_bw) * 5 {
                self.reset_plateau(rate);
            } else {
                self.plateau_rounds = self.plateau_rounds.saturating_add(1);
            }
        }
        if self.mode == Mode::Startup {
            if self.plateau_rounds >= 3 {
                self.filled = true;
            } else if self.startup_loss(ack, loss_round) {
                self.undo_mode = Some(Mode::Startup);
                self.filled = true;
                self.bounds.inflight_longterm = self.bdp(100).max(self.inflight_latest);
            }
            if self.filled {
                self.mode = Mode::Drain;
                self.drain_rounds = 0;
            }
        } else if self.mode == Mode::Drain && round {
            self.drain_rounds += 1;
        }
        if self.mode == Mode::Drain
            && (pipe <= self.quantize(self.bdp(100)) || self.drain_rounds > 3)
        {
            self.start_down(now, delivered);
            return;
        }
        if !self.filled {
            return;
        }
        // Retain the last flight of probe feedback even after entering DOWN.
        if self.stopping && round {
            let precautionary = self.precautionary;
            self.precautionary = false;
            self.stopping = false;
            self.check_probe_loss = false;
            if self.mode.probe_bw() {
                if !rs.is_app_limited && self.max_bw[0] != 0 {
                    self.max_bw = [0, self.max_bw[0]];
                }
                if precautionary && !self.too_high {
                    self.start_refill(delivered);
                    return;
                }
            }
        }
        let safe = !self.inflight_too_high(rs.lost, rs.tx_in_flight);
        // Keep the risky limit fixed until feedback from the precautionary probe
        // has drained. Even a single segment can straddle a byte-valued cap.
        if safe && !self.too_high && !self.precautionary {
            self.bounds.inflight_longterm = self.bounds.inflight_longterm.max(rs.tx_in_flight);
        }
        let limited = ack.cwnd_limited
            && self.cwnd >= self.bounds.inflight_longterm
            && self.bounds.inflight_longterm != u32::MAX;
        match self.mode {
            // Neither an early drain nor the Reno clock completes the feedback round.
            Mode::Down if self.stopping && self.precautionary && !self.too_high => {}
            Mode::Down | Mode::Cruise => {
                let reno = self.target().div_ceil(self.mss).clamp(1, 63);
                if now > self.probe_at || u32::from(self.rounds_since_probe) >= reno {
                    self.start_refill(delivered);
                } else if self.mode == Mode::Down
                    && pipe <= self.headroom()
                    && pipe <= self.quantize(self.bdp_of(self.max_bw(), 100))
                {
                    self.mode = Mode::Cruise;
                }
            }
            Mode::Refill if round => {
                self.mode = Mode::Up;
                self.next_round = delivered;
                self.check_probe_loss = true;
                self.reset_plateau(rate);
                self.raise_slope();
            }
            Mode::Up => {
                if self.too_high && rs.prior_in_flight >= self.bounds.inflight_longterm {
                    self.precautionary = true;
                } else if !self.too_high && limited {
                    if safe {
                        self.raise_inflight(rs.acked_sacked, round);
                    }
                    self.reset_plateau(rate);
                    return;
                } else if self.plateau_rounds < 3 {
                    return;
                }
                self.too_high = false;
                self.start_down(now, delivered);
            }
            _ => {}
        }
    }

    pub(super) fn start_down(&mut self, now: u64, delivered: u64) {
        self.mode = Mode::Down;
        self.loss_events = 0;
        self.round_lost = 0;
        self.round_min_rtt = u64::MAX;
        self.inflight_latest = 0;
        self.bw_latest = 0;
        // xorshift32: no shared RNG or wall clock. Use disjoint bits for the two clocks.
        let mut x = self.random;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.random = x;
        self.rounds_since_probe = (x & 1) as u8;
        self.probe_at = now.saturating_add(2 * SECOND + ((u64::from(x >> 1) * SECOND) >> 31));
        self.stopping = true;
        self.next_round = delivered;
    }

    pub(super) fn start_refill(&mut self, delivered: u64) {
        self.mode = Mode::Refill;
        self.bounds.reset_short_term();
        self.up_rounds = 0;
        self.up_acked = 0;
        self.precautionary = false;
        self.stopping = false;
        self.check_probe_loss = false;
        self.next_round = delivered;
    }

    fn raise_slope(&mut self) {
        self.up_per_inc = (self.cwnd >> self.up_rounds).max(self.mss);
        self.up_rounds = (self.up_rounds + 1).min(30);
    }

    fn raise_inflight(&mut self, acked: u32, round: bool) {
        self.up_acked = self.up_acked.saturating_add(acked);
        let delta = self.up_acked / self.up_per_inc;
        self.up_acked %= self.up_per_inc;
        self.bounds.inflight_longterm = self
            .bounds
            .inflight_longterm
            .saturating_add(delta.saturating_mul(self.mss));
        if round {
            self.raise_slope();
        }
    }

    pub(super) fn headroom(&self) -> u32 {
        let limit = self.bounds.inflight_longterm;
        if limit == u32::MAX {
            return limit;
        }
        limit
            .saturating_sub(percent(limit, 15).max(self.mss))
            .max(self.min_pipe())
    }

    pub(super) fn probe_window(&self) -> u32 {
        self.bdp(50).min(self.probe_rtt_cwnd).max(self.min_pipe())
    }

    pub(super) fn update_rtt(
        &mut self,
        ack: &CcAck,
        round: bool,
        rtt: Option<u64>,
        expired: bool,
    ) -> bool {
        let now = ack.path.now_ns;
        if expired && self.mode != Mode::ProbeRtt {
            // An inflated first sample in the new window must not raise the drain target.
            self.probe_rtt_cwnd = self.bdp(50);
        }
        if let Some(rtt) = rtt
            && (expired || rtt < self.min_rtt)
        {
            let first = self.min_rtt == u64::MAX;
            self.min_rtt = rtt;
            self.min_stamp = now;
            if first && !self.filled {
                self.init_rate();
            }
        }
        if expired && !self.idle_restart && self.mode != Mode::ProbeRtt {
            self.save_cwnd();
            self.mode = Mode::ProbeRtt;
            self.precautionary = false;
            self.probe_rtt_done = 0;
            self.stopping = self.filled;
            self.next_round = ack.path.delivered;
        }
        if self.mode != Mode::ProbeRtt {
            return false;
        }
        if self.probe_rtt_done == 0 {
            if ack.path.in_flight <= self.probe_window() {
                self.probe_rtt_done = now.saturating_add(200 * MS);
                self.probe_rtt_round = false;
                self.next_round = ack.path.delivered;
            }
        } else {
            self.probe_rtt_round |= round;
            if self.probe_rtt_round && now > self.probe_rtt_done {
                self.exit_probe_rtt(now, ack.path.delivered);
            }
        }
        true
    }

    fn exit_probe_rtt(&mut self, now: u64, delivered: u64) {
        self.min_stamp = now;
        self.precautionary = false;
        self.check_probe_loss = false;
        self.cwnd = self.cwnd.max(self.prior_cwnd);
        self.bounds.reset_short_term();
        self.loss_round = delivered;
        if self.filled {
            self.start_down(now, delivered);
            self.mode = Mode::Cruise;
        } else {
            self.stopping = false;
            self.mode = Mode::Startup;
        }
        self.bound_cwnd();
    }

    // Selection is speculative (a short buffer or failed IOV handoff sends nothing).
    // Compute the restart limits before budgeting, publish only on a committed transmit.
    #[cold]
    pub(in crate::tcp) fn idle_limits(&self, now: u64) -> (u32, u64) {
        if self.mode.probe_bw() && self.bw() != 0 {
            (self.cwnd, self.rate(100))
        } else if self.probe_done(now) {
            // Exit resets the short-term model. Only Cruise retains a cap.
            let cap = if self.filled {
                self.headroom()
            } else {
                u32::MAX
            };
            (
                self.cwnd.max(self.prior_cwnd).min(cap).max(self.min_pipe()),
                self.pacing_rate,
            )
        } else {
            (self.cwnd, self.pacing_rate)
        }
    }

    fn probe_done(&self, now: u64) -> bool {
        self.mode == Mode::ProbeRtt && self.probe_rtt_done != 0 && now > self.probe_rtt_done
    }

    #[cold]
    pub(in crate::tcp) fn restart_idle(&mut self, now: u64, delivered: u64) {
        self.idle_restart = true;
        self.extra_start = now;
        self.extra_delivered = 0;
        self.pacing_rate = self.idle_limits(now).1;
        if self.probe_done(now) {
            self.exit_probe_rtt(now, delivered);
        }
    }
}
