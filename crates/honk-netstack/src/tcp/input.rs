use std::time::{Duration, Instant};

use crate::wire::tcp::{ACK, FIN, Header, RST, SYN};
use crate::{Ready, StreamError};

use super::cc::{Cc, CcAck};
use super::passive::Gate;
use super::recovery;
use super::ring::Pool;
use super::sack::Insert;
use super::sent::Acked;
use super::{DATA, DELAY_ACK, FIN_ACK, OOO, PROBE_RESPONSE, Tcb, TcpState, seq};

pub(crate) struct InputOutcome {
    pub reset: Option<(u32, u32, u8)>,
    pub accepted: bool,
}

impl InputOutcome {
    const REJECTED: Self = Self {
        reset: None,
        accepted: false,
    };
    const ACCEPTED: Self = Self {
        reset: None,
        accepted: true,
    };

    fn reset(ack: u32) -> Self {
        Self {
            reset: Some((ack, 0, RST)),
            accepted: false,
        }
    }
}

impl Tcb {
    /// Preserves reset output separately from actual protocol acceptance.
    pub fn input(
        &mut self,
        now: Instant,
        h: &Header,
        data: &[u8],
        gso: u16,
        pool: &mut Pool,
        fin_wait2_timeout: Duration,
    ) -> InputOutcome {
        if self.state == TcpState::Closed {
            return InputOutcome::REJECTED;
        }
        if self.gate != Gate::Open {
            // Before the application decides nothing is answered: retransmitted SYNs are absorbed.
            return InputOutcome::REJECTED;
        }
        if self.state == TcpState::SynSent {
            return self.syn_sent_input(now, h, data, pool);
        }
        if self.state == TcpState::SynReceived
            && h.flags & SYN != 0
            && h.flags & RST == 0
            && h.seq == self.irs
        {
            if h.flags & ACK == 0 {
                self.syn_due = true;
                return InputOutcome::REJECTED;
            }
            if h.ack != self.snd_nxt {
                return InputOutcome::reset(h.ack);
            }
            if !self.paws(now, h) {
                return InputOutcome::REJECTED;
            }
            self.snd_una = h.ack;
            self.syn_due = false;
            self.established(now);
            self.ack_due |= DATA;
            self.snd_wnd = u32::from(h.window);
            self.snd_wnd_max = self.snd_wnd_max.max(self.snd_wnd);
            self.snd_wl1 = h.seq;
            self.snd_wl2 = h.ack;
            if self.timestamps
                && let Some((ts, _)) = h.options.timestamps
            {
                self.ts_recent = Some((ts, now));
            }
            let mut accepted = true;
            if !data.is_empty() || h.flags & FIN != 0 {
                let mut established = *h;
                established.seq = established.seq.wrapping_add(1);
                established.flags &= !SYN;
                accepted = self.receive_data(now, &established, data, gso, pool);
            }
            self.rearm(now);
            return InputOutcome {
                reset: None,
                accepted,
            };
        }
        if self.state == TcpState::TimeWait {
            if valid_timewait_fin(
                h,
                data.len(),
                self.snd_nxt,
                self.rcv_nxt,
                self.snd_wnd_max,
                self.ts_recent.map(|v| v.0),
            ) {
                self.ack_due |= FIN_ACK;
                self.close_deadline = Some(now + super::TIME_WAIT);
                if self.timestamps
                    && let Some((ts, _)) = h.options.timestamps
                {
                    self.ts_recent = Some((ts, now));
                }
                return InputOutcome::ACCEPTED;
            } else if valid_timewait_old_data(
                h,
                data.len(),
                self.snd_nxt,
                self.rcv_nxt,
                self.snd_wnd_max,
                self.ts_recent.map(|v| v.0),
            ) {
                self.ack_due |= FIN_ACK;
                return InputOutcome::ACCEPTED;
            }
            return InputOutcome::REJECTED;
        }
        if h.flags & SYN != 0 && h.flags & RST == 0 {
            self.challenge(now);
            return InputOutcome::REJECTED;
        }
        if h.flags & RST == 0 && !self.paws(now, h) {
            return InputOutcome::REJECTED;
        }
        let seg_len =
            data.len() as u32 + u32::from(h.flags & FIN != 0) + u32::from(h.flags & SYN != 0);
        if !self.acceptable(h.seq, seg_len) {
            if h.flags & RST == 0 {
                if self.sack && !data.is_empty() && seq::lt(h.seq, self.rcv_nxt) {
                    self.dsack = Some((
                        h.seq,
                        seq::min(h.seq.wrapping_add(data.len() as u32), self.rcv_nxt),
                    ));
                }
                self.ack_due |= if self.receive_window() == 0 {
                    PROBE_RESPONSE
                } else {
                    OOO
                };
            }
            return InputOutcome::REJECTED;
        }
        self.ka_activity(now);
        if h.flags & RST != 0 {
            if h.seq == self.rcv_nxt {
                self.fail(StreamError::Reset);
                return InputOutcome::ACCEPTED;
            } else {
                self.challenge(now);
            }
            return InputOutcome::REJECTED;
        }
        if h.flags & ACK == 0 {
            return InputOutcome::REJECTED;
        }
        if self.state == TcpState::SynReceived {
            if h.ack != self.snd_nxt || !seq::gt(h.ack, self.iss) {
                return InputOutcome::reset(h.ack);
            }
            self.snd_una = h.ack;
            self.established(now);
        }
        if seq::gt(h.ack, self.snd_nxt)
            || seq::lt(h.ack, self.snd_una.wrapping_sub(self.snd_wnd_max))
        {
            self.challenge(now);
            return InputOutcome::REJECTED;
        }
        let old_wnd = self.snd_wnd;
        self.update_send_window(h);
        self.persist_probes = 0;
        self.process_ack(
            now,
            h,
            data.is_empty() && h.flags & FIN == 0 && old_wnd == self.snd_wnd,
            pool,
            fin_wait2_timeout,
        );
        if self.state == TcpState::Closed {
            return InputOutcome::ACCEPTED;
        }
        if self.timestamps
            && let Some((ts, _)) = h.options.timestamps
            && seq::le(h.seq, self.last_ack_sent)
        {
            self.ts_recent = Some((ts, now));
        }
        let mut accepted = true;
        if !data.is_empty() || h.flags & FIN != 0 {
            if matches!(
                self.state,
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
            ) {
                if !self.app_open && !data.is_empty() {
                    self.abort();
                    return InputOutcome::REJECTED;
                }
                accepted = self.receive_data(now, h, data, gso, pool);
            } else {
                self.ack_due |= FIN_ACK;
                accepted = false;
            }
        }
        self.rearm(now);
        InputOutcome {
            reset: None,
            accepted,
        }
    }

    pub fn init_window(&mut self, pool: &mut Pool) {
        self.grow_window(pool, self.rcv_target);
    }

    fn syn_sent_input(
        &mut self,
        now: Instant,
        h: &Header,
        data: &[u8],
        pool: &mut Pool,
    ) -> InputOutcome {
        if h.flags & ACK != 0 && (!seq::gt(h.ack, self.iss) || seq::gt(h.ack, self.snd_nxt)) {
            return if h.flags & RST == 0 {
                InputOutcome::reset(h.ack)
            } else {
                InputOutcome::REJECTED
            };
        }
        if h.flags & RST != 0 {
            if h.flags & ACK != 0 {
                self.fail(StreamError::Reset);
                return InputOutcome::ACCEPTED;
            }
            return InputOutcome::REJECTED;
        }
        if h.flags & SYN == 0 {
            return InputOutcome::REJECTED;
        }
        self.irs = h.seq;
        let width = self.committed_right.wrapping_sub(self.rcv_nxt);
        let advertised = self.receive_window();
        self.rcv_nxt = h.seq.wrapping_add(1);
        self.rx.rd_seq = self.rcv_nxt;
        self.committed_right = self.rcv_nxt.wrapping_add(width);
        self.max_adv_right = self.rcv_nxt.wrapping_add(advertised);
        self.last_adv_right = self.max_adv_right;
        self.last_ack_sent = self.rcv_nxt;
        self.peer_mss = h
            .options
            .mss
            .unwrap_or(if self.tuple.local.is_ipv6() {
                1220
            } else {
                536
            })
            // Linux's `tcp_min_snd_mss`: a hostile server must not buy one packet per byte.
            .max(48);
        self.snd_shift = h.options.wscale.unwrap_or(0);
        self.wscale = h.options.wscale.is_some();
        if !self.wscale {
            self.rcv_shift = 0;
        }
        self.sack = h.options.sack_permitted;
        self.timestamps = h.options.timestamps.is_some();
        self.cc.reinit_mss(self.send_mss());
        self.rcv_mss = self.send_mss().min(536) as usize;
        if let Some((ts, _)) = h.options.timestamps {
            self.ts_recent = Some((ts, now));
        }
        self.snd_wnd = h.window.into();
        self.snd_wnd_max = self.snd_wnd;
        self.snd_wl1 = h.seq;
        self.snd_wl2 = h.ack;
        self.syn_due = false;
        let mut accepted = true;
        if h.flags & ACK != 0 {
            self.snd_una = h.ack;
            self.established(now);
            self.ack_due |= DATA;
            if !data.is_empty() || h.flags & FIN != 0 {
                let mut h = *h;
                h.seq = h.seq.wrapping_add(1);
                h.flags &= !SYN;
                accepted = self.receive_data(now, &h, data, 0, pool);
            }
        } else {
            self.state = TcpState::SynReceived;
            self.syn_due = true;
        }
        InputOutcome {
            reset: None,
            accepted,
        }
    }

    fn established(&mut self, now: Instant) {
        if self.syn_retries == 0
            && !self.rtt.synack_ambiguous
            && let Some(sent) = self.syn_sent
        {
            self.rtt.sample(now.saturating_duration_since(sent));
        }
        if let Cc::Bbr(b) = &mut self.cc {
            b.established(
                super::elapsed_ns(self.epoch, now),
                self.rtt.srtt(),
                self.sack,
            );
        }
        self.state = TcpState::Established;
        self.ka_activity(now);
        self.arm_keepalive(now);
        // SYN retransmission backoff belongs to the handshake, not to the first data timeout.
        self.rtt.backoff = 0;
        self.rto_deadline = None;
        self.rcv_rtt_seq = self.max_adv_right;
        self.rcv_rtt_time = now;
        self.drs_time = now;
        self.ready |= Ready::CONNECTED | Ready::WRITABLE;
    }

    fn acceptable(&self, seq_no: u32, len: u32) -> bool {
        let wnd = self.receive_window();
        if wnd == 0 {
            return len == 0 && seq_no == self.rcv_nxt;
        }
        if len == 0 {
            return seq::ge(seq_no, self.rcv_nxt) && seq::lt(seq_no, self.max_adv_right);
        }
        // Any overlap with the window, as on Linux: `receive_data` trims both ends, so a
        // retransmission straddling `rcv_nxt` is not lost to a window narrower than the segment.
        seq::gt(seq_no.wrapping_add(len), self.rcv_nxt) && seq::lt(seq_no, self.max_adv_right)
    }

    fn paws(&mut self, now: Instant, h: &Header) -> bool {
        if !self.timestamps {
            return true;
        }
        let Some((ts, _)) = h.options.timestamps else {
            return false;
        };
        if let Some((recent, stamp)) = self.ts_recent
            && now.saturating_duration_since(stamp) < Duration::from_secs(24 * 24 * 60 * 60)
            && seq::lt(ts, recent)
        {
            self.challenge(now);
            return false;
        }
        true
    }

    fn update_send_window(&mut self, h: &Header) {
        if seq::gt(h.seq, self.snd_wl1) || (h.seq == self.snd_wl1 && seq::ge(h.ack, self.snd_wl2)) {
            self.snd_wnd = u32::from(h.window) << self.snd_shift;
            self.snd_wnd_max = self.snd_wnd_max.max(self.snd_wnd);
            self.snd_wl1 = h.seq;
            self.snd_wl2 = h.ack;
            if self.snd_wnd != 0 {
                self.persist_probes = 0;
                self.persist_backoff = 0;
                if self.persist {
                    self.rto_deadline = None;
                    self.persist = false;
                }
            }
        }
    }

    fn process_ack(
        &mut self,
        now: Instant,
        h: &Header,
        duplicate_candidate: bool,
        pool: &mut Pool,
        fin_wait2_timeout: Duration,
    ) {
        if seq::lt(h.ack, self.snd_una) {
            return;
        }
        let acked = h.ack.wrapping_sub(self.snd_una);
        let flight_before = self.sent.outstanding;
        let prior_in_flight = self.recovery.pipe(&self.sent, self.sack);
        if flight_before != 0 {
            self.check_app_limited(prior_in_flight);
        }
        let lost_before = self.sent.total_lost;
        let was_recovery = self.recovery.in_recovery();
        let now_ns = if flight_before == 0 {
            0
        } else {
            super::elapsed_ns(self.epoch, now)
        };
        let mut info = Acked::new(now_ns, self.rtt.min_rtt().unwrap_or_default());
        if acked != 0 {
            let data_acked = (acked as usize).min(self.tx.len());
            self.tx.consume(pool, data_acked);
            self.sent.ack(h.ack, &mut info);
            self.snd_una = h.ack;
        }
        if self.sent.is_empty() {
            let retain = self.sent_retain
                && !self.fin_requested
                && self.snd_wnd > 0
                && self.sent.has_bulk_capacity()
                && pool.shared_free() > 0;
            if !retain {
                self.sent_retain = false;
                self.sent.shrink_idle(pool);
            }
        }
        let dsack = if self.sack {
            self.apply_sack(h, &mut info)
        } else {
            0
        };
        let mut rtt = info.rtt();
        if acked != 0 {
            if let Some(sample) = rtt {
                self.rtt.sample(sample);
            } else if self.timestamps
                && let Some((_, echo)) = h.options.timestamps
            {
                let delta = self.timestamp(now).wrapping_sub(echo);
                if echo != 0 && delta < 120_000 {
                    let sample = Duration::from_millis(u64::from(delta.max(1)));
                    self.rtt.sample(sample);
                    // Preserve HyStart++'s original-transmission-only RTT series.
                    if matches!(self.cc, Cc::Bbr(_)) {
                        rtt = Some(sample);
                    }
                }
            }
        }
        // A later, fully SACKed original can give BBR a shorter RTT than the
        // cumulative ACK. RACK's time alone is insufficient: it may be a retransmit.
        if matches!(self.cc, Cc::Bbr(_))
            && let (Some(p), Some(n)) = (&info.sample, info.newest)
            && p.end_seq == n.end_seq
            && p.flags & super::sent::EVER_RETRANS == 0
        {
            rtt = Some(Duration::from_nanos(now_ns.saturating_sub(p.xmit_ts)));
        }
        let mss = self.send_mss();
        // Eifel (RFC 3522): an ACK echoing a timestamp older than the first retransmission
        // acknowledges the original transmission.
        let eifel = acked != 0
            && self.timestamps
            && h.options.timestamps.is_some_and(|(_, echo)| {
                echo != 0
                    && self
                        .recovery
                        .retrans_stamp()
                        .is_some_and(|st| seq::lt(echo, st))
            });
        let srtt = self.rtt.srtt().unwrap_or_default();
        let min_rtt = self.rtt.min_rtt().unwrap_or_default();
        self.recovery.ack(
            &mut self.sent,
            &mut self.cc,
            &recovery::AckCtx {
                epoch: self.epoch,
                now,
                ack: h.ack,
                acked,
                dup: acked == 0 && duplicate_candidate,
                info: &info,
                delivered: self
                    .delivery
                    .delivered
                    .saturating_add(u64::from(info.delivered)),
                dsack,
                eifel,
                snd_nxt: self.snd_nxt,
                mss,
                flight_before,
                sack: self.sack,
                srtt,
                min_rtt,
            },
        );
        self.frto_gate();
        if acked == 0 {
            // Even an ACK without delivery can close a HyStart++ round. There is no
            // RTT sample for it, nor any need to build a full congestion event.
            if let Cc::Cubic(c) = &mut self.cc {
                c.hystart_ack(self.snd_una, self.snd_nxt, mss, None);
            }
            if info.delivered == 0 {
                return;
            }
        }
        let sample = self.delivery.sample(
            &info,
            prior_in_flight,
            lost_before,
            self.sent.total_lost,
            rtt,
            min_rtt,
        );
        debug_assert!(sample.prior_in_flight <= flight_before.saturating_mul(2));
        debug_assert!(sample.newly_lost <= flight_before);
        if let Some(rate) = sample.delivery_rate()
            && (!sample.is_app_limited || rate > self.stats.delivery_rate)
        {
            self.stats.delivery_rate = rate;
        }
        // SACK delivers bytes to CC but does not advance the oldest unacknowledged
        // sequence. Only a cumulative ACK restarts its timers (RFC 6298 §5.3).
        if acked != 0 {
            if self.sent.outstanding == 0 {
                self.rto_deadline = None;
            } else if !self.recovery.keep_rto() || self.rto_deadline.is_none() {
                self.rto_deadline = Some(now + self.rtt.rto());
            }
            self.rearm_pto(now);
        }
        // A paced flight may fill cwnd across many pulls. Count that evidence through
        // its ACKs, not through an arbitrary number of later backlogged flights.
        let cwnd = self.cc.cwnd();
        let skip_limited = if matches!(self.cc, Cc::Bbr(_)) {
            self.recovery.state() == recovery::State::Loss
        } else {
            was_recovery || self.recovery.state() != recovery::State::Open
        };
        let limited = if skip_limited {
            0
        } else if prior_in_flight >= cwnd {
            prior_in_flight
        } else if self.snd_wnd < cwnd {
            0
        } else {
            self.limited_left.min(prior_in_flight)
        };
        self.limited_left = limited
            .saturating_sub(sample.acked_sacked)
            .min(self.sent.outstanding);
        if (acked != 0 || matches!(self.cc, Cc::Bbr(_)))
            && self.cc.on_ack(&CcAck {
                path: self.cc_event(now, now_ns, mss),
                sample,
                bytes: acked,
                cwnd_limited: limited != 0
                    || (self.cc.in_slow_start() && 2 * flight_before >= cwnd),
                was_recovery,
                srtt,
                snd_una: self.snd_una,
                snd_nxt: self.snd_nxt,
            })
        {
            self.delivery
                .app_limited(self.recovery.pipe(&self.sent, self.sack));
        }
        if let Some(fin) = self.fin_seq
            && seq::gt(h.ack, fin)
        {
            match self.state {
                TcpState::FinWait1 => {
                    self.state = TcpState::FinWait2;
                    if !self.app_open {
                        self.close_deadline = Some(now + fin_wait2_timeout);
                    }
                }
                TcpState::Closing => self.enter_timewait(now),
                TcpState::LastAck => {
                    self.state = TcpState::Closed;
                    self.close_deadline = None;
                }
                _ => {}
            }
        }
    }

    /// Applies the SACK blocks in ascending order and returns the length of a DSACK block.
    fn apply_sack(&mut self, h: &Header, info: &mut Acked) -> u32 {
        let blocks = h.options.sack.as_slice();
        let mut dsack = 0;
        let mut ordered = [(0u32, 0u32); 4];
        let mut n = 0;
        for (i, &(left, right)) in blocks.iter().enumerate() {
            // RFC 2883: below the cumulative ACK, or inside the second block.
            let duplicate = i == 0
                && (seq::le(right, h.ack)
                    || blocks
                        .get(1)
                        .is_some_and(|&(l, r)| seq::ge(left, l) && seq::le(right, r)));
            if duplicate {
                // A DSACK describes one duplicated segment; a reversed, oversized or unsent block
                // would otherwise inflate the count to ~2^32 and force an undo.
                if seq::lt(left, right)
                    && seq::le(right, self.snd_nxt)
                    && right.wrapping_sub(left) <= u32::from(u16::MAX)
                {
                    dsack = right.wrapping_sub(left);
                }
            } else if n < ordered.len() {
                ordered[n] = (left, right);
                n += 1;
            }
        }
        ordered[..n].sort_unstable_by_key(|&(left, _)| left.wrapping_sub(h.ack));
        for &(left, right) in &ordered[..n] {
            self.sent.sack(left, right, self.snd_nxt, info);
        }
        dsack
    }

    /// Treat data as one contiguous segment. The accepted run length and `gso` size
    /// determine both ACK cadence and admission to shared receive credit.
    fn receive_data(
        &mut self,
        now: Instant,
        h: &Header,
        data: &[u8],
        gso: u16,
        pool: &mut Pool,
    ) -> bool {
        if now.saturating_duration_since(self.last_rx) > self.rtt.rto() {
            self.quickack = 16;
            self.rcv_mss = self.send_mss().min(536) as usize;
            self.rcv_last_size = 0;
        }
        self.last_rx = now;
        let original_end = h.seq.wrapping_add(data.len() as u32);
        let mut start = h.seq;
        let mut bytes = data;
        if seq::lt(start, self.rcv_nxt) {
            let dup = self.rcv_nxt.wrapping_sub(start) as usize;
            if self.sack {
                self.dsack = Some((start, seq::min(original_end, self.rcv_nxt)));
            }
            let n = dup.min(bytes.len());
            bytes = &bytes[n..];
            start = start.wrapping_add(n as u32);
        }
        if seq::lt(start, self.max_adv_right) {
            bytes = &bytes[..bytes
                .len()
                .min(self.max_adv_right.wrapping_sub(start) as usize)];
        } else {
            bytes = &[];
        }
        if let Some(fin) = self.peer_fin {
            // Nothing follows the peer's FIN; accepting it would carry `rcv_nxt` past the FIN.
            let room = if seq::lt(start, fin) {
                fin.wrapping_sub(start) as usize
            } else {
                0
            };
            bytes = &bytes[..bytes.len().min(room)];
        }
        let had_ooo = !self.ooo.is_empty();
        let mut advanced = false;
        let mut accepted = true;
        if !bytes.is_empty() {
            let end = start.wrapping_add(bytes.len() as u32);
            if start == self.rcv_nxt {
                self.rx.write_at(pool, start, bytes);
                self.rcv_nxt = self.ooo.advance(end);
                advanced = true;
                self.ready |= Ready::READABLE;
                // Variable SACK option bytes must not stretch ACKs for full frames.
                let options = crate::wire::tcp::header_len(&h.options, false) - 20;
                let (frame, frames) = match usize::from(gso) {
                    g if g != 0 && bytes.len() > g => (g, bytes.len().div_ceil(g)),
                    _ => (bytes.len(), 1),
                };
                if frames > 1 && self.gro_round == 0 && pool.gro.enabled() {
                    pool.gro.advance(self.epoch, now);
                    self.gro_round = pool.gro.join(self.rx_credit());
                }
                let frames = u8::try_from(frames).unwrap_or(u8::MAX);
                let size = frame + options.saturating_sub(if self.timestamps { 12 } else { 0 });
                if size >= self.rcv_mss {
                    self.rcv_mss = size;
                } else if size >= 48 && (size == self.rcv_last_size || frames >= 2) {
                    // Two equal frames detect smaller paths without mistaking tiny app writes for MSS.
                    self.rcv_mss = size;
                    if self.rcv_nxt.wrapping_sub(self.last_ack_sent) as usize >= 2 * size {
                        self.full_segments = self.full_segments.max(1);
                    }
                }
                self.rcv_last_size = size;
                if size >= self.rcv_mss {
                    self.full_segments = self.full_segments.saturating_add(frames);
                }
                if self.quickack != 0 {
                    self.quickack = self.quickack.saturating_sub(frames);
                    self.ack_due |= DATA;
                }
                if self.full_segments >= 2 || had_ooo {
                    self.ack_due |= DATA;
                }
                if self.ack_due == 0 {
                    self.delack_deadline.get_or_insert(now + DELAY_ACK);
                }
            } else {
                match self.ooo.insert(start, end) {
                    Insert::Added => self.rx.write_at(pool, start, bytes),
                    Insert::Duplicate => {
                        if self.sack {
                            self.dsack = Some((start, end));
                        }
                    }
                    Insert::Full => {
                        self.stats.ooo_drops += 1;
                        accepted = false;
                    }
                }
                self.ack_due |= OOO;
                if !self.sack {
                    self.ooo_acks = self.ooo_acks.saturating_add(1);
                }
            }
        } else if !data.is_empty() {
            self.ack_due |= OOO;
            accepted = false;
        }
        if h.flags & FIN != 0
            && seq::ge(original_end, self.rcv_nxt)
            && seq::lt(original_end, self.max_adv_right)
        {
            self.peer_fin.get_or_insert(original_end);
        }
        if self.peer_fin == Some(self.rcv_nxt) && !self.peer_fin_seen {
            self.leave_gro(pool);
            self.peer_fin_seen = true;
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.ack_due |= FIN_ACK;
            self.delack_deadline = None;
            self.ready |= Ready::READ_CLOSED | Ready::READABLE;
            match self.state {
                TcpState::Established => self.state = TcpState::CloseWait,
                TcpState::FinWait1 => {
                    if self.fin_seq.is_some_and(|s| seq::gt(self.snd_una, s)) {
                        self.enter_timewait(now);
                    } else {
                        self.state = TcpState::Closing;
                    }
                }
                TcpState::FinWait2 => self.enter_timewait(now),
                _ => {}
            }
        }
        if advanced && seq::ge(self.rcv_nxt, self.rcv_rtt_seq) {
            let sample = now.saturating_duration_since(self.rcv_rtt_time);
            if !sample.is_zero() {
                self.rcv_rtt = (self.rcv_rtt * 7 + sample) / 8;
            }
            self.rcv_rtt_seq = self.max_adv_right;
            self.rcv_rtt_time = now;
        }
        accepted
    }
}

pub(crate) fn valid_timewait_fin(
    h: &Header,
    data_len: usize,
    snd_nxt: u32,
    rcv_nxt: u32,
    max_snd_wnd: u32,
    ts_recent: Option<u32>,
) -> bool {
    h.flags & (FIN | ACK) == (FIN | ACK)
        && h.flags & (RST | SYN) == 0
        && h.seq.wrapping_add(data_len as u32) == rcv_nxt.wrapping_sub(1)
        && timewait_peer_ok(h, snd_nxt, max_snd_wnd, ts_recent)
}

/// A data segment lying wholly before the peer's consumed FIN: the peer never saw our final ACK
/// and retransmits its unacknowledged tail (RFC 9293 §3.10.7.4: an unacceptable segment is
/// answered with an ACK). It earns that ACK only; it neither restarts the 2MSL timer nor
/// updates `ts_recent`, since a half-space of sequence numbers qualifies; only a FIN at exactly
/// `rcv_nxt - 1` (the existing FIN validation) does. PSH is allowed; SYN, RST and FIN are not.
pub(crate) fn valid_timewait_old_data(
    h: &Header,
    data_len: usize,
    snd_nxt: u32,
    rcv_nxt: u32,
    max_snd_wnd: u32,
    ts_recent: Option<u32>,
) -> bool {
    let before_fin = rcv_nxt.wrapping_sub(1).wrapping_sub(h.seq);
    h.flags & (ACK | SYN | RST | FIN) == ACK
        && data_len != 0
        && before_fin >= data_len as u32
        && before_fin < 1 << 31
        && timewait_peer_ok(h, snd_nxt, max_snd_wnd, ts_recent)
}

/// The ACK number lies in the range ever sent, and with timestamps negotiated the TSval passes PAWS.
fn timewait_peer_ok(h: &Header, snd_nxt: u32, max_snd_wnd: u32, ts_recent: Option<u32>) -> bool {
    seq::le(h.ack, snd_nxt)
        && seq::ge(h.ack, snd_nxt.wrapping_sub(max_snd_wnd))
        && ts_recent.is_none_or(|recent| {
            h.options
                .timestamps
                .is_some_and(|(ts, _)| seq::ge(ts, recent))
        })
}
