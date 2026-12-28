use std::convert::Infallible;
use std::time::Instant;

use crate::IovTransmit;
use crate::flow::FourTuple;
use crate::offload::{GsoKind, GsoTx, Transmit, TxCaps, TxCsum};
use crate::wire::{
    self,
    tcp::{self as wire_tcp, ACK, FIN, Header, Options, PSH, RST, SYN},
};

use super::bbr::Bbr;
use super::cc::Cc;
use super::pacing::Pacer;
use super::ring::Pool;
use super::sent::{Descriptor, FIN as SENT_FIN};
use super::{Room, Tcb, TcpState};

pub enum Output {
    Sent(usize),
    /// The caller's output buffer is too short.
    Blocked,
    /// This flow needs capacity; other output may still progress.
    Deferred,
    None,
}

#[derive(Clone, Copy)]
enum Kind {
    Reset,
    Syn,
    Ack,
    Probe,
    New {
        data: usize,
        fin: bool,
        /// MSS-sized segments `data` is cut into: more than one is a TSO packet.
        segs: usize,
    },
    Retransmit {
        index: usize,
        start: u32,
        data: usize,
        fin: bool,
        /// Consecutive whole lost descriptors from `index` this packet resends.
        segs: usize,
    },
}

struct Request {
    now: Instant,
    max_len: usize,
    caps: TxCaps,
    payload_allowed: bool,
}

struct Selection {
    pacer: Option<Pacer>,
    pacing_deadline: Option<Instant>,
    retrans_cursor: u32,
    tlp_due: bool,
    refused: bool,
    probe: bool,
    pipe: u32,
}

impl Selection {
    fn new(t: &Tcb, request: &Request) -> Self {
        Self {
            pacer: None,
            // Even an overdue data wakeup must survive a control-only pull.
            pacing_deadline: t.pacing_deadline.filter(|_| !request.payload_allowed),
            retrans_cursor: t.sent.retrans_cursor,
            tlp_due: t.tlp_due,
            refused: false,
            probe: false,
            pipe: 0,
        }
    }

    fn apply(&self, t: &mut Tcb) {
        if let Some(pacer) = self.pacer {
            t.pacer = pacer;
        }
        t.pacing_deadline = self.pacing_deadline;
        t.sent.retrans_cursor = self.retrans_cursor;
        t.tlp_due = self.tlp_due;
    }

    fn room<const IOV: bool>(&mut self, room: Room) -> Result<bool, ()> {
        match room {
            Room::Grew if IOV => Err(()),
            Room::Ready | Room::Grew => Ok(true),
            Room::Refused => {
                self.refused = true;
                Ok(false)
            }
        }
    }

    /// Allow up to four TSO packets per refill, still subject to the two millisecond cap.
    fn pace_ok(
        &mut self,
        t: &Tcb,
        now: Instant,
        bytes: u32,
        mss: u32,
        tso_max: usize,
        rate: Option<u64>,
    ) -> bool {
        let deadline = rate.and_then(|rate| {
            let mut burst = (4 * tso_max as u64).max(super::pacing::BURST_SEGMENTS);
            if matches!(t.cc, Cc::Bbr(_)) {
                burst = burst.max(u64::from(Bbr::send_quantum(rate, mss) / mss));
            }
            self.pacer
                .get_or_insert(t.pacer)
                .check(now, bytes, rate, mss, burst)
        });
        if let Some(at) = deadline {
            self.pacing_deadline = Some(self.pacing_deadline.map_or(at, |old| old.min(at)));
        }
        deadline.is_none()
    }

    /// Start a segment against the congestion budget as for plain TCP. Pacing also bounds the
    /// run by the tokens from `pace_ok` and roughly one millisecond of traffic at that rate.
    fn tso_segs(&self, cap: usize, max: usize, budget: usize, rate: Option<u64>) -> usize {
        let mut n = max.min(budget.div_ceil(cap));
        if let Some(rate) = rate {
            let tokens = self.pacer.as_ref().expect("TSO has passed pacing").tokens();
            let by_tokens = usize::try_from(tokens / cap as u64).unwrap_or(usize::MAX);
            let by_size = usize::try_from(rate / 1000 / cap as u64).unwrap_or(usize::MAX);
            n = n.min(by_tokens).min(by_size.max(2));
        }
        n.max(1)
    }
}

// A plan contains no borrowed payload or speculative protocol state.
pub(crate) struct NewBurst {
    header: wire_tcp::DataHeader,
    cursor: super::ring::SendCursor,
    cap: usize,
    remaining: usize,
    pacer: Pacer,
}

impl Tcb {
    // RTO can empty the pipe without retiring a single outstanding byte.
    fn send_limits(&self, now: Instant) -> (u32, Option<u64>) {
        if self.sent.outstanding == 0
            && self.delivery.is_app_limited()
            && let Cc::Bbr(b) = &self.cc
        {
            let (cwnd, rate) = b.idle_limits(super::elapsed_ns(self.epoch, now));
            return (cwnd, Some(rate));
        }
        (self.cc.cwnd(), self.cc.pacing_rate(self.rtt.srtt_us))
    }

    #[inline]
    fn send_stamp(&mut self, now: Instant, pipe: u32) -> Descriptor {
        let ns = super::elapsed_ns(self.epoch, now);
        if self.sent.outstanding == 0
            && self.delivery.is_app_limited()
            && let Cc::Bbr(b) = &mut self.cc
        {
            b.restart_idle(ns, self.delivery.delivered);
        }
        self.delivery.stamp(ns, pipe, self.sent.total_lost)
    }

    fn burst_credit(
        &self,
        now: Instant,
        max: usize,
        chunk: usize,
    ) -> Option<(usize, usize, Options, Pacer)> {
        if self.state != TcpState::Established
            || self.rst_pending
            || self.fin_requested
            || self.syn_due
            || self.tlp_due
            || self.probe_due
            || self.persist
            || self.sent.lost != 0
            || self.recovery.state() != super::recovery::State::Open
            || !self.ooo.is_empty()
            || self.dsack.is_some()
            || self.ooo_acks != 0
            || self.write_blocked
            || (self.sent.outstanding == 0
                && now.saturating_duration_since(self.last_data_tx) >= self.rtt.rto()
                && !matches!(self.cc, Cc::Bbr(_)))
        {
            return None;
        }
        let options = self.options(now, false);
        let cap = self.payload_cap(&options);
        if cap == 0 || cap > chunk {
            return None;
        }
        let flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
        let available = self
            .tx
            .len()
            .saturating_sub(flight)
            .min((self.snd_wnd as usize).saturating_sub(flight));
        let pipe = self.recovery.pipe(&self.sent, self.sack);
        let (cwnd, rate) = self.send_limits(now);
        let budget = self.recovery.budget(pipe, cwnd) as usize;
        let mut count = max.min(available / cap).min(budget.div_ceil(cap));
        if count == 0 {
            return None;
        }
        let mss = self.send_mss();
        let mut pacer = self.pacer;
        if let Some(rate) = rate {
            let by_size = rate / 1000 / cap as u64;
            let burst_cap = (max as u64).min(by_size).max(super::pacing::BURST_SEGMENTS);
            if pacer
                .check(now, (cap as u32).min(mss), rate, mss, burst_cap)
                .is_some()
            {
                return None;
            }
            count = count.min(usize::try_from(pacer.tokens() / cap as u64).unwrap_or(usize::MAX));
        }
        (count != 0).then_some((count, cap, options, pacer))
    }

    pub(crate) fn burst_demand(&self, now: Instant, max: usize, chunk: usize) -> usize {
        self.burst_credit(now, max, chunk)
            .map_or(1, |(count, ..)| count)
    }

    pub(crate) fn new_burst(
        &mut self,
        now: Instant,
        pool: &mut Pool,
        max: usize,
        first_len: usize,
        partial: bool,
    ) -> Option<NewBurst> {
        let (mut count, cap, options, pacer) = self.burst_credit(now, max, pool.chunk())?;
        let hdr = Header {
            src_port: self.tuple.local.port(),
            dst_port: self.tuple.remote.port(),
            seq: 0,
            ack: self.rcv_nxt,
            flags: ACK,
            window: self.wire_window(false),
            urgent: 0,
            options,
        };
        let header = wire_tcp::DataHeader::new(
            self.tuple.local.ip(),
            self.tuple.remote.ip(),
            &hdr,
            cap,
            partial,
        )?;
        if first_len < header.len() + cap {
            return None;
        }
        // Grow only at the scalar allocation boundary. A competing flow or an early
        // consumer stop must see the same committed capacity as after one pull.
        if matches!(self.sent.ensure_room(pool, 2), Room::Refused) {
            return None;
        }
        count = count.min(self.sent.queue.capacity() - self.sent.queue.len() - 1);
        Some(NewBurst {
            header,
            cursor: self
                .tx
                .cursor(self.snd_nxt.wrapping_sub(self.snd_una) as usize),
            cap,
            remaining: count,
            pacer,
        })
    }

    pub(crate) fn burst_segment(
        &mut self,
        now: Instant,
        plan: &mut NewBurst,
        out: &mut [u8],
        first: bool,
    ) -> Option<usize> {
        let size = plan.header.len() + plan.cap;
        if plan.remaining == 0 || out.len() < size {
            return None;
        }
        let left = self.tx.len() - (self.snd_nxt.wrapping_sub(self.snd_una) as usize) - plan.cap;
        let mut parts = [&[][..]; 2];
        let payload = self.tx.slices_at(&mut plan.cursor, plan.cap, &mut parts);
        plan.header
            .write(&mut out[..size], self.snd_nxt, left == 0, payload);
        if first {
            self.pacer = plan.pacer;
            self.pacing_deadline = None;
            let right = self.wire_right(false);
            self.max_adv_right = super::seq::max(self.max_adv_right, right);
            self.last_adv_right = right;
            self.ack_due = 0;
            self.delack_deadline = None;
            self.last_ack_sent = self.rcv_nxt;
            self.full_segments = 0;
        }
        let pipe = self.recovery.pipe(&self.sent, self.sack);
        self.record_new(now, plan.cap, false, 1, plan.cap, false, pipe);
        plan.remaining -= 1;
        Some(size)
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn record_new(
        &mut self,
        now: Instant,
        data: usize,
        fin: bool,
        segs: usize,
        seg_size: usize,
        probe: bool,
        pipe: u32,
    ) {
        let first = self.snd_nxt;
        if self.sent.outstanding == 0 {
            if now.saturating_duration_since(self.last_data_tx) >= self.rtt.rto() {
                self.cc.restart_after_rto(self.send_mss());
            }
            // A probe from an earlier burst cannot be judged by this one's ACKs.
            self.recovery.rack.tlp = None;
        }
        if fin {
            self.fin_seq = Some(self.snd_nxt.wrapping_add(data as u32));
        }
        self.snd_nxt = self.snd_nxt.wrapping_add(data as u32 + u32::from(fin));
        let flight = pipe + data as u32;
        let stamp = self.send_stamp(now, pipe);
        for k in 1..segs {
            let bytes = (k * seg_size) as u32;
            self.sent.push(Descriptor {
                end_seq: first.wrapping_add(bytes),
                tx_in_flight: pipe + bytes,
                ..stamp
            });
        }
        // The last (usually only) segment includes the FIN sequence slot.
        self.sent.push(Descriptor {
            end_seq: self.snd_nxt,
            flags: stamp.flags | if fin { SENT_FIN } else { 0 },
            tx_in_flight: flight + u32::from(fin),
            ..stamp
        });
        self.pacer.sent(data as u32);
        self.recovery.sent_bytes(data as u32, None);
        if probe {
            self.recovery.rack.start_tlp(self.snd_nxt, false);
        }
        self.last_data_tx = now;
    }

    #[cfg(test)]
    pub fn output(&mut self, now: Instant, out: &mut [u8], pool: &mut Pool) -> Output {
        self.output_with::<false>(now, out, pool, TxCaps::NONE, &mut Transmit::plain(0), true)
    }

    /// A TSO packet still owns one send descriptor per wire segment.
    pub fn output_with<const DATA_ONLY: bool>(
        &mut self,
        now: Instant,
        out: &mut [u8],
        pool: &mut Pool,
        caps: TxCaps,
        tx: &mut Transmit,
        payload_allowed: bool,
    ) -> Output {
        let request = Request {
            now,
            max_len: out.len(),
            caps,
            payload_allowed,
        };
        match self.output_to::<false, DATA_ONLY, Infallible>(
            request,
            pool,
            *tx,
            |tuple, hdr, parts, info, _| {
                let src = tuple.local.ip();
                let dst = tuple.remote.ip();
                let n = if info.csum == TxCsum::Full {
                    wire_tcp::emit_packet_parts(out, src, dst, hdr, parts)
                } else {
                    wire_tcp::emit_partial_parts(out, src, dst, hdr, parts)
                };
                Ok(n.is_some())
            },
        ) {
            Ok(IovTransmit::Packet(info)) => {
                *tx = info;
                Output::Sent(info.len)
            }
            Ok(IovTransmit::BufferTooSmall) => Output::Blocked,
            Ok(IovTransmit::Deferred) => Output::Deferred,
            Ok(IovTransmit::Idle) => Output::None,
            Ok(IovTransmit::Progress | IovTransmit::NeedsIcmp) => unreachable!(),
            Err(never) => match never {},
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn output_iov<E>(
        &mut self,
        now: Instant,
        max_len: usize,
        pool: &mut Pool,
        caps: TxCaps,
        payload_allowed: bool,
        identity: Transmit,
        emit: &mut impl FnMut(&[u8], &[&[u8]], Transmit) -> Result<(), E>,
    ) -> Result<IovTransmit, E> {
        let request = Request {
            now,
            max_len,
            caps,
            payload_allowed,
        };
        self.output_to::<true, false, E>(
            request,
            pool,
            identity,
            |tuple, hdr, parts, info, data_len| {
                let mut header = [0; 128];
                let Some(len) = wire_tcp::emit_header_only(
                    &mut header,
                    tuple.local.ip(),
                    tuple.remote.ip(),
                    hdr,
                    data_len,
                    parts,
                    info.csum != TxCsum::Full,
                ) else {
                    return Ok(false);
                };
                emit(&header[..len], parts, info)?;
                Ok(true)
            },
        )
    }

    fn output_to<const IOV: bool, const DATA_ONLY: bool, E>(
        &mut self,
        request: Request,
        pool: &mut Pool,
        mut tx: Transmit,
        send: impl FnOnce(&FourTuple, &Header, &[&[u8]], Transmit, usize) -> Result<bool, E>,
    ) -> Result<IovTransmit, E> {
        let now = request.now;
        let syn = matches!(self.state, TcpState::SynSent | TcpState::SynReceived);
        let mut options = self.options(now, syn);
        let mut selection = Selection::new(self, &request);
        let kind = if self.rst_pending {
            Some(Kind::Reset)
        } else if syn && self.syn_due {
            Some(Kind::Syn)
        } else if !syn && self.state != TcpState::Closed {
            let Ok(kind) = self.select::<IOV>(&request, pool, &options, &mut selection) else {
                return Ok(IovTransmit::Progress);
            };
            kind
        } else {
            None
        };
        if !IOV {
            // Contiguous pulls have always published selection state even on a short buffer.
            selection.apply(self);
        }
        let Some(kind) = kind else {
            if request.payload_allowed && self.sent.is_empty() {
                self.sent_retain = false;
                self.sent.shrink_idle(pool);
            }
            if IOV {
                return Ok(self.finish_idle(now, selection));
            }
            self.rearm(now);
            return Ok(IovTransmit::Idle);
        };
        if matches!(kind, Kind::Reset) {
            options = Options::default();
        }
        let (seq_no, mut flags, off, data_len, fin) = match kind {
            Kind::Reset => (self.snd_nxt, RST | ACK, 0, 0, false),
            Kind::Syn => (
                self.iss,
                SYN | if self.state == TcpState::SynReceived {
                    ACK
                } else {
                    0
                },
                0,
                0,
                false,
            ),
            Kind::Ack => (self.snd_nxt, ACK, 0, 0, false),
            Kind::Probe => (self.snd_una.wrapping_sub(1), ACK, 0, 0, false),
            Kind::New { data, fin, .. } => (
                self.snd_nxt,
                ACK,
                self.snd_nxt.wrapping_sub(self.snd_una) as usize,
                data,
                fin,
            ),
            Kind::Retransmit {
                start, data, fin, ..
            } => (
                start,
                ACK,
                start.wrapping_sub(self.snd_una) as usize,
                data,
                fin,
            ),
        };
        if fin {
            flags |= FIN;
        }
        if data_len != 0 && off + data_len == self.tx.len() {
            flags |= PSH;
        }
        let hdr = Header {
            src_port: self.tuple.local.port(),
            dst_port: self.tuple.remote.port(),
            seq: seq_no,
            ack: if flags & ACK != 0 { self.rcv_nxt } else { 0 },
            flags,
            window: self.wire_window(flags & SYN != 0),
            urgent: 0,
            options,
        };
        let v6 = self.tuple.local.is_ipv6();
        let ip_len = wire::ip_header_len(v6);
        let header_len = ip_len + wire_tcp::header_len(&hdr.options, flags & SYN != 0);
        let need = header_len + data_len;
        if request.max_len < need {
            return Ok(IovTransmit::BufferTooSmall);
        }
        let segs = match kind {
            Kind::New { segs, .. } | Kind::Retransmit { segs, .. } => segs,
            _ => 1,
        };
        if self.sack && matches!(kind, Kind::Retransmit { .. }) {
            match self.recovery.rack.ensure_room::<IOV>(pool, segs) {
                Room::Grew if IOV => return Ok(IovTransmit::Progress),
                Room::Refused => return Ok(IovTransmit::Deferred),
                Room::Ready | Room::Grew => {}
            }
        }
        // Every segment but the last is a full payload; they share one header.
        let seg_size = if segs > 1 {
            self.payload_cap(&hdr.options)
        } else {
            data_len
        };
        tx.len = need;
        tx.gso = (segs > 1).then_some(GsoTx {
            kind: GsoKind::Tcp,
            size: seg_size as u16,
            hdr_len: header_len as u16,
        });
        tx.csum = if segs > 1 || ((!DATA_ONLY || data_len != 0) && request.caps.csum(v6)) {
            TxCsum::Partial {
                start: ip_len as u16,
                offset: 16,
            }
        } else {
            TxCsum::Full
        };
        let mut short;
        let mut large;
        let parts: &mut [&[u8]] = if data_len <= pool.chunk() {
            short = [&[][..]; 2];
            &mut short
        } else {
            large = [&[][..]; super::ring::MAX_PARTS];
            &mut large
        };
        let payload = self.tx.slices_into(off, data_len, parts);
        if !send(&self.tuple, &hdr, payload, tx, data_len)? {
            return Ok(IovTransmit::BufferTooSmall);
        }
        if IOV {
            selection.apply(self);
        }
        let Selection { probe, pipe, .. } = selection;
        if flags & (ACK | SYN) != 0 && flags & RST == 0 {
            let right = self.wire_right(flags & SYN != 0);
            self.max_adv_right = super::seq::max(self.max_adv_right, right);
            self.last_adv_right = right;
        }
        match kind {
            Kind::Reset => self.rst_pending = false,
            Kind::Syn => {
                self.syn_due = false;
                self.rtt.synack_ambiguous |= self.syn_sent.is_some();
                self.syn_sent.get_or_insert(now);
                self.snd_nxt = self.iss.wrapping_add(1);
                if self.rto_deadline.is_none() {
                    self.rto_deadline = Some(now + self.rtt.rto());
                }
            }
            Kind::Ack => {}
            Kind::Probe => self.probe_due = false,
            Kind::New { data, fin, .. } => {
                self.record_new(now, data, fin, segs, seg_size, probe, pipe);
                if !probe {
                    self.rearm_pto(now);
                }
            }
            Kind::Retransmit {
                index,
                start,
                data,
                fin,
                ..
            } => {
                let end = start.wrapping_add(data as u32 + u32::from(fin));
                if segs == 1 {
                    self.sent.split(index, end);
                }
                let first_head_retrans = !probe
                    && start == self.snd_una
                    && self.sent.queue[index].flags & super::sent::EVER_RETRANS == 0;
                let mut stamp = self.send_stamp(now, pipe);
                for i in index..index + segs {
                    self.sent.retransmitted(i, &mut stamp);
                    if self.sack {
                        self.recovery
                            .rack
                            .on_retransmit(self.sent.queue[i].end_seq, stamp.xmit_ts);
                    }
                }
                self.pacer.sent(data as u32);
                let ts = self.timestamp(now);
                self.recovery
                    .sent_bytes(data as u32 + u32::from(fin), Some(ts));
                self.stats.retrans_bytes += data as u64;
                self.stats.retrans_segments += segs as u32;
                if probe {
                    self.recovery.rack.start_tlp(self.snd_nxt, true);
                } else {
                    // On high-RTT paths (e.g. SRTT > RTO/2), the original lost packet's RTO can
                    // expire less than one RTT after its first fast retransmit. Give that repair
                    // one RTT + variance margin without moving an already-longer deadline.
                    if first_head_retrans
                        && self.recovery.state() == super::recovery::State::Recovery
                        && !self.recovery.partial_seen()
                        && let Some(cur) = self.rto_deadline
                        && let Some(wait) = self.rtt.retrans_wait()
                    {
                        self.rto_deadline = Some(cur.max(now + wait));
                    }
                    self.rearm_pto(now);
                }
                self.last_data_tx = now;
            }
        }
        if probe {
            self.tlp_due = false;
            self.recovery.counters.tlp_probes += 1;
            self.rto_deadline = Some(now + self.rtt.rto());
        }
        if flags & ACK != 0 && !matches!(kind, Kind::Probe | Kind::Reset) {
            self.ack_due = 0;
            self.delack_deadline = None;
            self.ooo.reported(&hdr.options.sack);
            self.last_ack_sent = self.rcv_nxt;
            self.full_segments = 0;
            self.dsack = None;
            if self.ooo_acks != 0 {
                self.ooo_acks -= 1;
                if self.ooo_acks != 0 {
                    self.ack_due |= super::OOO;
                }
            }
        }
        self.rearm(now);
        Ok(IovTransmit::Packet(tx))
    }

    fn select<const IOV: bool>(
        &mut self,
        request: &Request,
        pool: &mut Pool,
        options: &Options,
        sel: &mut Selection,
    ) -> Result<Option<Kind>, ()> {
        let now = request.now;
        let payload_allowed = request.payload_allowed;
        let cap = self.payload_cap(options);
        let mss = self.send_mss();
        sel.pipe = self.recovery.pipe(&self.sent, self.sack);
        let (cwnd, rate) = self.send_limits(now);
        let budget = self.recovery.budget(sel.pipe, cwnd) as usize;
        let can_send_new = self.may_send_new();
        let flight = self.snd_nxt.wrapping_sub(self.snd_una);
        let unsent = self.tx.len().saturating_sub(flight as usize);
        let rwnd = self.snd_wnd.saturating_sub(flight) as usize;
        let v6 = self.tuple.local.is_ipv6();
        let tso_max = if !request.caps.tso(v6) || cap == 0 {
            1
        } else {
            let headers = wire::ip_header_len(v6) + wire_tcp::header_len(options, false);
            (request
                .max_len
                .min(usize::from(u16::MAX))
                .saturating_sub(headers)
                / cap)
                .max(1)
        };

        // A PTO can expire before a SACK-driven repair is pulled. Recovery
        // supersedes the probe even if it began after the PTO fired.
        if self.tlp_due && self.recovery.state() == super::recovery::State::Open {
            let new = if can_send_new && payload_allowed {
                unsent.min(cap).min(rwnd)
            } else {
                0
            };
            let kind = self.tlp_kind::<IOV>(pool, cap, new, payload_allowed, sel)?;
            if kind.is_some() {
                sel.probe = true;
                return Ok(kind);
            }
            if payload_allowed && (!IOV || !sel.refused) {
                sel.tlp_due = false;
            }
        }
        if !self.recovery.hold_retransmits()
            && let Some((i, start, len, fin)) = self
                .sent
                .scan_retransmit(payload_allowed, &mut sel.retrans_cursor)
        {
            let data = (len as usize - usize::from(fin)).min(cap);
            let fin = fin && data as u32 + 1 == len;
            if budget > 0
                && (data != 0 || fin)
                && (data as u32 + u32::from(fin) == len
                    || sel.room::<IOV>(self.sent.ensure_room(pool, 1))?)
                && sel.pace_ok(self, now, (data as u32).min(mss), mss, tso_max, rate)
            {
                let (mut data, mut segs) = (data, 1);
                // A run of lost whole segments goes out as one TSO packet.
                if tso_max >= 2 && !fin && data == cap && data as u32 == len {
                    let n = sel.tso_segs(cap, tso_max, budget, rate);
                    if n > 1 {
                        let (count, end) = self.sent.lost_run(i, cap as u32, n);
                        segs = count;
                        data = end.wrapping_sub(start) as usize;
                    }
                }
                return Ok(Some(Kind::Retransmit {
                    index: i,
                    start,
                    data,
                    fin,
                    segs,
                }));
            }
        }
        if can_send_new && (payload_allowed || unsent == 0) {
            let data = unsent.min(cap).min(rwnd);
            let fin = self.fin_requested
                && self.fin_seq.is_none()
                && data == unsent
                && rwnd > data
                && budget > 0;
            if budget > 0
                && (data != 0 || fin)
                && sel.room::<IOV>(self.sent.ensure_room(pool, 2))?
            {
                // Don't wait for two segments unless both fit in a full bucket.
                // The first packet, a closing stream and short windows must progress.
                let coalesce = tso_max >= 2
                    && sel.pacing_deadline.is_none()
                    && self.sent.outstanding != 0
                    && !self.fin_requested
                    && unsent > cap
                    && rwnd > cap
                    && budget > cap
                    && rate.is_some_and(|r| Pacer::time_cap(r) >= 2 * cap as u64);
                let need = if coalesce {
                    2 * cap
                } else {
                    data.min(mss as usize)
                };
                if sel.pace_ok(self, now, need as u32, mss, tso_max, rate) {
                    let (mut data, mut fin, mut segs) = (data, fin, 1);
                    if tso_max >= 2 && data == cap && unsent > data && rwnd > data {
                        let n = sel
                            .tso_segs(cap, tso_max, budget, rate)
                            .min(unsent.min(rwnd).div_ceil(cap));
                        if n > 1 && sel.room::<IOV>(self.sent.ensure_room(pool, n + 1))? {
                            data = unsent.min(rwnd).min(n * cap);
                            segs = data.div_ceil(cap);
                            fin = self.fin_requested
                                && self.fin_seq.is_none()
                                && data == unsent
                                && rwnd > data;
                        }
                    }
                    return Ok(Some(Kind::New { data, fin, segs }));
                }
            }
        }
        if self.ack_due != 0 {
            return Ok(Some(Kind::Ack));
        }
        Ok(self.probe_due.then_some(Kind::Probe))
    }

    fn finish_idle(&mut self, now: Instant, mut selection: Selection) -> IovTransmit {
        let before = (self.persist, self.rto_deadline);
        self.rearm(now);
        let timer_changed = before != (self.persist, self.rto_deadline);
        if selection.refused {
            // Keep the cursor for a later retry, while allowing timers for other work to arm.
            selection.retrans_cursor = self.sent.retrans_cursor;
        }
        if self
            .pacing_deadline
            .zip(selection.pacing_deadline)
            .is_some_and(|(armed, proposed)| now < armed && armed <= proposed)
        {
            // Keep the earlier wakeup. Token refills before it alone are not progress.
            selection.pacing_deadline = self.pacing_deadline;
            selection.pacer = None;
        }
        if selection.pacing_deadline != self.pacing_deadline
            || selection.retrans_cursor != self.sent.retrans_cursor
            || selection.tlp_due != self.tlp_due
            || selection.pacer.is_some_and(|p| p != self.pacer)
        {
            selection.apply(self);
            return IovTransmit::Progress;
        }
        if timer_changed {
            IovTransmit::Progress
        } else if selection.refused {
            IovTransmit::Deferred
        } else {
            IovTransmit::Idle
        }
    }

    /// The segment a tail loss probe sends: new data if there is any and the peer allows it,
    /// otherwise the newest unacknowledged one (RFC 8985 §7.3).
    fn tlp_kind<const IOV: bool>(
        &mut self,
        pool: &mut Pool,
        cap: usize,
        new: usize,
        payload_allowed: bool,
        sel: &mut Selection,
    ) -> Result<Option<Kind>, ()> {
        // `cap` can be zero (tiny path MTU under large options): an empty segment is no probe.
        if new != 0 && sel.room::<IOV>(self.sent.ensure_room(pool, 2))? {
            return Ok(Some(Kind::New {
                data: new,
                fin: false,
                segs: 1,
            }));
        }
        let Some((index, start, len, fin)) = self.sent.last_unsacked() else {
            return Ok(None);
        };
        let data = (len as usize - usize::from(fin)).min(cap);
        let fin = fin && data as u32 + 1 == len;
        let can_send = (payload_allowed || data == 0)
            && (data != 0 || fin)
            && (data as u32 + u32::from(fin) == len
                || sel.room::<IOV>(self.sent.ensure_room(pool, 1))?);
        Ok(can_send.then_some(Kind::Retransmit {
            index,
            start,
            data,
            fin,
            segs: 1,
        }))
    }

    /// Whether queued data and our FIN may still leave. CLOSING counts: the peer's FIN can arrive
    /// while ours is still queued behind a closed window, and that data is owed.
    pub(super) fn may_send_new(&self) -> bool {
        matches!(
            self.state,
            TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::Closing
                | TcpState::LastAck
        )
    }

    /// F-RTO step 2b holds retransmissions only while new data can go out in their place. When the
    /// ACK just processed leaves none (nothing unsent, or no window for it) the sender falls back to
    /// conventional recovery instead of idling until the next timeout (RFC 5682 §3, Linux
    /// `tcp_process_loss`). A full congestion window just waits.
    pub(super) fn frto_gate(&mut self) {
        if !self.recovery.hold_retransmits() {
            return;
        }
        let flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
        let can_send_new = self.may_send_new();
        if !(can_send_new && self.tx.len() > flight && self.snd_wnd as usize > flight) {
            self.recovery.end_frto();
        }
    }

    fn options(&self, now: Instant, syn: bool) -> Options {
        let mut o = Options::default();
        if syn {
            o.mss = Some(self.local_mss);
            o.wscale = if self.state == TcpState::SynSent || self.wscale {
                Some(self.rcv_shift)
            } else {
                None
            };
            o.sack_permitted = self.state == TcpState::SynSent || self.sack;
            if self.state == TcpState::SynSent || self.timestamps {
                o.timestamps = Some((self.timestamp(now), self.ts_recent.map_or(0, |t| t.0)));
            }
        } else {
            if self.timestamps {
                o.timestamps = Some((self.timestamp(now), self.ts_recent.map_or(0, |t| t.0)));
            }
            if self.sack {
                let slots = if self.timestamps { 3 } else { 4 };
                if let Some(dsack) = self.dsack {
                    o.sack.push(dsack.0, dsack.1);
                }
                for &(left, right) in self.ooo.blocks(slots - o.sack.len()).as_slice() {
                    o.sack.push(left, right);
                }
            }
        }
        while wire::ip_header_len(self.tuple.local.is_ipv6()) + wire_tcp::header_len(&o, syn)
            > usize::from(self.pmtu)
            && !o.sack.is_empty()
        {
            let old = o.sack;
            o.sack = Default::default();
            for &(left, right) in &old.as_slice()[..old.len() - 1] {
                o.sack.push(left, right);
            }
        }
        o
    }

    fn payload_cap(&self, options: &Options) -> usize {
        let tcp_len = wire_tcp::header_len(options, false);
        let peer_cap = usize::from(self.peer_mss)
            .saturating_sub(tcp_len - 20)
            .max(1);
        let mtu_cap = usize::from(self.pmtu)
            .saturating_sub(wire::ip_header_len(self.tuple.local.is_ipv6()) + tcp_len);
        peer_cap.min(mtu_cap)
    }
}

#[cfg(test)]
mod tests;
