//! Passive TCP open for [`crate::Mode::Transparent`]: a SYN creates a pending flow, the
//! application admits or refuses it, and only then does anything leave the stack.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::flow::{self, Flow, FourTuple};
use crate::icmp_out::{IcmpEmit, Reject};
use crate::stack::Control;
use crate::tcp::Tcb;
use crate::tcp::output::Output;
use crate::tcp::passive::Gate;
use crate::wire;
use crate::{
    DropReason, FlowId, IcmpState, IovTransmit, Rx, SourceContext, Stack, StreamError, Transmit,
};

/// Longest a SYN may stay undecided or deferred. The edge classifier's handoff expires at 30 s;
/// deciding within 25 s keeps the stack's answer from racing it.
pub const MAX_DEFERRED: Duration = Duration::from_secs(25);

/// A new connection the application has not decided on yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynInfo {
    pub id: FlowId,
    pub client: SocketAddr,
    /// The destination the client dialed; replies are sourced from it.
    pub original_dst: SocketAddr,
    /// DSCP of the first admitted SYN, excluding ECN.
    pub dscp: u8,
    /// The client's MSS option (536/1220 when absent).
    pub mss: u16,
    pub wscale: Option<u8>,
    pub sack: bool,
    pub timestamps: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcceptWhen {
    /// Send the SYN-ACK now.
    Now,
    /// Hold the SYN-ACK until [`Stack::tcp_complete`]; the flow is refused silently when `deadline`
    /// (never beyond [`MAX_DEFERRED`] after the SYN) passes first.
    Deferred { deadline: Duration },
}

/// Per-flow TCP keepalive. Idle for `idle`, then `probes` empty segments `interval` apart; a
/// flow whose probes all go unanswered fails with [`StreamError::TimedOut`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keepalive {
    pub idle: Duration,
    pub interval: Duration,
    pub probes: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptOpts {
    pub when: AcceptWhen,
    /// Upper bound for the connection's MSS in both directions (the client's real egress MTU
    /// minus headers); the tun MTU says nothing about it.
    pub max_mss: Option<u16>,
    /// Off unless set.
    pub keepalive: Option<Keepalive>,
}

impl Default for AcceptOpts {
    fn default() -> AcceptOpts {
        AcceptOpts {
            when: AcceptWhen::Now,
            max_mss: None,
            keepalive: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refuse {
    /// RST|ACK for the SYN.
    Rst,
    /// Forget the SYN silently.
    Drop,
    /// ICMP host unreachable (subject to the ICMP rate limits).
    IcmpUnreachable,
    /// ICMP administratively prohibited (v4 code 13, v6 code 1).
    IcmpAdminProhibited,
}

impl Refuse {
    fn icmp_kind(self) -> Reject {
        match self {
            Self::IcmpAdminProhibited => Reject::AdminProhibited,
            _ => Reject::HostUnreachable,
        }
    }
}

impl Stack {
    /// Queued passive candidates remain; stale entries may still make `poll_accept` return None.
    pub fn has_pending_accept(&self) -> bool {
        !self.accept_q.is_empty()
    }

    /// Next new connection, once. Nothing has been sent for it.
    pub fn poll_accept(&mut self) -> Option<SynInfo> {
        while let Some(id) = self.accept_q.pop_front() {
            let slot = &mut self.table.slots[id.idx as usize];
            if slot.generation != id.generation {
                continue;
            }
            let Some(Flow::Tcp(t)) = slot.flow.as_mut() else {
                continue;
            };
            if t.gate != Gate::Queued {
                continue;
            }
            t.gate = Gate::Pending;
            return Some(SynInfo {
                id,
                client: t.tuple.remote,
                original_dst: t.tuple.local,
                dscp: t.dscp,
                mss: t.peer_mss,
                wscale: t.wscale.then_some(t.snd_shift),
                sack: t.sack,
                timestamps: t.timestamps,
            });
        }
        None
    }

    /// Admits a pending flow. `Now` queues the SYN-ACK; `Deferred` holds it until
    /// [`Stack::tcp_complete`]. Fails with the flow's error if it already died (for example when
    /// the deferred deadline passed), or [`StreamError::Closed`] if it was already decided.
    pub fn tcp_accept(&mut self, id: FlowId, opts: AcceptOpts) -> Result<(), StreamError> {
        let now = self.now;
        let Some(Flow::Tcp(t)) = self.table.get_mut(id) else {
            return Err(StreamError::Stale);
        };
        if let Some(error) = t.error {
            return Err(error);
        }
        if !matches!(t.gate, Gate::Queued | Gate::Pending) {
            return Err(StreamError::Closed);
        }
        t.accept(&opts, now, &mut self.pool);
        self.tx_wakeup = true;
        self.sync(id.idx, now);
        Ok(())
    }

    /// Lets the SYN-ACK of a deferred flow go, after the upstream dial succeeded.
    pub fn tcp_complete(&mut self, id: FlowId) -> Result<(), StreamError> {
        let Some(Flow::Tcp(t)) = self.table.get_mut(id) else {
            return Err(StreamError::Stale);
        };
        if let Some(error) = t.error {
            return Err(error);
        }
        if t.gate != Gate::Held {
            return Err(StreamError::Closed);
        }
        t.open_gate();
        self.tx_wakeup = true;
        self.sync(id.idx, self.now);
        Ok(())
    }

    /// Declines a flow that is still waiting for its SYN-ACK and forgets it; the handle is
    /// released. Ignored for stale handles and flows that were already answered (use
    /// [`Stack::tcp_abort`] for those).
    pub fn tcp_refuse(&mut self, id: FlowId, how: Refuse) {
        let Some(Flow::Tcp(t)) = self.table.get_mut(id) else {
            return;
        };
        if t.gate == Gate::Open && (!t.half_open || t.syn_sent.is_some()) {
            return;
        }
        let (tuple, seq) = (t.tuple, t.irs);
        t.abort();
        let source = self.table.source(id.idx);
        let ack = seq.wrapping_add(1);
        match how {
            Refuse::Drop => {}
            Refuse::Rst => self.control(
                tuple,
                0,
                ack,
                wire::tcp::RST | wire::tcp::ACK,
                Some(id),
                source,
            ),
            Refuse::IcmpUnreachable | Refuse::IcmpAdminProhibited => {
                self.refusal(id, tuple, seq, how, source);
            }
        }
        self.tx_wakeup = true;
        self.sync(id.idx, self.now);
    }

    /// A SYN for a tuple without a flow. Returns `None` when the packet is not a plain SYN that
    /// transparent mode would open a flow for, so the caller answers it like any stray segment.
    pub(crate) fn passive_open(
        &mut self,
        now: Instant,
        tuple: FourTuple,
        h: &wire::tcp::Header,
        dscp: u8,
        reopen: Option<(u32, u32)>,
        report: &mut crate::stack::SourceReport<
            '_,
            impl FnMut(crate::ValidatedSource, Option<SourceContext>) -> bool,
        >,
    ) -> Option<Rx> {
        if h.flags & (wire::tcp::SYN | wire::tcp::ACK | wire::tcp::RST | wire::tcp::FIN)
            != wire::tcp::SYN
            || !crate::mode::is_unicast(tuple.remote.ip())
            || tuple.remote.ip() == tuple.local.ip()
            || tuple.remote.port() == 0
            || tuple.local.port() == 0
        {
            return None;
        }
        if !self.accepting {
            return Some(self.drop_packet(DropReason::Capacity));
        }
        let source = tuple.remote.ip();
        if self.half_open >= self.cfg.half_open_max
            || self
                .half_open_by_source
                .get(&source)
                .is_some_and(|&n| n >= self.cfg.half_open_per_source)
        {
            return Some(self.drop_packet(DropReason::HalfOpen));
        }
        let evict = if reopen.is_none() && !self.table.can_insert(None) {
            self.table.oldest_evictable_timewait()
        } else {
            None
        };
        let replacing = reopen.map(|(index, _)| index).or(evict);
        if self.table.active >= self.cfg.max_flows
            || self.table.tcp_active >= self.floor_cap
            || !self.table.can_insert(replacing)
            || !self.half_open_release_room()
            || (self.has_realm_resources() && report.half_open.is_none())
            || !self.pool.admit_floor()
        {
            return Some(self.drop_packet(DropReason::Capacity));
        }
        if report
            .half_open
            .as_mut()
            .is_some_and(|admit| !admit(source))
        {
            self.pool.release_floor();
            return Some(self.drop_packet(DropReason::HalfOpen));
        }
        let mut iss = flow::isn(
            &self.cfg.secret,
            tuple,
            now.saturating_duration_since(self.epoch),
        );
        if let Some((index, snd_nxt)) = reopen {
            // The old incarnation's tombstone gives way; the new ISS must lie beyond it.
            self.table.remove(index);
            self.purge_stale();
            if !crate::tcp::seq::gt(iss, snd_nxt) {
                iss = snd_nxt.wrapping_add(65_537);
            }
        } else if let Some(victim) = evict {
            self.table.remove(victim);
            self.purge_stale();
        }
        let offset = flow::ts_offset(&self.cfg.secret, tuple.local.ip(), source);
        let mut t = Tcb::new_passive(tuple, &self.cfg, now, self.epoch, iss, offset, h);
        t.dscp = dscp;
        let id = self.table.insert(Flow::Tcp(Box::new(t)));
        self.table.set_source(id.idx, report.context);
        self.half_open += 1;
        *self.half_open_by_source.entry(source).or_default() += 1;
        self.accept_q.push_back(id);
        self.sync(id.idx, now);
        Some(Rx::Consumed)
    }

    /// Writes the ICMP error for a refused SYN. `Output::None` means it was suppressed or rate
    /// limited and has been dropped from the queue.
    pub(crate) fn emit_refusal(
        &mut self,
        now: Instant,
        c: &Control,
        how: Refuse,
        out: &mut [u8],
        icmp: &mut Option<&mut crate::IcmpState>,
    ) -> Output {
        let mut quote = [0u8; 64];
        let result = match quote_syn(c.tuple, c.seq, &mut quote) {
            Some(n) => icmp.as_deref_mut().unwrap_or(&mut self.icmp_out).emit(
                now,
                how.icmp_kind(),
                &quote[..n],
                out,
            ),
            None => IcmpEmit::Suppressed,
        };
        if result == IcmpEmit::TooSmall {
            return Output::Blocked;
        }
        self.pop_control();
        match result {
            IcmpEmit::Sent(n) => Output::Sent(n),
            _ => Output::None,
        }
    }

    pub(crate) fn emit_refusal_iov<E>(
        &mut self,
        now: Instant,
        c: &Control,
        how: Refuse,
        icmp: &mut Option<&mut IcmpState>,
        max_len: usize,
        emit: &mut impl FnMut(&[u8], &[&[u8]], Transmit) -> Result<(), E>,
    ) -> Result<IovTransmit, E> {
        let mut quote = [0; 64];
        let Some(n) = quote_syn(c.tuple, c.seq, &mut quote) else {
            self.pop_control();
            return Ok(IovTransmit::Progress);
        };
        let mut tx = Transmit {
            flow: c.flow,
            source: c.source,
            ..Transmit::plain(0)
        };
        match icmp.as_deref_mut().unwrap_or(&mut self.icmp_out).emit_iov(
            now,
            how.icmp_kind(),
            &quote[..n],
            max_len,
            tx,
            emit,
        )? {
            Some(IcmpEmit::Sent(n)) => {
                self.pop_control();
                tx.len = n;
                Ok(IovTransmit::Packet(tx))
            }
            Some(IcmpEmit::TooSmall) => Ok(IovTransmit::BufferTooSmall),
            Some(IcmpEmit::Suppressed | IcmpEmit::RateLimited) => {
                self.pop_control();
                Ok(IovTransmit::Progress)
            }
            None => Ok(IovTransmit::Progress),
        }
    }

    /// Called when a flow stops being half-open (handshake done, or the flow died).
    pub(crate) fn leave_half_open(&mut self, source: IpAddr) {
        self.half_open -= 1;
        if let Some(n) = self.half_open_by_source.get_mut(&source) {
            *n -= 1;
            if *n == 0 {
                self.half_open_by_source.remove(&source);
            }
        }
    }

    /// Queues the ICMP error for a refused SYN.
    fn refusal(
        &mut self,
        id: FlowId,
        tuple: FourTuple,
        seq: u32,
        how: Refuse,
        source: Option<SourceContext>,
    ) {
        self.queue_control(Control {
            tuple,
            seq,
            ack: 0,
            flags: 0,
            icmp: Some(how),
            flow: Some(id),
            source,
        });
    }
}

/// The SYN a refused flow answers, rebuilt as the packet an ICMP error quotes.
pub(crate) fn quote_syn(tuple: FourTuple, seq: u32, out: &mut [u8]) -> Option<usize> {
    let h = wire::tcp::Header {
        src_port: tuple.remote.port(),
        dst_port: tuple.local.port(),
        seq,
        ack: 0,
        flags: wire::tcp::SYN,
        window: 0,
        urgent: 0,
        options: wire::tcp::Options::default(),
    };
    wire::tcp::emit_packet(out, tuple.remote.ip(), tuple.local.ip(), &h, [&[], &[]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::testutil::{v4, v6};
    use crate::{Config, ExcludeSet, Mode, RxMeta, TxCaps};
    use honk_quota::MemoryBudget;
    use std::io::ErrorKind::{self, BrokenPipe, WouldBlock};
    use std::num::NonZeroU64;
    use std::sync::Arc;

    #[test]
    fn refused_syn_iov_preserves_original_flow_until_device_accepts() {
        let now = Instant::now();
        let no_emit = |_: &[u8], _: &[&[u8]], _: Transmit| -> Result<(), ErrorKind> {
            panic!("refusal maintenance must not offer a packet")
        };
        for (client, local) in [(v4(192, 0, 2, 1), v4(198, 51, 100, 1)), (v6(1), v6(2))] {
            let mut cfg = Config::new([9; 32]);
            cfg.mode = Mode::Transparent {
                exclude: ExcludeSet::default(),
            };
            cfg.max_flows = 8;
            cfg.icmp_limits.target_burst = 1;
            let budget = MemoryBudget::new(1 << 20);
            cfg.shared_budget = Some(Arc::clone(&budget));
            let mut stack = Stack::new(cfg, now);
            stack.prepare_source_context().unwrap();
            let how = Refuse::IcmpAdminProhibited;
            let source = SourceContext {
                lineage: NonZeroU64::MIN,
                snapshot: NonZeroU64::MIN,
            };
            let mut refused = Vec::new();

            for port in [40_000, 40_001] {
                let tuple = FourTuple {
                    local: SocketAddr::new(local, 443),
                    remote: SocketAddr::new(client, port),
                };
                let mut syn = [0; 64];
                let n = quote_syn(tuple, 42, &mut syn).unwrap();
                let (rx, _) = stack.receive_reported(
                    &syn[..n],
                    crate::ReceiveOptions::new(now, RxMeta::VERIFY).with_context(source),
                    |_, _| true,
                );
                assert!(matches!(rx, Rx::Consumed));
                let id = stack.poll_accept().unwrap().id;
                stack.tcp_refuse(id, how);
                assert!(stack.tcp_retained(id));
                refused.push((id, syn, n));
            }
            let used = budget.used();
            let epoch = budget.release_epoch();
            let _ = stack.take_tcp_retention_change();
            let (id, syn, n) = refused[0];
            let mut expected = [0; 1500];
            let IcmpEmit::Sent(len) =
                IcmpState::default().emit(now, how.icmp_kind(), &syn[..n], &mut expected)
            else {
                panic!("refused SYN is answerable");
            };
            let mut maintenance = 0;
            loop {
                match stack.poll_transmit_iov(now, len - 1, TxCaps::NONE, false, None, no_emit) {
                    Ok(IovTransmit::Progress) => {
                        maintenance += 1;
                        assert!(
                            maintenance <= refused.len(),
                            "stale ready entries must quiesce"
                        );
                    }
                    Ok(IovTransmit::BufferTooSmall) => break,
                    other => panic!("short refusal buffer: {other:?}"),
                }
            }
            assert!(refused.iter().all(|(id, _, _)| stack.tcp_retained(*id)));
            assert_eq!((budget.used(), budget.release_epoch()), (used, epoch));
            assert!(matches!(
                stack.poll_transmit_iov(now, len, TxCaps::NONE, false, None, no_emit),
                Ok(IovTransmit::Progress),
            ));
            let limiter = stack.icmp_out.limiter_snapshot();
            let tx = Transmit {
                flow: Some(id),
                source: Some(source),
                ..Transmit::plain(len)
            };
            let check = |header: &[u8], parts: &[&[u8]], offered: Transmit| {
                assert_eq!(parts, &[&syn[..n]]);
                assert_eq!(offered, tx);
                assert_eq!([header, parts[0]].concat(), expected[..len]);
            };
            for failure in [WouldBlock, BrokenPipe] {
                let result =
                    stack.poll_transmit_iov(now, len, TxCaps::NONE, false, None, |h, p, t| {
                        check(h, p, t);
                        Err(failure)
                    });
                assert_eq!(result.unwrap_err(), failure);
                assert_eq!(stack.icmp_out.limiter_snapshot(), limiter);
                assert_eq!((stack.icmp_out.sent, stack.icmp_out.rate_limited), (0, 0));
                assert_eq!(stack.stats().tx_packets, 0);
                assert!(refused.iter().all(|(id, _, _)| stack.tcp_retained(*id)));
                assert!(!stack.take_tcp_retention_change());
                assert_eq!((budget.used(), budget.release_epoch()), (used, epoch));
            }
            let result = stack.poll_transmit_iov(now, len, TxCaps::NONE, false, None, |h, p, t| {
                check(h, p, t);
                Ok::<_, ErrorKind>(())
            });
            assert!(matches!(result, Ok(IovTransmit::Packet(sent)) if sent == tx));
            assert_eq!(stack.stats().tx_packets, 1);
            assert!(!stack.tcp_retained(id));
            assert!(stack.take_tcp_retention_change());
            let second = refused[1].0;
            assert!(stack.tcp_retained(second));
            assert!(matches!(
                stack.poll_transmit_iov(now, len, TxCaps::NONE, false, None, no_emit),
                Ok(IovTransmit::Progress),
            ));
            assert!(!stack.tcp_retained(second));
            assert!(stack.take_tcp_retention_change());
            assert_eq!((stack.icmp_out.sent, stack.icmp_out.rate_limited), (1, 1));
            assert_eq!(stack.stats().tx_packets, 1);
            assert_eq!((budget.used(), budget.release_epoch()), (used, epoch));
        }
    }
}
