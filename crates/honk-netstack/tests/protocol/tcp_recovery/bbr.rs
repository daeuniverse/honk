use super::*;
use honk_netstack::CongestionControl::{self, Bbr, Cubic};
use honk_netstack::{Mode, StreamError, TxCaps};

struct Conn {
    s: Stack,
    now: Instant,
    p: Peer,
}

impl Conn {
    fn from_cfg(cfg: Config, sack: bool, ts: bool, syn_lost: bool) -> Self {
        let (s, now, p) = connect_with(cfg, sack, ts, syn_lost);
        Self { s, now, p }
    }
    fn new(cc: CongestionControl, sack: bool, ts: bool) -> Self {
        let mut cfg = config();
        cfg.congestion_control = cc;
        Self::from_cfg(cfg, sack, ts, false)
    }
    fn bbr(sack: bool, ts: bool) -> Self {
        Self::new(Bbr, sack, ts)
    }
    fn stream() -> Self {
        let mut c = Self::bbr(true, false);
        let start = c.p.start;
        c.ack_win(start, &[], 10_000);
        c
    }
    fn warm_150ms(cc: CongestionControl, sack: bool, bytes: usize) -> Self {
        let mut c = Self::new(cc, sack, false);
        let data = vec![1; bytes];
        for _ in 0..25 {
            c.write(&data);
            let mut end = None;
            while let Some(seg) = next_packet(&mut c.s, &mut c.now, 40 * MS) {
                end = Some(seg.end());
            }
            c.step_ack(150, end.expect("warm segments"), &[]);
        }
        assert!(c.st().srtt.unwrap() >= 140 * MS);
        c
    }
    fn st(&self) -> TcpStats {
        stats(&self.s, &self.p)
    }
    fn write(&mut self, data: &[u8]) {
        assert_eq!(self.s.tcp_write(self.p.id, data), Ok(data.len()));
    }
    fn fill(&mut self, len: usize) {
        if let Err(e) = self.s.tcp_write(self.p.id, &vec![5; len]) {
            assert_eq!(e, StreamError::WouldBlock);
        }
    }
    fn pull(&mut self) -> Option<Packet> {
        pull(&mut self.s, self.now)
    }
    fn pull_all(&mut self) -> Vec<Packet> {
        pull_all(&mut self.s, self.now)
    }
    fn drain(&mut self) -> Vec<Packet> {
        drain(&mut self.s, &mut self.now)
    }
    fn drain_new(&mut self, hi: &mut u32) -> Vec<Packet> {
        self.drain()
            .into_iter()
            .filter(|p| (p.h.seq == *hi).then(|| *hi = p.end()).is_some())
            .collect()
    }
    fn assert_undone(&self) {
        let st = self.st();
        assert!(st.rto_count == 0 && st.undo_count == 1 && st.ssthresh == u32::MAX);
    }
    fn pull_n(&mut self, n: usize, wait: Duration) -> Vec<Packet> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let Some(p) = next_packet(&mut self.s, &mut self.now, wait) else {
                break;
            };
            out.push(p);
        }
        assert_eq!(out.len(), n);
        out
    }
    fn pull_until(&mut self, deadline: Instant, mut on_pkt: impl FnMut(&Packet)) {
        loop {
            let rem = deadline.saturating_duration_since(self.now);
            let Some(p) = next_packet(&mut self.s, &mut self.now, rem) else {
                break;
            };
            on_pkt(&p);
        }
        self.now = deadline;
    }
    fn ack(&mut self, seq: u32, sacks: &[(u32, u32)]) {
        self.p.ack(&mut self.s, self.now, seq, sacks);
    }
    fn step_ack(&mut self, dt_ms: u32, seq: u32, sacks: &[(u32, u32)]) {
        self.now += dt_ms * MS;
        self.ack(seq, sacks);
    }
    fn sack(&mut self, seq: u32, lo: &Packet, hi: &Packet) {
        self.ack(seq, &[(lo.h.seq, hi.end())]);
    }
    fn step_sack(&mut self, dt_ms: u32, seq: u32, lo: &Packet, hi: &Packet) {
        self.now += dt_ms * MS;
        self.sack(seq, lo, hi);
    }
    fn ack_win(&mut self, seq: u32, sacks: &[(u32, u32)], win: u16) {
        self.p.ack_window(&mut self.s, self.now, seq, sacks, win);
    }
    fn bulk_tick(&mut self, seq: &mut u32, ack: &mut Option<u32>) {
        if let Some(end) = ack.take() {
            self.ack(end, &[]);
        }
        self.s.handle_timeout(self.now);
        self.fill(16_384);
        for p in self.pull_all() {
            assert_eq!(p.h.seq, *seq);
            *seq = p.end();
            *ack = Some(*seq);
        }
    }
    fn flight(&mut self) -> (Vec<Packet>, Duration) {
        self.fill(12_000);
        self.s.handle_timeout(self.now);
        let (st, start) = (self.st(), self.now);
        let count = st.cwnd.min(st.send_window).div_ceil(MSS) as usize;
        let pkts = self.pull_n(count, 6 * MS);
        assert!(pkts.iter().all(|p| p.data.len() == MSS as usize) && self.pull().is_none());
        assert_eq!(self.st().retrans_bytes, st.retrans_bytes);
        (pkts, self.now - start)
    }
    fn ack_clean(&mut self, end: u32, win: u16) {
        self.now += 10 * MS;
        self.ack_win(end, &[], win);
        let st = self.st();
        assert_eq!((st.outstanding_bytes, st.rto_count), (0, 0));
    }
    fn round(&mut self, win: u16) -> Duration {
        let (pkts, span) = self.flight();
        self.ack_clean(pkts.last().unwrap().end(), win);
        span
    }
    fn precautionary_probe(&mut self) {
        (0..15).for_each(|_| {
            self.round(10_000);
        });
        let (pkts, span) = self.flight();
        assert!((7 * MS..8 * MS).contains(&span));
        self.now += 10 * MS;
        self.ack_win(pkts[1].h.seq, &[(pkts[2].h.seq, pkts[4].end())], 10_000);
        let down = self.st();
        assert!(down.loss_events == 1 && down.lost_bytes == MSS);
        assert!((5000..5100).contains(&down.cwnd));
        assert_eq!(self.pull().unwrap().h.seq, pkts[1].h.seq);
        self.ack_clean(pkts.last().unwrap().end(), 10_000);
        let (cap, cruise) = (down.cwnd + MSS, self.st());
        assert_eq!((cruise.undo_count, cruise.cwnd), (0, cap - MSS));
        for _ in 0..6 {
            if self.st().cwnd == cap {
                break;
            }
            self.round(10_000);
        }
        assert_eq!(self.st().cwnd, cap);
        let refill = self.round(10_000);
        assert_eq!(self.st().cwnd, cap);
        let (flight, up) = self.flight();
        let pipe = self.st().bytes_in_flight;
        assert!(up < refill && pipe >= cap && pipe - MSS < cap);
        self.ack_clean(flight.last().unwrap().end(), 10_000);
        assert!(self.st().cwnd == cap && self.round(10_000) > refill && self.st().cwnd == cap);
        let retry = self.round(10_000);
        assert_eq!(self.st().cwnd, 7000);
        assert!(self.round(10_000) < retry && self.st().cwnd == 8000);
    }
}

#[test]
fn active_bbr_paces_the_negotiated_window_and_preserves_growth_across_idle() {
    let mut c = Conn::bbr(true, false);
    assert_eq!(c.st().cwnd, 10 * MSS);
    c.write(&[3; 10_000]);
    let burst = c.pull_all();
    assert!(burst.len() == 5 && burst.iter().all(|p| p.data.len() == MSS as usize));
    let dt = c.s.poll_timeout().unwrap() - c.now;
    assert_eq!(dt, Duration::from_nanos(166_065));
    let rest = c.drain();
    assert_eq!(rest.len(), 5);
    c.step_ack(10, rest.last().unwrap().end(), &[]);
    let grown = c.st().cwnd;
    assert!(grown > 10 * MSS);
    c.now += 12_000 * MS;
    c.write(&[4; 1000]);
    let pkt = c.pull().unwrap();
    assert_eq!(c.st().cwnd, grown);
    c.step_ack(10, pkt.end(), &[]);
    assert!(c.st().cwnd >= grown);
}

#[test]
fn sustained_stream_enters_and_leaves_probe_rtt_without_a_timeout() {
    let mut c = Conn::bbr(true, false);
    let (mut acks, mut seq, mut before, mut during) = ([None; 10], c.p.start, 0, 0);
    for tick in 0..11_000 {
        c.bulk_tick(&mut seq, &mut acks[tick % 10]);
        if matches!(tick, 10_000 | 10_100 | 10_200 | 10_500) {
            let st = c.st();
            assert_eq!((st.rto_count, st.retrans_bytes), (0, 0));
            match tick {
                10_000 => {
                    before = st.cwnd;
                    assert_eq!(st.ssthresh, before);
                }
                10_100 => {
                    during = st.cwnd;
                    assert!(during >= 4 * MSS && during < before);
                }
                10_200 => assert!(st.cwnd <= during),
                _ => assert!(st.cwnd > during),
            }
        }
        c.now += MS;
    }
    assert!(seq.wrapping_sub(c.p.start) > 1_000_000);
}

#[test]
fn probe_rtt_timeout_sends_one_segment_without_tso_batching() {
    let mut tso = TxCaps::NONE;
    tso.tso4 = true;
    let trans = Mode::Transparent {
        exclude: Default::default(),
    };
    for (mode, caps) in [(Mode::Endpoint, TxCaps::NONE), (trans, tso)] {
        let mut cfg = config();
        (cfg.mode, cfg.congestion_control) = (mode, Bbr);
        let mut c = Conn::from_cfg(cfg, true, false, false);
        let (mut acks, mut seq, mut before) = ([None; 10], c.p.start, 0);
        c.now += 9800 * MS;
        for tick in 9800..10_100 {
            c.bulk_tick(&mut seq, &mut acks[tick % 10]);
            if tick == 10_000 {
                before = c.st().cwnd;
            }
            c.now += MS;
        }
        let probe = c.st();
        assert!(probe.cwnd < before && probe.bytes_in_flight >= 2 * MSS);
        assert_eq!((probe.rto_count, probe.retrans_bytes), (0, 0));
        let head = seq.wrapping_sub(probe.outstanding_bytes);
        c.now += probe.rto;
        c.s.handle_timeout(c.now);
        assert_eq!((c.st().rto_count, c.st().cwnd), (1, MSS));
        let mut out = [0; 16_384];
        let tx = c.s.poll_transmit_with(c.now, &mut out, caps).unwrap();
        let ip = wire::parse_ip(&out[..tx.len]).unwrap();
        let (h, off) = tcp::parse(&out[ip.payload.clone()]).unwrap();
        assert!(tx.gso.is_none() && h.seq == head && ip.payload.len() - off == MSS as usize);
        let st = c.st();
        assert!(st.cwnd == MSS && st.bytes_in_flight == MSS && st.retrans_segments == 1);
        assert!(next_packet(&mut c.s, &mut c.now, 100 * MS).is_none());
    }
}

#[test]
fn rack_and_frto_undo_restore_bbr_model() {
    for ts in [false, true] {
        let mut c = Conn::bbr(true, ts);
        let mss = if ts { 988 } else { 1000 };
        c.write(&pattern(10 * mss));
        let pkts = c.drain();
        let (before, start) = (c.st(), c.p.start);
        c.step_sack(10, start, &pkts[1], &pkts[3]);
        assert_eq!(c.st().cwnd, before.cwnd + 3 * mss as u32);
        assert_eq!(c.pull().unwrap().h.seq, pkts[0].h.seq);
        let dsack = [(start, pkts[0].end())];
        if ts {
            c.p.echo = pkts[0].h.options.timestamps.unwrap().0;
        }
        c.step_ack(10, pkts[9].end(), if ts { &[] } else { &dsack });
        let after = c.st();
        assert!(after.loss_events == 1 && after.undo_count == 1 && after.lost_bytes == 0);
        assert!(after.cwnd >= before.cwnd);
    }
    let mut c = Conn::bbr(false, false);
    c.write(&[1; 4000]);
    let pkts = c.drain();
    tick(&mut c.s, &mut c.now);
    assert!(c.pull_all().len() == 1 && c.st().cwnd == MSS);
    c.step_ack(10, pkts[3].end(), &[]);
    let st = c.st();
    assert!(st.rto_count == 1 && st.undo_count == 1 && st.lost_bytes == 0 && st.cwnd >= 10 * MSS);
}

#[test]
fn pure_sacks_and_tail_probe_timers_across_cc() {
    for cc in [Cubic, Bbr] {
        let mut c = Conn::new(cc, true, false);
        let (sent, start) = (c.now, c.p.start);
        c.write(&[1; 10_000]);
        let flight = c.drain();
        let rto = sent + c.st().rto;
        for i in 3..=9 {
            c.now = sent + (i as u32 - 2) * 20 * MS;
            c.sack(start, &flight[1], &flight[i]);
            let st = c.st();
            assert!(st.sacked_bytes == i as u32 * MSS && st.delivery_rate > 0);
            if i == 3 {
                if cc == Bbr {
                    assert_eq!(st.cwnd, 13 * MSS);
                }
                assert_eq!(c.pull().unwrap().h.seq, start);
            }
            c.s.handle_timeout(c.now);
            assert_eq!(c.st().rto_count, 0);
        }
        c.s.handle_timeout(rto - Duration::from_nanos(1));
        assert!(c.st().rto_count == 0 && c.s.poll_timeout() == Some(rto));
        c.now = rto;
        c.s.handle_timeout(rto);
        assert!(c.st().rto_count == 1 && c.pull().unwrap().h.seq == start);
        let mut c = Conn::new(cc, true, false);
        let start = c.p.start;
        c.write(&[1; 2000]);
        let flight = c.pull_all();
        let due = c.now + 20 * MS;
        c.now = due - MS;
        c.sack(start, &flight[1], &flight[1]);
        c.now = due;
        c.s.handle_timeout(due);
        assert!(c.pull().expect("PTO").h.seq == start && c.st().tlp_probes == 1);
        let mut c = Conn::new(cc, true, false);
        let start = c.p.start;
        c.write(&[7; 6000]);
        let flight = c.drain();
        c.now += 20 * MS;
        c.s.handle_timeout(c.now);
        c.sack(start, &flight[2], &flight[5]);
        assert!(c.pull().unwrap().h.seq == start && c.st().tlp_probes == 0);
    }
}

#[test]
fn precautionary_probe_growth_and_paced_plateau_exit() {
    let mut c = Conn::stream();
    c.precautionary_probe();
    c.round(3000);
    assert_eq!(c.st().cwnd, 10_000);
    (0..3)
        .for_each(|_| assert!((4 * MS..5 * MS).contains(&c.round(3000)) && c.st().cwnd == 10_000));
    assert!(c.round(3000) > 6 * MS && c.st().cwnd == 8500);
    let mut c = Conn::stream();
    c.precautionary_probe();
    c.round(30_000);
    c.round(30_000);
    assert_eq!(c.st().cwnd, 15_000);
    let up_rate = c.st().pacing_rate.unwrap();
    let mut end = None;
    for tick in 1..=5 {
        c.fill(12_000);
        c.s.handle_timeout(c.now);
        c.pull_until(c.now + 10 * MS, |p| end = Some(p.end()));
        let st = c.st();
        assert!(st.bytes_in_flight < st.cwnd && st.cwnd < st.send_window);
        let base = end.unwrap().wrapping_sub(st.outstanding_bytes);
        let ack_step = if tick == 5 { 4000 } else { 3000 };
        c.ack_win(base.wrapping_add(ack_step), &[], 30_000);
        match tick {
            1..=3 => assert_eq!(c.st().cwnd, 15_000),
            4 => assert!(
                (12_750..15_000).contains(&c.st().cwnd) && c.st().pacing_rate.unwrap() < up_rate
            ),
            _ => assert_eq!(c.st().cwnd, 12_750),
        }
    }
}

#[test]
fn ptb_resegments_without_cutting_the_cruise_or_up_model() {
    for (rounds, before, after, minimum) in [
        (7, 9 * MS..10 * MS, 9 * MS..10 * MS, 25_000),
        (15, 7 * MS..8 * MS, 7 * MS..8 * MS, 28_000),
    ] {
        let mut c = Conn::stream();
        for _ in 0..rounds {
            c.round(10_000);
        }
        let (flight, span) = c.flight();
        assert!(before.contains(&span));
        let (first, mut quote, mut ptb) = (&flight[0], [0; 1500], [0; 1500]);
        let (lip, rip) = (c.p.local.ip(), remote().ip());
        let len = tcp::emit_packet(&mut quote, lip, rip, &first.h, [&first.data, &[]]).unwrap();
        let n = wire::icmp::emit_packet_too_big(&mut ptb, rip, lip, 540, &quote[..len]).unwrap();
        assert!(c.s.receive(c.now, &ptb[..n]) == Rx::Consumed && c.st().pmtu == 540);
        let mut seq = first.h.seq;
        for p in c.pull_n(20, 5 * MS) {
            assert!(p.h.seq == seq && p.data == [5; 500]);
            seq = p.end();
        }
        assert!(seq == flight.last().unwrap().end() && c.st().retrans_bytes == 10_000);
        c.ack_clean(seq, 10_000);
        assert!(c.st().cwnd >= minimum);
        c.write(&[5; 12_000]);
        c.s.handle_timeout(c.now);
        let start = c.now;
        for p in c.pull_n(20, 5 * MS) {
            assert_eq!((p.h.seq, p.data.len()), (seq, 500));
            seq = p.end();
        }
        assert!(after.contains(&(c.now - start)));
        c.ack_clean(seq, 10_000);
        assert!(c.st().cwnd >= minimum && c.st().loss_events == 0);
    }
}

#[test]
fn cubic_paced_credit_and_clustered_sacks_preserve_send_credit() {
    let mut c = Conn::new(Cubic, false, false);
    c.write(&[9; 20_000]);
    let flight = c.drain();
    assert_eq!(flight.len(), 10);
    c.now += 10 * MS;
    for p in &flight {
        c.ack(p.end(), &[]);
    }
    assert_eq!(c.st().cwnd, 20_000);
    c.ack_win(flight.last().unwrap().end(), &[], 1000);
    for _ in 0..3 {
        let p = c.pull().unwrap();
        assert!(c.pull().is_none());
        c.now += 10 * MS;
        c.ack_win(p.end(), &[], 1000);
        assert_eq!(c.st().cwnd, 20_000);
    }
    for spacing in [Duration::ZERO, Duration::from_micros(100)] {
        let mut c = Conn::bbr(true, false);
        grow(&mut c.s, &mut c.now, &mut c.p, 40);
        c.write(&pattern(64_000));
        let flight = c.drain();
        assert!(flight.len() >= 36);
        let before = c.st();
        c.now += 10 * MS;
        for last in &flight[3..=34] {
            c.sack(flight[0].h.seq, &flight[1], last);
            c.now += spacing;
        }
        let st = c.st();
        assert_eq!((st.loss_events, st.sacked_bytes), (1, 34 * MSS));
        assert!(st.cwnd >= before.cwnd && st.cwnd - st.bytes_in_flight >= 34 * MSS);
        assert_eq!(c.pull().unwrap().h.seq, flight[0].h.seq);
    }
}

#[test]
fn delayed_original_eifel_early_undo_and_lost_syn_rate_floor() {
    let mut c = Conn::bbr(false, false);
    c.write(&[1; 20_000]);
    let flight = c.drain();
    c.now += 10 * MS;
    (0..4).for_each(|_| c.ack(flight[0].end(), &[]));
    assert_eq!(c.st().loss_events, 1);
    c.step_ack(1, flight[1].end(), &[]);
    assert_eq!(c.st().ssthresh, u32::MAX);
    let repair = c.pull().unwrap();
    assert_eq!(repair.h.seq, flight[2].h.seq);
    c.step_ack(10, repair.end(), &[]);
    assert_ne!(c.st().ssthresh, u32::MAX);
    let mut c = Conn::bbr(true, true);
    let start = c.p.start;
    c.write(&[2; 9880]);
    let flight = c.drain();
    c.step_sack(10, start, &flight[1], &flight[3]);
    assert_eq!(c.pull().unwrap().h.seq, start);
    c.p.echo = flight[0].h.options.timestamps.unwrap().0;
    c.step_ack(1, flight[3].end(), &[]);
    assert_eq!((c.st().undo_count, c.st().outstanding_bytes), (1, 6 * 988));
    c.sack(flight[3].end(), &flight[5], &flight[9]);
    let (count, _) = c.s.poll_transmit_burst(
        c.now,
        TxCaps::NONE,
        false,
        &mut [&mut [0; 1500]],
        |_, b, _, _| {
            let ip = wire::parse_ip(b).unwrap();
            assert_eq!(tcp::parse(&b[ip.payload]).unwrap().0.seq, flight[4].h.seq);
            true
        },
    );
    assert_eq!(count, 1);
    c.step_ack(10, flight[9].end(), &[]);
    let st = c.st();
    assert!(st.loss_events == 1 && st.undo_count == 1 && st.outstanding_bytes == 0);
    let mut cfg = config();
    cfg.congestion_control = Bbr;
    let mut c = Conn::from_cfg(cfg, true, false, true);
    let start = c.p.start;
    assert_eq!(c.st().srtt, None);
    c.write(&[1; 9000]);
    let flight = c.pull_all();
    assert_eq!(flight.len(), 9);
    let end = flight[8].end();
    c.step_sack(50, start, &flight[8], &flight[8]);
    let received = c.now;
    assert_eq!(c.drain().len(), 8);
    c.now = received + 20 * MS;
    c.ack(end, &[]);
    assert_eq!((c.st().srtt, c.st().delivery_rate), (None, 400_000));
    c.write(&[2; 2000]);
    assert_eq!(c.pull_all().len(), 1);
}

#[test]
fn startup_undo_after_probe_up_does_not_collapse_post_startup_cwnd() {
    let mut c = Conn::bbr(true, true);
    let (mss, start) = (988u32, c.p.start);
    c.fill(256 * 1024);
    c.ack_win(start, &[], (6 * mss) as u16);
    let warm = c.drain();
    assert_eq!(warm.len(), 6);
    c.step_ack(10, warm.last().unwrap().end(), &[]);
    c.fill(256 * 1024);
    let f0 = c.drain();
    assert!(f0.len() >= 12);
    let (last, orig_ts) = (f0.len() - 1, f0[0].h.options.timestamps.unwrap().0);
    let mut snd_nxt = f0[last].end();
    c.step_sack(10, f0[0].h.seq, &f0[1], &f0[3]);
    let repair0 = c.pull().expect("retransmit f0[0]");
    let retrans_ts = repair0.h.options.timestamps.unwrap().0;
    assert!(repair0.h.seq == f0[0].h.seq && orig_ts != retrans_ts);
    c.p.echo = retrans_ts;
    c.fill(256 * 1024);
    let f1 = c.drain_new(&mut snd_nxt);
    assert!(f1.len() >= 3);
    let sacks = [(f0[1].h.seq, f0[3].end()), (f1[0].h.seq, f1[2].end())];
    c.step_ack(10, f0[0].h.seq, &sacks);
    assert!(c.st().ssthresh != u32::MAX && c.st().rto_count == 0);
    let (mut next_cum, sack_lo, mut prev) = (last - 3, f1[0].h.seq, c.st().cwnd);
    let (mut cruise, mut refill, mut up) = (false, false, false);
    for round in 0..24 {
        c.fill(256 * 1024);
        c.pull_until(c.now + 10 * MS, |p| {
            if p.h.seq == snd_nxt {
                snd_nxt = p.end();
            }
        });
        if round > 0 && round % 6 == 0 && next_cum + 1 < last {
            next_cum += 1;
        }
        c.ack(f0[next_cum].end(), &[(sack_lo, snd_nxt)]);
        let st = c.st();
        assert!(st.rto_count == 0 && st.ssthresh != u32::MAX);
        if !cruise && st.cwnd < prev {
            cruise = true;
        } else if cruise && !refill && st.cwnd > prev {
            refill = true;
        } else if refill {
            up = true;
            break;
        }
        prev = st.cwnd;
    }
    assert!(cruise && refill && up);
    // Eifel undo returns BBR to Startup; one subsequent Startup loss must not collapse cwnd.
    c.p.echo = orig_ts;
    c.step_ack(10, snd_nxt, &[]);
    c.assert_undone();
    c.fill(256 * 1024);
    let post = c.drain();
    assert!(post.len() >= 4);
    let mut hi = post.last().unwrap().end();
    c.step_sack(10, post[0].h.seq, &post[1], &post[3]);
    if c.st().lost_bytes == 0 {
        let reo = c.st().reo_wnd;
        c.now += reo + MS;
        c.s.handle_timeout(c.now);
    }
    assert_eq!(c.st().lost_bytes, mss);
    let rep = c.pull().expect("retransmit post[0]");
    assert_eq!(rep.h.seq, post[0].h.seq);
    c.p.echo = rep.h.options.timestamps.unwrap().0;
    c.drain_new(&mut hi);
    c.step_ack(10, hi, &[]);
    c.assert_undone();
    for _ in 0..16 {
        c.fill(256 * 1024);
        let fl = c.drain();
        c.step_ack(10, fl.last().expect("startup flight").end(), &[]);
        assert_eq!(c.st().rto_count, 0);
        if c.st().ssthresh != u32::MAX {
            break;
        }
    }
    let st = c.st();
    assert!(
        st.ssthresh != u32::MAX && st.rto_count == 0 && st.undo_count == 1 && st.cwnd >= 40 * mss
    );
}

#[test]
fn high_rtt_first_fast_retransmit_extends_short_rto_deadline() {
    for cc in [Cubic, Bbr] {
        let mut c = Conn::warm_150ms(cc, true, 1000);
        assert_eq!(c.st().rto, 200 * MS, "{cc:?}");
        c.write(&[2; 6000]);
        let sent_at = c.now;
        let flight = c.pull_n(6, 50 * MS);
        c.now = sent_at + 151 * MS;
        c.sack(flight[0].h.seq, &flight[1], &flight[3]);
        assert_eq!(c.pull().unwrap().h.seq, flight[0].h.seq);
        c.s.handle_timeout(sent_at + 200 * MS);
        assert_eq!(c.st().rto_count, 0, "{cc:?}");
        c.now = sent_at + 301 * MS;
        c.ack(flight[5].end(), &[]);
        assert_eq!(c.st().rto_count, 0, "{cc:?}");
    }
}

#[test]
fn newreno_partial_acks_with_interleaved_dupacks_do_not_defer_rto() {
    // RFC 6582 §4 (impatient): Partial ACK #1 restarts RTO; Partial ACK #2+ must not defer it
    // even when a dupack arrives before the fast retransmit.
    for cc in [Cubic, Bbr] {
        let mut c = Conn::warm_150ms(cc, false, 10_000);
        assert!(c.st().rto <= 260 * MS, "{cc:?}");
        c.write(&[2; 10_000]);
        let sent_at = c.now;
        let flight = c.pull_n(10, 50 * MS);
        c.now = sent_at + 151 * MS;
        (0..3).for_each(|_| c.ack(flight[0].h.seq, &[]));
        assert_eq!(c.pull_n(1, 20 * MS)[0].h.seq, flight[0].h.seq);
        let t_p1 = sent_at + 200 * MS;
        c.now = t_p1;
        c.ack(flight[2].h.seq, &[]);
        let deadline = t_p1 + c.st().rto;
        assert_eq!(c.pull_n(1, 20 * MS)[0].h.seq, flight[2].h.seq);
        for (offset, idx) in [(90u32, 4usize), (150, 6)] {
            c.now = t_p1 + offset * MS;
            c.ack(flight[idx].h.seq, &[]);
            c.step_ack(1, flight[idx].h.seq, &[]);
            let rep = &c.pull_n(1, 20 * MS)[0];
            assert!(rep.h.seq == flight[idx].h.seq && c.now < deadline, "{cc:?}");
        }
        c.s.handle_timeout(deadline - MS);
        assert_eq!(c.st().rto_count, 0, "{cc:?}");
        c.s.handle_timeout(deadline);
        assert_eq!(c.st().rto_count, 1, "{cc:?}");
    }
}
