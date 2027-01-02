use std::mem::size_of;
use std::time::Instant;

use super::*;
use crate::tcp::cc::{Cc, CcEvent};
use crate::tcp::delivery::RateSample;
use crate::tcp::sent::{APP_LIMITED, Descriptor, Lost, Newest, Sent};
use crate::tcp::{Tcb, TcpState, output::Output, ring::Pool};
use crate::{Config, CongestionControl, Stack, Transmit, TxCaps, wire::tcp};
use honk_quota::MemoryBudget;

const MSS: u32 = 1000;
const RTT: Duration = Duration::from_millis(100);
const fn ms(m: u64) -> Duration {
    Duration::from_millis(m)
}

fn push_desc(sent: &mut Sent, end_seq: u32, tx_in_flight: u32, flags: u8) {
    sent.push(Descriptor {
        end_seq,
        tx_in_flight,
        flags,
        ..Default::default()
    });
}

impl Cc {
    fn bbr(&self) -> &Bbr {
        let Self::Bbr(b) = self else { panic!() };
        b
    }
    fn bbr_mut(&mut self) -> &mut Bbr {
        let Self::Bbr(b) = self else { panic!() };
        b
    }
}

fn ack(t: u64, prior: u64, bytes: u32, pipe: u32) -> CcAck {
    let sample = RateSample {
        prior_delivered: prior,
        prior_in_flight: pipe.saturating_add(bytes),
        delivered: u64::from(bytes),
        acked_sacked: bytes,
        interval: 100 * MS,
        rtt: Some(RTT),
        tx_in_flight: bytes,
        ..RateSample::default()
    };
    CcAck {
        path: CcEvent {
            now: Instant::now(),
            now_ns: t * MS,
            delivered: prior + u64::from(bytes),
            mss: MSS,
            min_rtt: RTT,
            in_flight: pipe,
            state: State::Open,
        },
        sample,
        bytes,
        cwnd_limited: false,
        was_recovery: false,
        srtt: RTT,
        snd_una: 0,
        snd_nxt: pipe,
    }
}

impl Bbr {
    fn startup() -> Self {
        let mut b = Self::new(MSS, 12345);
        b.established(0, Some(RTT), true);
        b
    }

    fn steady() -> Self {
        let mut b = Self::startup();
        for r in 0..4 {
            b.step(100 * r, 10_000 * r, 10_000, 10_000);
        }
        assert_eq!(b.mode, Mode::Down);
        b
    }

    fn steady_up(bytes: u32, pipe: u32) -> Self {
        let mut b = Self::steady();
        b.start_refill(40_000);
        b.step(500, 40_000, bytes, pipe);
        assert_eq!(b.mode, Mode::Up);
        b
    }

    fn precautionary_down() -> Self {
        let mut b = Self::steady();
        (b.bounds.inflight_longterm, b.too_high) = (10_000, true);
        b.start_refill(40_000);
        b.step(500, 40_000, 5000, 9000);
        assert_eq!(b.mode, Mode::Up);
        let mut a = ack(600, 45_000, MSS, 9400);
        (a.sample.tx_in_flight, a.cwnd_limited) = (10_400, true);
        b.on_ack(&a);
        assert!(b.bounds.inflight_longterm == 10_000 && b.precautionary && !b.too_high);
        assert_eq!(b.mode, Mode::Down);
        b
    }

    fn step(&mut self, t: u64, prior: u64, bytes: u32, pipe: u32) -> bool {
        self.on_ack(&ack(t, prior, bytes, pipe))
    }

    fn step_app(&mut self, t: u64, prior: u64, bytes: u32, pipe: u32) -> bool {
        let mut a = ack(t, prior, bytes, pipe);
        a.sample.is_app_limited = true;
        self.on_ack(&a)
    }

    fn loss(&mut self, t: u64, del: u64, tx: u32, size: u32) {
        let p = Descriptor {
            tx_in_flight: tx,
            ..Default::default()
        };
        self.lost_packet(
            t * MS,
            del,
            Lost {
                packet: &p,
                size,
                lost: size,
            },
        );
    }

    fn lose_probe(&mut self, t: u64, del: u64) {
        self.save_state();
        self.loss(t, del, 9000, MSS);
        assert!(self.too_high);
    }

    fn verify(&self) {
        #[cfg(feature = "fuzz-checks")]
        self.check(self.recovery);
    }

    fn assert_startup_clear(&self) {
        assert!(!self.filled && !self.check_probe_loss && !self.stopping);
        assert!(!self.precautionary && !self.too_high);
        self.verify();
    }
}

struct Peer {
    t: Tcb,
    pool: Pool,
    now: Instant,
}

impl Peer {
    fn new(ts: bool, sack: bool) -> Self {
        let (now, mut cfg) = (Instant::now(), Config::new([42; 32]));
        cfg.congestion_control = CongestionControl::Bbr;
        let local = "192.0.2.1:40000".parse().unwrap();
        let remote = "198.51.100.1:443".parse().unwrap();
        let ft = crate::flow::FourTuple { local, remote };
        let mut t = Tcb::new(ft, &cfg, now, now, 100, 200);
        (t.snd_una, t.snd_nxt, t.state, t.syn_due) = (101, 101, TcpState::Established, false);
        (t.sack, t.timestamps, t.peer_mss) = (sack, ts, if ts { 1012 } else { 1000 });
        t.cc.reinit_mss(t.send_mss());
        t.rtt.sample(RTT);
        t.cc.bbr_mut().established(0, Some(RTT), sack);
        let pool = Pool::new(64);
        Self { t, pool, now }
    }

    fn write(&mut self, n: usize) {
        assert_eq!(self.t.write(&mut self.pool, &vec![1; n]), Ok(n));
    }
    fn send(&mut self, now: Instant) {
        let r = self.t.output(now, &mut [0; 2048], &mut self.pool);
        assert!(matches!(r, Output::Sent(_)));
    }
    fn send_tso(&mut self, now: Instant) {
        let (mut out, mut tx) = ([0; 16_384], Transmit::plain(0));
        let t = &mut self.t;
        let r = t.output_with::<false>(now, &mut out, &mut self.pool, TxCaps::ALL, &mut tx, true);
        assert!(matches!(r, Output::Sent(_)));
    }
    fn rto(&mut self, from: Instant) -> Instant {
        let to = from + self.t.rtt.rto();
        self.t.timer(to);
        assert_eq!(self.t.recovery.state(), State::Loss);
        to
    }
    fn ack(&mut self, now: Instant, ack: u32, sack: Option<(u32, u32)>, ts: Option<(u32, u32)>) {
        let mut options = tcp::Options {
            timestamps: ts,
            ..Default::default()
        };
        if let Some((l, r)) = sack {
            options.sack.push(l, r);
        }
        let h = tcp::Header {
            src_port: 443,
            dst_port: 40000,
            seq: self.t.rcv_nxt,
            ack,
            flags: tcp::ACK,
            window: 60000,
            urgent: 0,
            options,
        };
        self.t.input(now, &h, &[], 0, &mut self.pool, RTT);
    }
}

#[test]
fn boxed_only_once_and_funded_per_admissible_flow() {
    assert!(size_of::<Cc>() == 88 && size_of::<Tcb>() <= 1016 && size_of::<Bbr>() <= 256);
    let mut cfg = Config::new([1; 32]);
    assert_eq!(cfg.congestion_control, CongestionControl::Bbr);
    (cfg.shared_budget, cfg.max_flows) = (Some(MemoryBudget::new(32 << 20)), 5);
    let now = Instant::now();
    let bbr = Stack::new_accounted(cfg.clone(), now, 12).unwrap();
    cfg.congestion_control = CongestionControl::Cubic;
    let cubic = Stack::new_accounted(cfg, now, 12).unwrap();
    let d = bbr.overhead_reserved() - cubic.overhead_reserved();
    assert_eq!(d, 5 * size_of::<Bbr>());
    let mut cc = Cc::new(CongestionControl::Bbr, 1460, 1);
    assert!(!cc.uses_prr());
    let ptr = std::ptr::from_ref(cc.bbr());
    cc.reinit_mss(1200);
    cc.reinit_mss(500);
    assert!(std::ptr::from_ref(cc.bbr()) == ptr && cc.bbr().cwnd == 5000);
}

#[test]
fn startup_drain_loss_exit_and_probe_bw_cycle() {
    let mut b = Bbr::startup();
    assert_eq!((b.cwnd, b.pacing_rate), (10_000, 277_000));
    b.step(100, 0, 10_000, 30_000);
    (0..4).for_each(|_| {
        b.step(120, 0, 8000, 30_000);
    });
    assert_eq!(b.plateau_rounds, 0);
    b.step(200, 10_000, 12_499, 30_000);
    assert_eq!(b.plateau_rounds, 1);
    b.step(300, 22_499, 12_500, 30_000);
    assert_eq!(b.plateau_rounds, 0);
    b.step_app(400, 35_000, 1000, 30_000);
    (0..2).for_each(|r| {
        b.step(500 + 100 * r, 36_000 + 10_000 * r, 10_000, 30_000);
    });
    assert_eq!(b.mode, Mode::Startup);
    b.step(700, 56_000, 10_000, 30_000);
    assert_eq!((b.mode, b.pacing_rate), (Mode::Drain, 61_875));
    (0..4).for_each(|r| {
        b.step(800 + 100 * r, 66_000 + 10_000 * r, 10_000, 20_000);
    });
    assert_eq!(b.mode, Mode::Down);
    let mut w = Bbr::startup();
    (w.full_bw, w.plateau_rounds) = (100_000, u8::MAX);
    w.step(100, 0, 10_000, 20_000);
    assert_eq!(w.mode, Mode::Drain);
    for wall in [false, true] {
        let mut b = Bbr::steady();
        assert!(b.pacing_rate == 89_100 && b.probe_at == Bbr::steady().probe_at);
        assert!((2300 * MS..3300 * MS).contains(&b.probe_at));
        b.step(400, 40_000, 10_000, 9000);
        assert_eq!((b.mode, b.pacing_rate), (Mode::Cruise, 99_000));
        if wall {
            b.step(3300, 50_000, 10_000, 9000);
        } else {
            for r in 1..=10 {
                b.step(400 + 100 * r, 40_000 + r * 10_000, 10_000, 9000);
                if b.mode == Mode::Refill {
                    assert!(r == 8 || r == 9);
                    break;
                }
            }
        }
        assert_eq!(b.mode, Mode::Refill);
        let prior = b.next_round;
        b.step(3310, prior - 1000, 1000, 9000);
        assert_eq!(b.mode, Mode::Refill);
        b.step(3400, prior, 10_000, 10_000);
        assert_eq!((b.mode, b.pacing_rate), (Mode::Up, 123_750));
        (1..=3).for_each(|r| {
            b.step(3400 + 100 * r, prior + r * 10_000, 10_000, 11_000);
        });
        assert!(b.mode == Mode::Down && b.check_probe_loss);
    }
    for (n, lost, prior, exits) in [
        (5, 201, 1000, false),
        (6, 200, 1000, false),
        (6, 201, 999, false),
        (6, 201, 1000, true),
    ] {
        let mut b = Bbr::startup();
        let mut a = ack(100, prior, 10_000, 15_000);
        (a.path.state, a.sample.lost) = (State::Recovery, lost);
        b.save_state();
        (0..n).for_each(|_| b.loss(0, 1000, 0, 32));
        b.enter_recovery(&a.path, n * 32);
        b.on_ack(&a);
        assert_eq!(b.mode == Mode::Drain, exits);
        if exits {
            assert_eq!(b.bounds.inflight_longterm, 10_000);
            b.undo(a.path.delivered);
            assert!(b.mode == Mode::Startup && !b.filled && b.bounds.inflight_longterm == u32::MAX);
        }
    }
    for (lost, exp) in [(0, Mode::Startup), (1, Mode::Drain)] {
        let mut b = Bbr::startup();
        b.sack = false;
        b.save_state();
        b.loss(100, 1000, 0, 1);
        let mut d = ack(101, 0, 2000, 15_000);
        (d.path.state, d.sample.lost) = (State::Recovery, 1);
        b.enter_recovery(&d.path, 1);
        b.on_ack(&d);
        assert_eq!(b.mode, Mode::Startup);
        let mut n = ack(201, 2000, 10_000, 15_000);
        (n.path.state, n.sample.lost) = (State::Recovery, lost);
        b.on_ack(&n);
        assert_eq!(b.mode, exp);
    }
}

#[test]
fn max_bw_aging_aggregation_and_rate_filter() {
    let mut b = Bbr::steady();
    b.step(400, 40_000, 5000, 1000);
    assert_eq!(b.max_bw(), 100_000);
    b.step_app(500, 45_000, 3000, 1000);
    assert_eq!(b.max_bw[0], 0);
    b.start_down(500 * MS, 48_000);
    b.step(600, 48_000, 4000, 1000);
    assert_eq!(b.max_bw(), 40_000);
    b.step_app(700, 52_000, 15_000, 1000);
    assert_eq!(b.max_bw(), 150_000);
    b.start_down(700 * MS, 67_000);
    b.step_app(700, 67_000, 15_000, 1000);
    assert_eq!(b.max_bw[0], 150_000);
    let mut b = Bbr::startup();
    b.ack_aggregation(0, 8000, true, 100_000);
    b.ack_aggregation(10 * MS, 2000, false, 100_000);
    assert_eq!(b.extra[0], 9000);
    b.ack_aggregation(100 * MS, 5000, true, 100_000);
    assert_eq!(b.extra.iter().max(), Some(&9000));
    b.ack_aggregation(200 * MS, 100, true, 100_000);
    assert_eq!(b.extra.iter().max(), Some(&5000));
    b.filled = true;
    (3..=10).for_each(|r| b.ack_aggregation(r * 100 * MS, 100, true, 100_000));
    assert_eq!(b.extra.iter().max(), Some(&5000));
    b.ack_aggregation(1100 * MS, 100, true, 100_000);
    assert_eq!(b.extra.iter().max(), Some(&100));
    let mut b = Bbr::new(MSS, 7);
    b.established(0, Some(ms(10)), true);
    let mut a = ack(10_001, 0, 10_000, 0);
    (a.sample.min_rtt, a.sample.rtt, a.sample.interval) = (ms(10), Some(ms(50)), 20 * MS);
    assert_eq!(a.sample.delivery_rate(), Some(500_000));
    b.on_ack(&a);
    assert_eq!((b.min_rtt, b.max_bw()), (50 * MS, 0));
    (a.path.now_ns, a.sample.rtt) = (a.path.now_ns + 50 * MS, None);
    b.on_ack(&a);
    assert_eq!(b.max_bw(), 0);
    a.sample.rtt = Some(ms(20));
    b.on_ack(&a);
    assert_eq!((b.min_rtt, b.max_bw()), (20 * MS, 500_000));
    let mut b = Bbr::new(MSS, 7);
    b.established(0, None, true);
    let mut a = ack(50, 0, 1000, 6000);
    (a.bytes, a.sample.rtt, a.sample.interval) = (0, Some(ms(50)), 20 * MS);
    assert_eq!(a.sample.delivery_rate(), Some(50_000));
    b.on_ack(&a);
    assert_eq!((b.min_rtt, b.max_bw()), (50 * MS, 0));
    a.sample.interval = 50 * MS;
    b.on_ack(&a);
    assert_eq!(b.max_bw(), 20_000);
}

#[test]
fn probe_loss_precautionary_drain_and_undo() {
    for (tx, flags, exp) in [
        (10_800, 0, 10_000),
        (3000, 0, 7000),
        (3000, APP_LIMITED, u32::MAX),
    ] {
        let b = Bbr::steady_up(10_000, 5000);
        let before = b.cwnd;
        let (mut cc, mut sent) = (Cc::Bbr(Box::new(b)), Sent::new(0));
        push_desc(&mut sent, MSS, tx, flags);
        push_desc(&mut sent, 2 * MSS, tx + MSS, 0);
        sent.mark_all_lost(cc.losses(600 * MS, 50_000));
        let b = cc.bbr_mut();
        assert!(b.mode == Mode::Down && b.too_high && !b.check_probe_loss);
        assert_eq!(b.bounds.inflight_longterm, exp);
        let mut a = ack(600, 40_000, 1000, 4000);
        a.path.state = State::Recovery;
        b.enter_recovery(&a.path, MSS);
        assert_eq!(b.cwnd, before);
        b.undo(51_000);
        assert!(b.mode == Mode::Refill && b.bounds.inflight_longterm == u32::MAX);
        assert_eq!(b.cwnd, before);
    }
    let mut b = Bbr::precautionary_down();
    b.step(650, 45_000, 4000, 5400);
    assert_eq!(b.mode, Mode::Down);
    b.step(700, 50_000, 5000, 8000);
    assert_eq!(b.mode, Mode::Refill);
    b.step(800, 55_000, 5000, 9000);
    for r in 0..2 {
        let mut a = ack(900 + 100 * r, 60_000 + 10_000 * r, 10_000, 10_000);
        a.cwnd_limited = true;
        b.on_ack(&a);
    }
    assert_eq!((b.mode, b.bounds.inflight_longterm), (Mode::Up, 13_000));
    for undo in [false, true] {
        let mut b = Bbr::precautionary_down();
        b.lose_probe(610, 46_000);
        b.step(700, 46_000, 5000, 10_000);
        let cap = b.bounds.inflight_longterm;
        assert!(b.mode == Mode::Down && b.too_high && !b.stopping && !b.precautionary);
        assert!(cap < 10_000);
        if undo {
            b.undo(51_000);
            let mut d = ack(800, 51_000, 5000, 5000);
            d.sample.tx_in_flight = 12_000;
            b.on_ack(&d);
            assert_eq!((b.mode, b.bounds.inflight_longterm), (Mode::Cruise, 12_000));
            b.step(3700, 56_000, 5000, 5000);
            assert_eq!(b.mode, Mode::Refill);
            b.step(3800, 61_000, 5000, 5000);
            assert_eq!(b.mode, Mode::Up);
        } else {
            b.step(800, 51_000, 5000, 5000);
            assert!(b.mode == Mode::Cruise && b.too_high && !b.precautionary);
            assert_eq!(b.bounds.inflight_longterm, cap);
        }
    }
}

#[test]
fn loss_bounds_recovery_and_extreme_saturation() {
    let mut b = Bbr::steady();
    b.step(350, 40_000, 5000, 15_000);
    (b.cwnd, b.bounds.inflight_longterm) = (20_000, 20_000);
    assert_eq!(b.headroom(), 17_000);
    b.loss(400, 45_000, 0, 1);
    b.step(400, 40_000, 5000, 15_000);
    assert_eq!(b.bounds.bw_shortterm, u64::MAX);
    b.step(500, 45_000, 5000, 9000);
    assert!(b.bw() == 70_000 && b.bounds.inflight_shortterm == 14_000 && b.cwnd == 14_000);
    b.start_refill(50_000);
    assert_eq!((b.bw(), b.bounds.inflight_shortterm), (100_000, u32::MAX));
    assert_eq!(b.bounds.inflight_longterm, 20_000);
    let mut b = Bbr::startup();
    (b.mode, b.probe_at, b.filled, b.cwnd) = (Mode::Cruise, 2 * SECOND, true, 100_000);
    b.max_bw[0] = 500_000;
    b.save_state();
    b.loss(0, 100_000, 0, MSS);
    let mut a = ack(100, 99_000, MSS, 90_000);
    a.path.state = State::Recovery;
    b.enter_recovery(&a.path, MSS);
    for i in 1..=32 {
        a.path.in_flight = 90_000 - i * MSS;
        a.path.delivered = 100_000 + u64::from(i * MSS);
        a.sample.delivered = a.path.delivered - a.sample.prior_delivered;
        b.on_ack(&a);
    }
    assert_eq!(b.cwnd, 132_000);
    (a.sample.prior_delivered, a.sample.delivered) = (100_000, 33_000);
    (a.path.delivered, a.path.now_ns) = (a.path.delivered + 1000, a.path.now_ns + 100 * MS);
    b.on_ack(&a);
    assert_eq!((b.bounds.inflight_shortterm, b.cwnd), (92_400, 92_400));
    let mut b = Bbr::startup();
    let mut a = ack(100, 0, 2000, 4000);
    a.path.state = State::Recovery;
    b.enter_recovery(&a.path, 0);
    assert_eq!(b.cwnd, 10_000);
    b.on_ack(&a);
    assert_eq!(b.cwnd, 12_000);
    b.exit_recovery();
    assert_eq!(b.cwnd, 12_000);
    a.path.state = State::Loss;
    for pipe in [2000, 0] {
        a.path.in_flight = pipe;
        b.enter_recovery(&a.path, 0);
        assert_eq!(b.cwnd, pipe + MSS);
    }
    b.on_ack(&a);
    assert_eq!(b.cwnd, 4 * MSS);
    b.undo(2000);
    assert_eq!((b.cwnd, b.recovery), (12_000, State::Loss));
    b.exit_recovery();
    assert_eq!(b.recovery, State::Open);
    assert_eq!(Bbr::send_quantum(1, MSS), 2000);
    assert_eq!(Bbr::send_quantum(10_000_000, MSS), 10_000);
    assert_eq!(Bbr::send_quantum(u64::MAX, MSS), 65_536);
    let mut b = Bbr::new(u32::from(u16::MAX), 0);
    assert_eq!(b.cwnd, 4 * u32::from(u16::MAX));
    b.established(0, Some(Duration::ZERO), true);
    b.max_bw[0] = u64::MAX;
    assert_eq!((b.rate(277), b.bdp(225)), (u64::MAX, u32::MAX));
    assert_eq!(volume(u64::MAX, u64::MAX), u64::MAX);
    let mut a = ack(0, 0, u32::MAX, u32::MAX);
    a.sample.rtt = Some(Duration::MAX);
    (a.sample.interval, a.sample.delivered, a.path.now_ns) = (1, u64::MAX, u64::MAX);
    b.on_ack(&a);
    assert!(b.cwnd >= b.min_pipe());
    b.start_down(u64::MAX, u64::MAX);
    assert_eq!(b.probe_at, u64::MAX);
}

#[test]
fn idle_limits_burst_credit_and_app_limited_timeout() {
    for (mode, cwnd, rate, burst, tso) in [
        (Mode::ProbeRtt, 4000, 10_000_000, 10, 10),
        (Mode::Up, 16_000, 12_375_000, 10, 9),
    ] {
        let mut p = Peer::new(false, false);
        let b = p.t.cc.bbr_mut();
        (b.mode, b.cwnd, b.pacing_rate, b.filled) = (mode, cwnd, rate, true);
        (b.prior_cwnd, b.probe_rtt_done, b.max_bw[0]) = (16_000, 200 * MS, 10_000_000);
        p.write(16_000);
        let later = p.now + ms(250);
        assert!(p.t.burst_demand(later, 32, 16384) == burst && p.t.cc.cwnd() == cwnd);
        p.send_tso(later);
        assert_eq!((p.t.sent.queue.len(), p.t.cc.cwnd()), (tso, 16_000));
        assert!(p.t.sent.queue.iter().all(|d| d.flags & APP_LIMITED != 0));
    }
    for (rate, burst, tso) in [(50_000, 1, 1), (1_500_000, 3, 2)] {
        let mut p = Peer::new(false, false);
        p.t.cc.bbr_mut().pacing_rate = rate;
        p.write(10_000);
        assert_eq!(p.t.burst_demand(p.now, 32, 16_384), burst);
        p.send_tso(p.now);
        assert_eq!(p.t.sent.queue.len(), tso);
        for _ in tso..burst {
            p.send(p.now);
        }
        assert_eq!(p.t.sent.queue.len(), burst);
        let out = p.t.output(p.now, &mut [0; 16_384], &mut p.pool);
        assert!(matches!(out, Output::None) && p.t.pacing_deadline.unwrap() > p.now);
    }
    for mode in [Mode::Down, Mode::ProbeRtt] {
        let mut p = Peer::new(false, true);
        let mut b = Bbr::steady();
        if mode == Mode::ProbeRtt {
            b.step(10_001, 40_000, MSS, MSS);
        }
        let rate = b.pacing_rate;
        assert_eq!(rate, b.rate(mode.gains().0));
        p.t.cc = Cc::Bbr(Box::new(b));
        p.write(1000);
        p.t.delivery = Default::default();
        let now = p.now + ms(10_001);
        p.send(now);
        let to = p.rto(now);
        assert!(p.t.sent.outstanding == MSS && p.t.sent.pipe() == 0);
        assert!(p.t.delivery.is_app_limited());
        p.send(to);
        let b = p.t.cc.bbr();
        assert_eq!((b.idle_restart, b.mode, b.pacing_rate), (false, mode, rate));
        let d = &p.t.sent.queue[0];
        assert_eq!((d.first_tx_ts, d.delivered_ts), (d.xmit_ts, d.xmit_ts));
    }
}

#[test]
fn loss_retransmit_rtt_rack_timer_and_app_limited_gap() {
    for (valid, exp) in [(false, 100 * MS), (true, 20 * MS)] {
        let mut p = Peer::new(true, false);
        p.write(1000);
        p.send(p.now);
        let to = p.rto(p.now);
        p.send(to);
        let (nxt, echo) = (p.t.snd_nxt, if valid { p.t.timestamp(to) } else { 0 });
        p.ack(to + ms(20), nxt, None, Some((17, echo)));
        assert!(p.t.cc.bbr().min_rtt == exp && p.t.recovery.state() == State::Open);
    }
    let mut p = Peer::new(false, true);
    p.t.cc = Cc::Bbr(Box::new(Bbr::steady_up(10_000, 5000)));
    p.t.snd_nxt += MSS;
    let (una, nxt) = (p.t.snd_una, p.t.snd_nxt);
    push_desc(&mut p.t.sent, nxt, 10_800, 0);
    let newest = Some(Newest {
        xmit_ts: MS,
        end_seq: nxt + MSS,
    });
    let rack = &mut p.t.recovery.rack;
    rack.on_delivery(101 * MS, newest, false, false, una, nxt);
    let due = p.now + ms(125);
    rack.timer = Some(due);
    p.t.timer(due);
    let b = p.t.cc.bbr();
    assert!(p.t.sent.lost == MSS && b.mode == Mode::Down && b.recovery == State::Recovery);
    assert_eq!(b.bounds.inflight_longterm, 10_000);
    let mut p = Peer::new(false, false);
    p.t.check_app_limited(p.t.cc.cwnd());
    assert!(!p.t.delivery.is_app_limited());
    push_desc(&mut p.t.sent, p.t.snd_una + MSS, MSS, 0);
    p.t.sent.mark_first_lost(|_| {});
    p.t.timer(p.now);
    assert!(!p.t.delivery.is_app_limited());
    p.t.sent.retransmitted(0, &mut Descriptor::default());
    p.t.timer(p.now);
    assert!(p.t.delivery.is_app_limited());
    let mut p2 = Peer::new(false, false);
    p2.write(1);
    assert!(p2.t.delivery.is_app_limited());
    p2.t.delivery = Default::default();
    p2.t.timer(p2.now);
    assert!(!p2.t.delivery.is_app_limited());
}

#[test]
fn recovery_dsack_and_mid_recovery_undo() {
    for timeout in [false, true] {
        let mut p = Peer::new(false, true);
        let b = p.t.cc.bbr_mut();
        (b.filled, b.mode) = (true, Mode::ProbeRtt);
        (b.max_bw[0], b.pacing_rate, b.prior_cwnd, b.cwnd) = (80_000, 5_000_000, 16_000, 4000);
        p.write(4000);
        (0..4).for_each(|_| p.send(p.now));
        let (head, recover) = (p.t.snd_una, p.t.snd_nxt);
        let mut now = if timeout { p.rto(p.now) } else { p.now + RTT };
        if !timeout {
            p.ack(now, head, Some((head + MSS, recover)), None);
            assert_eq!(p.t.recovery.state(), State::Recovery);
        }
        p.send(now);
        now += RTT;
        p.ack(now, head + MSS, None, None);
        let del = p.t.delivery.delivered;
        p.ack(now, head + MSS, Some((head, head + MSS)), None);
        assert!(p.t.delivery.delivered == del && p.t.recovery.counters.undo_count == 1);
        let b = p.t.cc.bbr();
        assert_eq!((b.mode, b.recovery), (Mode::ProbeRtt, p.t.recovery.state()));
        assert_eq!(b.cwnd, b.probe_window().min(b.headroom()));
        if !timeout {
            assert_eq!(b.recovery, State::Recovery);
            p.ack(now, recover, None, None);
            assert_eq!(p.t.delivery.delivered, del);
        }
        assert!(p.t.cc.bbr().recovery == State::Open && p.t.recovery.state() == State::Open);
        assert_eq!(p.t.cc.bbr().cwnd, 4000);
    }
    let mut b = Bbr::steady();
    b.mode = Mode::Cruise;
    (b.bounds.inflight_longterm, b.bounds.inflight_shortterm) = (20_000, 16_000);
    let before = b.cwnd;
    let mut path = ack(500, 40_000, MSS, 10_000).path;
    path.state = State::Recovery;
    b.enter_recovery(&path, 0);
    (b.bounds.inflight_shortterm, b.cwnd) = (7000, 7000);
    b.undo(path.delivered);
    assert_eq!((b.cwnd, b.recovery), (16_000, State::Recovery));
    b.bounds.inflight_shortterm = 12_000;
    let (mut cc, mut sent) = (Cc::Bbr(Box::new(b)), Sent::new(0));
    push_desc(&mut sent, MSS, MSS, 0);
    sent.mark_first_lost(cc.losses(501 * MS, path.delivered));
    let b = cc.bbr_mut();
    assert_eq!((b.prior_cwnd, b.undo.inflight_shortterm), (before, 16_000));
    b.exit_recovery();
    assert_eq!((b.cwnd, b.recovery), (12_000, State::Open));
    for early in [false, true] {
        let mut p = Peer::new(false, true);
        (p.t.cc.bbr_mut().cwnd, p.t.cc.bbr_mut().pacing_rate) = (16_000, 16_000_000);
        p.write(16_000);
        p.t.delivery = Default::default();
        p.send_tso(p.now);
        let head = p.t.snd_una;
        p.ack(p.now + RTT, head, Some((head + MSS, head + 4 * MSS)), None);
        assert_eq!(p.t.recovery.state(), State::Recovery);
        if early {
            p.send(p.now + RTT);
        }
        p.t.cc.bbr_mut().filled = true;
        p.t.cc.bbr_mut().start_refill(0);
        let now = p.now + RTT + ms(1);
        let ds = early.then_some((head, head + MSS));
        p.ack(now, head + 4 * MSS, ds, None);
        assert_eq!(p.t.recovery.counters.undo_count, u32::from(early));
        assert!(p.t.recovery.state() == State::Recovery && p.t.cc.bbr().mode == Mode::Up);
        let d = p.t.delivery.delivered;
        p.t.sent.mark_first_lost(p.t.cc.losses(102 * MS, d));
        let cut = p.t.cc.bbr().bounds.inflight_longterm;
        assert!(cut < u32::MAX && p.t.cc.bbr().mode == Mode::Down);
        let to = p.rto(now);
        p.send(to);
        let a = head + 4 * MSS;
        p.ack(to + RTT, a + MSS, Some((a, a + MSS)), None);
        assert_eq!(p.t.recovery.counters.undo_count, 1 + u32::from(early));
        let exp = [(u32::MAX, Mode::Refill), (cut, Mode::Down)][usize::from(early)];
        let b = p.t.cc.bbr();
        assert!(b.recovery == State::Open && (b.bounds.inflight_longterm, b.mode) == exp);
    }
}

#[test]
fn undo_clears_risk_and_probe_bw_flags_across_phases() {
    for (t, mode) in [(10_000, Mode::Cruise), (10_001, Mode::ProbeRtt)] {
        let mut b = Bbr::steady();
        b.check_probe_loss = true;
        b.start_down(9900 * MS, 40_000);
        b.step(t, 39_000, 5000, 5000);
        assert!(b.mode == mode && b.stopping && b.check_probe_loss);
        b.lose_probe(t + 1, 44_000);
        b.undo(44_000);
        assert!(b.mode == mode && b.bounds.inflight_longterm == u32::MAX && !b.too_high);
    }
    for phase in [Mode::Up, Mode::Down] {
        let mut b = Bbr::steady();
        (b.mode, b.precautionary, b.check_probe_loss) = (phase, phase == Mode::Down, true);
        b.lose_probe(500, 40_000);
        if phase == Mode::Up {
            b.step(10_001, 40_000, 5000, 0);
            assert_eq!(b.mode, Mode::ProbeRtt);
        }
        b.undo(45_000);
        assert!(!b.too_high);
        if phase == Mode::Down {
            b.step(600, 40_000, 5000, 5000);
        }
        assert_eq!(
            b.mode,
            if phase == Mode::Up {
                Mode::ProbeRtt
            } else {
                Mode::Refill
            }
        );
    }
    let mut b = Bbr::steady();
    b.undo_mode = Some(Mode::Startup);
    b.extra[..3].copy_from_slice(&[1000, 5000, 9000]);
    b.undo(40_000);
    assert_eq!((b.mode, b.extra.iter().max()), (Mode::Startup, Some(&5000)));
    b.ack_aggregation(500 * MS, 100, true, 100_000);
    assert_eq!(b.extra.iter().max(), Some(&1000));
    for (mut b, lose, del) in [
        (Bbr::steady_up(5000, 9000), false, 45_000),
        (Bbr::precautionary_down(), true, 46_000),
    ] {
        b.undo_mode = Some(Mode::Startup);
        if lose {
            b.loss(650, del, 9000, MSS);
            assert!(b.mode == Mode::Down && b.precautionary && b.stopping && b.too_high);
        } else {
            assert!(b.check_probe_loss);
        }
        b.undo(del);
        assert_eq!(b.mode, Mode::Startup);
        b.assert_startup_clear();
    }
    for with_loss in [false, true] {
        let mut b = Bbr::steady_up(5000, 9000);
        b.step(10_001, 45_000, 5000, 0);
        assert!(b.mode == Mode::ProbeRtt && b.stopping && b.check_probe_loss);
        b.undo_mode = Some(Mode::Startup);
        if with_loss {
            b.loss(10_002, 50_000, 9000, MSS);
            assert!(b.too_high && b.stopping);
        }
        b.undo(50_000);
        assert_eq!(b.mode, Mode::ProbeRtt);
        b.assert_startup_clear();
        b.step(10_302, 50_000, 5000, 0);
        assert_eq!(b.mode, Mode::Startup);
        b.assert_startup_clear();
    }
}

#[test]
fn probe_rtt_clocks_idle_and_startup_exits() {
    for (t, prior) in [(10_200, 65_000), (10_301, 64_000)] {
        let mut b = Bbr::steady();
        b.step(10_000, 40_000, 10_000, 10_000);
        assert_ne!(b.mode, Mode::ProbeRtt);
        let mut a = ack(10_001, 50_000, 10_000, 7000);
        a.sample.rtt = Some(ms(200));
        assert!(b.on_ack(&a));
        assert!(b.mode == Mode::ProbeRtt && b.cwnd == 5000 && b.probe_rtt_done == 0);
        b.step(10_100, 60_000, 5000, 4000);
        assert_eq!(b.probe_rtt_done, 10_300 * MS);
        b.step(t, prior, 5000, 4000);
        assert_eq!(b.mode, Mode::ProbeRtt);
        b.step(10_400, 70_000, 5000, 4000);
        assert!(b.mode == Mode::Cruise && b.cwnd >= 10_000);
    }
    let mut b = Bbr::startup();
    b.step(10_001, 0, 1000, 0);
    assert_eq!((b.mode, b.cwnd), (Mode::ProbeRtt, 4000));
    assert!(b.idle_limits(10_201 * MS).0 == 4000 && b.idle_limits(10_202 * MS).0 == 10_000);
    b.restart_idle(10_202 * MS, 1000);
    assert_eq!((b.mode, b.cwnd), (Mode::Startup, 10_000));
    let mut b = Bbr::steady();
    b.restart_idle(11 * SECOND, 40_000);
    assert_eq!(b.pacing_rate, 99_000);
    b.step(11_100, 40_000, 1000, 0);
    assert!(b.mode != Mode::ProbeRtt && !b.idle_restart);
    let mut b = Bbr::precautionary_down();
    assert!(b.step(10_001, 45_000, 5000, 0));
    assert!(b.mode == Mode::ProbeRtt && !b.precautionary);
    b.bounds.inflight_shortterm = 4000;
    let limits = b.idle_limits(10_202 * MS);
    assert_eq!(limits.0, 8500);
    b.restart_idle(10_202 * MS, 50_000);
    assert_eq!(limits, (b.cwnd, b.pacing_rate));
    b.step(10_302, 50_000, 5000, 0);
    assert_eq!(b.mode, Mode::Cruise);
    for mut b in [Bbr::steady_up(5000, 9000), Bbr::precautionary_down()] {
        assert!(b.check_probe_loss);
        b.step(10_001, 45_000, 5000, 0);
        assert!(b.mode == Mode::ProbeRtt && b.check_probe_loss);
        b.restart_idle(10_202 * MS, 50_000);
        assert!(b.mode == Mode::Cruise && !b.check_probe_loss);
        b.verify();
        let before = b.bounds.inflight_longterm;
        b.loss(10_203, 50_000, 9000, MSS);
        assert!(!b.too_high && b.bounds.inflight_longterm == before);
        b.verify();
    }
    for (stale, idle) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut b = Bbr::startup();
        if !stale {
            b.step(100, 0, MSS, 0);
            assert!(b.mode == Mode::Startup && !b.filled);
        }
        let del = u64::from(!stale) * u64::from(MSS);
        b.step(10_001, del, MSS, 0);
        assert_eq!(b.mode, Mode::ProbeRtt);
        if stale {
            b.stopping = true;
        } else {
            assert!(!b.filled && !b.stopping);
            b.verify();
        }
        let end = del + u64::from(MSS);
        if idle {
            b.restart_idle(10_202 * MS, end)
        } else {
            let _ = b.step(10_302, end, MSS, 0);
        }
        assert!(b.mode == Mode::Startup && !b.filled && !b.stopping);
        b.verify();
    }
}

#[test]
fn is_time_to_cruise_uses_max_bw_not_shortterm() {
    let mut b = Bbr::steady();
    b.bounds.bw_shortterm = 70_000;
    b.bounds.inflight_longterm = 12_000;
    assert_eq!(b.quantize(b.bdp(100)), 7_000);
    assert_eq!(b.quantize(b.bdp_of(b.max_bw(), 100)), 10_000);
    assert_eq!(b.headroom(), 10_200);
    b.step(400, 40_000, 5_000, 10_100);
    assert_eq!(b.mode, Mode::Down);
    b.step(500, 45_000, 5_000, 9_000);
    assert_eq!(b.mode, Mode::Cruise);
    b.verify();
}

#[test]
fn bbr_keeps_cwnd_limited_in_fast_recovery_but_not_loss_or_cubic() {
    let mut p = Peer::new(false, true);
    let mut b = Bbr::steady();
    (b.max_bw[0], b.pacing_rate) = (600_000, 100_000_000);
    (b.cwnd, b.bounds.inflight_longterm) = (56_000, 56_000);
    (b.mode, b.check_probe_loss, b.stopping) = (Mode::Up, true, false);
    (b.up_per_inc, b.up_rounds, b.next_round) = (56_000, 1, 0);
    b.verify();
    p.t.cc = Cc::Bbr(Box::new(b));
    p.t.snd_wnd = 60_000;
    p.write(56_000);
    p.t.delivery = Default::default();
    let mut t = p.now;
    for _ in 0..56 {
        p.send(t);
        t += Duration::from_micros(20);
    }
    let head = p.t.snd_una;
    assert_eq!(p.t.sent.outstanding, 56_000);
    p.ack(
        p.now + RTT,
        head + 51 * MSS,
        Some((head + 52 * MSS, head + 55 * MSS)),
        None,
    );
    assert_eq!(p.t.recovery.state(), State::Recovery);
    assert_eq!(p.t.cc.bbr().mode, Mode::Up);
    assert!(p.t.limited_left > 0);
    p.ack(
        p.now + RTT + ms(1),
        head + 51 * MSS,
        Some((head + 52 * MSS, head + 56 * MSS)),
        None,
    );
    assert_eq!(p.t.recovery.state(), State::Recovery);
    assert_eq!(p.t.cc.bbr().mode, Mode::Up);
    assert_eq!(p.t.cc.bbr().bounds.inflight_longterm, 57_000);
    p.t.cc.bbr().verify();

    let mut p = Peer::new(false, true);
    let mut b = Bbr::steady();
    (b.max_bw[0], b.pacing_rate, b.cwnd) = (600_000, 100_000_000, 10_000);
    p.t.cc = Cc::Bbr(Box::new(b));
    p.write(4_000);
    p.t.delivery = Default::default();
    for _ in 0..4 {
        p.send(p.now);
    }
    let head = p.t.snd_una;
    let to = p.rto(p.now);
    p.send(to);
    let b = p.t.cc.bbr_mut();
    (b.mode, b.too_high, b.check_probe_loss, b.stopping) = (Mode::Up, false, true, false);
    (b.bounds.inflight_longterm, b.up_per_inc, b.up_rounds) = (MSS, MSS, 1);
    p.t.limited_left = MSS;
    p.ack(to + RTT, head + MSS, None, None);
    assert_eq!(p.t.recovery.state(), State::Loss);
    assert_eq!(p.t.limited_left, 0);
    assert_eq!(p.t.cc.bbr().bounds.inflight_longterm, MSS);

    let mut p = Peer::new(false, true);
    p.t.cc = Cc::Cubic(crate::tcp::cubic::Cubic::new(10 * MSS));
    p.t.snd_wnd = 60_000;
    p.write(10 * MSS as usize);
    for _ in 0..10 {
        p.t.pacer = crate::tcp::pacing::Pacer::new(p.now);
        p.send(p.now);
    }
    let head = p.t.snd_una;
    p.ack(p.now + RTT, head, Some((head + MSS, head + 4 * MSS)), None);
    assert_eq!(p.t.recovery.state(), State::Recovery);
    assert_eq!(p.t.limited_left, 0);
    p.t.pacer = crate::tcp::pacing::Pacer::new(p.now + RTT);
    p.send(p.now + RTT);
    p.t.limited_left = 4 * MSS;
    p.ack(
        p.now + RTT + ms(1),
        head,
        Some((head + MSS, head + 5 * MSS)),
        None,
    );
    assert_eq!(p.t.recovery.state(), State::Recovery);
    assert_eq!(p.t.limited_left, 0);
    p.write(MSS as usize);
    p.t.pacer = crate::tcp::pacing::Pacer::new(p.now + RTT + ms(1));
    p.send(p.now + RTT + ms(1));
    p.t.limited_left = MSS;
    p.ack(p.now + RTT + ms(2), head + 10 * MSS, None, None);
    assert_eq!(p.t.recovery.state(), State::Open);
    assert_eq!(p.t.limited_left, 0);
}

#[test]
fn ambient_random_loss_avoids_shortterm_collapse_and_probe_false_abort() {
    let mut b = Bbr::steady();
    b.mode = Mode::Cruise;
    b.probe_at = 60 * SECOND;
    b.max_bw = [2_000_000, 2_000_000];
    b.cwnd = 250_000;
    b.pacing_rate = b.rate(100);
    b.bounds = Bounds::UNBOUNDED;
    b.loss_round = 100_000;

    let mut del = 100_000u64;
    let mut t = 500u64;
    // Feed 12 uncongested Cruise rounds with ~2% random loss (4 MSS lost out of 200 MSS).
    for _ in 0..12 {
        b.loss(t, del, 200_000, 4 * MSS);
        t += 100;
        let mut a = ack(t, del, 196_000, 196_000);
        a.sample.tx_in_flight = 200_000;
        b.on_ack(&a);
        del += 196_000;
        assert_eq!(b.bounds.bw_shortterm, u64::MAX);
        assert_eq!(b.bounds.inflight_shortterm, u32::MAX);
    }
    assert!(
        (15_000..=25_000).contains(&b.ambient_loss_ppm),
        "ambient_loss_ppm={}",
        b.ambient_loss_ppm
    );

    // Enter ProbeBW_UP: a 2.5% random loss (>2% stock threshold, within ambient+2%+2sigma)
    // must not falsely abort Up or clamp inflight_longterm.
    b.start_refill(del);
    t += 100;
    b.step(t, del, 196_000, 196_000);
    del += 196_000;
    assert_eq!(b.mode, Mode::Up);
    b.loss(t + 10, del, 200_000, 5 * MSS);
    assert_eq!(b.mode, Mode::Up);
    assert!(!b.too_high);
    assert_eq!(b.bounds.inflight_longterm, u32::MAX);

    // Real congestion burst (15% loss in Up) must still abort Up and bound inflight_longterm.
    b.loss(t + 20, del, 200_000, 30 * MSS);
    assert_eq!(b.mode, Mode::Down);
    assert!(b.too_high);
    assert!(b.bounds.inflight_longterm < 200_000);
    b.verify();
}

#[test]
fn congested_loss_and_bandwidth_drop_engage_shortterm_and_clean_rounds_decay_ambient() {
    // 1. Standing queue (RTT inflated > 1.125x min_rtt) must never learn ambient loss
    //    and must immediately apply short-term bounds.
    let mut b = Bbr::steady();
    b.mode = Mode::Cruise;
    b.probe_at = 60 * SECOND;
    b.max_bw = [2_000_000, 2_000_000];
    b.cwnd = 250_000;
    b.pacing_rate = b.rate(100);
    b.bounds = Bounds::UNBOUNDED;
    b.loss_round = 100_000;
    b.loss(500, 100_000, 200_000, 4 * MSS);
    let mut a = ack(600, 100_000, 196_000, 196_000);
    a.sample.rtt = Some(ms(150));
    a.srtt = ms(150);
    b.on_ack(&a);
    assert_eq!(b.ambient_loss_ppm, 0);
    assert!(b.bounds.bw_shortterm < u64::MAX);
    assert!(b.bounds.inflight_shortterm < u32::MAX);

    // 2. Real bandwidth drop without queue (unbuffered policer) still engages short-term bounds
    //    even after ambient loss was previously learned, and clean rounds decay ambient back to 0.
    let mut b = Bbr::steady();
    b.mode = Mode::Cruise;
    b.probe_at = 60 * SECOND;
    b.max_bw = [2_000_000, 2_000_000];
    b.cwnd = 250_000;
    b.pacing_rate = b.rate(100);
    b.ambient_loss_ppm = 20_000;
    b.loss_round = 100_000;
    b.loss(500, 100_000, 200_000, 4 * MSS);
    let a = ack(600, 100_000, 100_000, 100_000); // 1 MB/s = 50% of max_bw
    b.on_ack(&a);
    assert!(b.bounds.bw_shortterm < u64::MAX);
    assert!(b.bounds.inflight_shortterm < u32::MAX);

    let before = b.ambient_loss_ppm;
    let mut del = 200_000u64;
    let mut t = 600u64;
    for _ in 0..20 {
        t += 100;
        b.step(t, del, 100_000, 100_000);
        del += 100_000;
    }
    assert!(
        b.ambient_loss_ppm < before / 10,
        "ambient_loss_ppm did not decay: before={before} after={}",
        b.ambient_loss_ppm
    );
    b.verify();
}
