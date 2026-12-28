//! Deterministic BBRv3 vs CUBIC simulation suite (spec §7).
//!
//! Tier 1: quantitative assertions over all 10 path classes, short/long flows, ProbeRTT cycling,
//! multi-BBR convergence, CUBIC+BBR shared bottleneck fairness, and heterogeneous-RTT competition.
//! Tier 2 (`run_full_matrix`, via `bbr_full_matrix`): full spec §7 Markdown comparison report.

use crate::sim::app::{Plan, Role, jain};
use crate::sim::engine::{Host, Outcome, Sim, SimConfig, epoch};
use crate::sim::extra::Fleet;
use crate::sim::honk::HonkHost;
use crate::sim::honk_server::{HonkServerHost, ServerOpts};
use crate::sim::link::LinkConfig;
use crate::sim::smol::{Family, SmolConfig};
use crate::sim::{self, bdp_bytes};
use honk_netstack::CongestionControl::{self, Bbr, Cubic};
use honk_netstack::TcpStats;
use std::net::IpAddr;
use std::time::Duration;

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;
const SEED: u64 = 0xB3B3_0003_2026_0001;
const fn sec(s: u64) -> Duration {
    Duration::from_secs(s)
}
const fn ms(m: u64) -> Duration {
    Duration::from_millis(m)
}

#[derive(Clone, Debug)]
struct BbrMetrics {
    goodput_mbps: f64,
    utilization_pct: f64,
    rtt: [f64; 3],
    extra: [f64; 4],
    infl: [f64; 2],
    retrans_bytes: u64,
    spurious_retrans: u64,
    rto_count: u64,
    pacing_mbps: f64,
    est_bw_mbps: f64,
    inflight_bdp: f64,
    jain: f64,
    elapsed: Duration,
    dropped_queue: u64,
    min_rtt_ms: f64,
    probe_rtt_dips: usize,
}

#[derive(Clone, Debug)]
struct CompMetrics {
    metrics: BbrMetrics,
    overlap_mbps: Vec<f64>,
    flows: Vec<[f64; 7]>,
    overlap_jain: f64,
    overlap_util_pct: f64,
}

#[derive(Clone, Copy)]
enum Path {
    Lan,
    Home,
    CrossBorder,
    WeakNet,
    VeryWeak,
    DeepQueue,
    ShallowQueue,
    PureReorder,
    AckCompress,
}

impl Path {
    fn cfg(self, seed: u64) -> SimConfig {
        use Path::*;
        match self {
            Lan => path_bdp(seed, 1_000_000_000, ms(1), 0.0, 2, 1),
            Home => path_bdp(seed, 100_000_000, ms(20), 0.0, 2, 1),
            CrossBorder => path_bdp(seed, 100_000_000, ms(150), 0.001, 2, 1),
            WeakNet => path_bdp(seed, 100_000_000, ms(40), 0.02, 2, 1),
            VeryWeak => path_bdp(seed, 50_000_000, ms(150), 0.03, 2, 1),
            DeepQueue => path_bdp(seed, 100_000_000, ms(40), 0.0, 10, 1),
            ShallowQueue => path_bdp(seed, 100_000_000, ms(40), 0.0, 1, 2),
            PureReorder => {
                let mut c = path_bdp(seed, 100_000_000, ms(40), 0.0, 2, 1);
                (c.a_to_b.reorder, c.a_to_b.reorder_hold) = (0.05, ms(15));
                c
            }
            AckCompress => {
                let mut c = path_bdp(seed, 100_000_000, ms(80), 0.0, 2, 1);
                c.b_to_a.rx_batch_ms = 25;
                c
            }
        }
    }

    fn meta(self) -> (&'static str, u64, usize, usize, [u64; 4]) {
        use Path::*;
        let (m, cb) = ([0, 60, 60, 50], [240, 180, 120, 100]);
        match self {
            Lan => ("LAN (1G/1ms/0%)", 101, 64, 2, [30, 30, 30, 20]),
            Home => ("Home (100M/20ms/0%)", 102, 32, 2, [60, 60, 60, 25]),
            CrossBorder => ("Cross-border (100M/150ms/0.1%)", 103, 32, 4, cb),
            WeakNet => ("Weak net (100M/40ms/2%)", 104, 24, 2, [0, 240, 120, 50]),
            VeryWeak => ("Very weak (50M/150ms/3%)", 105, 12, 2, [0, 600, 180, 100]),
            DeepQueue => ("Deep queue (100M/40ms/10xBDP)", 107, 48, 8, m),
            ShallowQueue => ("Shallow queue (100M/40ms/0.5xBDP)", 108, 48, 2, m),
            PureReorder => ("Pure reorder (100M/40ms/5%x15ms)", 109, 32, 2, m),
            AckCompress => ("ACK compress (100M/80ms/25ms)", 110, 32, 4, m),
        }
    }
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    sorted[(((sorted.len() - 1) as f64 * p).round() as usize).min(sorted.len() - 1)]
}

fn steady_median(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let mut s = vals[if vals.len() >= 5 { vals.len() / 5 } else { 0 }..].to_vec();
    s.sort_by(f64::total_cmp);
    pct(&s, 0.50)
}

fn cap_bps(cfg: &LinkConfig, el: Duration) -> f64 {
    let (tot, base) = (el.as_nanos(), cfg.rate_bps.unwrap_or(0) as f64);
    if cfg.rate_schedule.is_empty() || tot == 0 {
        return base;
    }
    let (mut rate, mut cur, mut w) = (base, 0u128, 0.0);
    for &(off, bps) in &cfg.rate_schedule {
        let t = off.as_nanos().min(tot);
        if t > cur {
            (w, cur) = (w + rate * (t - cur) as f64, t);
        }
        if off.as_nanos() <= tot {
            rate = bps as f64;
        } else {
            break;
        }
    }
    (w + rate * tot.saturating_sub(cur) as f64) / tot as f64
}

fn path_q(seed: u64, rate: u64, rtt: Duration, loss: f64, q: usize) -> SimConfig {
    let a = LinkConfig::new(rtt / 2)
        .rate(rate, q.max(1420))
        .loss(loss)
        .record_delays();
    let b = LinkConfig::new(rtt / 2)
        .rate(rate, bdp_bytes(rate, rtt).max(64 * KIB))
        .record_delays();
    SimConfig {
        seed,
        a_to_b: a,
        b_to_a: b,
        mtu: 1420,
    }
}

fn path_bdp(seed: u64, rate: u64, rtt: Duration, loss: f64, num: usize, den: usize) -> SimConfig {
    path_q(
        seed,
        rate,
        rtt,
        loss,
        (bdp_bytes(rate, rtt).max(1420) * num / den).max(1420),
    )
}

#[derive(Default)]
struct SampleLog {
    pacing: Vec<f64>,
    est_bw: Vec<f64>,
    inflight_bdp: Vec<f64>,
    min_rtt_ms: f64,
    probe_rtt_dips: usize,
    was_above: bool,
    last_dip: Option<Duration>,
}

impl SampleLog {
    fn record(&mut self, el: Duration, stats: &[TcpStats], bdp: f64) {
        if stats.is_empty() {
            return;
        }
        let (mut inf, mut cwnd, mut pacing, mut bw) = (0u64, 0u64, 0u64, 0u64);
        for st in stats {
            inf += u64::from(st.bytes_in_flight);
            cwnd += u64::from(st.cwnd);
            pacing = pacing.saturating_add(st.pacing_rate.unwrap_or(0));
            bw = bw.saturating_add(st.estimated_bw.unwrap_or(st.delivery_rate));
            if let Some(v) = st.min_rtt.map(|m| m.as_secs_f64() * 1e3)
                && (self.min_rtt_ms == 0.0 || v < self.min_rtt_ms)
            {
                self.min_rtt_ms = v;
            }
        }
        if pacing > 0 {
            self.pacing.push(pacing as f64 * 8.0 / 1e6);
        }
        if bw > 0 {
            self.est_bw.push(bw as f64 * 8.0 / 1e6);
        }
        if bdp > 0.0 {
            self.inflight_bdp.push(inf as f64 / bdp);
            let r = cwnd as f64 / bdp;
            if r >= 0.85 {
                self.was_above = true;
            } else if self.was_above
                && r <= 0.65
                && self.last_dip.is_none_or(|p| el.saturating_sub(p) >= sec(5))
            {
                self.probe_rtt_dips += 1;
                (self.was_above, self.last_dip) = (false, Some(el));
            }
        }
    }

    fn finish<A: Host, B: Host>(
        &self,
        s: &Sim<A, B>,
        cfg: &SimConfig,
        base: f64,
        gp_j: (f64, f64),
        rs: (u64, u64),
    ) -> BbrMetrics {
        let el = s.elapsed();
        let cap = cap_bps(&cfg.a_to_b, el) / 1e6;
        let (af, ar) = (s.a_to_b.transit_delays_us(), s.b_to_a.transit_delays_us());
        let (rtt, extra) = rtt_stats(af, ar, cfg, base);
        let (fwd, rev) = (s.a_to_b.stats(), s.b_to_a.stats());
        BbrMetrics {
            goodput_mbps: gp_j.0,
            utilization_pct: if cap > 0.0 { gp_j.0 / cap * 100.0 } else { 0.0 },
            rtt,
            extra,
            infl: [rtt[0] / base.max(1e-6), rtt[1] / base.max(1e-6)],
            retrans_bytes: fwd.wire.tcp_retrans_bytes + rev.wire.tcp_retrans_bytes,
            spurious_retrans: rs.1,
            rto_count: rs.0,
            pacing_mbps: steady_median(&self.pacing),
            est_bw_mbps: steady_median(&self.est_bw),
            inflight_bdp: steady_median(&self.inflight_bdp),
            jain: gp_j.1,
            elapsed: el,
            dropped_queue: fwd.dropped_queue,
            min_rtt_ms: self.min_rtt_ms,
            probe_rtt_dips: self.probe_rtt_dips,
        }
    }
}

fn rtt_stats(fwd: &[u32], rev: &[u32], cfg: &SimConfig, base: f64) -> ([f64; 3], [f64; 4]) {
    let ex = |us: &[u32], ow: Duration| {
        if us.is_empty() {
            return [0.0; 3];
        }
        let p = ow.as_micros().min(u128::from(u32::MAX)) as u32;
        let mut v: Vec<f64> = us
            .iter()
            .map(|&t| f64::from(t.saturating_sub(p)) / 1e3)
            .collect();
        v.sort_by(f64::total_cmp);
        [pct(&v, 0.50), pct(&v, 0.95), pct(&v, 0.99)]
    };
    let f = ex(fwd, cfg.a_to_b.delay);
    let r = if cfg.b_to_a.record_delays {
        ex(rev, cfg.b_to_a.delay)
    } else {
        [0.0; 3]
    };
    (
        [base + f[0] + r[0], base + f[1] + r[1], base + f[2] + r[2]],
        [f[0], f[1], r[0], r[1]],
    )
}

fn step_until<A: Host, B: Host>(
    s: &mut Sim<A, B>,
    bound: Duration,
    sample: Duration,
    mut done: impl FnMut(&Sim<A, B>) -> bool,
    mut on_sample: impl FnMut(&Sim<A, B>, Duration),
) -> bool {
    let (deadline, mut next) = (epoch() + bound, epoch() + sample);
    loop {
        let end = next.min(deadline);
        if s.run(end, &mut done) == Outcome::Stopped {
            return true;
        }
        on_sample(s, s.elapsed());
        if end >= deadline {
            return false;
        }
        next = end + sample;
    }
}

fn pair_stats(s: &Sim<HonkHost, HonkServerHost>, plan: &Plan, active: bool) -> Vec<TcpStats> {
    let mut out = Vec::new();
    for f in &s.a.app.flows {
        if (!active || f.sent < plan.client_bytes || !f.fin)
            && let Some(st) = s.a.io.stack.tcp_stats(f.id)
        {
            out.push(st);
        }
    }
    if plan.server_bytes > 0 {
        for f in &s.b.app.flows {
            if (!active || f.sent < plan.server_bytes || !f.fin)
                && let Some(st) = s.b.io.id(f.id).and_then(|id| s.b.io.stack.tcp_stats(id))
            {
                out.push(st);
            }
        }
    }
    out
}

fn run_one(
    cfg: &SimConfig,
    cc: CongestionControl,
    plan: Plan,
    buf: usize,
    b_s: u64,
    smp: u64,
) -> BbrMetrics {
    let rtt = cfg.a_to_b.delay + cfg.b_to_a.delay;
    let base = rtt.as_secs_f64() * 1e3;
    let a = HonkHost::with_cc(Family::V4, buf, plan.clone(), cc);
    let b = HonkServerHost::with_cc(Family::V4, buf, plan.clone(), None, cc);
    let (mut s, mut log) = (Sim::new(cfg, a, b), SampleLog::default());
    let done = |sim: &Sim<HonkHost, HonkServerHost>| sim.a.app.finished() && sim.b.app.finished();
    let tick = |sim: &Sim<HonkHost, HonkServerHost>, el| {
        let bdp = cap_bps(&cfg.a_to_b, el) * rtt.as_secs_f64() / 8.0;
        log.record(el, &pair_stats(sim, &plan, true), bdp);
    };
    assert!(
        step_until(&mut s, sec(b_s), ms(smp), done, tick),
        "timeout {b_s}s ({cc:?})"
    );
    let (st, el) = (pair_stats(&s, &plan, false), s.elapsed());
    if log.pacing.is_empty() && !st.is_empty() {
        log.record(el, &st, cap_bps(&cfg.a_to_b, el) * rtt.as_secs_f64() / 8.0);
    }
    let bpf = (plan.client_bytes + plan.server_bytes) as f64;
    let mut f_mbps = Vec::with_capacity(plan.flows);
    for i in 0..plan.flows {
        let (cf, sf) = (&s.a.app.flows[i], &s.b.app.flows[i]);
        let dt = cf.completed.unwrap().max(sf.completed.unwrap()) - cf.started;
        f_mbps.push(bpf * 8.0 / dt.as_secs_f64() / 1e6);
    }
    let gp = plan.total_bytes() as f64 * 8.0 / el.as_secs_f64() / 1e6;
    let rs = st.iter().fold((0, 0), |(r, sp), x| {
        (r + x.rto_count, sp + x.spurious_recoveries)
    });
    log.finish(&s, cfg, base, (gp, jain(&f_mbps)), rs)
}

fn run_pair(cfg: &SimConfig, plan: Plan, buf: usize, t: [u64; 3]) -> (BbrMetrics, BbrMetrics) {
    let c = run_one(cfg, Cubic, plan.clone(), buf, t[0], t[2]);
    (c, run_one(cfg, Bbr, plan, buf, t[1], t[2]))
}

fn up_pair(p: Path, tag: u64, mib: usize, buf: usize, t: [u64; 3]) -> (BbrMetrics, BbrMetrics) {
    run_pair(&p.cfg(SEED ^ tag), Plan::upload(mib * MIB), buf * MIB, t)
}

fn up_bbr(p: Path, tag: u64, mib: usize, buf: usize) -> BbrMetrics {
    let cfg = p.cfg(SEED ^ tag);
    run_one(&cfg, Bbr, Plan::upload(mib * MIB), buf * MIB, 30, 50)
}

fn run_smol(cfg: &SimConfig, plan: Plan, buf: usize, bound_s: u64) -> BbrMetrics {
    let base = (cfg.a_to_b.delay + cfg.b_to_a.delay).as_secs_f64() * 1e3;
    let mut s = sim::smoltcp_pair(cfg, &SmolConfig::buffers(buf), &plan);
    let m = sim::finish(&mut s, cfg.seed, sec(bound_s));
    let mut out = SampleLog::default().finish(&s, cfg, base, (m.goodput_mbps, m.jain), (0, 0));
    (out.retrans_bytes, out.min_rtt_ms, out.elapsed) = (m.retransmitted_bytes, base, m.completion);
    out
}

/// Returns `(metrics, [p1, p2, p3, p3_tail, p2_settled_p95_rtt_ms])`.
fn run_dynamic(
    cc: CongestionControl,
    hi: u64,
    lo: u64,
    loss: f64,
    ts: [u64; 3],
) -> (BbrMetrics, [f64; 5]) {
    let (rtt, t1, t2, end) = (ms(60), sec(ts[0]), sec(ts[1]), sec(ts[2]));
    let mut cfg = path_q(SEED ^ 0xD1A0, hi, rtt, loss, bdp_bytes(hi, rtt) * 3 / 2);
    cfg.a_to_b = cfg.a_to_b.with_rate_schedule(vec![(t1, lo), (t2, hi)]);
    let plan = Plan::upload(512 * MIB);
    let a = HonkHost::with_cc(Family::V4, 4 * MIB, plan.clone(), cc);
    let b = HonkServerHost::with_cc(Family::V4, 4 * MIB, plan.clone(), None, cc);
    let (mut s, mut log) = (Sim::new(&cfg, a, b), SampleLog::default());
    let (mut rx, mut idx) = ([None; 3], [None; 4]);
    let (t_set, t_tail) = (t1 + ms(1500), end.saturating_sub(sec(2)).max(t2));
    let tick = |sim: &Sim<HonkHost, HonkServerHost>, el| {
        let cur = sim.b.app.flows[0].received;
        let fl = sim.a_to_b.transit_delays_us().len();
        let rl = sim.b_to_a.transit_delays_us().len();
        if rx[0].is_none() && el >= t1 {
            rx[0] = Some(cur);
        }
        if idx[0].is_none() && el >= t_set {
            (idx[0], idx[2]) = (Some(fl), Some(rl));
        }
        if rx[1].is_none() && el >= t2 {
            (rx[1], idx[1], idx[3]) = (Some(cur), Some(fl), Some(rl));
        }
        if rx[2].is_none() && el >= t_tail {
            rx[2] = Some(cur);
        }
        let bdp = if el < t1 || el >= t2 { hi } else { lo } as f64 * 0.06 / 8.0;
        log.record(el, &pair_stats(sim, &plan, false), bdp);
    };
    step_until(&mut s, end, ms(50), |_| false, tick);
    let (rx_end, b1) = (s.b.app.flows[0].received, rx[0].unwrap_or(0));
    let (b2, bt) = (rx[1].unwrap_or(b1), rx[2].unwrap_or(rx[1].unwrap_or(b1)));
    let mbps = |b: usize, dt: Duration| b as f64 * 8.0 / dt.as_secs_f64().max(1e-6) / 1e6;
    fn sl(v: &[u32], a: Option<usize>, b: Option<usize>) -> &[u32] {
        &v[a.unwrap_or(0).min(v.len())..b.unwrap_or(v.len()).min(v.len())]
    }
    let (af, ar) = (s.a_to_b.transit_delays_us(), s.b_to_a.transit_delays_us());
    let p2_p95 = rtt_stats(sl(af, idx[0], idx[1]), sl(ar, idx[2], idx[3]), &cfg, 60.0).0[1];
    let st = s.a.io.stack.tcp_stats(s.a.app.flows[0].id).unwrap();
    let rs = (st.rto_count, st.spurious_recoveries);
    let m = log.finish(&s, &cfg, 60.0, (mbps(rx_end, end), 1.0), rs);
    let pg = [
        mbps(b1, t1),
        mbps(b2.saturating_sub(b1), t2 - t1),
        mbps(rx_end.saturating_sub(b2), end - t2),
        mbps(rx_end.saturating_sub(bt), end.saturating_sub(t_tail)),
        p2_p95,
    ];
    (m, pg)
}

fn c_stat(c: &Option<HonkHost>) -> Option<TcpStats> {
    c.as_ref()
        .and_then(|c| c.app.flows.first().and_then(|f| c.io.stack.tcp_stats(f.id)))
}

fn run_fleet(
    cfg: &SimConfig,
    ccs: &[CongestionControl],
    extra: &[Duration],
    stagger: Duration,
    buf: usize,
    win: [u64; 2],
) -> CompMetrics {
    let (warmup, dur) = (sec(win[0]), sec(win[1]));
    let base_rtt = cfg.a_to_b.delay + cfg.b_to_a.delay;
    let (n, cp) = (ccs.len(), Plan::upload(512 * MIB));
    let ip: IpAddr = Family::V4.address(Role::Server).into();
    let fleet = Fleet::new(&vec![1; n], ip, buf, &cp, stagger)
        .with_ccs(ccs.to_vec())
        .with_extra_rtt(extra.to_vec());
    let opts = ServerOpts {
        per_source: Some(1),
        ..Default::default()
    };
    let server = HonkServerHost::with(Family::V4, buf, Plan { flows: n, ..cp }, None, opts);
    let f_rtts: Vec<f64> = extra
        .iter()
        .map(|&ex| (base_rtt + ex).as_secs_f64())
        .collect();
    let mean_ms = f_rtts.iter().sum::<f64>() * 1e3 / n.max(1) as f64;
    let (mut s, mut log) = (Sim::new(cfg, fleet, server), SampleLog::default());
    let (mut norm_inf, mut rx0): (Vec<f64>, Option<Vec<usize>>) = (Vec::new(), None);
    let (mut f_srtt, mut f_min, mut f_inf) =
        (vec![Vec::new(); n], vec![0.0; n], vec![Vec::new(); n]);
    let tick = |sim: &Sim<Fleet, HonkServerHost>, el| {
        if rx0.is_none() && el >= warmup {
            rx0 = Some(sim.b.app.flows.iter().map(|f| f.received).collect());
        }
        let (rate, mut all, mut agg) = (cap_bps(&cfg.a_to_b, el), Vec::with_capacity(n), 0.0);
        for (k, c) in sim.a.clients.iter().enumerate() {
            let Some(st) = c_stat(c) else { continue };
            let r = f64::from(st.bytes_in_flight) / (rate * f_rtts[k] / 8.0).max(1.0);
            (agg, _) = (agg + r, f_inf[k].push(r));
            if let Some(sr) = st.srtt {
                f_srtt[k].push(sr.as_secs_f64() * 1e3);
            }
            if let Some(v) = st.min_rtt.map(|m| m.as_secs_f64() * 1e3)
                && (f_min[k] == 0.0 || v < f_min[k])
            {
                f_min[k] = v;
            }
            all.push(st);
        }
        if !all.is_empty() {
            norm_inf.push(agg);
        }
        log.record(el, &all, rate * (mean_ms / 1e3) / 8.0);
    };
    step_until(&mut s, dur, ms(50), |_| false, tick);
    let rx_start = rx0.unwrap_or_else(|| vec![0; n]);
    let ov_s = (dur - warmup).as_secs_f64();
    let (mut overlap_mbps, mut gp, mut rto, mut spur) = (Vec::with_capacity(n), 0.0, 0, 0);
    for i in 0..n {
        let rx = s.b.app.flows[i].received;
        overlap_mbps.push(rx.saturating_sub(rx_start[i]) as f64 * 8.0 / ov_s / 1e6);
        gp += rx as f64 * 8.0 / dur.as_secs_f64() / 1e6;
        if let Some(st) = c_stat(&s.a.clients[i]) {
            (rto, spur) = (rto + st.rto_count, spur + st.spurious_recoveries);
        }
    }
    let ov_jain = jain(&overlap_mbps);
    let mut metrics = log.finish(&s, cfg, mean_ms, (gp, ov_jain), (rto, spur));
    let (e50, e95) = (
        metrics.extra[0] + metrics.extra[2],
        metrics.extra[1] + metrics.extra[3],
    );
    let (mut flows, mut i50, mut i95) = (Vec::with_capacity(n), 0.0, 0.0);
    for i in 0..n {
        let fb = f_rtts[i] * 1e3;
        let (p50, p95) = ((fb + e50) / fb.max(1e-6), (fb + e95) / fb.max(1e-6));
        (i50, i95) = (i50 + p50, i95 + p95);
        flows.push([
            fb,
            f_min[i],
            steady_median(&f_srtt[i]),
            p50,
            p95,
            steady_median(&f_inf[i]),
            overlap_mbps[i],
        ]);
    }
    metrics.infl = [i50 / n.max(1) as f64, i95 / n.max(1) as f64];
    metrics.inflight_bdp = steady_median(&norm_inf);
    let overlap_util_pct =
        overlap_mbps.iter().sum::<f64>() / (cap_bps(&cfg.a_to_b, dur) / 1e6) * 100.0;
    CompMetrics {
        metrics,
        overlap_mbps,
        flows,
        overlap_jain: ov_jain,
        overlap_util_pct,
    }
}

fn run_shared(
    seed: u64,
    rate: u64,
    q: usize,
    buf: usize,
    win: [u64; 2],
    ccs: &[CongestionControl],
) -> (CompMetrics, f64, f64) {
    let cfg = path_bdp(seed, rate, ms(40), 0.0, q, 1);
    let comp = run_fleet(
        &cfg,
        ccs,
        &vec![Duration::ZERO; ccs.len()],
        Duration::ZERO,
        buf,
        win,
    );
    let (mut cm, mut bm) = (0.0, 0.0);
    for (&c, &r) in ccs.iter().zip(&comp.overlap_mbps) {
        if c == Cubic {
            cm += r;
        } else {
            bm += r;
        }
    }
    (comp, cm, bm)
}

fn print_header() {
    println!(
        "| Scenario | Stack/CC | Goodput (Mbps) | Util (%) | P50/P95/P99 RTT (ms) | RTT Infl (P50/P95) | Retrans (B) | Spurious | RTO | Pacing (Mbps) | Est BW (Mbps) | Inflight/BDP | Jain |"
    );
    println!("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
}

fn print_row(sc: &str, lbl: &str, m: &BbrMetrics) {
    let (r, i, gp, ut) = (m.rtt, m.infl, m.goodput_mbps, m.utilization_pct);
    let (rt, sp, rto, pa, bw, ib, j) = (
        m.retrans_bytes,
        m.spurious_retrans,
        m.rto_count,
        m.pacing_mbps,
        m.est_bw_mbps,
        m.inflight_bdp,
        m.jain,
    );
    println!(
        "| {sc} | {lbl} | {gp:.2} | {ut:.1}% | {:.2}/{:.2}/{:.2} | {:.2}x/{:.2}x | {rt} | {sp} | {rto} | {pa:.2} | {bw:.2} | {ib:.2} | {j:.3} |",
        r[0], r[1], r[2], i[0], i[1]
    );
}

fn delay_note(note: &str, c: &BbrMetrics, b: &BbrMetrics) {
    let (ce, be) = (c.extra, b.extra);
    println!(
        "\n<!-- {note}: CUBIC fwd={:.2}/{:.2} rev={:.2}/{:.2} | BBRv3 fwd={:.2}/{:.2} rev={:.2}/{:.2} -->\n",
        ce[0], ce[1], ce[2], ce[3], be[0], be[1], be[2], be[3],
    );
}

fn mcase(
    lbl: &str,
    cfg: &SimConfig,
    plan: Plan,
    buf: usize,
    t: [u64; 4],
) -> (BbrMetrics, BbrMetrics) {
    if t[0] > 0 {
        print_row(lbl, "smoltcp", &run_smol(cfg, plan.clone(), buf, t[0]));
    }
    let (c, b) = run_pair(cfg, plan, buf, [t[1], t[2], t[3]]);
    print_row(lbl, "honk CUBIC", &c);
    print_row(lbl, "honk BBRv3", &b);
    (c, b)
}

fn run_matrix_path(p: Path) {
    let (lbl, tag, mb, buf, t) = p.meta();
    let cfg = p.cfg(SEED ^ tag);
    let (c, b) = mcase(lbl, &cfg, Plan::upload(mb * MIB), buf * MIB, t);
    match p {
        Path::PureReorder => delay_note("Pure reorder extra delay (ms)", &c, &b),
        Path::AckCompress => delay_note("ACK compress extra delay (ms)", &c, &b),
        _ => {}
    }
}

// ============================================================================
// Tier 1: Fast Deterministic Assertion Tests (all 10 spec §7 paths + multi-flow)
// ============================================================================

#[test]
fn bbr_lan_high_utilization_zero_rto() {
    let (c, b) = up_pair(Path::Lan, 1, 12, 2, [10, 10, 10]);
    assert_eq!((c.rto_count, b.rto_count), (0, 0), "c={c:?} b={b:?}");
    assert!(c.utilization_pct >= 80.0 && b.utilization_pct >= 80.0 && b.rtt[1] < c.rtt[1]);
    assert!(
        b.min_rtt_ms > 0.0 && b.est_bw_mbps > 500.0 && b.pacing_mbps > 500.0 && c.pacing_mbps > 0.0
    );
}

#[test]
fn bbr_home_broadband_baseline_low_inflation() {
    let (c, b) = up_pair(Path::Home, 2, 24, 2, [20, 20, 25]);
    assert_eq!((c.rto_count, b.rto_count), (0, 0));
    assert!(c.utilization_pct >= 80.0 && b.utilization_pct >= 85.0);
    assert!(b.infl[0] <= 1.15 && b.infl[1] <= 2.1 && b.rtt[1] < c.rtt[1]);
}

#[test]
fn bbr_cross_border_high_bdp_beats_cubic() {
    let (c, b) = up_pair(Path::CrossBorder, 3, 24, 4, [120, 60, 100]);
    assert!(b.goodput_mbps > c.goodput_mbps * 4.0 && b.utilization_pct >= 35.0);
    assert!(b.spurious_retrans == 0 && b.rto_count <= 3);
}

#[test]
fn bbr_weak_net_two_percent_loss_beats_cubic() {
    let (c, b) = up_pair(Path::WeakNet, 4, 8, 2, [120, 60, 50]);
    assert!(b.goodput_mbps > c.goodput_mbps * 5.0 && b.utilization_pct >= 45.0);
    assert!(b.rto_count == 0 && b.spurious_retrans == 0 && b.retrans_bytes < (8 * MIB) as u64 / 10);
}

#[test]
fn bbr_very_weak_net_three_percent_loss_stays_stable() {
    let (c, b) = up_pair(Path::VeryWeak, 5, 4, 2, [300, 120, 100]);
    assert!(b.goodput_mbps > c.goodput_mbps * 5.0 && b.goodput_mbps >= 5.0);
    assert!(b.spurious_retrans == 0 && b.rto_count <= 3 && b.infl[1] <= 1.2);
}

#[test]
fn bbr_mobile_dynamic_bandwidth_adapts_down_and_up() {
    let (m, p) = run_dynamic(Bbr, 100_000_000, 10_000_000, 0.005, [2, 6, 18]);
    assert!(
        p[0] >= 55.0 && p[1] >= 6.0 && p[4] <= 150.0 && p[3] >= 14.0,
        "{p:?}"
    );
    assert!(m.spurious_retrans == 0 && m.rto_count <= 2, "{m:?}");
}

#[test]
fn bbr_lossless_dynamic_bandwidth_recovers_rate() {
    let (m, p) = run_dynamic(Bbr, 50_000_000, 5_000_000, 0.0, [2, 5, 10]);
    assert!(p[3] >= 38.0 && m.rto_count == 0, "{p:?} {m:?}");
}

#[test]
fn bbr_deep_queue_bufferbloat_cuts_tail_rtt_vs_cubic() {
    let (c, b) = up_pair(Path::DeepQueue, 7, 24, 8, [30, 30, 50]);
    assert!(b.utilization_pct >= 80.0 && b.rto_count == 0 && c.infl[1] >= 3.0);
    assert!(b.rtt[1] < c.rtt[1] * 0.45 && b.infl[1] <= 2.3);
}

#[test]
fn bbr_shallow_queue_congestion_bounds_inflight_and_retrans() {
    let b = up_bbr(Path::ShallowQueue, 8, 40, 2);
    assert!(b.dropped_queue > 0 && b.utilization_pct >= 68.0 && b.rto_count == 0);
    assert!(
        b.spurious_retrans == 0 && b.infl[0] <= 1.15 && b.retrans_bytes < (40 * MIB) as u64 / 20
    );
}

#[test]
fn bbr_pure_reordering_avoids_excessive_spurious_retrans() {
    let b = up_bbr(Path::PureReorder, 9, 16, 2);
    assert!(b.utilization_pct >= 75.0 && b.rto_count == 0);
    assert!(b.retrans_bytes < (16 * MIB) as u64 / 50 && b.spurious_retrans <= 4);
}

#[test]
fn bbr_ack_compression_preserves_rate_and_bounded_rtt() {
    let b = up_bbr(Path::AckCompress, 10, 32, 4);
    assert!(b.utilization_pct >= 65.0 && b.retrans_bytes == 0 && b.rto_count == 0);
    assert!(b.extra[0] <= 5.0 && b.extra[3] >= 15.0 && b.infl[0] <= 1.25 && b.infl[1] <= 2.65);
    assert!((85.0..=115.0).contains(&b.est_bw_mbps) && b.pacing_mbps >= 85.0);
}

#[test]
fn bbr_short_connections_do_not_regress_latency_vs_cubic() {
    let cfg = path_bdp(SEED ^ 11, 100_000_000, ms(40), 0.005, 2, 1);
    let plan = Plan {
        flows: 12,
        ..Plan::request_response(32 * KIB, 64 * KIB)
    };
    let (c, b) = run_pair(&cfg, plan, 512 * KIB, [30, 30, 20]);
    assert!(b.elapsed <= c.elapsed.mul_f64(1.25) + ms(100) && b.rto_count <= c.rto_count + 1);
}

#[test]
fn bbr_long_connection_60s_probe_rtt_cycling_no_drift() {
    let cfg = path_bdp(SEED ^ 12, 8_000_000, ms(40), 0.001, 2, 1);
    let b = run_one(&cfg, Bbr, Plan::upload(62 * MIB), MIB, 120, 50);
    assert!(b.elapsed >= sec(60) && b.utilization_pct >= 80.0 && b.probe_rtt_dips >= 5);
    assert!(
        b.infl[1] <= 2.2 && b.inflight_bdp <= 2.5 && b.rto_count == 0 && b.spurious_retrans == 0
    );
}

#[test]
fn bbr_multi_flow_8_and_staggered_convergence() {
    let cfg8 = path_bdp(SEED ^ 13, 100_000_000, ms(40), 0.0, 2, 1);
    let eight = run_one(&cfg8, Bbr, Plan::many_flow(8, 2 * MIB), MIB, 30, 50);
    assert!(eight.utilization_pct >= 80.0 && eight.jain >= 0.85 && eight.rto_count == 0);
    let cfg_s = path_bdp(SEED ^ 130, 25_000_000, ms(40), 0.0, 2, 1);
    let st = run_fleet(
        &cfg_s,
        &[Bbr; 4],
        &[Duration::ZERO; 4],
        ms(1500),
        MIB,
        [6, 12],
    );
    assert!(st.overlap_util_pct >= 80.0 && st.overlap_jain >= 0.80 && st.metrics.rto_count == 0);
}

#[test]
fn bbr_and_cubic_shared_bottleneck_does_not_starve_cubic() {
    let (cb, ccbb) = ([Cubic, Bbr], [Cubic, Cubic, Bbr, Bbr]);
    let chk = |lbl: &str, r: (CompMetrics, f64, f64), mc: f64, mb: f64| {
        let tot = (r.1 + r.2).max(1e-6);
        assert!(
            r.0.overlap_util_pct >= 85.0 && r.0.metrics.rto_count == 0,
            "{lbl}: {:?}",
            r.0
        );
        assert!(
            r.1 / tot >= mc && r.2 / tot >= mb,
            "{lbl}: C={:.2} B={:.2}",
            r.1,
            r.2
        );
    };
    let r1 = run_shared(SEED ^ 14 ^ 1, 100_000_000, 1, 2 * MIB, [2, 8], &cb);
    let r2 = run_shared(SEED ^ 14 ^ 2, 100_000_000, 2, 4 * MIB, [2, 8], &cb);
    let r3 = run_shared(SEED ^ 140, 25_000_000, 4, 2 * MIB, [11, 18], &ccbb);
    chk("1+1@1", r1, 0.30, 0.25);
    chk("1+1@2", r2, 0.30, 0.25);
    chk("2+2@4", r3, 0.25, 0.20);
}

#[test]
fn bbr_heterogeneous_rtt_competing_flows_no_starvation() {
    let (cfg, extra) = (
        path_q(SEED ^ 15, 100_000_000, ms(20), 0.0, MIB),
        [Duration::ZERO, ms(80)],
    );
    for &(lbl, ccs, min_s) in &[
        ("B20/B100", [Bbr, Bbr], 0.15),
        ("C20/B100", [Cubic, Bbr], 0.10),
    ] {
        let c = run_fleet(&cfg, &ccs, &extra, Duration::ZERO, 4 * MIB, [2, 8]);
        let share =
            c.overlap_mbps[0].min(c.overlap_mbps[1]) / c.overlap_mbps.iter().sum::<f64>().max(1e-6);
        assert!(
            c.overlap_util_pct >= 85.0 && c.metrics.rto_count == 0 && share >= min_s,
            "{lbl}: {c:?}"
        );
    }
}

#[test]
fn bbr_coarse_timer_half_percent_loss_no_decay() {
    struct CoarseHost(HonkHost);
    impl Host for CoarseHost {
        fn receive(&mut self, now: std::time::Instant, pkt: &[u8]) {
            self.0.receive(now, pkt);
        }
        fn poll_transmit(&mut self, now: std::time::Instant, out: &mut [u8]) -> Option<usize> {
            self.0.poll_transmit(now, out)
        }
        fn poll_timeout(&self) -> Option<std::time::Instant> {
            let t = self.0.poll_timeout()?;
            let ns = t.saturating_duration_since(epoch()).as_nanos() as u64;
            Some(epoch() + Duration::from_nanos(ns.div_ceil(1_000_000) * 1_000_000))
        }
        fn handle_timeout(&mut self, now: std::time::Instant) {
            self.0.handle_timeout(now);
        }
        fn poll_app(&mut self, now: std::time::Instant) {
            self.0.poll_app(now);
        }
    }
    let mut cfg = path_bdp(SEED ^ 16, 60_000_000, ms(40), 0.005, 2, 1);
    (cfg.b_to_a.loss, cfg.b_to_a.rx_batch_ms) = (0.005, 1);
    let plan = Plan::upload(256 * MIB);
    let a = CoarseHost(HonkHost::with_cc(Family::V4, 4 * MIB, plan.clone(), Bbr));
    let b = HonkServerHost::with_cc(Family::V4, 4 * MIB, plan, None, Bbr);
    let mut s = Sim::new(&cfg, a, b);
    let (mut q_rx, mut prev) = ([0usize; 4], 0usize);
    for (i, slot) in q_rx.iter_mut().enumerate() {
        s.run(epoch() + sec((i as u64 + 1) * 5), |_| false);
        let cur = s.b.app.flows[0].received;
        *slot = cur - prev;
        prev = cur;
    }
    let q: Vec<f64> = q_rx.iter().map(|&b| b as f64 * 8.0 / 5.0 / 1e6).collect();
    let overall = prev as f64 * 8.0 / 20.0 / 1e6;
    assert!(
        overall >= 35.0 && q[3] >= q[0] * 0.75,
        "coarse 1ms timer 0.5% loss decayed: overall={overall:.2} Mbps q={q:.2?}"
    );
}

fn bbr_upload(cfg: &SimConfig) -> Sim<HonkHost, HonkServerHost> {
    let plan = Plan::upload(512 * MIB);
    Sim::new(
        cfg,
        HonkHost::with_cc(Family::V4, 4 * MIB, plan.clone(), Bbr),
        HonkServerHost::with_cc(Family::V4, 4 * MIB, plan, None, Bbr),
    )
}

#[test]
fn bbr_sustained_two_percent_iid_loss_no_collapse() {
    let mut cfg = path_q(SEED ^ 17, 60_000_000, ms(40), 0.02, 384 * 1420);
    cfg.b_to_a.loss = 0.02;
    let mut s = bbr_upload(&cfg);
    let mut prev = 0usize;
    let mut bins = Vec::with_capacity(6);
    for step in 1..=6 {
        s.run(epoch() + sec(step * 10), |_| false);
        let cur = s.b.app.flows[0].received;
        bins.push((cur - prev) as f64 * 8.0 / 10.0 / 1e6);
        prev = cur;
    }
    let first_half: f64 = bins[..3].iter().sum::<f64>() / 3.0;
    let second_half: f64 = bins[3..].iter().sum::<f64>() / 3.0;
    let overall = prev as f64 * 8.0 / 60.0 / 1e6;
    let st = s.a.io.stack.tcp_stats(s.a.app.flows[0].id).unwrap();
    assert!(
        second_half >= 40.0 && overall >= 42.0 && st.rto_count == 0,
        "2% IID loss collapsed: overall={overall:.2} first30={first_half:.2} second30={second_half:.2} bins={bins:.2?} rto={}",
        st.rto_count
    );
}

#[test]
fn bbr_step_bandwidth_drop_converges_cleanly() {
    let cfg = {
        let mut c = path_q(SEED ^ 18, 60_000_000, ms(40), 0.0, 384 * 1420);
        c.a_to_b = c.a_to_b.with_rate_schedule(vec![(sec(25), 30_000_000)]);
        c
    };
    let mut s = bbr_upload(&cfg);
    s.run(epoch() + sec(25), |_| false);
    let b1 = s.b.app.flows[0].received;
    s.run(epoch() + sec(30), |_| false);
    let b_mid = s.b.app.flows[0].received;
    s.run(epoch() + sec(60), |_| false);
    let b2 = s.b.app.flows[0].received;
    let pre = b1 as f64 * 8.0 / 25.0 / 1e6;
    let post = (b2 - b_mid) as f64 * 8.0 / 30.0 / 1e6;
    let st = s.a.io.stack.tcp_stats(s.a.app.flows[0].id).unwrap();
    let srtt_ms = st.srtt.unwrap_or_default().as_secs_f64() * 1e3;
    assert!(
        pre >= 52.0 && (26.0..=30.0).contains(&post) && srtt_ms <= 46.0 && st.rto_count == 0,
        "60->30 step failed: pre={pre:.2} post={post:.2} srtt={srtt_ms:.1}ms rto={} qdrop={}",
        st.rto_count,
        s.a_to_b.stats.dropped_queue
    );
}

#[test]
fn bbr_step_down_after_sustained_iid_loss() {
    // One high-rate BDP of buffering becomes two after the step. Keep both loss streams live.
    let mut cfg = path_bdp(SEED ^ 17, 60_000_000, ms(40), 0.02, 1, 1);
    cfg.b_to_a.loss = 0.02;
    cfg.a_to_b = cfg.a_to_b.with_rate_schedule(vec![(sec(25), 30_000_000)]);
    let mut s = bbr_upload(&cfg);
    let ten_sec_mbps = |bytes: usize| bytes as f64 * 8.0 / 10.0 / 1e6;
    let estimate_mbps = |st: &TcpStats| st.estimated_bw.unwrap() as f64 * 8.0 / 1e6;
    s.run(epoch() + sec(15), |_| false);
    let id = s.a.app.flows[0].id;
    let warm = s.b.app.flows[0].received;
    s.run(epoch() + sec(25), |_| false);
    let at_step = s.b.app.flows[0].received;
    let pre = ten_sec_mbps(at_step - warm);
    let losses = s.a_to_b.stats.dropped_loss;
    let before = s.a.io.stack.tcp_stats(id).unwrap();
    let high = estimate_mbps(&before);
    assert!(
        pre >= 40.0 && high >= 40.0 && losses >= 1000,
        "pre={pre:.2} estimate={high:.2} Mbps losses={losses}"
    );

    // A saturated link alone can cap goodput. Check the sender and the queue as well.
    s.run(epoch() + sec(30), |_| false);
    let mut rx = s.b.app.flows[0].received;
    let fwd = s.a_to_b.transit_delays_us().len();
    let rev = s.b_to_a.transit_delays_us().len();
    let drops = s.a_to_b.stats.dropped_queue;
    for end in [40, 50, 60] {
        s.run(epoch() + sec(end), |_| false);
        let next = s.b.app.flows[0].received;
        let post = ten_sec_mbps(next - rx);
        let st = s.a.io.stack.tcp_stats(id).unwrap();
        let estimate = estimate_mbps(&st);
        assert!(
            (24.0..=30.0).contains(&post) && (20.0..=33.0).contains(&estimate),
            "t={end}s post={post:.2} estimate={estimate:.2} Mbps"
        );
        rx = next;
    }
    let st = s.a.io.stack.tcp_stats(id).unwrap();
    let retrans = st.retrans_bytes - before.retrans_bytes;
    // Use the shallow/deep queue inflation budgets on settled packets only.
    let (rtt, _) = rtt_stats(
        &s.a_to_b.transit_delays_us()[fwd..],
        &s.b_to_a.transit_delays_us()[rev..],
        &cfg,
        40.0,
    );
    assert_eq!(s.a_to_b.stats.dropped_queue, drops);
    assert!(rtt[0] <= 40.0 * 1.15 && rtt[1] <= 40.0 * 2.3, "{rtt:?}");
    assert!(retrans * 20 <= (rx - at_step) as u64, "retrans={retrans}");
    assert_eq!(st.rto_count, 0);
}

// ============================================================================
// Tier 2: Full Spec §7 Matrix Report (invoked by root `bbr_full_matrix`)
// ============================================================================

pub fn run_full_matrix() {
    use Path::*;
    println!("# honk-netstack BBRv3 vs CUBIC Simulation Matrix (Spec §7)\n");
    println!("## Part 1: 10 Path Classes (Single Flow)\n");
    print_header();
    for p in [Lan, Home, CrossBorder, WeakNet, VeryWeak] {
        run_matrix_path(p);
    }
    let (mc, cp) = run_dynamic(Cubic, 100_000_000, 10_000_000, 0.005, [2, 6, 18]);
    let (mb, bp) = run_dynamic(Bbr, 100_000_000, 10_000_000, 0.005, [2, 6, 18]);
    print_row("Mobile dyn (100->10->100M/60ms/0.5%)", "honk CUBIC", &mc);
    print_row("Mobile dyn (100->10->100M/60ms/0.5%)", "honk BBRv3", &mb);
    println!(
        "\n<!-- Mobile dynamic phases (0.5% loss): CUBIC [{:.1} / {:.1} / {:.1} (tail {:.1}) Mbps, P2 settled P95={:.1}ms] | BBRv3 [{:.1} / {:.1} / {:.1} (tail {:.1}) Mbps, P2 settled P95={:.1}ms] -->\n",
        cp[0], cp[1], cp[2], cp[3], cp[4], bp[0], bp[1], bp[2], bp[3], bp[4],
    );
    for p in [DeepQueue, ShallowQueue, PureReorder, AckCompress] {
        run_matrix_path(p);
    }

    println!("\n## Part 2: Multi-Flow, Short/Long & Fairness Suite\n");
    print_header();
    let base = path_bdp(SEED ^ 201, 100_000_000, ms(40), 0.0, 2, 1);
    let c64 = path_bdp(SEED ^ 202, 100_000_000, ms(40), 0.0, 4, 1);
    let csh = path_bdp(SEED ^ 203, 100_000_000, ms(40), 0.005, 2, 1);
    let clg = path_bdp(SEED ^ 204, 20_000_000, ms(40), 0.001, 2, 1);
    let p_sh = Plan {
        flows: 16,
        ..Plan::request_response(32 * KIB, 64 * KIB)
    };
    let (p1, p8, p64, plg) = (
        Plan::upload(32 * MIB),
        Plan::many_flow(8, 4 * MIB),
        Plan::many_flow(64, MIB),
        Plan::upload(155 * MIB),
    );
    mcase("1-flow (100M/40ms/0%)", &base, p1, 2 * MIB, [0, 60, 60, 50]);
    mcase("8-flow (100M/40ms/0%)", &base, p8, MIB, [0, 60, 60, 50]);
    mcase(
        "64-flow (100M/40ms/0%)",
        &c64,
        p64,
        512 * KIB,
        [0, 120, 120, 100],
    );
    let (cs, bs) = mcase(
        "Short 16x(32K/64K,0.5%)",
        &csh,
        p_sh,
        512 * KIB,
        [0, 30, 30, 20],
    );
    delay_note(
        "Short bidir extra delay (ms, client+server stats)",
        &cs,
        &bs,
    );
    let (cl, bl) = mcase(
        "Long >=60s (20M/40ms/0.1%)",
        &clg,
        plg,
        2 * MIB,
        [0, 180, 180, 50],
    );
    let (ce, be, dips) = (
        cl.elapsed.as_secs_f64(),
        bl.elapsed.as_secs_f64(),
        bl.probe_rtt_dips,
    );
    println!(
        "\n<!-- Long >=60s details: CUBIC elapsed={ce:.1}s | BBRv3 elapsed={be:.1}s, probe_rtt_dips={dips} -->\n"
    );

    let stag = run_fleet(
        &base,
        &[Bbr; 4],
        &[Duration::ZERO; 4],
        sec(2),
        2 * MIB,
        [8, 20],
    );
    print_row("Multi-BBR 4x staggered", "4x BBRv3", &stag.metrics);
    println!(
        "\n<!-- Multi-BBR 4x staggered overlap Mbps: {:?} (Jain={:.3}, util={:.1}%) -->\n",
        stag.overlap_mbps, stag.overlap_jain, stag.overlap_util_pct
    );

    let (cb, ccbb) = ([Cubic, Bbr], [Cubic, Cubic, Bbr, Bbr]);
    for (lbl, q, win, ccs) in [
        ("Shared 1C+1B (1xBDP)", 1usize, [3, 20], &cb[..]),
        ("Shared 1C+1B (2xBDP)", 2, [3, 20], &cb[..]),
        ("Shared 2C+2B (4xBDP)", 4, [11, 24], &ccbb[..]),
    ] {
        let (comp, cm, bm) = run_shared(SEED ^ 210 ^ q as u64, 100_000_000, q, 4 * MIB, win, ccs);
        print_row(lbl, &format!("C={cm:.1}/B={bm:.1}M"), &comp.metrics);
    }

    let (hcfg, extra) = (
        path_q(SEED ^ 220, 100_000_000, ms(20), 0.0, MIB),
        [Duration::ZERO, ms(80)],
    );
    for &(ccs, p0, p1, tag) in &[
        ([Bbr, Bbr], "B20", "B100", "Hetero B20 vs B100"),
        ([Cubic, Bbr], "C20", "B100", "Hetero C20 vs B100"),
    ] {
        let c = run_fleet(&hcfg, &ccs, &extra, Duration::ZERO, 4 * MIB, [3, 20]);
        print_row(
            "Hetero RTT 20ms vs 100ms",
            &format!(
                "{p0}={:.1}/{p1}={:.1}M",
                c.overlap_mbps[0], c.overlap_mbps[1]
            ),
            &c.metrics,
        );
        let (a, b) = (c.flows[0], c.flows[1]);
        println!(
            "\n<!-- {tag} per-flow: f0(base={:.0}ms min={:.1}ms srtt={:.1}ms infl={:.2}x/{:.2}x inflight/BDP={:.2} rate={:.1}M) | f1(base={:.0}ms min={:.1}ms srtt={:.1}ms infl={:.2}x/{:.2}x inflight/BDP={:.2} rate={:.1}M) -->\n",
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], b[0], b[1], b[2], b[3], b[4], b[5], b[6],
        );
    }
}
