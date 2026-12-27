//! The per-mode chunk size with the v2 memory model intact: funded floors, admission, window
//! commitment, idle flows holding nothing.

use std::net::SocketAddr;
use std::time::Instant;

use crate::offload_common::*;
use honk_netstack::wire::tcp::{ACK, SYN};
use honk_netstack::{AcceptOpts, Config, DropReason, FlowId, Rx, Stack, StreamError, TcpState};

fn client_n(i: usize) -> SocketAddr {
    format!(
        "10.{}.{}.{}:{}",
        i / 60_000,
        (i / 200) % 250,
        2 + i % 200,
        40_000 + i % 5000
    )
    .parse()
    .unwrap()
}

/// SYNs from `n` distinct clients; accepted ones are returned. Nothing else happens.
fn syns(stack: &mut Stack, n: usize, accept: bool) -> Vec<(FlowId, SocketAddr)> {
    let now = Instant::now();
    let mut flows = Vec::new();
    for i in 0..n {
        let c = client_n(i);
        let syn = build(c, addr(DST), 1000, 0, SYN, opts_syn(1460), &[]);
        stack.receive(now, &syn);
        if let Some(info) = stack.poll_accept() {
            if accept {
                stack.tcp_accept(info.id, AcceptOpts::default()).unwrap();
            }
            flows.push((info.id, c));
        }
    }
    flows
}

fn with_chunk(chunk: Option<usize>, limit: usize) -> Config {
    let mut cfg = transparent();
    cfg.tcp_chunk = chunk;
    cfg.memory_limit = limit;
    cfg.max_flows = 4096;
    cfg.half_open_max = 4096;
    cfg.half_open_per_source = 4096;
    cfg
}

/// What one admitted TCP flow is charged at admission, read off a SYN-only flow.
fn floor_of(chunk: Option<usize>) -> usize {
    let mut s = Stack::new(with_chunk(chunk, 1 << 30), Instant::now());
    assert_eq!(syns(&mut s, 1, false).len(), 1);
    s.stats().memory_committed
}

#[test]
fn chunk_size_defaults_follow_the_mode() {
    assert_eq!(
        Config::new([0; 32]).chunk(),
        16 * 1024,
        "endpoint keeps 16 KiB"
    );
    assert_eq!(
        transparent().chunk(),
        4 * 1024,
        "transparent defaults to 4 KiB"
    );
    let mut cfg = transparent();
    for (set, want) in [
        (Some(1), 4096),
        (Some(8192), 8192),
        (Some(1 << 20), 65536),
        (Some(16384), 16384),
        (None, 4096),
    ] {
        cfg.tcp_chunk = set;
        assert_eq!(cfg.chunk(), want);
    }
    let mut cfg = Config::new([0; 32]);
    cfg.tcp_chunk = Some(4096);
    assert_eq!(cfg.chunk(), 4096, "an endpoint may opt into small chunks");
}

#[test]
fn the_transparent_floor_is_about_nine_kib_and_scales_with_the_chunk() {
    let f4 = floor_of(None);
    let f16 = floor_of(Some(16 * 1024));
    assert!(
        (2 * 4096..10 * 1024).contains(&f4),
        "two 4 KiB chunks plus the descriptor floor: {f4}"
    );
    assert_eq!(
        f16 - f4,
        2 * (16 * 1024 - 4096),
        "only the two chunks scale"
    );
    assert_eq!(floor_of(Some(4096)), f4);
}

#[test]
fn admission_stops_exactly_at_the_funded_floors() {
    let f4 = floor_of(None);
    let f16 = floor_of(Some(16 * 1024));
    let limit = 10 * f4 + f4 / 2;
    for (chunk, floor) in [(None, f4), (Some(16 * 1024), f16)] {
        let mut s = Stack::new(with_chunk(chunk, limit), Instant::now());
        let flows = syns(&mut s, 40, true);
        assert_eq!(flows.len(), limit / floor, "chunk {chunk:?}");
        let st = s.stats();
        assert_eq!(
            st.drops[DropReason::Capacity as usize],
            (40 - flows.len()) as u64
        );
        assert!(st.memory_committed <= limit);
        assert!(st.memory_committed >= flows.len() * floor);
    }
    // Endpoint mode: the same arithmetic with 16 KiB chunks, as before.
    let mut cfg = Config::new([5; 32]);
    cfg.local_v4 = Some("10.0.0.2".parse().unwrap());
    cfg.memory_limit = 7 * f16 + 100;
    let mut s = Stack::new(cfg, Instant::now());
    let mut n = 0;
    while s
        .tcp_connect(Instant::now(), addr(&format!("203.0.113.{}:443", 1 + n)))
        .is_ok()
    {
        n += 1;
        assert!(n < 100);
    }
    assert_eq!(n, 7);
}

/// A flow whose handshake is complete.
fn established(s: &mut Stack, c: SocketAddr, isn: u32, now: Instant) -> (FlowId, u32, u32, u8) {
    let syn = build(c, addr(DST), isn, 0, SYN, opts_syn(1460), &[]);
    s.receive(now, &syn);
    let info = s.poll_accept().unwrap();
    s.tcp_accept(info.id, AcceptOpts::default()).unwrap();
    let mut buf = [0u8; 2000];
    let n = s.poll_transmit(now, &mut buf).unwrap();
    let synack = decode(&buf[..n]);
    let (snd, tsval) = (
        synack.h.seq.wrapping_add(1),
        synack.h.options.timestamps.unwrap().0,
    );
    let o = honk_netstack::wire::tcp::Options {
        timestamps: Some((5001, tsval)),
        ..Default::default()
    };
    let ack = build(c, addr(DST), isn + 1, snd, ACK, o, &[]);
    assert_eq!(s.receive(now + ms(1), &ack), Rx::Consumed);
    assert_eq!(s.tcp_state(info.id), Some(TcpState::Established));
    (info.id, snd, tsval, synack.h.options.wscale.unwrap())
}

#[test]
fn idle_flows_hold_no_chunks() {
    for (chunk, want_max) in [(None, 4096), (Some(16 * 1024), 16 * 1024)] {
        let mut s = Stack::new(with_chunk(chunk, 256 << 20), Instant::now());
        let now = Instant::now();
        for i in 0..50 {
            let (id, snd, echo, _) = established(&mut s, client_n(i), 1000, now);
            let options = honk_netstack::wire::tcp::Options {
                timestamps: Some((5002, echo)),
                ..Default::default()
            };
            let packet = build(client_n(i), addr(DST), 1001, snd, ACK, options, &[9; 100]);
            assert_eq!(s.receive(now + ms(2), &packet), Rx::Consumed);
            let mut out = [0; 100];
            assert_eq!(s.tcp_read(id, &mut out), Ok(100));
            assert_eq!(out, [9; 100]);
            let mut packet = [0; 2000];
            while s.poll_transmit(now + ms(2), &mut packet).is_some() {}
        }
        let st = s.stats();
        assert_eq!(st.flows, 50);
        assert!(
            st.memory_allocated <= want_max,
            "50 idle flows own no buffer, only the pool's one spare chunk: {} with chunk {chunk:?}",
            st.memory_allocated
        );
        assert!(
            st.memory_committed > 50 * floor_of(chunk),
            "windows are committed"
        );
        assert!(st.memory_committed <= 256 << 20);
    }
}

#[test]
fn the_floor_alone_keeps_both_directions_moving() {
    // Memory for exactly three floors and nothing to share: every flow gets one chunk each way.
    let f = floor_of(None);
    let mut s = Stack::new(with_chunk(None, 3 * f), Instant::now());
    let mut now = Instant::now();
    let c = client_n(0);
    let (id, mut snd, tsval, _) = established(&mut s, c, 1000, now);
    let st = s.tcp_stats(id).unwrap();
    assert_eq!(st.receive_committed, 4096, "one chunk, no shared memory");
    assert!(st.receive_window <= 4096);
    let mut seq = 1001u32;
    let mut ts = 5001;
    let mut received = Vec::new();
    let mut buf = vec![0u8; 20_000];
    for round in 0..10 {
        now += ms(1);
        // 4096 bytes in three segments fill the window exactly; more would be cut off.
        let data = pattern(4096 + 500, round);
        for part in [&data[..1368], &data[1368..2736], &data[2736..]] {
            ts += 1;
            let o = honk_netstack::wire::tcp::Options {
                timestamps: Some((ts, tsval)),
                ..Default::default()
            };
            let p = build(c, addr(DST), seq, snd, ACK, o, part);
            let accepted_before = s.tcp_stats(id).unwrap().receive_window as usize;
            s.receive(now, &p);
            let take = part.len().min(accepted_before);
            seq = seq.wrapping_add(take as u32);
            if take < part.len() {
                break;
            }
        }
        let n = s.tcp_read(id, &mut buf).expect("the floor makes progress");
        assert!(n > 0, "no progress in round {round}");
        received.extend_from_slice(&buf[..n]);
        assert!(n <= 4096, "never more than the floor's chunk: {n}");
        let st = s.tcp_stats(id).unwrap();
        assert!(st.receive_window as usize <= st.receive_committed);
        assert!(s.stats().memory_committed <= 3 * f);
        // Drain the ACK so the window update goes out and the next round has room.
        let mut out = [0u8; 2000];
        while s.poll_transmit(now, &mut out).is_some() {}
    }
    assert!(received.len() >= 10 * 4000, "{}", received.len());

    // TX: one chunk accepted at a time, then acknowledged, ten times over.
    let payload = pattern(100_000, 9);
    let mut total = 0;
    for _ in 0..10 {
        now += ms(1);
        let n = s.tcp_write(id, &payload[total..]).unwrap();
        assert_eq!(
            n, 4096,
            "the floor's chunk and nothing from the shared pool"
        );
        assert_eq!(
            s.tcp_write(id, &payload[total + n..]),
            Err(StreamError::WouldBlock)
        );
        let mut out = vec![0u8; 2000];
        let mut sent = 0;
        let mut last_ts = tsval;
        while let Some(len) = s.poll_transmit(now, &mut out) {
            let p = decode(&out[..len]);
            sent += p.payload.len();
            last_ts = p.h.options.timestamps.unwrap().0;
        }
        assert_eq!(sent, 4096);
        total += sent;
        snd = snd.wrapping_add(sent as u32);
        ts += 1;
        let o = honk_netstack::wire::tcp::Options {
            timestamps: Some((ts, last_ts)),
            ..Default::default()
        };
        let ack = build(c, addr(DST), seq, snd, ACK, o, &[]);
        assert_eq!(s.receive(now + ms(1), &ack), Rx::Consumed);
        s.handle_timeout(now + ms(1));
    }
    assert_eq!(total, 40_960);
    assert!(s.stats().memory_allocated <= 2 * 4096 + 4096);
}

#[test]
fn a_shared_pool_is_split_without_starving_any_floor() {
    // Three floors plus eight shared chunks: the first flow's window may use the shared ones, the
    // others still have their own chunk; no window is wider than what was committed for it.
    let f = floor_of(None);
    let limit = 3 * f + 8 * 4096;
    let mut cfg = with_chunk(None, limit);
    cfg.max_flows = 3; // else the spare memory would fund more floors instead of sharing
    let mut s = Stack::new(cfg, Instant::now());
    let now = Instant::now();
    let flows: Vec<_> = (0..3)
        .map(|i| established(&mut s, client_n(i), 1000, now).0)
        .collect();
    let mut widest = 0;
    for id in &flows {
        let st = s.tcp_stats(*id).unwrap();
        assert!(st.receive_window as usize <= st.receive_committed, "{st:?}");
        assert!(
            st.receive_window >= 4096,
            "every flow keeps its floor's chunk"
        );
        widest = widest.max(st.receive_window);
    }
    assert_eq!(
        widest as usize,
        9 * 4096,
        "the shared chunks went to the earliest window"
    );
    assert!(s.stats().memory_committed <= limit);
    assert_eq!(
        s.stats().memory_committed,
        limit,
        "everything is committed, nothing over"
    );
}

mod gro {
    use super::*;
    use honk_netstack::wire::tcp::{FIN, Options, RST};
    use honk_netstack::{Csum, GsoKind, GsoRx, ReceiveOptions, ReceiveOutcome, RxMeta};
    use std::{collections::VecDeque, time::Duration};

    const MAX: u32 = 3 << 20;
    const CHUNK: u32 = 16 << 10;
    const FULL: u32 = 60 << 10;
    const START: u32 = u32::MAX - 300_000;
    const GSO: GsoRx = GsoRx {
        kind: GsoKind::Tcp,
        size: 1448,
    };

    struct Peer {
        id: FlowId,
        src: SocketAddr,
        ack: u32,
        echo: u32,
        shift: u8,
        rx: u32,
        right: u32,
        high: u32,
    }

    struct Rig {
        s: Stack,
        p: Vec<Peer>,
        now: Instant,
    }

    impl Rig {
        fn new(cap: Option<usize>, max: u32, n: usize, acc: bool) -> Self {
            let (now, mut cfg) = (Instant::now(), transparent());
            (cfg.mtu, cfg.tcp_chunk) = (1500, Some(CHUNK as usize));
            (cfg.tcp_rcv_buf_max, cfg.tcp_gro_flight_cap) = (max as usize, cap);
            let mut s = if acc {
                cfg.shared_budget = Some(honk_netstack::MemoryBudget::new(64 << 20));
                Stack::new_accounted(cfg, now, 1).unwrap()
            } else {
                Stack::new(cfg, now)
            };
            let p = (0..n)
                .map(|i| {
                    let src = client_n(i);
                    let (id, ack, echo, shift) = established(&mut s, src, START - 1, now);
                    Peer {
                        id,
                        src,
                        ack,
                        echo,
                        shift,
                        rx: 0,
                        right: 65535,
                        high: 65535,
                    }
                })
                .collect();
            Self {
                s,
                p,
                now: now + ms(1),
            }
        }

        fn check(&self) {
            #[cfg(feature = "fuzz-checks")]
            self.s.check();
        }

        fn w(&self, i: usize) -> u32 {
            self.p[i].right - self.p[i].rx
        }

        fn pkt(&self, i: usize, flags: u8, data: &[u8]) -> Vec<u8> {
            let p = &self.p[i];
            let o = Options {
                timestamps: (flags != RST).then_some((5002, p.echo)),
                ..Default::default()
            };
            let seq = START.wrapping_add(p.rx);
            build(p.src, addr(DST), seq, p.ack, flags, o, data)
        }

        fn recv(&mut self, i: usize, n: u32, gso: bool, read: bool) {
            assert!(self.p[i].rx + n <= self.p[i].right);
            let m = RxMeta {
                csum: Csum::Valid,
                gso: gso.then_some(GSO),
            };
            let pkt = self.pkt(i, ACK, &vec![9; n as usize]);
            let ro = ReceiveOptions::new(self.now, m);
            let (_, r) = self.s.receive_reported(&pkt, ro, |_, _| true);
            assert_eq!(r.outcome, ReceiveOutcome::TcpAccepted(self.p[i].id));
            self.p[i].rx += n;
            self.check();
            let (id, len) = (self.p[i].id, n as usize);
            if read && self.p[i].src.port().is_multiple_of(2) {
                self.s.tcp_consume_rx(id, len).unwrap();
            } else if read {
                assert_eq!(self.s.tcp_read(id, &mut vec![0; len]), Ok(len));
            }
        }

        fn acks(&mut self) {
            for (_, p) in drain(&mut self.s, self.now, TCP_TSO) {
                let f = self.p.iter_mut().find(|f| f.src == p.dst).unwrap();
                let st = self.s.tcp_stats(f.id).unwrap();
                let (w, hi) = (u32::from(p.h.window) << f.shift, f.rx + st.receive_window);
                assert_eq!(p.h.ack, START.wrapping_add(f.rx));
                assert!(st.receive_window as usize <= st.receive_committed && hi >= f.high);
                assert!(w <= st.receive_window && st.receive_window - w < 1 << f.shift);
                (f.high, f.right) = (hi, f.rx + w);
            }
            self.check();
        }

        fn step(&mut self, i: usize, n: u32) -> u32 {
            self.recv(i, n, n > 1448, true);
            self.acks();
            self.w(i)
        }

        fn grow(&mut self, active: std::ops::Range<usize>, turns: usize) {
            for _ in 0..turns {
                self.now += Duration::from_micros(64);
                for i in active.clone() {
                    let n = FULL.min(self.w(i));
                    self.recv(i, n, n > 1448, true);
                }
                self.acks();
            }
        }
    }

    #[test]
    fn fifo_cap_and_fairness_hold_across_full_and_mixed_aggregates() {
        let p8: &[(u32, u32)] = &[(FULL, FULL), (8192, FULL), (18000, 39000), (FULL, FULL)];
        for &(count, phases) in &[(16, &[(FULL, FULL)][..]), (8, p8)] {
            let mut r = Rig::new(Some(6 << 20), MAX, count, false);
            let (mut sent, mut fifo) = (vec![0u32; count], VecDeque::new());
            for &(even, odd) in phases {
                let (mut peak, mut start) = (0, Vec::new());
                for turn in 0..224 {
                    r.now += Duration::from_micros(300);
                    for (i, p) in r.p.iter().enumerate() {
                        let sz = if i % 2 == 0 { even } else { odd };
                        while sent[i] + sz <= p.right {
                            sent[i] += sz;
                            fifo.push_back((i, sz));
                        }
                    }
                    peak = peak.max(fifo.len());
                    assert!(peak < 500 && !fifo.is_empty(), "peak={peak} turn={turn}");
                    let (mut k, mut bytes) = (0, 0);
                    while k < 32
                        && bytes < 1 << 20
                        && let Some((i, n)) = fifo.pop_front()
                    {
                        r.recv(i, n, n > 1448, true);
                        (k, bytes) = (k + 1, bytes + n);
                    }
                    r.acks();
                    if turn == 63 {
                        start = r.p.iter().map(|p| p.rx).collect();
                    }
                }
                let (mut sum, mut sq) = (0u128, 0u128);
                for (p, n) in r.p.iter().zip(start) {
                    let d = u128::from(p.rx - n);
                    (sum, sq) = (sum + d, sq + d * d);
                }
                assert!(sum > 0 && 50 * sum * sum >= 49 * count as u128 * sq);
            }
        }
    }

    #[test]
    fn optional_cap_shares_floor_renewal_and_fin_idle_release() {
        let caps = [
            (None, 8 << 20),
            (Some(6 << 20), 6 << 20),
            (Some(0), CHUNK),
            (Some((u32::MAX as usize).saturating_add(1)), 8 << 20),
        ];
        for acc in [false, true] {
            for (cap, exp) in caps {
                let mut r = Rig::new(cap, 8 << 20, 1, acc);
                for _ in 0..72 {
                    r.step(0, FULL.min(r.w(0)));
                }
                r.now += ms(110);
                assert_eq!(r.step(0, FULL.min(r.w(0))), exp, "cap={cap:?} acc={acc}");
            }
        }
        let mut r = Rig::new(Some(6 << 20), MAX, 5, false);
        r.grow(0..2, 120);
        assert_eq!((r.w(0), r.w(1)), (MAX, MAX));
        r.recv(4, 1448, false, true);
        r.recv(3, 1448, true, true);
        r.acks();
        assert_eq!((r.w(4), r.w(3)), (65535 & !63, 65535 & !63));
        r.recv(2, FULL, true, true);
        assert_eq!((r.step(3, FULL), r.w(2)), (CHUNK, CHUNK));
        let old = r.p[0].high;
        r.step(0, FULL - 1);
        assert_eq!((r.p[0].high, r.p[0].right), (old, old - 1));
        r.now += ms(900);
        r.grow(2..3, 140);
        assert_eq!((r.step(0, FULL), r.w(2)), (MAX, MAX));
        r.s.receive(r.now, &r.pkt(0, ACK | FIN, &[]));
        assert_eq!(r.s.tcp_state(r.p[0].id), Some(TcpState::CloseWait));
        drain(&mut r.s, r.now, TCP_TSO);
        assert_eq!(r.step(1, FULL), MAX);
        let aborted = r.p[2].id;
        r.s.tcp_abort(aborted);
        assert!(r.s.tcp_retained(aborted));
        r.check();
        r.recv(3, CHUNK, true, true);
        assert!(r.s.tcp_stats(r.p[3].id).unwrap().receive_committed > CHUNK as usize);
        let tx = drain(&mut r.s, r.now, TCP_TSO);
        assert!(
            tx.iter()
                .any(|(_, p)| p.dst == r.p[2].src && p.h.flags & RST != 0)
        );
        assert!(!r.s.tcp_retained(aborted));
        r.check();
        let mut r = Rig::new(Some(6 << 20), MAX, 3, false);
        r.recv(1, FULL, true, true);
        r.step(2, FULL);
        r.grow(0..1, 120);
        assert_eq!(r.w(0), 2 << 20);
        for _ in 0..3 {
            r.now += ms(200);
            r.recv(1, 1448, false, true);
            r.recv(2, 1448, false, true);
            assert_eq!(r.step(0, FULL), 2 << 20);
        }
    }

    #[test]
    fn closed_rst_releases_credit_without_regrowing_window() {
        for (cap, init) in [(Some(6 << 20), MAX), (None, 65535)] {
            let mut r = Rig::new(cap, MAX, if cap.is_some() { 3 } else { 1 }, false);
            if cap.is_some() {
                r.grow(0..2, 120);
            }
            let id = r.p[0].id;
            r.recv(0, FULL, true, false);
            assert_eq!(r.s.receive(r.now, &r.pkt(0, RST, &[])), Rx::Consumed);
            assert_eq!(r.s.tcp_state(id), Some(TcpState::Closed));
            r.check();
            if cap.is_some() {
                assert!(r.step(2, FULL) > CHUNK);
            }
            r.s.take_tx_wakeup();
            let mut buf = vec![0; FULL as usize];
            assert_eq!(r.s.tcp_read(id, &mut buf), Ok(FULL as usize));
            assert!(buf.iter().all(|&b| b == 9));
            assert_eq!(r.s.tcp_read(id, &mut buf), Err(StreamError::Reset));
            let rem = (init - FULL).next_multiple_of(CHUNK) as usize;
            assert_eq!(r.s.tcp_stats(id).unwrap().receive_committed, rem);
            assert!(!r.s.take_tx_wakeup());
            r.check();
        }
    }
}
