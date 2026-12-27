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
    use std::collections::VecDeque;
    use std::time::Duration;

    const MAX: u32 = 3 << 20;
    const CHUNK: u32 = 16 << 10;
    const FULL: u32 = 60 << 10;
    const START: u32 = u32::MAX - 300_000;

    struct Peer {
        id: FlowId,
        src: SocketAddr,
        ack: u32,
        echo: u32,
        shift: u8,
        received: u32,
        sent: u32,
        right: u32,
        high: u32,
    }

    fn uploads(count: usize, now: Instant) -> (Stack, Vec<Peer>) {
        let mut cfg = transparent();
        cfg.mtu = 1500;
        cfg.tcp_chunk = Some(CHUNK as usize);
        cfg.tcp_rcv_buf_max = MAX as usize;
        cfg.tcp_gro_flight_cap = Some(6 << 20);
        let mut stack = Stack::new(cfg, now);
        let peers = (0..count).map(|i| Peer::open(&mut stack, i, now)).collect();
        (stack, peers)
    }

    impl Peer {
        fn open(s: &mut Stack, i: usize, now: Instant) -> Self {
            let src = client_n(i);
            let (id, ack, echo, shift) = established(s, src, START - 1, now);
            Self {
                id,
                src,
                ack,
                echo,
                shift,
                received: 0,
                sent: 0,
                right: 65535,
                high: 65535,
            }
        }

        fn width(&self) -> u32 {
            self.right - self.received
        }

        fn packet(&self, flags: u8, data: &[u8]) -> Vec<u8> {
            build(
                self.src,
                addr(DST),
                START.wrapping_add(self.received),
                self.ack,
                flags,
                Options {
                    timestamps: (flags != RST).then_some((5002, self.echo)),
                    ..Default::default()
                },
                data,
            )
        }

        fn send(&mut self, s: &mut Stack, now: Instant, n: u32, gso: bool) {
            let meta = RxMeta {
                csum: Csum::Valid,
                gso: gso.then_some(GsoRx {
                    kind: GsoKind::Tcp,
                    size: 1448,
                }),
            };
            assert!(self.received + n <= self.right);
            let packet = self.packet(ACK, &vec![9; n as usize]);
            let (_, report) =
                s.receive_reported(&packet, ReceiveOptions::new(now, meta), |_, _| true);
            assert_eq!(report.outcome, ReceiveOutcome::TcpAccepted(self.id));
            self.received += n;
            #[cfg(feature = "fuzz-checks")]
            s.check();
        }

        fn deliver(&mut self, s: &mut Stack, now: Instant, n: u32) {
            self.send(s, now, n, n > 1448);
            if self.src.port().is_multiple_of(2) {
                s.tcp_consume_rx(self.id, n as usize).unwrap();
            } else {
                assert_eq!(
                    s.tcp_read(self.id, &mut vec![0; n as usize]),
                    Ok(n as usize)
                );
            }
        }
    }

    fn acks(s: &mut Stack, now: Instant, peers: &mut [Peer]) {
        for (_, p) in drain(s, now, TCP_TSO) {
            let peer = peers.iter_mut().find(|f| f.src == p.dst).unwrap();
            let stats = s.tcp_stats(peer.id).unwrap();
            assert_eq!(p.h.ack, START.wrapping_add(peer.received));
            let window = u32::from(p.h.window) << peer.shift;
            assert!(stats.receive_window as usize <= stats.receive_committed);
            let high = peer.received + stats.receive_window;
            assert!(high >= peer.high, "withdrew credit");
            peer.high = high;
            assert!(
                window <= stats.receive_window && stats.receive_window - window < 1 << peer.shift
            );
            peer.right = peer.received + window;
        }
        #[cfg(feature = "fuzz-checks")]
        s.check();
    }

    // Greedy senders refill a common FIFO to their actual wire edges. No cwnd,
    // loss response or scheduler fairness is needed to keep the FIFO bounded.
    fn simulate(count: usize, phases: &[(u32, u32)]) {
        let mut now = Instant::now();
        let (mut s, mut peers) = uploads(count, now);
        now += ms(1);
        let mut fifo = VecDeque::new();
        for &(even, odd) in phases {
            let mut peak = 0;
            let mut start = Vec::new();
            for turn in 0..224 {
                now += Duration::from_micros(300);
                for (i, peer) in peers.iter_mut().enumerate() {
                    let size = if i % 2 == 0 { even } else { odd };
                    while peer.sent + size <= peer.right {
                        peer.sent += size;
                        fifo.push_back((i, size));
                    }
                }
                peak = peak.max(fifo.len());
                assert!(peak < 500, "FIFO exhausted: {peak} slots on turn {turn}");
                assert!(!fifo.is_empty(), "senders stalled");
                let mut bytes = 0;
                for _ in 0..32 {
                    let Some((i, n)) = fifo.pop_front() else {
                        break;
                    };
                    peers[i].deliver(&mut s, now, n);
                    bytes += n;
                    if bytes >= 1 << 20 {
                        break;
                    }
                }
                acks(&mut s, now, &mut peers);
                if turn == 63 {
                    start = peers.iter().map(|p| p.received).collect();
                }
            }
            let delivered: Vec<_> = peers
                .iter()
                .zip(start)
                .map(|(p, n)| u128::from(p.received - n))
                .collect();
            let sum = delivered.iter().sum::<u128>();
            let squares = delivered.iter().map(|x| x * x).sum::<u128>();
            eprintln!(
                "{count} uploads, {even}/{odd} B, peak {peak} slots, delivered {delivered:?}"
            );
            assert!(sum > 0 && 50 * sum * sum >= 49 * count as u128 * squares);
        }
    }

    #[test]
    fn full_aggregates_share_one_fifo() {
        simulate(16, &[(FULL, FULL)]);
    }

    #[test]
    fn sudden_short_aggregates_and_recovery_fit_before_feedback() {
        simulate(
            8,
            &[(FULL, FULL), (8192, FULL), (18000, 39000), (FULL, FULL)],
        );
    }

    fn grow(
        s: &mut Stack,
        peers: &mut [Peer],
        now: &mut Instant,
        active: std::ops::Range<usize>,
        turns: usize,
    ) {
        for _ in 0..turns {
            *now += Duration::from_micros(64);
            for peer in &mut peers[active.clone()] {
                peer.deliver(s, *now, FULL.min(peer.width()));
            }
            acks(s, *now, peers);
        }
    }

    #[test]
    fn single_reader_obeys_optional_cap_on_both_pools() {
        for accounted in [false, true] {
            for (cap, expected) in [
                (None, 8 << 20),
                (Some(6 << 20), 6 << 20),
                (Some(0), CHUNK),
                (Some((u32::MAX as usize).saturating_add(1)), 8 << 20),
            ] {
                let mut cfg = transparent();
                cfg.mtu = 1500;
                cfg.tcp_chunk = Some(CHUNK as usize);
                cfg.tcp_rcv_buf_max = 8 << 20;
                cfg.tcp_gro_flight_cap = cap;
                let mut now = Instant::now();
                let mut s = if accounted {
                    cfg.shared_budget = Some(honk_netstack::MemoryBudget::new(64 << 20));
                    Stack::new_accounted(cfg, now, 1).unwrap()
                } else {
                    Stack::new(cfg, now)
                };
                let mut peers = [Peer::open(&mut s, 0, now)];
                now += ms(1);
                // One batch exceeds half the 8 MiB target, then a read advances DRS.
                for turn in 0..=72 {
                    if turn == 72 {
                        now += ms(110);
                    }
                    let peer = &mut peers[0];
                    peer.deliver(&mut s, now, FULL.min(peer.width()));
                    acks(&mut s, now, &mut peers);
                }
                assert_eq!(
                    peers[0].width(),
                    expected,
                    "cap={cap:?}, accounted={accounted}"
                );
            }
        }
    }

    fn saturated_pair() -> (Stack, Vec<Peer>, Instant) {
        let mut now = Instant::now();
        let (mut s, mut peers) = uploads(5, now);
        now += ms(1);
        grow(&mut s, &mut peers, &mut now, 0..2, 120);
        assert!(peers[..2].iter().all(|p| p.width() == MAX));
        (s, peers, now)
    }

    #[test]
    fn outstanding_grants_drain_without_losing_the_floor_or_single_flow_bdp() {
        let (mut s, mut peers, mut now) = saturated_pair();
        // A scalar-only receiver is independent of the coalesced flight.
        peers[4].deliver(&mut s, now, 1448);
        acks(&mut s, now, &mut peers);
        assert_eq!(peers[4].width(), 65535 & !63, "limited a scalar flow");
        for p in &mut peers[2..4] {
            p.deliver(&mut s, now, FULL);
        }
        acks(&mut s, now, &mut peers);
        assert!(peers[2].width() >= CHUNK, "lost the progress floor");
        assert!(peers[2].width() <= CHUNK, "reissued outstanding credit");
        // A shrinking share freezes the edge; only wire rounding loses a byte.
        let old = peers[0].high;
        peers[0].deliver(&mut s, now, FULL - 1);
        acks(&mut s, now, &mut peers);
        assert_eq!(peers[0].high, old);
        assert_eq!(peers[0].right, old - 1);
        // Idle grants must stop pinning a new reader to the floor.
        now += ms(900);
        grow(&mut s, &mut peers, &mut now, 2..3, 140);
        assert_eq!(
            peers[2].width(),
            MAX,
            "dormant connections pinned receive credit"
        );
        peers[0].deliver(&mut s, now, FULL);
        acks(&mut s, now, &mut peers);
        assert_eq!(peers[0].width(), MAX);
        let p = &peers[0];
        s.receive(now, &p.packet(ACK | FIN, &[]));
        assert_eq!(s.tcp_state(p.id), Some(TcpState::CloseWait));
        drain(&mut s, now, TCP_TSO);
        peers[1].deliver(&mut s, now, FULL);
        acks(&mut s, now, &mut peers);
        assert_eq!(peers[1].width(), MAX, "FIN retained credit");
        s.tcp_abort(peers[2].id);
        drain(&mut s, now, TCP_TSO);
        peers[3].deliver(&mut s, now, CHUNK);
        acks(&mut s, now, &mut peers);
        assert!(peers[3].width() > CHUNK, "aborted peer retained credit");
    }

    #[test]
    fn scalar_reads_renew_a_share_across_intervals() {
        let mut now = Instant::now();
        let (mut s, mut peers) = uploads(3, now);
        now += ms(1);
        for peer in &mut peers[1..] {
            peer.deliver(&mut s, now, FULL);
        }
        acks(&mut s, now, &mut peers);
        grow(&mut s, &mut peers, &mut now, 0..1, 120);
        // Two small windows leave room for MAX, but each reader has an equal vote.
        assert_eq!(peers[0].width(), 2 << 20, "missing fair share");
        for _ in 0..3 {
            now += ms(200);
            for peer in &mut peers[1..] {
                peer.deliver(&mut s, now, 1448);
            }
            peers[0].deliver(&mut s, now, FULL);
            acks(&mut s, now, &mut peers);
            assert_eq!(peers[0].width(), 2 << 20, "lost a scalar reader's vote");
        }
    }

    #[test]
    fn a_single_segment_with_gso_metadata_stays_scalar() {
        let (mut s, mut peers, now) = saturated_pair();
        peers[2].send(&mut s, now, 1448, true);
        s.tcp_consume_rx(peers[2].id, 1448).unwrap();
        acks(&mut s, now, &mut peers);
        assert_eq!(peers[2].width(), 65535 & !63, "single segment enrolled");
    }

    #[test]
    fn reset_returns_credit_before_buffered_reads_and_drain_cannot_regrow() {
        let (mut s, mut peers, now) = saturated_pair();
        let p = &mut peers[0];
        p.send(&mut s, now, FULL, true);
        let id = p.id;
        assert_eq!(s.receive(now, &p.packet(RST, &[])), Rx::Consumed);
        assert_eq!(s.tcp_state(id), Some(TcpState::Closed));
        #[cfg(feature = "fuzz-checks")]
        s.check();
        peers[2].deliver(&mut s, now, FULL);
        acks(&mut s, now, &mut peers);
        assert!(peers[2].width() > CHUNK, "reset retained credit");
        drain_reset(&mut s, id, MAX);
    }

    #[test]
    fn reset_without_gro_cap_cannot_reopen_the_window() {
        let now = Instant::now();
        let mut cfg = transparent();
        cfg.tcp_chunk = Some(CHUNK as usize);
        let mut s = Stack::new(cfg, now);
        let mut peer = Peer::open(&mut s, 0, now);
        let now = now + ms(1);
        peer.send(&mut s, now, FULL, true);
        assert_eq!(s.receive(now, &peer.packet(RST, &[])), Rx::Consumed);
        assert_eq!(s.tcp_state(peer.id), Some(TcpState::Closed));
        drain_reset(&mut s, peer.id, 65535);
    }

    fn drain_reset(s: &mut Stack, id: FlowId, initial: u32) {
        s.take_tx_wakeup();
        let mut buf = vec![0; FULL as usize];
        assert_eq!(s.tcp_read(id, &mut buf), Ok(FULL as usize));
        assert!(buf.iter().all(|&b| b == 9));
        assert_eq!(s.tcp_read(id, &mut buf), Err(StreamError::Reset));
        let remaining = (initial - FULL).next_multiple_of(CHUNK);
        assert_eq!(
            s.tcp_stats(id).unwrap().receive_committed,
            remaining as usize,
            "closed drain grew the window"
        );
        assert!(
            !s.take_tx_wakeup(),
            "closed drain scheduled a window update"
        );
        #[cfg(feature = "fuzz-checks")]
        s.check();
    }

    #[test]
    fn abort_returns_credit_before_the_reset_is_transmitted() {
        let (mut s, mut peers, now) = saturated_pair();
        let id = peers[0].id;
        s.tcp_abort(id);
        assert!(s.tcp_retained(id));
        #[cfg(feature = "fuzz-checks")]
        s.check();
        peers[2].deliver(&mut s, now, FULL);
        let credit = s.tcp_stats(peers[2].id).unwrap().receive_committed;
        assert!(credit > CHUNK as usize, "pending reset retained credit");
        assert!(
            drain(&mut s, now, TCP_TSO)
                .iter()
                .any(|(_, p)| p.dst == peers[0].src && p.h.flags & RST != 0)
        );
        assert!(!s.tcp_retained(id));
        #[cfg(feature = "fuzz-checks")]
        s.check();
    }
}
