//! Per-packet cost of the TCP fast paths, driven through the public API against a scripted peer,
//! for an active-open flow (`tcp`) and for a flow the transparent terminator accepted
//! (`transparent_tcp`), plus transparent UDP and passive open. Every case reports
//! `Throughput::Elements` so Criterion prints time per packet.
//!
//! `OFFLOAD` is the one-line switch for transparent TCP GRO/TSO; element throughput still counts
//! wire segments, not super-packets. Endpoint/WireGuard and IP-fragmented UDP stay plain.

use std::collections::VecDeque;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use honk_netstack::wire::{self, tcp};
use honk_netstack::{
    AcceptOpts, Config, CongestionControl, Csum, ExcludeSet, FlowId, GsoKind, GsoRx, Mode,
    ReceiveOptions, Rx, RxMeta, Stack, StreamError, TcpState, TxCaps,
};

/// Config MTU 1420 minus IPv4 and TCP headers; no timestamps are negotiated.
const MSS: usize = 1380;
const MS: Duration = Duration::from_millis(1);
/// Packets prepared (outside the timed region) per timed batch.
const BATCH: u64 = 256;
const OUTSTANDING: u32 = 1000;
/// Toggle only this line for the transparent TCP GSO comparison.
const OFFLOAD: bool = false;
const GRO_SEGMENTS: usize = 32;
/// Fixed 100 MB/s (800 Mbps) virtual bottleneck for BBR bulk-transmit pacing: at 10 ms RTT,
/// BDP is ~725 MSS so even ProbeRTT's 0.5*BDP cwnd (~362 MSS) stays above `BATCH`.
const BBR_LINK_NS_PER_BYTE: u64 = 10;

fn remote() -> SocketAddr {
    "198.51.100.2:443".parse().unwrap()
}

fn client() -> SocketAddr {
    "10.0.0.2:40000".parse().unwrap()
}

/// What the client dialed; the terminator answers from it.
fn original_dst() -> SocketAddr {
    "203.0.113.9:443".parse().unwrap()
}

fn transparent() -> Config {
    let mut cfg = Config::new([0x38; 32]);
    cfg.mode = Mode::Transparent {
        exclude: ExcludeSet::default(),
    };
    cfg
}

fn encode(src: SocketAddr, dst: SocketAddr, h: &tcp::Header, payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; payload.len() + 128];
    let n = tcp::emit_packet(&mut buf, src.ip(), dst.ip(), h, [payload, &[]]).unwrap();
    buf.truncate(n);
    buf
}

struct Flow {
    stack: Stack,
    id: FlowId,
    local: SocketAddr,
    /// The other end: `remote()` for an active open, the client for an accepted flow.
    peer: SocketAddr,
    cc: CongestionControl,
    transparent: bool,
    now: Instant,
    /// Next sequence number the stack will send.
    snd_nxt: u32,
    /// Next sequence number the peer will send.
    peer_next: u32,
    out: Vec<u8>,
}

impl Flow {
    /// Handshake with a 10 ms RTT, SACK and a window-scale-7 peer so 1000 segments fit its window.
    fn connect() -> Flow {
        Flow::connect_with(CongestionControl::Cubic)
    }

    fn connect_bbr() -> Flow {
        Flow::connect_with(CongestionControl::Bbr)
    }

    fn connect_with(cc: CongestionControl) -> Flow {
        let mut cfg = Config::new([0x37; 32]);
        cfg.congestion_control = cc;
        cfg.local_v4 = Some("192.0.2.1".parse().unwrap());
        let local_ip = IpAddr::V4(cfg.local_v4.unwrap());
        let mut now = Instant::now();
        let mut stack = Stack::new(cfg, now);
        let id = stack.tcp_connect(now, remote()).unwrap();
        let mut out = vec![0u8; 2048];
        let n = stack.poll_transmit(now, &mut out).expect("SYN");
        let ip = wire::parse_ip(&out[..n]).unwrap();
        let (syn, _) = tcp::parse(&out[ip.payload.clone()]).unwrap();
        let mut flow = Flow {
            stack,
            id,
            local: SocketAddr::new(local_ip, syn.src_port),
            peer: remote(),
            cc,
            transparent: false,
            now,
            snd_nxt: syn.seq.wrapping_add(1),
            peer_next: 0x1020_3041,
            out,
        };
        let mut h = flow.header(flow.snd_nxt);
        h.seq = flow.peer_next.wrapping_sub(1);
        h.flags |= tcp::SYN;
        h.options.mss = Some(MSS as u16);
        h.options.wscale = Some(7);
        h.options.sack_permitted = true;
        now += 10 * MS;
        flow.now = now;
        let packet = flow.encode(&h, &[]);
        assert_eq!(flow.stack.receive(now, &packet), Rx::Consumed);
        assert_eq!(flow.stack.tcp_state(id), Some(TcpState::Established));
        assert!(flow.stack.poll_transmit(now, &mut flow.out).is_some());
        flow
    }

    /// Passive open through a transparent stack: the scripted client dials `original_dst()` with
    /// the same SYN options as `connect`'s peer and the application accepts at once.
    fn accept() -> Flow {
        let mut now = Instant::now();
        let mut stack = Stack::new(transparent(), now);
        let mut syn = tcp::Header {
            src_port: client().port(),
            dst_port: original_dst().port(),
            seq: 0x1020_3040,
            ack: 0,
            flags: tcp::SYN,
            window: u16::MAX,
            urgent: 0,
            options: tcp::Options::default(),
        };
        syn.options.mss = Some(MSS as u16);
        syn.options.wscale = Some(7);
        syn.options.sack_permitted = true;
        let packet = encode(client(), original_dst(), &syn, &[]);
        assert_eq!(stack.receive(now, &packet), Rx::Consumed);
        let info = stack.poll_accept().expect("the SYN is reported");
        stack.tcp_accept(info.id, AcceptOpts::default()).unwrap();
        let mut out = vec![0u8; 65535];
        let n = stack.poll_transmit(now, &mut out).expect("SYN-ACK");
        let ip = wire::parse_ip(&out[..n]).unwrap();
        let (synack, _) = tcp::parse(&out[ip.payload.clone()]).unwrap();
        let mut flow = Flow {
            stack,
            id: info.id,
            local: original_dst(),
            peer: client(),
            cc: CongestionControl::Cubic,
            transparent: true,
            now,
            snd_nxt: synack.seq.wrapping_add(1),
            peer_next: syn.seq.wrapping_add(1),
            out,
        };
        now += 10 * MS;
        flow.now = now;
        let ack = flow.encode(&flow.header(flow.snd_nxt), &[]);
        assert_eq!(flow.stack.receive(now, &ack), Rx::Consumed);
        assert_eq!(flow.stack.tcp_state(info.id), Some(TcpState::Established));
        while flow.stack.poll_transmit(now, &mut flow.out).is_some() {}
        flow
    }

    fn header(&self, ack: u32) -> tcp::Header {
        tcp::Header {
            src_port: self.peer.port(),
            dst_port: self.local.port(),
            seq: self.peer_next,
            ack,
            flags: tcp::ACK,
            window: u16::MAX,
            urgent: 0,
            options: tcp::Options::default(),
        }
    }

    fn encode(&self, h: &tcp::Header, payload: &[u8]) -> Vec<u8> {
        encode(self.peer, self.local, h, payload)
    }

    fn ack_packet(&self, ack: u32, blocks: &[(u32, u32)]) -> Vec<u8> {
        let mut h = self.header(ack);
        for &(l, r) in blocks {
            h.options.sack.push(l, r);
        }
        self.encode(&h, &[])
    }

    /// The next in-order full segment from the peer.
    fn data_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        let packet = self.encode(&self.header(self.snd_nxt), payload);
        self.peer_next = self.peer_next.wrapping_add(payload.len() as u32);
        packet
    }

    /// Pulls exactly `segments` full segments, letting time pass only for pacing gaps.
    fn send(&mut self, segments: usize) {
        let mut sent = 0;
        while sent < segments {
            let caps = if OFFLOAD && self.transparent {
                TxCaps {
                    tso4: true,
                    ..TxCaps::NONE
                }
            } else {
                TxCaps::NONE
            };
            if let Some(tx) = self.stack.poll_transmit_with(self.now, &mut self.out, caps) {
                let n = (tx.len - 40) / MSS;
                assert!(n > 0 && sent + n <= segments);
                assert_eq!(tx.len, 40 + n * MSS, "whole full-sized wire segments");
                assert_eq!(tx.gso.is_some(), n > 1);
                sent += n;
                continue;
            }
            match self.stack.poll_timeout() {
                Some(at) if at.saturating_duration_since(self.now) <= 5 * MS => {
                    self.now = at.max(self.now);
                    self.stack.handle_timeout(self.now);
                }
                _ => panic!("transmit stalled after {sent} of {segments} segments"),
            }
        }
        self.snd_nxt = self.snd_nxt.wrapping_add((segments * MSS) as u32);
    }

    /// Peer acknowledges everything sent, one RTT after the last transmission.
    fn ack_all(&mut self) {
        self.now += 10 * MS;
        let packet = self.ack_packet(self.snd_nxt, &[]);
        assert_eq!(self.stack.receive(self.now, &packet), Rx::Consumed);
    }

    /// Opens the congestion window to `segments` full segments with healthy slow-start rounds.
    fn grow(&mut self, segments: u32) {
        if self.cc == CongestionControl::Bbr {
            self.grow_bbr(segments);
            return;
        }
        let data = vec![0xa5u8; segments as usize * MSS];
        while self.stack.tcp_stats(self.id).unwrap().cwnd < segments * MSS as u32 {
            let round = self.stack.tcp_stats(self.id).unwrap().cwnd as usize / MSS;
            assert_eq!(
                self.stack.tcp_write(self.id, &data[..round * MSS]),
                Ok(round * MSS)
            );
            self.send(round);
            self.ack_all();
        }
    }

    /// Pipelined 10 ms RTT warmup so BBR measures continuous full-pipe delivery without idle gaps.
    fn grow_bbr(&mut self, segments: u32) {
        let target = segments * MSS as u32;
        let data = vec![0xa5u8; 256 * MSS];
        let mut pending: VecDeque<(Instant, u32)> = VecDeque::new();
        let mut queued = 0usize;
        while self.stack.tcp_stats(self.id).unwrap().cwnd < target
            || !pending.is_empty()
            || queued > 0
        {
            let st = self.stack.tcp_stats(self.id).unwrap();
            if st.cwnd < target {
                let used = st.bytes_in_flight as usize + queued;
                let room = (st.cwnd as usize)
                    .saturating_sub(used)
                    .min((4 * 1024 * 1024usize).saturating_sub(used));
                let segs = (room / MSS).min(256);
                if segs > 0 {
                    let n = self.stack.tcp_write(self.id, &data[..segs * MSS]).unwrap();
                    queued += n;
                }
            }
            while let Some(tx) =
                self.stack
                    .poll_transmit_with(self.now, &mut self.out, TxCaps::NONE)
            {
                let payload = tx.len - 40;
                assert_eq!(payload % MSS, 0, "whole full-sized wire segments");
                queued = queued.saturating_sub(payload);
                self.snd_nxt = self.snd_nxt.wrapping_add(payload as u32);
                pending.push_back((self.now + 10 * MS, self.snd_nxt));
            }
            if pending.is_empty() && queued == 0 {
                break;
            }
            let next_ack = pending.front().map(|&(t, _)| t);
            let next_timer = self.stack.poll_timeout().filter(|_| queued > 0);
            let next = match (next_ack, next_timer) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => panic!("BBR grow stalled"),
            };
            self.now = next.max(self.now);
            let mut ack_seq = None;
            while pending.front().is_some_and(|&(t, _)| t <= self.now) {
                ack_seq = Some(pending.pop_front().unwrap().1);
            }
            if let Some(seq) = ack_seq {
                let pkt = self.ack_packet(seq, &[]);
                assert_eq!(self.stack.receive(self.now, &pkt), Rx::Consumed);
            }
            if self.stack.poll_timeout().is_some_and(|t| t <= self.now) {
                self.stack.handle_timeout(self.now);
            }
        }
        assert_eq!(self.stack.tcp_stats(self.id).unwrap().bytes_in_flight, 0);
    }
}

/// The flavours every TCP case runs for: an active-open client and a transparent terminator.
type Make = fn() -> Flow;
const FLAVOURS: [(&str, Make); 3] = [
    ("tcp", Flow::connect),
    ("tcp_bbr", Flow::connect_bbr),
    (
        if OFFLOAD {
            "transparent_tcp_gso"
        } else {
            "transparent_tcp"
        },
        Flow::accept,
    ),
];

/// Feeds in-order segments to the stack, reading and answering each (the offload seam for RX).
fn deliver(f: &mut Flow, packets: &[Vec<u8>], read: &mut [u8]) {
    for p in packets {
        let meta = if OFFLOAD && f.transparent {
            RxMeta {
                csum: Csum::Verify,
                gso: Some(GsoRx {
                    kind: GsoKind::Tcp,
                    size: MSS as u16,
                }),
            }
        } else {
            RxMeta::VERIFY
        };
        assert_eq!(
            f.stack
                .receive_reported(p, ReceiveOptions::new(f.now, meta), |_, _| true)
                .0,
            Rx::Consumed
        );
        black_box(f.stack.tcp_read(f.id, read).unwrap());
        while f.stack.poll_transmit(f.now, &mut f.out).is_some() {}
    }
}

fn receive_and_ack(c: &mut Criterion) {
    for (group, make) in FLAVOURS {
        let mut g = c.benchmark_group(group);
        g.throughput(Throughput::Elements(1));
        g.bench_function("receive_in_order_and_ack", |b| {
            b.iter_custom(|iters| {
                let mut f = make();
                let gro = if OFFLOAD && f.transparent {
                    GRO_SEGMENTS
                } else {
                    1
                };
                let payload = vec![0x5au8; gro * MSS];
                let mut read = vec![0u8; 64 * 1024];
                let mut elapsed = Duration::ZERO;
                let mut left = iters;
                while left > 0 {
                    let n = left.min(BATCH);
                    let packets: Vec<Vec<u8>> = (0..n as usize)
                        .step_by(gro)
                        .map(|i| {
                            let count = gro.min(n as usize - i);
                            f.data_packet(&payload[..count * MSS])
                        })
                        .collect();
                    let t = Instant::now();
                    deliver(&mut f, &packets, &mut read);
                    elapsed += t.elapsed();
                    left -= n;
                }
                elapsed
            })
        });
        g.finish();
    }
}

fn transmit_bulk(c: &mut Criterion) {
    for (group, make) in FLAVOURS {
        let mut g = c.benchmark_group(group);
        g.throughput(Throughput::Elements(1));
        g.bench_function("poll_transmit_full_segments", |b| {
            b.iter_custom(|iters| {
                let mut f = make();
                if f.cc == CongestionControl::Bbr {
                    f.grow(4 * BATCH as u32);
                    let data = vec![0xa5u8; BATCH as usize * MSS];
                    let mut pending: VecDeque<(Instant, u32)> = VecDeque::new();
                    let mut link_free = f.now;
                    let mut elapsed = Duration::ZERO;
                    let mut left = iters;
                    while left > 0 {
                        let mut ack_seq = None;
                        while pending.front().is_some_and(|&(t, _)| t <= f.now) {
                            ack_seq = Some(pending.pop_front().unwrap().1);
                        }
                        if let Some(seq) = ack_seq {
                            let pkt = f.ack_packet(seq, &[]);
                            assert_eq!(f.stack.receive(f.now, &pkt), Rx::Consumed);
                        }
                        let want = left.min(BATCH) as usize;
                        loop {
                            let st = f.stack.tcp_stats(f.id).unwrap();
                            let cwnd_room =
                                st.cwnd.saturating_sub(st.bytes_in_flight) as usize / MSS;
                            let buf_room = (4 * 1024 * 1024usize)
                                .saturating_sub(st.bytes_in_flight as usize)
                                / MSS;
                            if cwnd_room.min(buf_room) >= want || pending.is_empty() {
                                break;
                            }
                            let (t, seq) = pending.pop_front().unwrap();
                            f.now = t.max(f.now);
                            let mut latest = seq;
                            while pending.front().is_some_and(|&(pt, _)| pt <= f.now) {
                                latest = pending.pop_front().unwrap().1;
                            }
                            let pkt = f.ack_packet(latest, &[]);
                            assert_eq!(f.stack.receive(f.now, &pkt), Rx::Consumed);
                        }
                        let st = f.stack.tcp_stats(f.id).unwrap();
                        let avail =
                            (st.cwnd.saturating_sub(st.bytes_in_flight) as usize / MSS).max(1);
                        let n = want.min(avail);
                        assert_eq!(f.stack.tcp_write(f.id, &data[..n * MSS]), Ok(n * MSS));
                        let tx_start = f.now;
                        let t = Instant::now();
                        f.send(n);
                        elapsed += t.elapsed();
                        let wire_time =
                            Duration::from_nanos((n * MSS) as u64 * BBR_LINK_NS_PER_BYTE);
                        link_free = link_free.max(tx_start) + wire_time;
                        pending.push_back(((link_free + 10 * MS).max(f.now + 10 * MS), f.snd_nxt));
                        left -= n as u64;
                    }
                    return elapsed;
                }
                f.grow(2 * BATCH as u32);
                let data = vec![0xa5u8; BATCH as usize * MSS];
                let mut elapsed = Duration::ZERO;
                let mut left = iters;
                while left > 0 {
                    let n = left.min(BATCH) as usize;
                    assert_eq!(f.stack.tcp_write(f.id, &data[..n * MSS]), Ok(n * MSS));
                    let t = Instant::now();
                    f.send(n);
                    elapsed += t.elapsed();
                    f.ack_all();
                    left -= n as u64;
                }
                elapsed
            })
        });
        g.finish();
    }
}

/// SYN to SYN-ACK for `BATCH` fresh clients: classify, create the pending flow, report it,
/// accept it and emit the SYN-ACK.
fn passive_open(c: &mut Criterion) {
    let mut g = c.benchmark_group("transparent_tcp");
    g.throughput(Throughput::Elements(BATCH));
    g.bench_function("syn_accept_synack", |b| {
        b.iter_batched(
            || {
                let syns: Vec<Vec<u8>> = (0..BATCH as u16)
                    .map(|i| {
                        // One address each: the per-source half-open cap is not under test.
                        let ip = std::net::Ipv4Addr::new(10, 0, 1, i as u8);
                        let src = SocketAddr::new(ip.into(), 20_000 + i);
                        let h = tcp::Header {
                            src_port: src.port(),
                            dst_port: original_dst().port(),
                            seq: 0x1000 + u32::from(i),
                            ack: 0,
                            flags: tcp::SYN,
                            window: u16::MAX,
                            urgent: 0,
                            options: tcp::Options {
                                mss: Some(MSS as u16),
                                ..tcp::Options::default()
                            },
                        };
                        encode(src, original_dst(), &h, &[])
                    })
                    .collect();
                (
                    Stack::new(transparent(), Instant::now()),
                    syns,
                    vec![0u8; 2048],
                )
            },
            |(mut stack, syns, mut out)| {
                let now = Instant::now();
                for p in &syns {
                    assert_eq!(stack.receive(now, p), Rx::Consumed);
                    let info = stack.poll_accept().expect("reported");
                    stack.tcp_accept(info.id, AcceptOpts::default()).unwrap();
                    black_box(stack.poll_transmit(now, &mut out).expect("SYN-ACK"));
                }
                (stack, syns, out)
            },
            BatchSize::PerIteration,
        )
    });
    g.finish();
}

const MANY_FLOWS: usize = 10_000;

/// Accepted transparent flows from distinct clients. Each 64-packet driver batch shares one
/// timestamp, advances virtual time by 64 microseconds and services protocol deadlines.
struct Fleet {
    stack: Stack,
    flows: Vec<Member>,
    now: Instant,
    delivered: u64,
    out: Vec<u8>,
    read: Vec<u8>,
}

struct Member {
    id: FlowId,
    client: SocketAddr,
    /// The stack's next sequence number, which every client segment acknowledges.
    ack: u32,
    /// The client's next sequence number.
    next: u32,
    segments: u32,
}

fn client_header(client: SocketAddr, seq: u32, ack: u32, flags: u8) -> tcp::Header {
    tcp::Header {
        src_port: client.port(),
        dst_port: original_dst().port(),
        seq,
        ack,
        flags,
        window: u16::MAX,
        urgent: 0,
        options: tcp::Options::default(),
    }
}

impl Fleet {
    fn new() -> Fleet {
        let mut cfg = transparent();
        cfg.max_flows = MANY_FLOWS as u32;
        // Accepted flows commit their initial window beyond the floor; keep admission out of it.
        cfg.memory_limit = 1 << 30;
        let now = Instant::now();
        let mut stack = Stack::new(cfg, now);
        let mut out = vec![0u8; 2048];
        let flows = (0..MANY_FLOWS)
            .map(|i| {
                let ip = Ipv4Addr::new(10, 1, (i / 250) as u8, (i % 250 + 1) as u8);
                let client = SocketAddr::new(ip.into(), 40_000);
                let mut syn = client_header(client, 0x1000, 0, tcp::SYN);
                syn.options.mss = Some(MSS as u16);
                syn.options.wscale = Some(7);
                syn.options.sack_permitted = true;
                let packet = encode(client, original_dst(), &syn, &[]);
                assert_eq!(stack.receive(now, &packet), Rx::Consumed);
                let info = stack.poll_accept().expect("the SYN is reported");
                stack.tcp_accept(info.id, AcceptOpts::default()).unwrap();
                let n = stack.poll_transmit(now, &mut out).expect("SYN-ACK");
                let ip = wire::parse_ip(&out[..n]).unwrap();
                let (synack, _) = tcp::parse(&out[ip.payload.clone()]).unwrap();
                let member = Member {
                    id: info.id,
                    client,
                    ack: synack.seq.wrapping_add(1),
                    next: syn.seq.wrapping_add(1),
                    segments: 0,
                };
                let h = client_header(client, member.next, member.ack, tcp::ACK);
                let packet = encode(client, original_dst(), &h, &[]);
                assert_eq!(stack.receive(now, &packet), Rx::Consumed);
                assert_eq!(stack.tcp_state(info.id), Some(TcpState::Established));
                member
            })
            .collect();
        while stack.poll_transmit(now, &mut out).is_some() {}
        Fleet {
            stack,
            flows,
            now,
            delivered: 0,
            out,
            read: vec![0u8; 64 * 1024],
        }
    }

    /// One full segment per flow. `holes` swaps each hundredth segment with its successor;
    /// this measures receiver OOO/SACK/gap-fill cost, not sender loss detection or retransmission.
    fn round(&mut self, holes: bool, payload: &[u8]) -> Vec<(usize, Vec<u8>, usize)> {
        let mut packets = Vec::with_capacity(self.flows.len() * 102 / 100);
        for (i, f) in self.flows.iter_mut().enumerate() {
            let hole = holes && f.segments % 100 == 99;
            let mut next = || {
                let h = client_header(f.client, f.next, f.ack, tcp::ACK);
                f.next = f.next.wrapping_add(payload.len() as u32);
                f.segments += 1;
                encode(f.client, original_dst(), &h, payload)
            };
            if hole {
                let late = next();
                packets.push((i, next(), 0));
                packets.push((i, late, 2 * payload.len()));
            } else {
                packets.push((i, next(), payload.len()));
            }
        }
        packets
    }

    fn deliver(&mut self, flow: usize, packet: &[u8], expected_read: usize) {
        if self.delivered.is_multiple_of(64) {
            self.now += Duration::from_micros(64);
            self.stack.handle_timeout(self.now);
        }
        assert_eq!(self.stack.receive(self.now, packet), Rx::Consumed);
        match self.stack.tcp_read(self.flows[flow].id, &mut self.read) {
            Ok(n) => assert_eq!(black_box(n), expected_read),
            Err(e) => {
                assert_eq!(e, StreamError::WouldBlock);
                assert_eq!(expected_read, 0);
            }
        }
        while self.stack.poll_transmit(self.now, &mut self.out).is_some() {}
        self.delivered += 1;
        if self.delivered.is_multiple_of(64) {
            black_box(self.stack.poll_timeout());
        }
    }
}

/// Per-segment receive cost when the flow table, TCBs and timers no longer fit in cache.
fn many_flows(c: &mut Criterion) {
    let mut g = c.benchmark_group("transparent_tcp_many");
    g.throughput(Throughput::Elements(1));
    let payload = vec![0x5au8; MSS];
    for (name, holes) in [
        ("receive_10k_flows", false),
        ("receive_10k_flows_1pct_holes", true),
    ] {
        // Built on first use: a filtered-out case must not pay for ten thousand handshakes.
        let mut fleet = None;
        let mut packets = Vec::new();
        let mut cursor = 0;
        g.bench_function(name, |b| {
            b.iter_custom(|iters| {
                let fleet = fleet.get_or_insert_with(Fleet::new);
                let mut elapsed = Duration::ZERO;
                let mut left = iters as usize;
                while left > 0 {
                    if cursor == packets.len() {
                        packets = fleet.round(holes, &payload);
                        cursor = 0;
                    }
                    let n = left.min(packets.len() - cursor);
                    let t = Instant::now();
                    for (flow, p, expected_read) in &packets[cursor..cursor + n] {
                        fleet.deliver(*flow, p, *expected_read);
                    }
                    elapsed += t.elapsed();
                    cursor += n;
                    left -= n;
                }
                elapsed
            })
        });
    }
    g.finish();
}

/// Every packet of a `len`-byte transparent datagram from `original_dst()` to `client()`.
fn datagram_packets(len: usize) -> Vec<Vec<u8>> {
    let mut tx = Stack::new(transparent(), Instant::now());
    let mut out = vec![0u8; 2048];
    let n = tx
        .udp_send_from(original_dst(), client(), &vec![0x33u8; len], &mut out)
        .unwrap();
    let mut packets = vec![out[..n].to_vec()];
    while let Some(n) = tx.poll_transmit(Instant::now(), &mut out) {
        packets.push(out[..n].to_vec());
    }
    packets
}

fn transparent_udp(c: &mut Criterion) {
    let mut g = c.benchmark_group("transparent_udp");
    let now = Instant::now();
    let endpoints = (original_dst(), client());
    for (name, len) in [("1200_byte", 1200usize), ("4000_byte_fragmented", 4000)] {
        let packets = datagram_packets(len);
        let count = packets.len() as u64;
        assert_eq!(count > 1, len > 1400, "{len}");
        g.throughput(Throughput::Elements(count));
        g.bench_function(format!("receive_{name}"), |b| {
            let mut rx = Stack::new(transparent(), now);
            b.iter(|| {
                for (i, p) in packets.iter().enumerate() {
                    let result = rx.receive(now, p);
                    if i + 1 < packets.len() {
                        assert_eq!(result, Rx::Consumed);
                    } else {
                        match result {
                            Rx::Transparent {
                                src,
                                dst,
                                dscp,
                                payload,
                            }
                            | Rx::TransparentOwned {
                                src,
                                dst,
                                dscp,
                                payload,
                                ..
                            } => {
                                assert_eq!((src, dst), endpoints);
                                assert_eq!(dscp, 0);
                                assert_eq!(payload.len(), len);
                                black_box(payload);
                            }
                            other => panic!("datagram was not delivered: {other:?}"),
                        }
                    }
                }
            })
        });
        g.bench_function(format!("send_from_{name}"), |b| {
            let mut tx = Stack::new(transparent(), now);
            let payload = vec![0x33u8; len];
            let mut out = vec![0u8; 2048];
            b.iter(|| {
                black_box(
                    tx.udp_send_from(endpoints.0, endpoints.1, &payload, &mut out)
                        .unwrap(),
                );
                let mut emitted = 1;
                while let Some(n) = tx.poll_transmit(now, &mut out) {
                    black_box(n);
                    emitted += 1;
                }
                assert_eq!(emitted, count, "every fragment must be emitted");
            })
        });
    }
    g.finish();
}

/// `OUTSTANDING` segments in flight, segment 0 lost (the cumulative ACK never moves) and every
/// ACK carrying SACK blocks over the flight. `blocks(i, una)` builds the options of the i-th ACK.
fn sack_ack_stream(
    c: &mut Criterion,
    group: &str,
    name: &str,
    cc: CongestionControl,
    acks: u32,
    blocks: impl Fn(u32, u32) -> Vec<(u32, u32)>,
) {
    let mut g = c.benchmark_group(group);
    g.throughput(Throughput::Elements(u64::from(acks)));
    g.bench_function(name, |b| {
        b.iter_batched(
            || {
                let mut f = Flow::connect_with(cc);
                f.grow(OUTSTANDING + 100);
                let una = f.snd_nxt;
                let data = vec![0xa5u8; OUTSTANDING as usize * MSS];
                assert_eq!(f.stack.tcp_write(f.id, &data), Ok(data.len()));
                f.send(OUTSTANDING as usize);
                f.now += 10 * MS;
                let packets: Vec<Vec<u8>> = (0..acks)
                    .map(|i| f.ack_packet(una, &blocks(i, una)))
                    .collect();
                (f, packets)
            },
            |(mut f, packets)| {
                for p in &packets {
                    black_box(f.stack.receive(f.now, p));
                }
                assert!(f.stack.tcp_stats(f.id).unwrap().sacked_bytes > 0);
                (f, packets)
            },
            BatchSize::PerIteration,
        )
    });
    g.finish();
}

/// Left edge of segment `i` after the cumulative ACK point.
fn seg(una: u32, i: u32) -> u32 {
    una.wrapping_add(i * MSS as u32)
}

fn sack_processing(c: &mut Criterion) {
    for (group, cc) in [
        ("tcp", CongestionControl::Cubic),
        ("tcp_bbr", CongestionControl::Bbr),
    ] {
        // Four wide blocks, repeated unchanged: the scoreboard walk without new information.
        sack_ack_stream(
            c,
            group,
            "sack_1000_wide_blocks",
            cc,
            OUTSTANDING,
            |_, una| {
                (0..4)
                    .map(|j| (seg(una, 250 * j + 1), seg(una, 250 * j + 250)))
                    .collect()
            },
        );
        // Four blocks each growing by one segment per ACK until they are 249 segments wide.
        sack_ack_stream(c, group, "sack_1000_extending_blocks", cc, 996, |i, una| {
            (0..4)
                .filter_map(|j| {
                    let width = (i + 4 - j) / 4;
                    (width > 0).then(|| (seg(una, 250 * j + 1), seg(una, 250 * j + 1 + width)))
                })
                .collect()
        });
    }
}

criterion_group!(
    benches,
    receive_and_ack,
    transmit_bulk,
    sack_processing,
    passive_open,
    many_flows,
    transparent_udp
);
criterion_main!(benches);
