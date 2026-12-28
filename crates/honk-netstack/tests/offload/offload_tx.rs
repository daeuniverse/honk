//! TSO/USO transmit: segmentation correctness against an independent kernel model, window,
//! pacing and descriptor bookkeeping, retransmission, and "caps off means the old behaviour".

use std::time::{Duration, Instant};

use crate::offload_common::*;
use honk_netstack::wire::tcp::{self, ACK, FIN, PSH};
use honk_netstack::wire::{self, PROTO_TCP, PROTO_UDP};
use honk_netstack::{
    Config, CongestionControl, GsoKind, Rx, Stack, StreamError, TcpState, Transmit, TxCaps, TxCsum,
    UdpError,
};

struct Bulk {
    received: Vec<u8>,
    packets: usize,
    tso_packets: usize,
    max_segs: usize,
    max_payload: usize,
    first_tso: Option<(Transmit, Pkt)>,
}

/// Checks one emitted packet the way the receiving kernel would and returns its payload.
fn check_packet(t: &Transmit, p: &Pkt) -> usize {
    assert_eq!(t.len, p.raw.len());
    match t.gso {
        None => {
            assert_eq!(t.csum, TxCsum::Full);
            assert!(
                tcp::verify_checksum(p.src.ip(), p.dst.ip(), &p.raw[p.ip_len..]),
                "a plain packet carries a complete checksum"
            );
            1
        }
        Some(g) => {
            assert_eq!(g.kind, GsoKind::Tcp);
            assert_eq!(
                t.csum,
                TxCsum::Partial {
                    start: p.ip_len as u16,
                    offset: 16
                }
            );
            let seg_len = p.tcp_len + p.payload.len();
            let seed = pseudo_seed(p.src.ip(), p.dst.ip(), PROTO_TCP, seg_len);
            let field = u16::from_be_bytes([p.raw[p.ip_len + 16], p.raw[p.ip_len + 17]]);
            assert_eq!(
                field, seed,
                "the field holds the pseudo-header sum of the whole packet"
            );
            // The NIC completes the checksum of the whole packet: it must come out valid.
            let mut whole = p.raw.clone();
            complete_checksum(&mut whole, p.ip_len, 16);
            assert!(tcp::verify_checksum(
                p.src.ip(),
                p.dst.ip(),
                &whole[p.ip_len..]
            ));
            // And every segment the kernel cuts is a valid, well-formed packet.
            let segs = tso_segments(t, p);
            let mut rebuilt = Vec::new();
            for (i, s) in segs.iter().enumerate() {
                let q = decode(s);
                assert!(tcp::verify_checksum(q.src.ip(), q.dst.ip(), &s[q.ip_len..]));
                assert_eq!(
                    q.h.seq,
                    p.h.seq.wrapping_add((i * usize::from(g.size)) as u32)
                );
                assert!(q.payload.len() <= usize::from(g.size));
                if i + 1 != segs.len() {
                    assert_eq!(
                        q.payload.len(),
                        usize::from(g.size),
                        "only the last is short"
                    );
                    assert_eq!(q.h.flags & (FIN | PSH), 0);
                }
                rebuilt.extend_from_slice(&q.payload);
            }
            assert_eq!(rebuilt, p.payload);
            assert!(segs.len() >= 2);
            segs.len()
        }
    }
}

/// Writes `total` bytes, drains with `c.caps` and acknowledges every round after `rtt`.
fn pump(c: &mut Conn, total: usize, rtt: Duration) -> Bulk {
    let data = pattern(total, 3);
    let mut written = 0;
    let mut b = Bulk {
        received: Vec::new(),
        packets: 0,
        tso_packets: 0,
        max_segs: 0,
        max_payload: 0,
        first_tso: None,
    };
    for _ in 0..20_000 {
        if written < total {
            match c.stack.tcp_write(c.id, &data[written..]) {
                Ok(n) => written += n,
                Err(StreamError::WouldBlock) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
        c.stack.handle_timeout(c.now);
        let base = c.snd;
        let mut got = 0usize;
        let stats = c.stack.tcp_stats(c.id).unwrap();
        for (t, p) in c.drain() {
            if p.payload.is_empty() {
                continue;
            }
            assert_eq!(
                p.h.seq,
                base.wrapping_add(got as u32),
                "packets leave in sequence"
            );
            let segs = check_packet(&t, &p);
            b.packets += 1;
            if let Some(rate) = stats.pacing_rate {
                // Two milliseconds at the current pacing rate, and never below two segments.
                let burst = (u128::from(rate) * 2_000_000 / 1_000_000_000) as usize;
                assert!(
                    p.payload.len() <= burst.max(2 * 1368),
                    "{} bytes at pacing_rate {rate} srtt {:?} cwnd {}",
                    p.payload.len(),
                    stats.srtt,
                    stats.cwnd
                );
                b.max_payload = b.max_payload.max(p.payload.len());
            }
            if t.gso.is_some() {
                b.tso_packets += 1;
                b.max_segs = b.max_segs.max(segs);
                b.first_tso.get_or_insert((t, p.clone()));
            }
            got += p.payload.len();
            b.received.extend_from_slice(&p.payload);
            c.echo(&p);
        }
        c.now += rtt;
        if got > 0 {
            c.ack_to(base.wrapping_add(got as u32), &[]);
        }
        if b.received.len() == total {
            break;
        }
    }
    assert_eq!(b.received.len(), total, "everything was delivered");
    assert!(b.received == data, "the byte stream is intact");
    b
}

fn complete_single_partial(tx: &Transmit, packet: &mut Pkt) {
    let Pkt {
        raw,
        ip_len,
        src,
        dst,
        ..
    } = packet;
    assert_eq!(tx.len, raw.len());
    assert_eq!(tx.gso, None);
    assert_eq!(
        tx.csum,
        TxCsum::Partial {
            start: *ip_len as u16,
            offset: 16,
        }
    );
    let seed = pseudo_seed(src.ip(), dst.ip(), PROTO_TCP, raw.len() - *ip_len);
    assert_eq!(
        u16::from_be_bytes([raw[*ip_len + 16], raw[*ip_len + 17]]),
        seed
    );
    complete_checksum(raw, *ip_len, 16);
    assert_eq!(sum16(&raw[*ip_len..], u32::from(seed)), u16::MAX);
}

#[test]
fn single_tcp_checksum_offload_is_independent_and_family_specific() {
    let csum4 = TxCaps {
        csum4: true,
        ..TxCaps::NONE
    };
    let csum6 = TxCaps {
        csum6: true,
        ..TxCaps::NONE
    };
    assert_eq!(TxCaps::default(), TxCaps::NONE);
    for (client, dst, own, other) in [(CLIENT, DST, csum4, csum6), (CLIENT6, DST6, csum6, csum4)] {
        for (caps, partial) in [
            (TxCaps::NONE, false),
            (other, false),
            (own, true),
            (TxCaps::ALL, true),
        ] {
            let mut c = Conn::with_addrs(transparent(), client, dst);
            c.caps = caps;
            let data = pattern(173, 4);
            assert_eq!(c.stack.tcp_write(c.id, &data), Ok(data.len()));
            let mut out = c.drain();
            assert_eq!(out.len(), 1);
            let (tx, mut packet) = out.pop().unwrap();
            assert_eq!(tx.flow, Some(c.id));
            assert_eq!(packet.payload, data);
            if partial {
                complete_single_partial(&tx, &mut packet);
            } else {
                assert_eq!(check_packet(&tx, &packet), 1);
            }

            let mut legacy = vec![0; tx.len];
            assert_eq!(
                tcp::emit_packet(
                    &mut legacy,
                    packet.src.ip(),
                    packet.dst.ip(),
                    &packet.h,
                    [&data, &[]],
                ),
                Some(tx.len)
            );
            assert_eq!(packet.raw, legacy);
        }
    }
}

#[test]
fn queued_reset_and_compact_time_wait_ack_use_tcp_checksum_offload() {
    for (client, dst) in [(CLIENT, DST), (CLIENT6, DST6)] {
        let mut c = Conn::with_addrs(transparent(), client, dst);
        c.caps = TxCaps::ALL;
        c.stack.tcp_close(c.id);
        let [(tx, mut fin)] = c.drain().try_into().unwrap();
        assert_eq!(fin.h.flags, FIN | ACK);
        complete_single_partial(&tx, &mut fin);
        c.echo(&fin);
        c.now += ms(5);
        let end = fin.h.seq.wrapping_add(1);
        c.ack_to(end, &[]);
        c.now += ms(5);
        let peer_fin = c.client_pkt(FIN | ACK, &[], &[]);
        assert_eq!(c.stack.receive(c.now, &peer_fin), Rx::Consumed);
        assert_eq!(c.drain().len(), 1);
        assert_eq!(c.stack.stats().timewait_entries, 1);

        c.now += ms(5);
        assert_eq!(c.stack.receive(c.now, &peer_fin), Rx::Consumed);
        let [(tx, mut ack)] = c.drain().try_into().unwrap();
        assert_eq!(tx.flow, Some(c.id));
        assert_eq!((ack.h.flags, ack.h.seq, ack.h.ack), (ACK, end, c.seq + 1));
        complete_single_partial(&tx, &mut ack);

        let now = c.now;
        let mut stack = Stack::new(transparent(), now);
        let syn = build(
            addr(client),
            addr(dst),
            1000,
            0,
            tcp::SYN,
            opts_syn(1440),
            &[],
        );
        assert_eq!(stack.receive(now, &syn), Rx::Consumed);
        let rejected = stack.poll_accept().unwrap().id;
        stack.tcp_refuse(rejected, honk_netstack::Refuse::Rst);
        let [(tx, mut rst)] = drain(&mut stack, now, TxCaps::ALL).try_into().unwrap();
        assert_eq!(tx.flow, Some(rejected));
        assert_eq!((rst.h.flags, rst.h.ack), (tcp::RST | ACK, 1001));
        complete_single_partial(&tx, &mut rst);
    }
}

#[test]
fn tso_packets_carry_many_mss_segments_behind_one_header_and_a_pseudo_checksum() {
    let mut c = Conn::new(transparent());
    c.caps = TCP_TSO;
    let b = pump(&mut c, 3 << 20, ms(1));
    assert!(b.tso_packets > 0);
    assert!(
        b.max_segs >= 40,
        "a fast path fills 64 KiB: {} segments",
        b.max_segs
    );
    let (t, p) = b.first_tso.unwrap();
    let g = t.gso.unwrap();
    assert_eq!(g.size, 1368, "gso_size is the payload per segment");
    assert_eq!(usize::from(g.hdr_len), 20 + 32);
    assert!(p.raw.len() <= 65535);
    let stats = c.stack.stats();
    assert!(
        stats.tx_packets < (3 << 20) / 1368 / 4,
        "far fewer packets than segments: {}",
        stats.tx_packets
    );
    assert_eq!(c.stack.tcp_stats(c.id).unwrap().retrans_segments, 0);
}

#[test]
fn ipv6_tso_uses_the_v6_pseudo_header() {
    let mut c = Conn::with_addrs(transparent(), CLIENT6, DST6);
    c.caps = TCP_TSO;
    let b = pump(&mut c, 1 << 20, ms(1));
    let (t, p) = b.first_tso.expect("a v6 TSO packet");
    assert_eq!(p.ip_len, 40);
    assert_eq!(
        t.csum,
        TxCsum::Partial {
            start: 40,
            offset: 16
        }
    );
    assert!(p.raw.len() <= 65535);
}

#[test]
fn a_cap_for_the_other_family_does_not_enable_tso() {
    let mut c = Conn::new(transparent());
    c.caps = TxCaps {
        tso6: true,
        uso4: true,
        ..TxCaps::NONE
    };
    let b = pump(&mut c, 1 << 20, ms(1));
    assert_eq!(b.tso_packets, 0);
}

#[test]
fn caps_off_is_byte_identical_to_poll_transmit() {
    // Same script twice; one drives `poll_transmit`, the other `poll_transmit_with(NONE)`.
    fn run(with: bool) -> Vec<Vec<u8>> {
        let mut c = Conn::new(transparent());
        let data = pattern(600_000, 11);
        let mut written = 0;
        let mut seen = Vec::new();
        let mut buf = vec![0u8; 70_000];
        let mut acked = c.snd;
        for _ in 0..4000 {
            if written < data.len() {
                match c.stack.tcp_write(c.id, &data[written..]) {
                    Ok(n) => written += n,
                    Err(StreamError::WouldBlock) => {}
                    Err(e) => panic!("{e:?}"),
                }
            }
            c.stack.handle_timeout(c.now);
            let mut got = 0u32;
            loop {
                let n = if with {
                    c.stack
                        .poll_transmit_with(c.now, &mut buf, TxCaps::NONE)
                        .map(|t| {
                            assert_eq!(t, plain(t.len, Some(c.id)));
                            t.len
                        })
                } else {
                    c.stack.poll_transmit(c.now, &mut buf)
                };
                let Some(n) = n else { break };
                let p = decode(&buf[..n]);
                got += p.payload.len() as u32;
                c.echo(&p);
                seen.push(buf[..n].to_vec());
            }
            c.now += ms(20);
            if got > 0 {
                acked = acked.wrapping_add(got);
                c.ack_to(acked, &[]);
            }
            if written == data.len() && got == 0 {
                break;
            }
        }
        seen
    }
    let (a, b) = (run(false), run(true));
    assert!(a.len() > 400);
    assert_eq!(a, b);
}

#[test]
fn the_first_flight_is_the_same_bytes_with_and_without_tso() {
    for (cc, expected) in [
        // At the 5 ms handshake RTT, BBR Startup paces 2.77 * IW / 5 ms -> full 10-MSS IW in two 1 ms runs.
        (CongestionControl::Bbr, (10 * 1368, 10, 2)),
        // CUBIC paces 2.0 * IW / 5 ms -> 8 MSS in two 1 ms runs.
        (CongestionControl::Cubic, (8 * 1368, 8, 2)),
    ] {
        let flight = |caps: TxCaps| {
            let mut cfg = transparent();
            cfg.congestion_control = cc;
            let mut c = Conn::new(cfg);
            c.caps = caps;
            c.stack.tcp_write(c.id, &pattern(200_000, 1)).unwrap();
            let out = c.drain();
            let bytes: usize = out.iter().map(|(_, p)| p.payload.len()).sum();
            (bytes, out.len())
        };
        let (plain, plain_packets) = flight(TxCaps::NONE);
        let (tso, tso_packets) = flight(TCP_TSO);
        assert_eq!(
            plain, tso,
            "TSO changes packaging, not what the windows allow ({cc:?})"
        );
        assert_eq!((plain, plain_packets, tso_packets), expected, "{cc:?}");
    }
}

#[test]
fn the_receive_window_cuts_a_tso_packet_at_the_byte() {
    let mut c = Conn::new(transparent());
    c.caps = TCP_TSO;
    c.window = 20; // 20 << 7 = 2560 bytes
    c.client_ack(&[]);
    c.stack.tcp_write(c.id, &pattern(100_000, 2)).unwrap();
    let out = c.drain();
    let total: usize = out.iter().map(|(_, p)| p.payload.len()).sum();
    assert_eq!(total, 2560);
    assert_eq!(out.len(), 1);
    assert_eq!(
        check_packet(&out[0].0, &out[0].1),
        2,
        "one full and one short segment"
    );
    assert_eq!(out[0].1.payload.len(), 2560);
}

#[test]
fn the_pacing_burst_is_two_milliseconds_at_the_pacing_rate() {
    // A slow, long path: the two-millisecond bucket limits the burst to far fewer segments than
    // on the fast path, even as its congestion window grows. `pump` checks the bound per packet.
    let mut c = Conn::new(transparent());
    c.caps = TCP_TSO;
    let slow = pump(&mut c, 600_000, ms(100));
    let cap = 1368;
    assert!(slow.packets > 80, "{}", slow.packets);
    // A fast one takes whole TSO packets.
    let mut c = Conn::new(transparent());
    c.caps = TCP_TSO;
    let b = pump(&mut c, 3 << 20, ms(1));
    assert!(b.max_payload > 30 * cap);
    assert!(slow.max_payload < 10 * cap, "{}", slow.max_payload);
}

#[test]
fn partial_acks_and_sack_see_one_descriptor_per_segment() {
    // A short handshake RTT fits the entire flight in one paced TSO packet.
    let mut c = Conn::with_opts(transparent(), Default::default(), ms(1));
    c.caps = TCP_TSO;
    let start = c.snd;
    c.stack
        .tcp_write(c.id, &pattern(8 * 1368 + 500, 4))
        .unwrap();
    let out = c.drain();
    assert_eq!(out.len(), 1, "one TSO packet");
    let (t, p) = &out[0];
    assert!(check_packet(t, p) >= 8);
    c.echo(p);
    let cap = 1368u32;
    let total = p.payload.len() as u32;
    assert_eq!(total, 8 * cap + 500);
    let s = c.stack.tcp_stats(c.id).unwrap();
    assert_eq!(s.outstanding_bytes, total);
    c.snd = start;
    c.now += ms(1);
    // Only part of descriptor 3 arrived: conservatively none is SACKed.
    c.client_ack(&[(start + 3 * cap + 100, start + 4 * cap - 100)]);
    assert_eq!(c.stack.tcp_stats(c.id).unwrap().sacked_bytes, 0);
    // A range spanning three descriptors covers only the middle one completely.
    c.client_ack(&[(start + 3 * cap + 100, start + 6 * cap - 100)]);
    assert_eq!(c.stack.tcp_stats(c.id).unwrap().sacked_bytes, cap);
    // Segments 3 and 4 arrive: exactly two descriptors in total are now SACKed.
    c.client_ack(&[(start + 3 * cap, start + 5 * cap)]);
    let s = c.stack.tcp_stats(c.id).unwrap();
    assert_eq!(s.sacked_bytes, 2 * cap);
    assert_eq!(s.outstanding_bytes, total);
    // A cumulative ACK in the middle of a segment frees only what it covers.
    c.ack_to(start + cap + 100, &[]);
    let s = c.stack.tcp_stats(c.id).unwrap();
    assert_eq!(s.outstanding_bytes, total - cap - 100);
    assert_eq!(s.sacked_bytes, 2 * cap);
    // Everything acknowledged: nothing is left in flight.
    c.ack_to(start + total, &[]);
    let s = c.stack.tcp_stats(c.id).unwrap();
    assert_eq!((s.outstanding_bytes, s.sacked_bytes), (0, 0));
}

#[test]
fn a_run_of_lost_segments_is_retransmitted_as_one_tso_packet() {
    let mut c = Conn::new(transparent());
    c.caps = TCP_TSO;
    // Open the window first so a big flight and a big recovery allowance exist.
    pump(&mut c, 1 << 20, ms(1));
    let start = c.snd;
    let data = pattern(60_000, 21);
    let mut off = 0;
    while off < data.len() {
        off += c.stack.tcp_write(c.id, &data[off..]).unwrap();
    }
    c.now += ms(1);
    let out = c.drain();
    let flight: usize = out.iter().map(|(_, p)| p.payload.len()).sum();
    assert!(flight > 20 * 1368);
    for (_, p) in &out {
        c.echo(p);
    }
    let cap = 1368u32;
    // The first 12 segments are lost; everything after arrives.
    c.snd = start;
    c.now += ms(1);
    let hole = 12 * cap;
    c.client_ack(&[(start + hole, start + flight as u32)]);
    c.now += ms(10);
    c.stack.handle_timeout(c.now);
    let rtx = c.drain();
    let sent: usize = rtx.iter().map(|(_, p)| p.payload.len()).sum();
    assert!(sent > 0, "the lost run is retransmitted");
    let mut covered = 0;
    let mut tso = 0;
    for (t, p) in &rtx {
        assert_eq!(p.h.seq, start.wrapping_add(covered as u32));
        assert_eq!(
            p.payload,
            data_at(&data, &out, start, p.h.seq, p.payload.len()),
            "retransmitted bytes are the originals"
        );
        if check_packet(t, p) > 1 {
            tso += 1;
        }
        covered += p.payload.len();
    }
    assert!(
        tso >= 1,
        "the run goes out as a TSO packet: {covered} bytes"
    );
    let s = c.stack.tcp_stats(c.id).unwrap();
    assert_eq!(s.retrans_bytes as usize, covered);
    assert_eq!(s.retrans_segments as usize, covered.div_ceil(cap as usize));
    assert!(covered as u32 <= hole);
}

/// The original bytes of the stream at `seq`, from the first flight `out`.
fn data_at(_data: &[u8], out: &[(Transmit, Pkt)], start: u32, seq: u32, len: usize) -> Vec<u8> {
    let mut stream = Vec::new();
    for (_, p) in out {
        stream.extend_from_slice(&p.payload);
    }
    let o = seq.wrapping_sub(start) as usize;
    stream[o..o + len].to_vec()
}

#[test]
fn fin_rides_on_the_last_segment_of_a_tso_packet() {
    let mut c = Conn::new(transparent());
    c.caps = TCP_TSO;
    let start = c.snd;
    c.stack.tcp_write(c.id, &pattern(5000, 8)).unwrap();
    c.stack.tcp_shutdown(c.id).unwrap();
    let out = c.drain();
    assert_eq!(out.len(), 1);
    let (t, p) = &out[0];
    assert_eq!(check_packet(t, p), 4);
    assert!(
        p.h.flags & FIN != 0,
        "the header carries FIN; the kernel keeps it on the last"
    );
    assert!(p.h.flags & PSH != 0);
    assert_eq!(p.payload.len(), 5000);
    assert_eq!(c.stack.tcp_state(c.id), Some(TcpState::FinWait1));
    c.now += ms(1);
    c.ack_to(start + 5001, &[]);
    assert_eq!(c.stack.tcp_state(c.id), Some(TcpState::FinWait2));
}

#[test]
fn a_small_output_buffer_degrades_to_plain_packets() {
    let mut c = Conn::new(transparent());
    c.stack.tcp_write(c.id, &pattern(50_000, 6)).unwrap();
    let mut buf = vec![0u8; 3000];
    let mut got = Vec::new();
    while let Some(t) = c.stack.poll_transmit_with(c.now, &mut buf, TCP_TSO) {
        let p = decode(&buf[..t.len]);
        assert!(t.len <= 3000);
        if p.payload.len() > 1368 {
            assert!(t.gso.is_some());
            check_packet(&t, &p);
        }
        got.extend_from_slice(&p.payload);
    }
    assert_eq!(got, pattern(50_000, 6)[..got.len()]);
    assert!(got.len() > 10_000);
    // A buffer that cannot hold one MTU packet still blocks, as before.
    let mut tiny = vec![0u8; 500];
    assert_eq!(c.stack.poll_transmit_with(c.now, &mut tiny, TCP_TSO), None);
}

fn endpoint_client() -> (Stack, honk_netstack::FlowId, Instant, u32, u32) {
    let t0 = Instant::now();
    let mut cfg = Config::new([5; 32]);
    cfg.local_v4 = Some("10.0.0.2".parse().unwrap());
    let mut s = Stack::new(cfg, t0);
    let remote = addr(DST);
    let id = s.tcp_connect(t0, remote).unwrap();
    let mut buf = [0u8; 2000];
    let n = s.poll_transmit(t0, &mut buf).unwrap();
    let syn = decode(&buf[..n]);
    let synack = build(
        remote,
        syn.src,
        7000,
        syn.h.seq.wrapping_add(1),
        tcp::SYN | ACK,
        opts_syn(1460),
        &[],
    );
    assert_eq!(s.receive(t0 + ms(2), &synack), Rx::Consumed);
    (s, id, t0 + ms(2), 7001, syn.h.seq.wrapping_add(1))
}

#[test]
fn an_endpoint_stack_ignores_tx_caps() {
    let (mut s, id, now, _, _) = endpoint_client();
    s.tcp_write(id, &pattern(100_000, 1)).unwrap();
    let mut buf = vec![0u8; 70_000];
    let mut n = 0;
    while let Some(t) = s.poll_transmit_with(now, &mut buf, TxCaps::ALL) {
        assert_eq!(
            t,
            plain(t.len, Some(id)),
            "endpoint packets are complete and single"
        );
        assert!(t.len <= 1420);
        n += 1;
    }
    assert!(n >= 10);
}

#[test]
fn uso_sends_one_packet_that_splits_back_into_the_datagrams() {
    let mut s = Stack::new(transparent(), Instant::now());
    let (src, dst) = (addr(DST), addr(CLIENT));
    for (src, dst) in [(src, dst), (addr(DST6), addr(CLIENT6))] {
        let payload = pattern(20 * 1000 + 123, 5);
        let mut out = vec![0u8; 70_000];
        let t = s
            .udp_send_gso_from((src, dst), &payload, 1000, TxCaps::ALL, &mut out)
            .unwrap();
        let g = t.gso.unwrap();
        assert_eq!((g.kind, g.size), (GsoKind::UdpL4, 1000));
        let ip = wire::parse_ip(&out[..t.len]).unwrap();
        assert_eq!(ip.proto, PROTO_UDP);
        assert_eq!(usize::from(g.hdr_len), ip.payload.start + 8);
        assert_eq!(
            t.csum,
            TxCsum::Partial {
                start: ip.payload.start as u16,
                offset: 6
            }
        );
        let udp_len = ip.payload.len();
        assert_eq!(udp_len, 8 + payload.len());
        let field = u16::from_be_bytes([out[ip.payload.start + 6], out[ip.payload.start + 7]]);
        assert_eq!(field, pseudo_seed(src.ip(), dst.ip(), PROTO_UDP, udp_len));
        // The device completes the checksum of the whole packet.
        let mut whole = out[..t.len].to_vec();
        complete_checksum(&mut whole, ip.payload.start, 6);
        assert!(wire::udp::verify_checksum(
            src.ip(),
            dst.ip(),
            &whole[ip.payload.start..]
        ));
        // Each datagram the device cuts is a valid packet on its own, boundaries intact.
        let mut seen = Vec::new();
        for chunk in payload.chunks(1000) {
            let mut b = vec![0u8; chunk.len() + 80];
            let n = wire::udp::emit_packet(&mut b, src, dst, chunk).unwrap();
            let q = wire::parse_ip(&b[..n]).unwrap();
            assert!(wire::udp::verify_checksum(
                src.ip(),
                dst.ip(),
                &b[q.payload.clone()]
            ));
            seen.push(chunk.len());
        }
        assert_eq!(seen.len(), 21);
        assert_eq!(seen.last(), Some(&123));
    }
    assert_eq!(s.stats().tx_packets, 2);
}

#[test]
fn scatter_uso_preserves_wire_bytes_and_ipv4_ids_on_rejection() {
    let now = Instant::now();
    for pair in [(addr(DST), addr(CLIENT)), (addr(DST6), addr(CLIENT6))] {
        let mut a = Stack::new(transparent(), now);
        let mut b = Stack::new(transparent(), now);
        let mut flat = [0; 256];
        let mut scatter = [0; 256];
        for invalid in [
            &[b"x".as_slice(), b""][..],
            &[b"aa", b"b", b"cc"],
            &[b"a", b"bb"],
        ] {
            assert_eq!(
                b.udp_send_gso_slices_from(pair, invalid, TxCaps::ALL, &mut scatter),
                Err(UdpError::TooLarge)
            );
        }
        let parts: &[&[u8]] = &[b"abcd", b"EFGH", b"!"];
        for _ in 0..2 {
            let first = a
                .udp_send_gso_from(pair, b"abcdEFGH!", 4, TxCaps::ALL, &mut flat)
                .unwrap();
            let second = b
                .udp_send_gso_slices_from(pair, parts, TxCaps::ALL, &mut scatter)
                .unwrap();
            assert_eq!(first, second);
            assert_eq!(&flat[..first.len], &scatter[..second.len]);
        }
    }
}

#[test]
fn uso_errors_consume_nothing_and_respect_the_limits() {
    let mut s = Stack::new(transparent(), Instant::now());
    let (src, dst) = (addr(DST), addr(CLIENT));
    let mut out = vec![0u8; 70_000];
    let big = pattern(10_000, 1);
    let try_send = |s: &mut Stack, size: u16, caps: TxCaps, payload: &[u8], out: &mut [u8]| {
        s.udp_send_gso_from((src, dst), payload, size, caps, out)
    };
    assert_eq!(
        try_send(&mut s, 1000, TxCaps::NONE, &big, &mut out),
        Err(UdpError::Offload)
    );
    assert_eq!(
        try_send(
            &mut s,
            1000,
            TxCaps {
                uso6: true,
                ..TxCaps::NONE
            },
            &big,
            &mut out
        ),
        Err(UdpError::Offload),
        "the family's own capability is required"
    );
    // 65 datagrams of 100 bytes: over the portable limit of 64.
    assert_eq!(
        try_send(&mut s, 100, TxCaps::ALL, &pattern(6500, 1), &mut out),
        Err(UdpError::TooLarge)
    );
    assert!(try_send(&mut s, 100, TxCaps::ALL, &pattern(6400, 1), &mut out).is_ok());
    // A datagram that does not fit the MTU with its headers.
    assert_eq!(
        try_send(&mut s, 1400, TxCaps::ALL, &big, &mut out),
        Err(UdpError::TooLarge)
    );
    assert_eq!(
        try_send(&mut s, 0, TxCaps::ALL, &big, &mut out),
        Err(UdpError::TooLarge)
    );
    assert_eq!(
        try_send(&mut s, 1000, TxCaps::ALL, &big, &mut out[..5000]),
        Err(UdpError::BufferTooSmall)
    );
    assert_eq!(
        s.udp_send_gso_from((src, addr(CLIENT6)), &big, 1000, TxCaps::ALL, &mut out),
        Err(UdpError::FamilyMismatch)
    );
    // One datagram's worth is an ordinary send.
    let t = try_send(&mut s, 1000, TxCaps::NONE, &big[..900], &mut out).unwrap();
    assert_eq!(t, plain(t.len, None));
    assert_eq!(s.stats().tx_packets, 2);
    // An endpoint stack never takes offload.
    let mut e = Stack::new(Config::new([1; 32]), Instant::now());
    assert_eq!(
        e.udp_send_gso_from((src, dst), &big, 1000, TxCaps::ALL, &mut out),
        Err(UdpError::Offload)
    );
}

#[test]
fn max_mss_caps_each_segment_not_the_super_packet() {
    let opts = honk_netstack::AcceptOpts {
        max_mss: Some(600),
        ..Default::default()
    };
    let mut c = Conn::with_opts(transparent(), opts, ms(1));
    c.caps = TCP_TSO;
    c.stack.tcp_write(c.id, &pattern(6000, 3)).unwrap();
    let out = c.drain();
    assert_eq!(out.len(), 1);
    let (tx, packet) = &out[0];
    let gso = tx
        .gso
        .expect("multiple path-sized segments behind one header");
    assert_eq!(gso.size, 588, "MSS minus timestamp options");
    assert!(packet.payload.len() > 600);
    check_packet(tx, packet);
    for segment in tso_segments(tx, packet) {
        let segment = decode(&segment);
        assert!(segment.payload.len() <= 588);
        assert!(segment.raw.len() <= 600 + 20 + 20);
    }
}

#[test]
fn single_udp_checksum_uses_only_transparent_udp_family_capability() {
    for (src, dst) in [(addr(DST), addr(CLIENT)), (addr(DST6), addr(CLIENT6))] {
        let v6 = dst.is_ipv6();
        let family = |own| TxCaps {
            csum4: true,
            csum6: true,
            udp_csum4: own != v6,
            udp_csum6: own == v6,
            ..TxCaps::NONE
        };
        for (cfg, caps, partial) in [
            (transparent(), family(true), true),
            (transparent(), family(false), false),
            (Config::new([9; 32]), TxCaps::ALL, false),
        ] {
            let mut stack = Stack::new(cfg, Instant::now());
            let mut bytes = [0; 1500];
            let len = 10u16;
            let seed = pseudo_seed(src.ip(), dst.ip(), PROTO_UDP, usize::from(len));
            let header = [src.port(), dst.port(), len, seed].map(u16::to_be_bytes);
            let mangled = (!sum16(header.as_flattened(), 0)).to_be_bytes();
            for data in [&[][..], b"odd-sized", &[0x45; 1372], &mangled] {
                let tx = stack
                    .udp_send_from_with(src, dst, data, caps, &mut bytes)
                    .unwrap();
                let ip = wire::parse_ip(&bytes[..tx.len]).unwrap();
                let start = ip.payload.start;
                assert_eq!(&bytes[start + 8..tx.len], data);
                assert_eq!((tx.gso, tx.flow, tx.source), (None, None, None));
                if partial {
                    assert_eq!(
                        tx.csum,
                        TxCsum::Partial {
                            start: start as u16,
                            offset: 6
                        }
                    );
                    assert_eq!(
                        u16::from_be_bytes([bytes[start + 6], bytes[start + 7]]),
                        pseudo_seed(src.ip(), dst.ip(), PROTO_UDP, data.len() + 8)
                    );
                    complete_checksum(&mut bytes[..tx.len], start, 6);
                    // Linux skb_checksum_help represents a computed UDP zero as all ones.
                    if bytes[start + 6..start + 8] == [0, 0] {
                        bytes[start + 6..start + 8].fill(0xff);
                    }
                } else {
                    assert_eq!(tx.csum, TxCsum::Full);
                }
                if data == mangled {
                    assert_eq!(&bytes[start + 6..start + 8], &[0xff, 0xff]);
                }
                assert!(wire::udp::verify_checksum(
                    src.ip(),
                    dst.ip(),
                    &bytes[ip.payload]
                ));
                let n = stack.udp_send_from(src, dst, data, &mut bytes).unwrap();
                assert!(wire::udp::verify_checksum(
                    src.ip(),
                    dst.ip(),
                    &bytes[start..n]
                ));
            }
        }
    }
}

#[test]
fn plain_udp_fragments_never_adopt_offload_metadata() {
    for (src, dst) in [(addr(DST), addr(CLIENT)), (addr(DST6), addr(CLIENT6))] {
        let now = Instant::now();
        let mut stack = Stack::new(transparent(), now);
        let mut packet = [0; 2000];
        let first = stack
            .udp_send_from_with(src, dst, &pattern(5000, 17), TxCaps::ALL, &mut packet)
            .unwrap();
        assert_eq!(first, plain(first.len, None));
        assert!(first.len <= 1420);
        assert_eq!(
            wire::parse_ip(&packet[..first.len]),
            Err(wire::ParseError::Fragment)
        );
        let mut fragments = 1;
        while let Some(tx) = stack.poll_transmit_with(now, &mut packet, TxCaps::ALL) {
            assert_eq!(
                tx,
                plain(tx.len, None),
                "IP fragmentation is not UDP segmentation"
            );
            assert!(tx.len <= 1420);
            assert_eq!(
                wire::parse_ip(&packet[..tx.len]),
                Err(wire::ParseError::Fragment)
            );
            fragments += 1;
        }
        assert!(fragments >= 4);
        assert_eq!(stack.stats().tx_packets, fragments);
    }
}

#[test]
fn uso_reserves_the_ipv4_id_run_before_plain_and_fragmented_sends() {
    let now = Instant::now();
    let mut stack = Stack::new(transparent(), now);
    let pair = (addr(DST), addr(CLIENT));
    let mut packet = [0; 70_000];
    let id = |packet: &[u8]| u16::from_be_bytes([packet[4], packet[5]]);
    let data = pattern(3000, 1);
    let tx = stack
        .udp_send_gso_from(pair, &data, 1000, TxCaps::ALL, &mut packet)
        .unwrap();
    let first = id(&packet[..tx.len]);
    // A rejected super-packet must not consume IDs.
    assert_eq!(
        stack.udp_send_gso_from(pair, &data, 1000, TxCaps::ALL, &mut packet[..100]),
        Err(UdpError::BufferTooSmall)
    );
    let n = stack
        .udp_send_from(pair.0, pair.1, b"plain", &mut packet)
        .unwrap();
    assert_eq!(id(&packet[..n]), first.wrapping_add(3));
    let tx = stack
        .udp_send_gso_from(pair, &data[..2000], 1000, TxCaps::ALL, &mut packet)
        .unwrap();
    assert_eq!(id(&packet[..tx.len]), first.wrapping_add(4));
    let n = stack
        .udp_send_from(pair.0, pair.1, &data, &mut packet)
        .unwrap();
    assert_eq!(id(&packet[..n]), first.wrapping_add(6));
    while let Some(tx) = stack.poll_transmit_with(now, &mut packet, TxCaps::ALL) {
        assert_eq!(id(&packet[..tx.len]), first.wrapping_add(6));
    }
    let n = stack
        .udp_send_from(pair.0, pair.1, b"next", &mut packet)
        .unwrap();
    assert_eq!(id(&packet[..n]), first.wrapping_add(7));
}

#[test]
fn accounted_and_burst_checksums_match_independent_wire_completion() {
    use honk_netstack::{AccountedTransmit, BurstStop};
    for (client, dst) in [(CLIENT, DST), (CLIENT6, DST6)] {
        for pulls in [0, 1, 8] {
            let mut flow = Conn::with_addrs(transparent(), client, dst);
            let data = pattern(13001, 77);
            assert_eq!(flow.stack.tcp_write(flow.id, &data).unwrap(), data.len());
            let caps = TxCaps {
                csum4: true,
                csum6: true,
                ..TxCaps::NONE
            };
            let mut frames = [[0u8; 1500]; 8];
            let mut seen = Vec::new();
            let mut check = |raw: &[u8], tx: Transmit| {
                let mut p = decode(raw);
                complete_single_partial(&tx, &mut p);
                let mut full = vec![0; tx.len];
                assert_eq!(
                    tcp::emit_packet(&mut full, p.src.ip(), p.dst.ip(), &p.h, [&p.payload, &[]]),
                    Some(tx.len)
                );
                assert_eq!(p.raw, full);
                seen.extend_from_slice(&p.payload);
            };
            if pulls == 0 {
                let AccountedTransmit::Packet(tx) =
                    flow.stack
                        .poll_transmit_accounted(flow.now, &mut frames[0], caps, false, None)
                else {
                    panic!("expected accounted TCP data")
                };
                check(&frames[0][..tx.len], tx);
            } else {
                let mut out = frames.each_mut().map(|p| &mut p[..]);
                let (n, stop) = flow.stack.poll_transmit_burst(
                    flow.now,
                    caps,
                    false,
                    &mut out[..pulls],
                    |_, bytes, tx, frag| {
                        assert!(frag.is_none());
                        check(bytes, tx);
                        true
                    },
                );
                assert!(
                    n >= pulls.min(2),
                    "expected a multi-packet burst or the requested singleton"
                );
                assert!(matches!(stop, BurstStop::Limit | BurstStop::Idle));
            }
            assert!(!seen.is_empty());
            assert_eq!(seen, data[..seen.len()]);
        }
    }
}

#[test]
fn direct_tso_reserve_aligns_and_paces_competing_flows() {
    let mut cfg = transparent();
    cfg.tcp_chunk = Some(16 << 10);
    cfg.tcp_snd_buf_max = 1 << 20;
    cfg.tcp_rcv_buf_max = 1 << 20;
    cfg.memory_limit = 8 << 20;
    let mut flow = Conn::new(cfg);
    flow.caps = TCP_TSO;
    let warmed = pump(&mut flow, 2 << 20, ms(1));
    assert!(warmed.tso_packets > 0);
    let seg_mss = usize::from(warmed.first_tso.unwrap().0.gso.unwrap().size);
    let unit = (usize::from(u16::MAX) - (20 + 20 + 12)) / seg_mss * seg_mss;
    flow.now += ms(5);

    // 8 competing flows against a 1 MiB target: per-flow target is 2 TSO units.
    let mut left = 256 << 10;
    let mut offered = 0usize;
    let first = flow
        .stack
        .tcp_reserve_tx_direct(flow.id, &mut left, flow.now, TCP_TSO, 1 << 20, 8, |spare| {
            offered = spare.iter().map(|s| s.len()).sum();
            for s in spare.iter_mut() {
                s.fill(0x55);
            }
            Ok(offered)
        })
        .unwrap();
    let n = first.expect("expected first reserve").unwrap();
    assert_eq!(n, 2 * unit, "8 competing flows must pace to 2 TSO units");
    assert_eq!(n, offered);

    // Repeating with the same unsent backlog must yield without another socket read.
    let mut left2 = 256 << 10;
    let mut called = false;
    let second = flow
        .stack
        .tcp_reserve_tx_direct(flow.id, &mut left2, flow.now, TCP_TSO, 1 << 20, 8, |_| {
            called = true;
            Ok(0)
        })
        .unwrap();
    assert!(second.is_none(), "expected Ok(None) when unsent >= target");
    assert!(!called);

    // Without TSO caps, left is not clamped to TSO units.
    let mut left3 = 7_777;
    let mut plain_offered = 0usize;
    let plain = flow
        .stack
        .tcp_reserve_tx_direct(
            flow.id,
            &mut left3,
            flow.now,
            TxCaps::NONE,
            1 << 20,
            8,
            |spare| {
                plain_offered = spare.iter().map(|s| s.len()).sum();
                Ok(plain_offered)
            },
        )
        .unwrap();
    assert_eq!(plain.unwrap().unwrap(), 7_777);
    assert_eq!(plain_offered, 7_777);
}

#[test]
fn retained_sent_descriptors_survive_bulk_ack_and_shrink_when_idle() {
    let make_flow = || {
        let mut cfg = transparent();
        cfg.tcp_chunk = Some(16 << 10);
        cfg.tcp_snd_buf_max = 1 << 20;
        cfg.tcp_rcv_buf_max = 1 << 20;
        cfg.memory_limit = 8 << 20;
        let mut f = Conn::new(cfg);
        f.caps = TCP_TSO;
        let _ = pump(&mut f, 2 << 20, ms(1));
        f.now += ms(5);
        f
    };

    // Direct TSO bulk flow: retains descriptors across cumulative ACK emptying tx, then
    // releases them on tcp_shrink_idle_sent.
    let mut direct = make_flow();
    let mut left = 256 << 10;
    let n = direct
        .stack
        .tcp_reserve_tx_direct(
            direct.id,
            &mut left,
            direct.now,
            TCP_TSO,
            1 << 20,
            1,
            |spare| {
                let total: usize = spare.iter().map(|s| s.len()).sum();
                for s in spare.iter_mut() {
                    s.fill(0x22);
                }
                Ok(total)
            },
        )
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(n >= 64_000);
    // Emit one TSO super-packet (>16 segments) without polling into idle, then ACK it.
    let mut buf = vec![0u8; 66_000];
    let mut ack_seq = direct.snd;
    while let Some(tx) = direct
        .stack
        .poll_transmit_with(direct.now, &mut buf, TCP_TSO)
    {
        let pkt = decode(&buf[..tx.len]);
        direct.echo(&pkt);
        ack_seq = pkt.h.seq.wrapping_add(pkt.payload.len() as u32);
    }
    direct.now += ms(1);
    direct.ack_to(ack_seq, &[]);
    let after_ack = direct.stack.stats().memory_allocated;
    direct.stack.tcp_shrink_idle_sent(direct.id, direct.now);
    let after_shrink = direct.stack.stats().memory_allocated;
    assert!(
        after_shrink < after_ack,
        "direct bulk flow should retain sent descriptors across ACK ({after_ack}) and shrink when idle ({after_shrink})"
    );

    // Non-Direct flow: must shrink descriptors immediately when ACK empties tx.
    let mut plain = make_flow();
    let payload = vec![0x33; 65_160];
    let mut off = 0;
    while off < payload.len() {
        let wrote = plain.stack.tcp_write(plain.id, &payload[off..]).unwrap();
        assert!(wrote > 0);
        off += wrote;
    }
    let mut ack_seq2 = plain.snd;
    while let Some(tx) = plain.stack.poll_transmit_with(plain.now, &mut buf, TCP_TSO) {
        let pkt = decode(&buf[..tx.len]);
        plain.echo(&pkt);
        ack_seq2 = pkt.h.seq.wrapping_add(pkt.payload.len() as u32);
    }
    plain.now += ms(1);
    plain.ack_to(ack_seq2, &[]);
    let plain_after_ack = plain.stack.stats().memory_allocated;
    plain.stack.tcp_shrink_idle_sent(plain.id, plain.now);
    let plain_after_shrink = plain.stack.stats().memory_allocated;
    assert_eq!(
        plain_after_ack, plain_after_shrink,
        "non-direct flow must already have shrunk idle sent descriptors on ACK"
    );
}

#[test]
fn fin_acked_in_fin_wait2_shrinks_expanded_sent_descriptors_and_returns_pool_credit() {
    use honk_netstack::MemoryBudget;

    for direct_mode in [false, true] {
        let budget = MemoryBudget::new(8 << 20);
        let mut cfg = transparent();
        cfg.tcp_chunk = Some(16 << 10);
        cfg.tcp_snd_buf_max = 1 << 20;
        cfg.tcp_rcv_buf_max = 1 << 20;
        cfg.memory_limit = 8 << 20;
        cfg.shared_budget = Some(budget.clone());
        let mut flow = Conn::new(cfg);
        flow.caps = TCP_TSO;
        let _ = pump(&mut flow, 2 << 20, ms(1));
        flow.now += ms(5);
        // Ensure any retained descriptors from pump are shrunk before recording idle baseline.
        flow.stack.tcp_shrink_idle_sent(flow.id, flow.now);
        let idle_alloc = flow.stack.stats().memory_allocated;
        let idle_committed = flow.stack.stats().memory_committed;
        let idle_budget = budget.used();

        // Queue > 16 wire segments to expand `Sent` past its 16-slot floor into shared pool credit.
        if direct_mode {
            let mut left = 256 << 10;
            let n = flow
                .stack
                .tcp_reserve_tx_direct(flow.id, &mut left, flow.now, TCP_TSO, 1 << 20, 1, |spare| {
                    let total: usize = spare.iter().map(|s| s.len()).sum();
                    for s in spare.iter_mut() {
                        s.fill(0x44);
                    }
                    Ok(total)
                })
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(n >= 64_000);
        } else {
            let payload = vec![0x55; 65_160];
            let mut off = 0;
            while off < payload.len() {
                let wrote = flow.stack.tcp_write(flow.id, &payload[off..]).unwrap();
                assert!(wrote > 0);
                off += wrote;
            }
        }

        // Emit data so `Sent` allocates expanded descriptors, then shutdown write while in flight.
        let mut buf = vec![0u8; 66_000];
        let mut ack_seq = flow.snd;
        let mut emitted_segs = 0usize;
        while let Some(tx) = flow.stack.poll_transmit_with(flow.now, &mut buf, TCP_TSO) {
            let pkt = decode(&buf[..tx.len]);
            emitted_segs += check_packet(&tx, &pkt);
            flow.echo(&pkt);
            ack_seq = pkt.h.seq.wrapping_add(pkt.payload.len() as u32);
        }
        assert!(
            emitted_segs > 16,
            "expected >16 wire segments to expand Sent, got {emitted_segs}"
        );
        assert!(
            flow.stack.stats().memory_allocated > idle_alloc,
            "expanded Sent descriptors must increase memory_allocated"
        );
        assert!(
            flow.stack.stats().memory_committed > idle_committed,
            "expanded Sent descriptors must charge shared pool credit"
        );
        assert!(budget.used() > idle_budget);

        // Request half-close (`fin_requested = true`) while data is still in flight, then emit FIN.
        flow.stack.tcp_shutdown(flow.id).unwrap();
        let mut saw_fin = false;
        while let Some(tx) = flow.stack.poll_transmit_with(flow.now, &mut buf, TCP_TSO) {
            let pkt = decode(&buf[..tx.len]);
            flow.echo(&pkt);
            ack_seq = pkt.h.seq.wrapping_add(pkt.payload.len() as u32);
            if pkt.h.flags & FIN != 0 {
                ack_seq = ack_seq.wrapping_add(1);
                saw_fin = true;
            }
        }
        assert!(saw_fin, "shutdown must emit FIN");

        // Cumulative ACK covers all data and FIN while keeping the peer's send half open (FIN_WAIT_2).
        flow.now += ms(1);
        flow.ack_to(ack_seq, &[]);

        assert_eq!(
            flow.stack.stats().flows,
            1,
            "flow must remain open in FIN_WAIT_2"
        );
        assert_eq!(
            flow.stack.tcp_read(flow.id, &mut [0; 8]),
            Err(StreamError::WouldBlock),
            "read half must remain open (not EOF)"
        );
        assert_eq!(
            flow.stack.stats().memory_allocated,
            idle_alloc,
            "direct={direct_mode}: Sent descriptors must shrink on FIN ACK in FIN_WAIT_2"
        );
        assert_eq!(
            flow.stack.stats().memory_committed,
            idle_committed,
            "direct={direct_mode}: Sent bulk pool charge must return on FIN ACK in FIN_WAIT_2"
        );
        assert_eq!(
            budget.used(),
            idle_budget,
            "direct={direct_mode}: shared MemoryBudget credit must return on FIN ACK in FIN_WAIT_2"
        );
    }
}

#[test]
fn zero_window_ack_with_unsent_byte_shrinks_empty_sent_scoreboard() {
    use honk_netstack::MemoryBudget;

    for direct_mode in [false, true] {
        let budget = MemoryBudget::new(8 << 20);
        let mut cfg = transparent();
        cfg.tcp_chunk = Some(16 << 10);
        cfg.tcp_snd_buf_max = 1 << 20;
        cfg.tcp_rcv_buf_max = 1 << 20;
        cfg.memory_limit = 8 << 20;
        cfg.shared_budget = Some(budget.clone());
        let mut flow = Conn::new(cfg);
        flow.caps = TCP_TSO;
        let _ = pump(&mut flow, 2 << 20, ms(1));
        flow.now += ms(5);
        flow.stack.tcp_shrink_idle_sent(flow.id, flow.now);
        let idle_alloc = flow.stack.stats().memory_allocated;
        let idle_committed = flow.stack.stats().memory_committed;
        let idle_budget = budget.used();

        // Queue > 16 wire segments so `Sent` expands past its 16-slot floor into shared credit.
        if direct_mode {
            let mut left = 256 << 10;
            let n = flow
                .stack
                .tcp_reserve_tx_direct(flow.id, &mut left, flow.now, TCP_TSO, 1 << 20, 1, |spare| {
                    let total: usize = spare.iter().map(|s| s.len()).sum();
                    for s in spare.iter_mut() {
                        s.fill(0x44);
                    }
                    Ok(total)
                })
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(n >= 64_000);
        } else {
            let payload = vec![0x55; 64_000];
            let mut off = 0;
            while off < payload.len() {
                let wrote = flow.stack.tcp_write(flow.id, &payload[off..]).unwrap();
                assert!(wrote > 0);
                off += wrote;
            }
        }

        let mut ack_seq = flow.snd;
        let mut emitted_segs = 0usize;
        for (tx, pkt) in flow.drain() {
            emitted_segs += check_packet(&tx, &pkt);
            flow.echo(&pkt);
            ack_seq = pkt.h.seq.wrapping_add(pkt.payload.len() as u32);
        }
        assert!(
            emitted_segs > 16,
            "direct={direct_mode}: expected >16 wire segments, got {emitted_segs}"
        );
        assert!(flow.stack.stats().memory_committed > idle_committed);
        assert!(budget.used() > idle_budget);

        // Queue 1 unsent byte (fits in the reserved floor chunk) and cumulatively ACK with window=0.
        assert_eq!(flow.stack.tcp_write(flow.id, &[0x99]).unwrap(), 1);
        flow.window = 0;
        flow.now += ms(1);
        flow.ack_to(ack_seq, &[]);
        let _ = flow.drain();

        assert_eq!(
            (flow.stack.stats().memory_committed, budget.used()),
            (idle_committed, idle_budget),
            "direct={direct_mode}: empty Sent must shrink on zero-window ACK despite 1 unsent byte"
        );
        assert_eq!(
            flow.stack.stats().memory_allocated,
            idle_alloc,
            "direct={direct_mode}: expanded Sent descriptors must release immediately after ACK"
        );

        // Run 8 persist timer cycles while window stays 0; credit must remain at idle baseline.
        for cycle in 0..8 {
            let next = flow
                .stack
                .poll_timeout()
                .expect("persist timer must remain armed with unsent byte and zero window");
            flow.now = flow.now.max(next);
            flow.stack.handle_timeout(flow.now);
            for (_, pkt) in flow.drain() {
                flow.echo(&pkt);
                flow.ack_to(ack_seq, &[]);
            }
            assert_eq!(
                (flow.stack.stats().memory_committed, budget.used()),
                (idle_committed, idle_budget),
                "direct={direct_mode} cycle={cycle}: Sent credit must stay at idle across persist"
            );
            assert_eq!(flow.stack.stats().memory_allocated, idle_alloc);
        }
    }
}
