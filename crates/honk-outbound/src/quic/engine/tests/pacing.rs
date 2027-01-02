use std::{sync::Arc, task::Poll, time::Duration};

use bytes::Bytes;

use super::super::{
    config::{QuicCongestion, TransportOptions},
    io::prepare_batch,
    testutil::*,
    tx::TxBatch,
};

#[tokio::test]
async fn hy2_brutal_backpressures_instead_of_closing_during_an_ack_gap() {
    let node =
        honk_config::node::Node::from_share_link("hy2://test@127.0.0.1:443?insecure=1&upmbps=5000")
            .unwrap();
    let options = TransportOptions {
        congestion: QuicCongestion::Bbr,
        disable_pmtud: true,
        ..Default::default()
    };
    let cfg = crate::quic::client_config(&node, &[b"h3"], options)
        .await
        .unwrap();
    let mut p = Pipe::new(&cfg, &mut Peer::new());
    for _ in 0..10 {
        p.deliver_to_server();
        p.advance(Duration::from_millis(100));
        p.deliver_to_client(1500);
        if p.client.conn.is_handshake_confirmed() {
            break;
        }
    }
    assert!(p.client.conn.is_handshake_confirmed());
    p.client.conn.enable_brutal(625_000_000).unwrap();

    // Adjacent datagrams can't share a packet. The packet budget runs out
    // well before the 2 × BDP byte window at 100 ms RTT.
    let pair = [
        Bytes::from_static(&[0x41; 1160]),
        Bytes::from_static(&[0x42; 440]),
    ];
    let resume = p.now + Duration::from_millis(210);
    while p.now < resume {
        while p.client.conn.dgram_send_queue_len() < 128 {
            for data in &pair {
                p.client.queue_datagram(data.clone()).unwrap();
            }
        }
        p.deliver_to_server();
        assert_eq!(p.client.conn.local_error(), None);
        p.advance(Duration::from_micros(100));
    }
    let received = p.server.stats().dgram_recv;
    assert!(
        received > 50_000 && received < 65_536,
        "received {received}"
    );
    assert!(p.client.conn.dgram_send_queue_len() > 0);
    assert_eq!(p.deliver_to_server(), 0);
    assert_eq!(p.client.conn.local_error(), None);

    assert!(p.deliver_to_client(1500) > 0);
    assert!(p.deliver_to_server() > 0);
    assert!(p.server.stats().dgram_recv > received);
    assert_eq!(p.client.conn.local_error(), None);
}

#[test]
fn brutal_control_only_preserves_duplex_credit_and_five_mbps_ceiling() {
    const RATE: u64 = 5_000_000;
    const WINDOW: u64 = 4096;
    const HALF_TURN: Duration = Duration::from_micros(100);
    let mut cfg = config(
        tls("duplex", "localhost", skip()),
        TransportOptions {
            congestion: QuicCongestion::Brutal(RATE),
            conn_window: WINDOW,
            stream_window: WINDOW,
            disable_pmtud: true,
            ..Default::default()
        },
    );
    let settings = Arc::get_mut(&mut cfg).unwrap();
    settings.gso_enabled = true;
    // Keep credit renewal observable even after the receiver window autotunes.
    settings
        .wire
        .get_mut()
        .set_max_connection_window(2 * WINDOW);
    settings.wire.get_mut().set_max_stream_window(WINDOW);
    let mut p = Pipe::new(&cfg, &mut Peer::new());
    p.handshake().unwrap();
    let start = p.now;
    let lost = p.client.conn.stats().lost;
    let mut upload_stream = 0;
    let mut upload_datagrams = 0;
    let data = Bytes::from_static(&[0x41; 32 * 1024]);
    let mut read_buf = [0; 8192];
    for _ in 0..50 {
        let mut down = 0;
        let mut control_feedback = 0;
        for _ in 0..50 {
            match p.server.stream_send(1, &data, false) {
                Ok(_) | Err(quiche::Error::Done) => (),
                Err(e) => panic!("downstream: {e}"),
            }
            p.deliver_to_client(1500);
            p.advance(HALF_TURN);
            while let Poll::Ready(read) = p.client.read_stream(1, &mut read_buf) {
                down += read.unwrap().0 as u64;
            }
            let written = p.client.accept_chunks(0, &mut [data.clone()]);
            if let Poll::Ready(written) = written {
                written.unwrap();
            }
            if p.client.conn.dgram_send_queue_len() == 0 {
                assert!(matches!(
                    p.client
                        .send_datagram(&mut Bytes::from_static(&[0x42; 1100])),
                    Poll::Ready(Ok(()))
                ));
            }
            loop {
                let backoff = p
                    .client
                    .conn
                    .get_next_release_time()
                    .filter(|r| !r.can_burst())
                    .and_then(|r| r.time(p.now))
                    .filter(|_| !p.client.conn.has_urgent_send());
                let flow = p.server.flow_control_stats();
                let before = p.server.path_stats().next().unwrap();
                let apps_queued = p.client.conn.flow_control_stats().tx_data > flow.rx_data
                    && p.client.conn.dgram_send_queue_len() != 0;
                let (deadline, _) = prepare_batch(&mut p.client, &mut p.batch, p.now, 64).unwrap();
                let n = p.batch.ready_prefix(p.now).len();
                assert_eq!(n, p.batch.segs.len(), "encrypted before pacing admission");
                if n == 0 {
                    break;
                }
                let bytes = p.batch.used;
                p.client.submitted(&mut p.batch, n, bytes, 1, true);
                for seg in &p.batch.segs {
                    p.server
                        .recv_at(
                            &mut p.batch.slab[seg.bytes.clone()],
                            quiche::RecvInfo {
                                from: seg.info.from,
                                to: seg.info.to,
                            },
                            p.now,
                        )
                        .unwrap();
                }
                if let Some(release) = backoff {
                    assert_eq!(deadline, Some(release));
                    assert_eq!(n, 1);
                    let after = p.server.path_stats().next().unwrap();
                    let after_flow = p.server.flow_control_stats();
                    assert_eq!(
                        after_flow.rx_data, flow.rx_data,
                        "paced control leaked STREAM"
                    );
                    assert_eq!(
                        after.dgram_recv, before.dgram_recv,
                        "paced control leaked DATAGRAM"
                    );
                    if apps_queued
                        && after.acked_ack_eliciting > before.acked_ack_eliciting
                        && after_flow.tx_max_data > flow.tx_max_data
                    {
                        control_feedback += 1;
                    }
                }
            }
            while p.server.stream_readable(0) {
                upload_stream += p.server.stream_recv(0, &mut read_buf).unwrap().0;
            }
            while let Ok(dgram) = p.server.dgram_recv_buf() {
                upload_datagrams += dgram.len();
            }
            p.advance(HALF_TURN);
        }
        assert!(
            down > 2 * WINDOW && control_feedback > 0,
            "in 10 ms: downstream read {down} bytes, ControlOnly ACKs with renewed credit {control_feedback}"
        );
    }
    assert!(upload_stream > 0 && upload_datagrams > 0);
    assert_eq!(
        p.client.conn.stats().lost,
        lost,
        "false loss on a lossless pipe"
    );
    let mbps = (8 * (upload_stream + upload_datagrams)) as f64
        / p.now.duration_since(start).as_secs_f64()
        / 1_000_000.0;
    assert!((4.5..=5.0).contains(&mbps), "peer received {mbps:.3} Mbps");
}

fn backlogged_brutal_at_release() -> Pipe {
    let mut cfg = config(
        tls("late-wake", "localhost", skip()),
        TransportOptions {
            congestion: QuicCongestion::Brutal(50_000_000),
            max_udp_payload_size: Some(1224),
            disable_pmtud: true,
            ..Default::default()
        },
    );
    Arc::get_mut(&mut cfg).unwrap().gso_enabled = true;
    let mut p = Pipe::new(&cfg, &mut Peer::new());
    p.handshake().unwrap();
    for _ in 0..32 {
        p.turn();
    }
    let data = &[0x41; 16 * 1024];
    p.client.conn.stream_send(0, data, false).unwrap();
    p.deliver_to_server();
    p.deliver_to_client(1500);
    let release = p.client.conn.get_next_release_time().unwrap();
    assert!(!release.can_burst());
    p.advance(release.time(p.now).unwrap() - p.now);
    p.client.conn.stream_send(0, data, false).unwrap();
    p
}

#[test]
fn brutal_50m_retains_wire_credit_after_late_wake() {
    let mut p = backlogged_brutal_at_release();
    let due = p.now;
    p.advance(Duration::from_micros(1200));
    p.client.pack_tx_batch_at(&mut p.batch, p.now, 16).unwrap();
    assert_eq!(
        (p.batch.ready_prefix(p.now).len(), p.batch.gso_stride),
        (5, Some(1224)),
        "50 Mbps must pack five full segments per millisecond"
    );
    assert_eq!(p.batch.used, 5 * 1224);
    let release = p.client.conn.get_next_release_time().unwrap();
    // Five wire segments cost 979.2 µs at 50 Mbps, charged from the missed deadline.
    let charged = release.time(due).unwrap() - due;
    assert!((975..=980).contains(&charged.as_micros()), "{charged:?}");
    assert!(release.time(p.now).is_none());
}

#[test]
fn late_wake_packs_due_segment_without_burst_token() {
    // Cap the first run at one packet to observe the decision inside the second run's batch.
    for limit in [1, 2] {
        let mut p = backlogged_brutal_at_release();
        p.client.pack_tx_batch_at(&mut p.batch, p.now, 4).unwrap();
        assert_eq!(p.batch.segs.len(), 4);
        p.batch.next_seg_idx += 4;
        p.batch.slab[p.batch.used - 1] = 0xab;
        let last = p.batch.used - 1;
        assert!(p.client.conn.get_next_release_time().unwrap().can_burst());
        p.advance(Duration::from_micros(1200));
        p.client
            .pack_tx_batch_at(&mut p.batch, p.now, limit)
            .unwrap();
        assert_eq!(
            p.batch.ready_prefix(p.now).len(),
            limit,
            "a due segment must join the same batch without a burst token"
        );
        assert!(p.batch.used <= last);
        assert_eq!(p.batch.slab[last], 0xab, "shorter batch reset the slab");
        if limit == 1 {
            let release = p.client.conn.get_next_release_time().unwrap();
            assert!(!release.can_burst() && release.time(p.now).is_none());
        }
    }
}

#[test]
fn gso_batch_retains_unsubmitted_suffix_and_clamps_segment_count() {
    let mut p = burst_pipe(true);
    assert!(p.client.conn.send_quantum() >= 2 * p.client.conn.max_send_udp_payload_size());
    assert_eq!(
        write(&mut p.client, 0, &mut [Bytes::from(vec![0x41; 6000])]),
        6000
    );
    let mut b = TxBatch::default();
    p.client.pack_tx_batch_at(&mut b, p.now, 64).unwrap();
    assert!(
        (2..=16).contains(&b.segs.len()),
        "segments {}, quantum {}, wire {:?}, release {:?}, deadline {:?}",
        b.segs.len(),
        p.client.conn.send_quantum(),
        b.segs.iter().map(|s| s.bytes.len()).collect::<Vec<_>>(),
        p.client.conn.get_next_release_time(),
        b.segs
            .first()
            .map(|s| s.info.at.saturating_duration_since(p.now))
    );
    let stride = b.gso_stride.unwrap() as usize;
    assert!(
        b.segs[..b.segs.len() - 1]
            .iter()
            .all(|s| s.bytes.len() == stride)
    );
    assert!(b.segs.last().unwrap().bytes.len() <= stride);
    b.next_seg_idx += 1;
    let suffix = b.slab[b.segs[1].bytes.start..b.used].to_vec();
    let count = b.segs.len();
    p.client.pack_tx_batch_at(&mut b, p.now, 1).unwrap();
    assert_eq!(b.next_seg_idx, 1);
    assert_eq!(b.segs.len(), count);
    assert_eq!(b.slab[b.segs[1].bytes.start..b.used], suffix);
}

#[test]
fn obfuscation_or_hopping_excludes_segmentation_even_with_large_mtu() {
    for (obfuscated, port_hopping) in [(true, false), (false, true), (true, true)] {
        let cfg = config(
            tls("filtered", "localhost", skip()),
            TransportOptions {
                max_udp_payload_size: Some(1452),
                obfuscated,
                port_hopping,
                ..Default::default()
            },
        );
        assert!(!cfg.gso_enabled);
    }
}

fn burst_pipe(gso: bool) -> Pipe {
    let mut cfg = config(
        tls("burst", "localhost", skip()),
        TransportOptions {
            congestion: QuicCongestion::Bbr,
            max_udp_payload_size: Some(1400),
            disable_pmtud: true,
            ..Default::default()
        },
    );
    let cfg_mut = Arc::get_mut(&mut cfg).unwrap();
    cfg_mut.gso_enabled = gso;
    // A 2 ms path gives BBR a multi-packet initial quantum without turning off its pacer.
    cfg_mut
        .wire
        .get_mut()
        .set_initial_rtt(Duration::from_millis(2));
    let mut pipe = Pipe::new(&cfg, &mut Peer::new());
    pipe.handshake().unwrap();
    for _ in 0..32 {
        pipe.turn();
    }
    pipe
}

#[test]
fn short_first_datagram_does_not_size_the_next_gso_packet() {
    let mut p = burst_pipe(true);
    for size in [600, 1100] {
        p.client.conn.dgram_send(&vec![1; size]).unwrap();
    }
    let mut batch = TxBatch::default();
    p.client.pack_tx_batch_at(&mut batch, p.now, 16).unwrap();
    assert_eq!(batch.segs.len(), 1);
    assert!(batch.segs[0].bytes.len() < p.client.conn.max_send_udp_payload_size());
    assert_eq!(p.client.conn.dgram_send_queue_len(), 1);
    batch.next_seg_idx += 1;
    p.advance(Duration::from_millis(2));
    p.client.pack_tx_batch_at(&mut batch, p.now, 16).unwrap();
    assert!(batch.segs[0].bytes.len() > 1100);
}

#[test]
fn non_gso_burst_packs_separate_datagrams_at_different_lengths() {
    let mut p = burst_pipe(false);
    for size in [700, 1100, 1050] {
        p.client.conn.dgram_send(&vec![1; size]).unwrap();
    }
    let mut batch = TxBatch::default();
    p.client.pack_tx_batch_at(&mut batch, p.now, 16).unwrap();
    assert!(batch.segs.len() >= 2);
    assert!(batch.segs[0].bytes.len() < batch.segs[1].bytes.len());
    assert_eq!(batch.gso_stride, None);
}

#[test]
fn brutal_short_submit_drains_suffix_before_pending_control() {
    const DOWN: &[u8] = &[0x42; 4096];
    let mut cfg = config(
        tls("short-submit", "localhost", skip()),
        TransportOptions {
            congestion: QuicCongestion::Brutal(5_000_000),
            conn_window: DOWN.len() as u64,
            stream_window: DOWN.len() as u64,
            disable_pmtud: true,
            ..Default::default()
        },
    );
    Arc::get_mut(&mut cfg).unwrap().gso_enabled = false;
    let mut p = Pipe::new(&cfg, &mut Peer::new());
    p.handshake().unwrap();
    p.turn();
    // A lone handshake or application packet leaves the pacer app-limited. Drive a full burst first.
    p.client.conn.stream_priority(2, 255, false).unwrap();
    assert_eq!(p.client.conn.stream_send(2, &[0; 4096], false), Ok(4096));
    p.deliver_to_server();
    let release = p.client.conn.get_next_release_time().unwrap();
    assert!(!release.can_burst());
    let at = release.time(p.now).expect("queued stream reached backoff");
    p.advance(at - p.now);
    let mut up = [0x19; 2048];
    up[1024..].fill(0xa6);
    assert_eq!(
        write(&mut p.client, 0, &mut [Bytes::copy_from_slice(&up)]),
        up.len()
    );
    let submit_head = |p: &mut Pipe| {
        let seg = &p.batch.ready_prefix(p.now)[0];
        let bytes = seg.bytes.clone();
        let info = quiche::RecvInfo {
            from: seg.info.from,
            to: seg.info.to,
        };
        p.client.submitted(&mut p.batch, 1, bytes.len(), 1, false);
        p.server
            .recv_at(&mut p.batch.slab[bytes], info, p.now)
            .unwrap();
    };
    prepare_batch(&mut p.client, &mut p.batch, p.now, 2).unwrap();
    let [_, suffix] = p.batch.ready_prefix(p.now) else {
        panic!(
            "expected a two-packet Brutal burst, got {} (MTU {}, quantum {}, release {release:?})",
            p.batch.segs.len(),
            p.client.conn.max_send_udp_payload_size(),
            p.client.conn.send_quantum()
        );
    };
    let ciphertext = p.batch.slab[suffix.bytes.clone()].to_vec();
    submit_head(&mut p);
    let mut buf = [0; DOWN.len()];
    let (prefix, _) = p.server.stream_recv(0, &mut buf).unwrap();
    assert!(prefix > 0 && prefix < up.len());
    assert_eq!(buf[..prefix], up[..prefix]);

    p.advance(Duration::from_micros(100));
    assert_eq!(p.server.stream_send(1, DOWN, false), Ok(DOWN.len()));
    p.deliver_to_client(1500);
    p.advance(Duration::from_micros(100));
    let Poll::Ready(Ok((n, false))) = p.client.read_stream(1, &mut buf) else {
        panic!("peer did not send ACK-eliciting downstream data");
    };
    assert_eq!(&buf[..n], DOWN);
    let flow = p.server.flow_control_stats();
    assert_eq!(flow.tx_data, DOWN.len() as u64);
    assert_eq!(
        flow.tx_max_data, flow.tx_data,
        "peer must be credit-blocked"
    );
    let acked = p.server.path_stats().next().unwrap().acked_ack_eliciting;
    assert!(!p.client.conn.has_urgent_send());
    let release = p
        .client
        .conn
        .get_next_release_time()
        .filter(|r| !r.can_burst())
        .and_then(|r| r.time(p.now))
        .expect("data pacer must still be in backoff");

    let sent = p.client.conn.stats().sent;
    prepare_batch(&mut p.client, &mut p.batch, p.now, 2).unwrap();
    assert_eq!(
        p.client.conn.stats().sent,
        sent,
        "sealed higher-PN control over the suffix"
    );
    let [held] = p.batch.ready_prefix(p.now) else {
        panic!("retry must contain just the unsubmitted suffix");
    };
    assert_eq!(p.batch.slab[held.bytes.clone()], ciphertext);
    submit_head(&mut p);
    let (n, _) = p.server.stream_recv(0, &mut buf).unwrap();
    assert_eq!(buf[..n], up[prefix..]);
    assert_eq!(p.server.flow_control_stats().tx_max_data, flow.tx_max_data);
    assert_eq!(
        p.server.path_stats().next().unwrap().acked_ack_eliciting,
        acked
    );

    let (deadline, _) = prepare_batch(&mut p.client, &mut p.batch, p.now, 2).unwrap();
    assert_eq!(deadline, Some(release));
    assert_eq!(p.batch.ready_prefix(p.now).len(), 1);
    assert_eq!(p.client.conn.stats().sent, sent + 1);
    submit_head(&mut p);
    assert!(p.server.path_stats().next().unwrap().acked_ack_eliciting > acked);
    assert!(p.server.flow_control_stats().tx_max_data > flow.tx_max_data);
    assert!(p.server.stream_capacity(1).unwrap() > 0);
}

#[test]
fn unmaterialized_writer_is_not_poisoned_before_open() {
    let mut p = Pipe::ready("unopened");
    p.client
        .waiters
        .write
        .insert(0, std::task::Waker::noop().clone());
    p.client.collect_events().notify();
    assert_eq!(p.client.open_stream(true), Ok(Some(0)));
    assert_eq!(write(&mut p.client, 0, &mut [Bytes::from_static(b"a")]), 1);
    assert_eq!(p.client.open_stream(false), Ok(Some(2)));
}

#[test]
fn handshake_probe_cannot_hide_the_first_datagram() {
    let cfg = config(tls("late-confirm", "localhost", skip()), Default::default());
    let mut p = Pipe::new(&cfg, &mut Peer::new());
    for _ in 0..10 {
        p.deliver_to_server();
        if p.server.is_handshake_confirmed() {
            break;
        }
        p.deliver_to_client(1500);
    }
    assert!(p.server.is_handshake_confirmed() && !p.client.conn.is_handshake_confirmed());
    p.client.conn.dgram_send(b"first").unwrap();
    p.advance(p.client.timeout().unwrap() - p.now);
    assert!(p.client.conn.has_urgent_send());
    p.deliver_to_server();
    assert_eq!(p.server.dgram_recv_buf().as_deref(), Ok(&b"first"[..]));
}
