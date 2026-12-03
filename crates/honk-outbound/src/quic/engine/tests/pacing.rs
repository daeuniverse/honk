use std::{collections::VecDeque, sync::Arc, task::Poll, time::Duration};

use bytes::Bytes;

use super::super::{
    config::{QuicCongestion, TransportOptions},
    testutil::*,
    tx::TxBatch,
};

#[test]
fn brutal_control_only_preserves_duplex_credit_and_five_mbps_ceiling() {
    const RATE: u64 = 5_000_000;
    let mut cfg = config(
        tls("duplex", "localhost", skip()),
        TransportOptions {
            congestion: QuicCongestion::Brutal(RATE),
            stream_window: 4096,
            max_udp_payload_size: 1400,
            disable_pmtud: true,
            ..Default::default()
        },
    );
    Arc::get_mut(&mut cfg).unwrap().gso_enabled = true;
    let mut p = Pipe::new(&cfg, &mut Peer::new());
    p.handshake().unwrap();
    let start = p.now;
    let mut scheduled = VecDeque::new();
    let mut batch = TxBatch::default();
    let mut down = 0;
    let mut upload = 0;
    let mut control_acks = 0;
    let mut control_credit = 0;
    let mut deferred = 0;
    let data = Bytes::from_static(&[0x41; 32 * 1024]);
    let mut read_buf = [0; 8192];
    for _ in 0..2500 {
        while scheduled.front().is_some_and(|(at, _, _)| *at <= p.now) {
            let (_, mut packet, info): (_, Vec<u8>, _) = scheduled.pop_front().unwrap();
            p.server.recv_at(&mut packet, info, p.now).unwrap();
        }
        while let Ok((n, _)) = p.server.stream_recv(0, &mut read_buf) {
            upload += n;
        }
        while let Ok(d) = p.server.dgram_recv_buf() {
            upload += d.len();
        }
        match p.server.stream_send(1, &data, false) {
            Ok(_) | Err(quiche::Error::Done) => (),
            Err(e) => panic!("downstream: {e}"),
        }
        p.deliver_to_client(1500);
        while let Poll::Ready(Ok((n, _))) = p.client.read_stream(1, &mut read_buf) {
            down += n;
        }
        let _ = p
            .client
            .write_stream_chunks(0, &mut [data.clone()], 0, false);
        if p.client.conn.dgram_send_queue_len() < 2 {
            assert!(matches!(
                p.client
                    .send_datagram(&mut Bytes::from_static(&[0x42; 200])),
                Poll::Ready(Ok(()))
            ));
        }
        let before = p
            .client
            .conn
            .get_next_release_time()
            .unwrap()
            .time(p.now)
            .filter(|_| !p.client.conn.has_urgent_send());
        let dgrams = p.client.conn.stats().dgram_sent;
        let deadline = p.client.pack_tx_batch_at(&mut batch, p.now, 64).unwrap();
        if let Some(release) = before {
            assert_eq!(deadline, Some(release));
            assert!(batch.ranges.is_empty(), "paced control leaked STREAM");
            assert_eq!(
                p.client.conn.stats().dgram_sent,
                dgrams,
                "paced control leaked DATAGRAM"
            );
            assert!(batch.gso_stride.is_none() && batch.segs.len() <= 1);
            for seg in &batch.segs {
                assert_eq!(seg.info.at, p.now);
                let a = p.server.path_stats().next().unwrap().ack_frames_rx;
                let c = p.server.stream_capacity(1).unwrap();
                p.server
                    .recv_at(
                        &mut batch.slab[seg.bytes.clone()],
                        quiche::RecvInfo {
                            from: CLIENT,
                            to: SERVER,
                        },
                        p.now,
                    )
                    .unwrap();
                control_acks += p.server.path_stats().next().unwrap().ack_frames_rx - a;
                if c == 0 && p.server.stream_capacity(1).unwrap() > 0 {
                    control_credit += 1;
                }
            }
        } else {
            for seg in &batch.segs {
                if seg.info.at > p.now {
                    assert_eq!(deadline, Some(seg.info.at));
                    deferred += 1;
                }
                scheduled.push_back((
                    seg.info.at,
                    batch.slab[seg.bytes.clone()].to_vec(),
                    quiche::RecvInfo {
                        from: seg.info.from,
                        to: seg.info.to,
                    },
                ));
            }
        }
        let n = batch.segs.len();
        batch
            .commit_prefix(&mut p.client.receipts, n, true)
            .notify();
        // Count peer-delivered application bytes, never bytes merely accepted by stream_send_zc.
        let elapsed = p.now.duration_since(start).as_micros() as u64;
        assert!(
            upload as u64 * 8 <= RATE * elapsed / 1_000_000 + 1400 * 8,
            "upload crossed pacer: {upload} bytes in {elapsed} us"
        );
        p.advance(Duration::from_micros(200));
    }
    assert!(
        control_acks > 0 && control_credit > 0 && deferred > 0,
        "ACKs {control_acks}, reopened stream windows {control_credit}, paced packets {deferred}"
    );
    assert!(
        upload > 64 * 1024 && down > upload * 2,
        "starved direction: up {upload}, down {down}"
    );
    assert!(upload as u64 * 8 <= RATE * p.now.duration_since(start).as_micros() as u64 / 1_000_000);
}

#[test]
fn gso_batch_retains_unsubmitted_suffix_and_clamps_segment_count() {
    let mut cfg = config(
        tls("batch", "localhost", skip()),
        TransportOptions {
            congestion: QuicCongestion::Bbr,
            max_udp_payload_size: 1400,
            disable_pmtud: true,
            ..Default::default()
        },
    );
    let settings = Arc::get_mut(&mut cfg).unwrap();
    settings.gso_enabled = true;
    // A 2 ms path gives BBR a multi-packet initial quantum without turning off its pacer.
    settings.wire.set_initial_rtt(Duration::from_millis(2));
    let mut p = Pipe::new(&cfg, &mut Peer::new());
    p.handshake().unwrap();
    for _ in 0..32 {
        p.turn();
    }
    assert!(p.client.conn.send_quantum() >= 2 * p.client.conn.max_send_udp_payload_size());
    let mut receipt = write(
        &mut p.client,
        0,
        &mut [Bytes::from(vec![0x41; 6000])],
        0,
        true,
    )
    .receipt
    .unwrap();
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
    b.commit_prefix(&mut p.client.receipts, 1, true).notify();
    assert!(matches!(
        receipt.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    let suffix = b.slab[b.segs[1].bytes.start..].to_vec();
    let count = b.segs.len();
    p.client.pack_tx_batch_at(&mut b, p.now, 1).unwrap();
    assert_eq!(b.next_seg_idx, 1);
    assert_eq!(b.segs.len(), count);
    assert_eq!(b.slab[b.segs[1].bytes.start..], suffix);
    b.commit_prefix(&mut p.client.receipts, count - 1, false)
        .notify();
    assert_eq!(receipt.try_recv(), Ok(false));
}

#[test]
fn obfuscation_or_hopping_excludes_segmentation_even_with_large_mtu() {
    for (obfuscated, port_hopping) in [(true, false), (false, true), (true, true)] {
        let cfg = config(
            tls("filtered", "localhost", skip()),
            TransportOptions {
                max_udp_payload_size: 1452,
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
            max_udp_payload_size: 1400,
            disable_pmtud: true,
            ..Default::default()
        },
    );
    let cfg_mut = Arc::get_mut(&mut cfg).unwrap();
    cfg_mut.gso_enabled = gso;
    cfg_mut.wire.set_initial_rtt(Duration::from_millis(2));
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
    batch
        .commit_prefix(&mut p.client.receipts, 1, true)
        .notify();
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
fn control_ack_preempts_retained_future_ciphertext() {
    let cfg = config(
        tls("preempt", "localhost", skip()),
        TransportOptions {
            congestion: QuicCongestion::Brutal(5_000_000),
            ..Default::default()
        },
    );
    let mut p = Pipe::new(&cfg, &mut Peer::new());
    p.handshake().unwrap();
    write(
        &mut p.client,
        0,
        &mut [Bytes::from(vec![9; 16384])],
        0,
        false,
    );
    let mut batch = TxBatch::default();
    for _ in 0..64 {
        p.client.pack_tx_batch_at(&mut batch, p.now, 1).unwrap();
        if batch.segs.first().is_some_and(|s| s.info.at > p.now) {
            break;
        }
        let n = batch.segs.len();
        batch
            .commit_prefix(&mut p.client.receipts, n, true)
            .notify();
        if n == 0 {
            p.advance(Duration::from_micros(100));
        }
    }
    let pending = batch.segs[0].info.at;
    assert!(pending > p.now && !batch.ranges.is_empty());
    let ciphertext = batch.slab.clone();
    p.server.stream_send(1, &[0x42; 4000], false).unwrap();
    assert!(p.deliver_to_client(1500) >= 2);
    assert_eq!(
        p.client.pack_tx_batch_at(&mut batch, p.now, 16).unwrap(),
        Some(pending)
    );
    let mut control = [0; 1500];
    let before = p.server.path_stats().next().unwrap().ack_frames_rx;
    let (n, info) = p
        .client
        .pack_control_only_at(&mut control, p.now)
        .unwrap()
        .unwrap();
    assert!(info.at <= p.now);
    p.server
        .recv_at(
            &mut control[..n],
            quiche::RecvInfo {
                from: CLIENT,
                to: SERVER,
            },
            p.now,
        )
        .unwrap();
    assert!(p.server.path_stats().next().unwrap().ack_frames_rx > before);
    assert_eq!(batch.slab, ciphertext);
    assert_eq!(batch.next_seg_idx, 0);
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
    assert_eq!(
        write(&mut p.client, 0, &mut [Bytes::from_static(b"a")], 0, false).bytes,
        1
    );
    assert_eq!(p.client.open_stream(false), Ok(Some(2)));
}
