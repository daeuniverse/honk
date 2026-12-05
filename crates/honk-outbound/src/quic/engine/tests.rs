use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::oneshot::error::TryRecvError;

use super::{
    config::{DGRAM_SEND_QUEUE_LEN, TransportOptions, Usage},
    core::QuicConnCore,
    error::{ConnectionError, SendDatagramError},
    receipts::SendReceipts,
    testutil::*,
    tx::TxBatch,
};

mod direct;
mod http3;
mod pacing;
mod packet;
mod peer;
mod retirement;
mod tls;

struct Count(AtomicUsize);
impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn partial_chunks_and_zero_credit_keep_exact_suffix_and_wake_writer() {
    let mut peer = Peer::new();
    peer.config.set_initial_max_data(5);
    peer.config.set_initial_max_stream_data_bidi_remote(5);
    let mut p = Pipe::new(
        &config(tls("credit", "localhost", skip()), Default::default()),
        &mut peer,
    );
    p.handshake().unwrap();
    let tail = Bytes::from_static(b"defgh");
    let tail_ptr = tail.as_ptr();
    let mut chunks = [
        Bytes::from_static(b"abc"),
        Bytes::new(),
        tail,
        Bytes::from_static(b"ij"),
    ];
    let first = write(&mut p.client, 0, &mut chunks, 0, false);
    assert_eq!(first.bytes, 5);
    assert!(chunks[0].is_empty());
    assert_eq!(chunks[2], b"fgh"[..]);
    assert_eq!(chunks[2].as_ptr(), tail_ptr.wrapping_add(2));
    assert_eq!(p.client.conn.stream_capacity(0), Ok(0));
    let empty = write(&mut p.client, 0, &mut [Bytes::new(), Bytes::new()], 0, true);
    assert_eq!(empty.bytes, 0);
    assert!(empty.receipt.is_none());
    assert!(
        p.client
            .write_stream_chunks(0, &mut chunks, 0, true)
            .is_pending()
    );
    assert_eq!(chunks[2], b"fgh"[..]);
    assert_eq!(chunks[3], b"ij"[..]);
    let wakes = Arc::new(Count(0.into()));
    p.client.waiters.write.insert(0, Waker::from(wakes.clone()));
    p.deliver_to_server();
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    let mut out = [0; 10];
    assert_eq!(p.server.stream_recv(0, &mut out), Ok((5, false)));
    for _ in 0..100 {
        p.turn();
        if wakes.0.load(Ordering::Relaxed) != 0 {
            break;
        }
    }
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    p.client.waiters.write.insert(0, Waker::from(wakes.clone()));
    let events = p.client.on_timeout_at(p.now);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    events.notify();
    assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
    assert_eq!(write(&mut p.client, 0, &mut chunks, 0, false).bytes, 5);
    assert!(chunks.iter().all(Bytes::is_empty));
    p.deliver_to_server();
    assert_eq!(p.server.stream_recv(0, &mut out[5..]), Ok((5, false)));
    assert_eq!(&out, b"abcdefghij");
}

#[test]
fn datagram_credit_preserves_owned_frame_and_size_errors() {
    let mut p = Pipe::ready("datagram");
    let max = p.client.conn.dgram_max_writable_len().unwrap();
    let oversized = Bytes::from(vec![0; max + 1]);
    assert_eq!(
        p.client.conn.dgram_send_buf(oversized.clone()),
        Err(quiche::Error::BufferTooShort)
    );
    let mut frame = oversized.clone();
    assert!(matches!(
        p.client.send_datagram(&mut frame),
        Poll::Ready(Err(SendDatagramError::TooLarge))
    ));
    assert_eq!(frame, oversized);
    for _ in 0..DGRAM_SEND_QUEUE_LEN {
        let mut small = Bytes::from_static(b"a");
        assert!(matches!(
            p.client.send_datagram(&mut small),
            Poll::Ready(Ok(()))
        ));
        assert!(small.is_empty());
    }
    let mut waiting = Bytes::from_static(b"last");
    let ptr = waiting.as_ptr();
    assert!(p.client.send_datagram(&mut waiting).is_pending());
    assert_eq!(waiting.as_ptr(), ptr);
    assert_eq!(&waiting[..], b"last");
    let wakes = Arc::new(Count(0.into()));
    let mut available = Box::pin(
        p.client
            .waiters
            .dgram_write
            .get_or_insert_with(Default::default)
            .clone()
            .notified_owned(),
    );
    assert!(
        available
            .as_mut()
            .poll(&mut Context::from_waker(&Waker::from(wakes.clone())))
            .is_pending()
    );
    p.deliver_to_server();
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    let mut seen = 0;
    while let Ok(buf) = p.server.dgram_recv_buf() {
        assert_eq!(buf, b"a");
        seen += 1;
    }
    assert!(matches!(
        p.client.send_datagram(&mut waiting),
        Poll::Ready(Ok(()))
    ));
    for _ in 0..1200 {
        p.turn();
        while let Ok(buf) = p.server.dgram_recv_buf() {
            if buf == b"last" {
                assert_eq!(seen, DGRAM_SEND_QUEUE_LEN);
                p.server.dgram_send(b"reply").unwrap();
                p.deliver_to_client(1500);
                assert!(matches!(p.client.recv_datagram(),Poll::Ready(Ok(b)) if b==b"reply"[..]));
                return;
            }
            assert_eq!(buf, b"a");
            seen += 1;
        }
    }
    panic!("backpressured datagram never arrived");
}

#[test]
fn recv_datagrams_drains_before_terminal_error() {
    let mut pipe = Pipe::ready("batch-receive");
    let mut out = vec![Bytes::from_static(b"already read")];
    assert!(pipe.client.recv_datagrams(&mut out, 3).is_pending());
    for byte in 0..5 {
        pipe.server.dgram_send(&[byte]).unwrap();
    }
    pipe.deliver_to_client(1500);
    pipe.client
        .carrier_lost(std::io::ErrorKind::BrokenPipe.into())
        .notify();
    assert!(matches!(
        pipe.client.recv_datagrams(&mut out, 0),
        Poll::Ready(Ok(0))
    ));
    assert!(
        matches!(pipe.client.recv_datagrams(&mut out, 3), Poll::Ready(Ok(3))),
        "first read must return three queued datagrams"
    );
    assert!(matches!(
        pipe.client.recv_datagrams(&mut out, 3),
        Poll::Ready(Ok(2))
    ));
    assert_eq!(out[0].as_ref(), b"already read");
    assert_eq!(out.len(), 6);
    for (byte, frame) in (0..5).zip(&out[1..]) {
        assert_eq!(frame.as_ref(), [byte]);
    }
    assert!(
        matches!(pipe.client.recv_datagrams(&mut out, 1), Poll::Ready(Err(ConnectionError::CarrierLost(e))) if e.kind() == std::io::ErrorKind::BrokenPipe)
    );
}

#[test]
fn paused_receiver_preserves_1024_datagrams() {
    let mut pipe = Pipe::ready("receive-burst");
    for id in 0..1024u16 {
        pipe.server.dgram_send(&id.to_be_bytes()).unwrap();
    }
    for _ in 0..1200 {
        pipe.turn();
        if pipe.server.dgram_send_queue_len() == 0 {
            break;
        }
    }
    assert_eq!(pipe.server.dgram_send_queue_len(), 0);
    let mut out = Vec::new();
    while let Poll::Ready(Ok(frame)) = pipe.client.recv_datagram() {
        out.push(frame);
    }
    assert_eq!(out.len(), 1024, "paused receiver evicted datagrams");
    for (id, frame) in (0..1024u16).zip(out) {
        assert_eq!(frame.as_ref(), id.to_be_bytes());
    }
}

#[test]
fn datagram_protocol_negotiation_and_proxy_stream_limits() {
    for (i, usage, enabled, limit) in [
        (0, Usage::Proxy { datagrams: true }, true, 4096),
        (1, Usage::Proxy { datagrams: false }, false, 4096),
        (2, Usage::Doh3, false, 16),
        (3, Usage::Doq, false, 0),
    ] {
        let cfg = config(
            tls(&format!("negotiate-{i}"), "localhost", skip()),
            TransportOptions {
                usage,
                ..Default::default()
            },
        );
        let mut peer = Peer::new();
        peer.config.enable_dgram(false, 0, 0);
        let mut p = Pipe::new(&cfg, &mut peer);
        p.handshake().unwrap();
        assert_eq!(
            p.server.peer_streams_left_bidi(),
            match usage {
                Usage::Proxy { .. } => 256,
                Usage::Doh3 | Usage::Doq => 0,
            }
        );
        assert_eq!(p.server.peer_streams_left_uni(), limit);
        let params = p.server.peer_transport_params().unwrap();
        assert_eq!(params.max_datagram_frame_size.is_some(), enabled);
        assert_eq!(params.max_idle_timeout, 30_000);
        assert_eq!(params.max_udp_payload_size, 1252);
        assert_eq!(params.initial_max_data, 8 << 20);
        assert_eq!(params.initial_max_stream_data_uni, 8 << 20);
        let mut frame = Bytes::from_static(b"not delivered");
        match p.client.send_datagram(&mut frame) {
            Poll::Ready(Err(SendDatagramError::Disabled)) if !enabled => (),
            Poll::Ready(Err(SendDatagramError::UnsupportedByPeer)) if enabled => (),
            other => panic!("{other:?}"),
        }
        assert_eq!(frame, b"not delivered"[..]);
    }
}

#[test]
fn retransmission_cannot_jump_an_uncommitted_gap() {
    let mut r = SendReceipts::default();
    let mut receipt = r.register(1, 10..20);
    for range in [0..10, 10..13, 16..20, 10..13, 13..16] {
        r.confirm_committed(&[(1, range)], true).notify();
        assert_eq!(receipt.try_recv(), Err(TryRecvError::Empty));
    }
    r.confirm_committed(&[(1, 14..26)], true).notify();
    assert_eq!(receipt.try_recv(), Ok(true));
}

#[test]
fn unconfirmed_overlap_fails_immediately_and_cannot_be_reconfirmed() {
    let mut r = SendReceipts::default();
    let mut a = r.register(0, 2..6);
    let mut b = r.register(0, 6..10);
    let mut c = r.register(4, 3..9);
    r.confirm_committed(&[(0, 2..4)], true).notify();
    r.confirm_committed(&[(0, 1..4)], false).notify();
    assert_eq!(a.try_recv(), Err(TryRecvError::Empty));
    r.confirm_committed(&[(0, 4..8)], false).notify();
    r.confirm_committed(&[(0, 2..10)], true).notify();
    assert_eq!(a.try_recv(), Ok(false));
    assert_eq!(b.try_recv(), Ok(false));
    assert_eq!(c.try_recv(), Err(TryRecvError::Empty));
    r.fail_all_receipts().notify();
    assert_eq!(c.try_recv(), Ok(false));
}

struct Reenter {
    core: Arc<Mutex<QuicConnCore>>,
    calls: AtomicUsize,
}
impl Wake for Reenter {
    fn wake(self: Arc<Self>) {
        let _guard = self
            .core
            .try_lock()
            .expect("receipt woke under connection lock");
        self.calls.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn observed_suffix_requires_submission_and_notifies_after_unlock() {
    let p = Pipe::ready("reenter");
    let owner = Arc::new(Mutex::new(p.client));
    let wake = Arc::new(Reenter {
        core: owner.clone(),
        calls: 0.into(),
    });
    let mut core = owner.lock();
    assert!(
        write(&mut core, 0, &mut [Bytes::from_static(b"head")], 4, true)
            .receipt
            .is_none()
    );
    let mut r = write(
        &mut core,
        0,
        &mut [Bytes::from_static(b"pre"), Bytes::from_static(b"body")],
        3,
        true,
    )
    .receipt
    .unwrap();
    let mut batch = TxBatch::default();
    core.pack_tx_batch_at(&mut batch, p.now, 16).unwrap();
    assert!(batch.ranges.iter().any(|(id, r)| *id == 0 && r.end == 11));
    assert_eq!(r.try_recv(), Err(TryRecvError::Empty));
    let prefix = core.receipts.confirm_committed(&[(0, 0..7)], false);
    drop(core);
    prefix.notify();
    let mut core = owner.lock();
    assert_eq!(r.try_recv(), Err(TryRecvError::Empty));
    let w = Waker::from(wake.clone());
    assert!(
        Pin::new(&mut r)
            .poll(&mut Context::from_waker(&w))
            .is_pending()
    );
    let n = batch.segs.len();
    let notifications = batch.commit_prefix(&mut core.receipts, n, true);
    assert_eq!(wake.calls.load(Ordering::Relaxed), 0);
    drop(core);
    notifications.notify();
    assert_eq!(wake.calls.load(Ordering::Relaxed), 1);
    assert_eq!(r.try_recv(), Ok(true));
}

#[test]
fn terminal_errors_wake_writers_and_fail_outstanding_receipts() {
    let mut p = Pipe::ready("lost");
    let mut r = write(
        &mut p.client,
        0,
        &mut [Bytes::from_static(b"unsubmitted")],
        0,
        true,
    )
    .receipt
    .unwrap();
    let wakes = Arc::new(Count(0.into()));
    p.client.waiters.write.insert(0, Waker::from(wakes.clone()));
    let events = p
        .client
        .carrier_lost(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    assert_eq!(r.try_recv(), Err(TryRecvError::Empty));
    events.notify();
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(r.try_recv(), Ok(false));
    assert!(
        matches!(p.client.close_reason(),Some(ConnectionError::CarrierLost(e)) if e.kind()==std::io::ErrorKind::BrokenPipe)
    );
}

#[test]
fn snapshot_distinguishes_accepted_bytes_consumption_and_acknowledgement() {
    let mut p = Pipe::ready("stats");
    for _ in 0..32 {
        p.turn();
    }
    let before = p.client.stats();
    assert!(before.handshake_confirmed);
    write(
        &mut p.client,
        0,
        &mut [Bytes::from_static(b"hello")],
        0,
        false,
    );
    let accepted = p.client.stats();
    assert_eq!(accepted.tx_bytes, before.tx_bytes + 5);
    assert_eq!(accepted.acknowledged, before.acknowledged);
    p.deliver_to_server();
    p.server.stream_send(0, b"abcdef", true).unwrap();
    p.deliver_to_client(1500);
    assert_eq!(p.client.stats().rx_bytes, before.rx_bytes);
    let mut out = [0; 3];
    assert!(matches!(
        p.client.read_stream(0, &mut out),
        Poll::Ready(Ok((3, false)))
    ));
    assert_eq!(&out, b"abc");
    p.advance(Duration::from_millis(30));
    p.turn();
    let stats = p.client.stats();
    assert!(stats.acknowledged > before.acknowledged);
    assert_eq!(stats.rx_bytes, before.rx_bytes + 3);
}
