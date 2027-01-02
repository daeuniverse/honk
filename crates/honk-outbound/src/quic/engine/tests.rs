use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use bytes::Bytes;

use super::{
    config::{DGRAM_SEND_QUEUE_LEN, TransportOptions, Usage},
    error::{ConnectionError, SendDatagramError},
    testutil::*,
};

mod direct;
mod http3;
mod mtu;
mod pacing;
mod packet;
mod peer;
mod retirement;
mod tls;

impl crate::quic::QuicConnection {
    pub(crate) fn brutal_rate_bytes_per_sec(&self) -> Option<u64> {
        self.shared().core.lock().conn.brutal_rate_bytes_per_sec()
    }

    #[track_caller]
    pub(crate) fn assert_gcongestion(&self, brutal_rate: Option<u64>) {
        let core = self.shared().core.lock();
        assert_eq!(core.conn.gcongestion_enabled(), Some(true));
        assert_eq!(core.conn.brutal_rate_bytes_per_sec(), brutal_rate);
    }

    pub(crate) fn shared_local_addr(&self) -> SocketAddr {
        self.shared().local
    }

    pub(crate) fn revalidate_pmtu_for_test(&self) -> bool {
        let shared = self.shared();
        let mut core = shared.core.lock();
        if core.conn.pmtu().is_none() {
            return false;
        }
        core.conn.revalidate_pmtu();
        drop(core);
        shared.wake_tx();
        true
    }

    pub(crate) async fn assert_application_prefix(
        &self,
        source: &dyn crate::proxy::MultiTargetTransport,
        peer: &Self,
        decode: fn(Bytes) -> (u32, u16, u8, u8, Bytes),
    ) {
        let path = source.quic_path().unwrap();
        let one_credit = || {
            path.datagram_credit(Some(1));
        };
        let release = || assert_eq!(path.datagram_credit(None).free_before, 0);
        let target = source.relay_addr();
        let batch = source
            .atomic_datagrams()
            .expect("prepared datagram association must batch application payloads");
        let wakes = Arc::new(Count(0.into()));
        let waker = Waker::from(wakes.clone());
        let poll = |data: &[&[u8]]| {
            batch.poll_send_batch(&mut Context::from_waker(&waker), target, None, data)
        };
        let fragmented = vec![0x5a; self.max_datagram_size().unwrap() + 32];
        let mut tail: &[&[u8]] = &[b"first", b"second", &fragmented];
        one_credit();
        let Poll::Ready(Ok(n)) = poll(tail) else {
            panic!("first application was not admitted")
        };
        assert_eq!(n, 1);
        tail = &tail[n..];
        assert!(poll(tail).is_pending());
        release();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(matches!(poll(tail), Poll::Ready(Ok(1))));
        assert!(matches!(
            poll(&tail[1..]),
            Poll::Ready(Err(crate::proxy::BatchSendError::Fragmented))
        ));

        one_credit();
        let admitted = std::sync::atomic::AtomicBool::new(false);
        let mut send =
            std::pin::pin!(source.send_to(target, None, &fragmented, false, Some(&admitted)));
        assert!(futures_util::poll!(send.as_mut()).is_pending());
        assert!(admitted.load(Ordering::Acquire));
        assert!(futures_util::poll!(send.as_mut()).is_pending());
        release();
        send.await.unwrap();
        assert!(matches!(poll(&[b"third", b"fourth"]), Poll::Ready(Ok(2))));
        self.send_datagram(Bytes::from_static(b"end of prefix"))
            .await
            .unwrap();
        let mut wire = Vec::new();
        loop {
            let frame = peer.read_datagram().await.unwrap();
            if frame == b"end of prefix"[..] {
                break;
            }
            if frame != [5, 4][..] {
                wire.push(decode(frame));
            }
        }
        assert_eq!(wire.len(), 6);
        assert!(wire.iter().all(|frame| frame.0 == wire[0].0));
        for (i, bytes) in [
            (0, &b"first"[..]),
            (1, b"second"),
            (4, b"third"),
            (5, b"fourth"),
        ] {
            assert_eq!((wire[i].2, wire[i].3, &wire[i].4[..]), (0, 1, bytes));
        }
        assert_eq!((wire[2].1, wire[2].2, wire[2].3), (wire[3].1, 0, 2));
        assert_eq!((wire[3].2, wire[3].3), (1, 2));
        assert_eq!([&wire[2].4[..], &wire[3].4[..]].concat(), fragmented);
    }
}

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
    assert_eq!(write(&mut p.client, 0, &mut chunks), 5);
    assert!(chunks[0].is_empty());
    assert_eq!(chunks[2], b"fgh"[..]);
    assert_eq!(chunks[2].as_ptr(), tail_ptr.wrapping_add(2));
    assert_eq!(p.client.conn.stream_capacity(0), Ok(0));
    assert_eq!(
        write(&mut p.client, 0, &mut [Bytes::new(), Bytes::new()]),
        0
    );
    assert!(p.client.accept_chunks(0, &mut chunks).is_pending());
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
    assert_eq!(write(&mut p.client, 0, &mut chunks), 5);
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
    use super::core::WaitSignal::DgramWrite;
    let shared = shared_core(p.client);
    let wakes = Arc::new(Count(0.into()));
    let waker = Waker::from(wakes.clone());
    let blocked = || {
        let mut wait = Box::pin(shared.wait_for(DgramWrite, |_| Poll::<()>::Pending));
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        wait
    };
    let waiting_now = || shared.core.lock().waiters.waiting(DgramWrite);
    let old = (blocked(), blocked());
    drop(blocked());
    assert!(waiting_now());
    let events = {
        let mut core = shared.core.lock();
        core.pack_tx_batch_at(&mut p.batch, p.now, 16).unwrap();
        core.collect_events()
    };
    assert!(!waiting_now());
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    shared.notify(events);
    assert_eq!(
        wakes.0.load(Ordering::Relaxed),
        2,
        "two live datagram writers must wake"
    );
    let new = blocked();
    drop(old);
    assert!(waiting_now());
    drop(new);
    assert!(!waiting_now());
    p.client = shared.core.into_inner();
    p.deliver_to_server();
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
        assert_eq!(params.max_udp_payload_size, 65_527);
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
fn terminal_errors_wake_writers_after_unlock() {
    let mut p = Pipe::ready("lost");
    write(&mut p.client, 0, &mut [Bytes::from_static(b"unsubmitted")]);
    let wakes = Arc::new(Count(0.into()));
    p.client.waiters.write.insert(0, Waker::from(wakes.clone()));
    let events = p
        .client
        .carrier_lost(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    events.notify();
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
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
    write(&mut p.client, 0, &mut [Bytes::from_static(b"hello")]);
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
