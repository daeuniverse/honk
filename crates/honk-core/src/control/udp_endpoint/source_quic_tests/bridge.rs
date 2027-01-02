use super::*;
use honk_outbound::proxy::MultiTargetTransport;
use honk_quota::MemoryBudget;
use std::task::{Poll, Waker};
const TURN: (usize, usize) = (32, 256 << 10);

pub(in crate::control::udp_endpoint) async fn session(
    f: &Fixture,
) -> Arc<dyn MultiTargetTransport> {
    let prep = f
        .prepare(ScopeId::HOST, f.client(), f.target(0), None, false)
        .await;
    let SourcePreparation::Fresh { prepared, .. } = prep else {
        panic!()
    };
    let source::SourceCarrier::Tokio(t) = prepared else {
        panic!()
    };
    t.commit().await.unwrap()
}
#[tokio::test]
async fn qb2_real_dequeue_and_attempt() {
    for mode in &MODES[..2] {
        let bind = "127.0.0.1:0".parse().unwrap();
        let (peer, mut wire) = QuicUdpPeer::capture_datagrams(*mode, bind).await.unwrap();
        let f = Fixture::with_peer(bind, peer, &[ScopeId::HOST]).await;
        let target = f.target(0);
        let t = session(&f).await;
        let mut port = t
            .clone()
            .local_port(Waker::noop().clone(), (MemoryBudget::new(1 << 20), None))
            .unwrap();
        let path = t.quic_path().unwrap();
        let n = path.datagram_credit(Some(0)).max_frame;
        path.datagram_credit(Some(5));
        let attempt = port.attempt();
        assert!(attempt.is_active());
        let large: Vec<_> = (0..3 * n).map(|i| (i ^ (i >> 8)) as u8).collect();
        let mut send = |limit| port.send(target, None, &[&large], &|| true, None, limit);
        assert_eq!(path.datagram_credit(Some(5)).frames, 0);
        assert!(send((4, n - 1)).is_pending());
        assert_eq!(path.datagram_credit(Some(5)).frames, 0);
        assert!(send((2, TURN.1)).is_pending());
        let q = path.datagram_credit(Some(3));
        assert_eq!((q.frames, q.session_waiters), (2, 0));
        assert!(port.admitted() && port.dirty().is_some());
        assert_eq!(port.take_work(), (2, 2 * n));
        let sent = port.send(target, None, &[&large], &|| true, None, TURN);
        assert!(matches!(sent, Poll::Ready(Ok(1))));
        attempt.success();
        port.dirty().unwrap().wake();
        assert_eq!(path.datagram_credit(None).frames, 4);
        let mut packet = None;
        let mut got = Vec::new();
        tokio::time::timeout(TEST_TIMEOUT, async {
            for index in 0..4 {
                let frame = wire.recv().await.unwrap();
                let ((id, i, total), bytes) = super::dequeue::decode(*mode, target, &frame);
                assert_eq!((id, i, total), (*packet.get_or_insert(id), index, 4));
                assert!(!bytes.is_empty());
                got.extend_from_slice(bytes);
            }
        })
        .await
        .unwrap();
        assert_eq!(got, large);
        drop((port, t));
        f.shutdown().await;
    }
}

#[tokio::test]
async fn qb2_rebind_and_budget() {
    let mut f = Fixture::new(QuicUdpMode::TuicDatagram, false).await;
    let t = session(&f).await;
    let root = MemoryBudget::new(2 << 20);
    let cap = MemoryBudget::new(1 << 20);
    let budget = || (root.clone(), Some(cap.clone()));
    let wake = Waker::noop();
    let mut port = t.clone().local_port(wake.clone(), budget()).unwrap();
    let target = f.target(0);
    let other = session(&f)
        .await
        .local_port(wake.clone(), budget())
        .unwrap();
    assert!(Arc::ptr_eq(&other.clock, &port.clock));
    other.abandon();
    let old = port.clock.advance();
    let first = port.send(target, None, &[b"first"], &|| true, None, TURN);
    assert!(matches!(first, Poll::Ready(Ok(1))));
    port.dirty().unwrap().wake();
    let packet = f.packet().await;
    f.peer.reply(&packet, target, b"old").await.unwrap();
    tokio::time::timeout(TEST_TIMEOUT, async {
        while !port.backlog() {
            tokio::task::yield_now().await
        }
    })
    .await
    .unwrap();
    let new = port.clock.advance();
    let (data, p, seq) = port.pop().unwrap().unwrap();
    assert_eq!((p, seq), (target, old));
    assert!(seq < new);
    drop(packet);
    std::thread::spawn(move || drop((port, t))).join().unwrap();
    f.shutdown().await;
    assert_eq!(root.used(), cap.used());
    assert!(cap.used() > 0);
    drop(data);
    assert_eq!(root.used(), 0);
}
