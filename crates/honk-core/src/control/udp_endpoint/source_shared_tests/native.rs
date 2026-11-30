use super::super::source::SourceOwner;
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
struct Wire {
    f: Fixture,
    relay: UdpSocket,
    control: TcpStream,
    source: SocketAddr,
    owner: Arc<SourceOwner>,
    a: Arc<UdpEndpoint>,
    b: Arc<UdpEndpoint>,
}
impl Wire {
    async fn new(budget: Option<&Arc<honk_netstack::MemoryBudget>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port().to_be_bytes();
        let f = Fixture::at(false, 8, listener.local_addr().unwrap(), budget).await;
        let registry = honk_outbound::proxy::ProxyRegistry::default_resolver().unwrap();
        let prepare = f.pool.prepare_source(
            ScopeId::HOST,
            &registry,
            Arc::clone(&f.generation),
            Arc::clone(&f.runtime),
            f.client(),
            SourcePath::Shared,
            None,
            f.target(0),
            None,
            TEST_TIMEOUT,
            Arc::clone(&f.alive),
            Arc::clone(&f.stats),
            f.family,
            false,
            None,
        );
        let accept = async {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut hello = [0; 3];
            conn.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            conn.write_all(&[5, 0]).await.unwrap();
            let mut req = [0; 10];
            conn.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])
                .await
                .unwrap();
            conn
        };
        let (prep, control) = tokio::join!(prepare, accept);
        let attachment = prep.unwrap().commit(&f.pool).await.unwrap();
        let owner = attachment.owner();
        let lease = f.reserve(f.client(), f.target(0), b"first");
        let (a, mut d) = f
            .install(lease, attachment, f.client(), f.target(0), f.target(0))
            .await;
        d.wait_first_ack().await.unwrap();
        let b = f.flow(1, b"second").await;
        let mut buf = [0; 64];
        let (n, source) = relay.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[10..n], b"first");
        let (n, from) = relay.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[10..n], b"second");
        assert_eq!(from, source);
        Self {
            f,
            relay,
            control,
            source,
            owner,
            a,
            b,
        }
    }
    async fn next(&self) -> (u16, Vec<u8>) {
        let mut buf = [0; 128];
        let (n, from) = tokio::time::timeout(TEST_TIMEOUT, self.relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, self.source);
        (u16::from_be_bytes([buf[8], buf[9]]), buf[10..n].to_vec())
    }
}

#[tokio::test]
async fn native_ready_prefix_has_no_replay_and_keeps_the_unsubmitted_tail() {
    let w = Wire::new(None).await;
    let port = w.f.target(0).port();
    let big = vec![0x55; 65_498];
    for data in [b"one".as_slice(), b"", &big, b"tail"] {
        w.f.enqueue(w.f.client(), w.f.target(0), data);
    }
    for data in [b"one".as_slice(), b"", b"tail"] {
        assert_eq!(
            w.next().await,
            (port, data.to_vec()),
            "submitted prefix replayed or unsubmitted tail lost"
        );
    }
    w.f.enqueue(w.f.client(), w.f.target(1), b"sibling");
    assert_eq!(w.next().await, (w.f.target(1).port(), b"sibling".to_vec()));
    assert_eq!(w.a.upload.load(Ordering::Acquire), 5 + 3 + 4);
    assert!(w.a.native_datagrams().is_some());
    drop((w.a, w.b, w.owner, w.control));
    w.f.shutdown().await;
}

#[tokio::test]
async fn native_view_gate_waits_share_deadlines_and_only_admission_clears_stall() {
    let w = Wire::new(None).await;
    w.owner.set_send_timeout_for_test(Duration::from_millis(25));
    tokio::time::pause();
    for terminal in [false, true] {
        let gate = w.owner.hold_send_gate_for_test().await;
        if terminal {
            w.owner.uplink_stall.backdate_for_test();
        }
        let arms = driver::SEND_TIMER_ARMS.get();
        let available = w.f.pool.global_payload_bytes.available_permits();
        for i in 0..2 {
            w.f.enqueue(w.f.client(), w.f.target(i), b"timed out");
            w.f.enqueue(w.f.client(), w.f.target(i), b"same deadline");
        }
        w.f.wait_until("both native views to wait on the same source gate", || {
            driver::SEND_TIMER_ARMS.get() >= arms + 2
        })
        .await;
        tokio::time::advance(Duration::from_millis(24)).await;
        assert_eq!(
            w.f.pool.global_payload_bytes.available_permits(),
            available - 2 * (b"timed out".len() + b"same deadline".len()),
            "a gate waiter expired before its deadline"
        );
        // The timer wheel rounds up to a millisecond. All four original credits, not a yield count, prove settlement.
        tokio::time::advance(Duration::from_millis(2)).await;
        let all = tokio::time::timeout(
            Duration::from_millis(2),
            w.f.pool.global_payload_bytes.acquire_many(available as u32),
        )
        .await
        .expect("a tail restarted its deadline")
        .unwrap();
        drop(all);
        if terminal {
            assert!(
                w.a.dead.load(Ordering::Acquire) && w.b.dead.load(Ordering::Acquire),
                "unbroken 30s stall must retire both views"
            );
            drop(gate);
            break;
        }
        assert!(!w.a.dead.load(Ordering::Acquire) && !w.b.dead.load(Ordering::Acquire));
        assert_eq!(
            (
                w.a.upload.load(Ordering::Acquire),
                w.b.upload.load(Ordering::Acquire)
            ),
            (5, 6)
        );
        w.owner.uplink_stall.backdate_for_test();
        drop(gate);
        w.f.enqueue(w.f.client(), w.f.target(1), b"progress");
        tokio::time::resume();
        assert_eq!(
            w.next().await,
            (w.f.target(1).port(), b"progress".to_vec()),
            "expired tail got a new deadline"
        );
        assert!(
            !w.owner.uplink_stall.unadmitted_deadline(),
            "admission did not clear the previous run"
        );
        tokio::time::pause();
    }
    tokio::time::resume();
    drop((w.a, w.b, w.owner, w.control));
    w.f.shutdown().await;
}
