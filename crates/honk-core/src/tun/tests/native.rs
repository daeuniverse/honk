use super::*;
use crate::control::tests::support::tun::{
    count_io_uring_fds, nonblocking_pair, run_backend_child, test_tun_config,
};
use crate::control::{
    netstack::{PacketScope, capture_tun_realm},
    packet_endpoint::PacketEndpointOwner,
};
use crate::stats::StatsManager;
use crate::tun::pump::decode_record;
use honk_netstack::{
    CongestionControl,
    wire::{self, tcp},
};
use honk_quota::MemoryBudget;
use std::{
    future::poll_fn,
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    os::{
        fd::{BorrowedFd, RawFd},
        unix::net::UnixDatagram,
    },
};

struct Queue {
    native: TunWorkers<UnixDatagram>,
    endpoints: PacketEndpoints,
    owner: PacketEndpointOwner,
    stats: Arc<StatsManager>,
    wire: UnixDatagram,
    scope: PacketScope,
}

async fn prepare() -> (
    PacketEndpoints,
    PacketEndpointOwner,
    PacketDriver,
    Arc<AtomicBool>,
) {
    let budget = MemoryBudget::new(64 << 20);
    let admission = Arc::new(AtomicBool::new(false));
    let (realm, owners) = capture_tun_realm(
        1500,
        1,
        super::super::linux::STANDALONE_TX_CAPS,
        CongestionControl::Cubic,
        &budget,
    )
    .unwrap();
    realm.install_admission_fence(admission.clone()).unwrap();
    let mut cfg = test_tun_config();
    cfg.global.dial_mode = "ip".into();
    cfg.routing = honk_config::parser::parse_dae_config("routing { fallback: direct }")
        .unwrap()
        .routing;
    let plane = crate::control::tests::support::control_plane(cfg);
    let (ep, owner, mut drivers) = PacketEndpoints::start_driven(
        plane,
        vec![(realm, owners)],
        4,
        None,
        honk_datapath::ScopeId::HOST,
    )
    .await
    .unwrap();
    (ep, owner, drivers.pop().unwrap(), admission)
}

const TIMEOUT: Duration = Duration::from_secs(3);
impl Queue {
    async fn new(blocked: bool) -> Self {
        let (endpoints, mut owner, driver, admission) = prepare().await;
        let scope = driver.owner_scope().clone();
        let (fd, wire) = nonblocking_pair();
        wire.set_read_timeout(Some(TIMEOUT)).unwrap();
        if blocked {
            while let Ok(1) = fd.send(&[42]) {}
            assert_eq!(
                fd.send(&[42]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        let stats = Arc::new(StatsManager::new());
        let mut native = TunWorkers::new(vec![fd], admission.clone(), &scope.budget()).unwrap();
        native.start(vec![driver], &endpoints, false).await.unwrap();
        poll_fn(|cx| owner.poll_ready(cx)).await.unwrap();
        admission.store(true, Ordering::Release);
        endpoints.capture_ready().unwrap();
        native.activate(&stats).unwrap();
        assert!(stats.tun_json().is_some());
        Self {
            native,
            endpoints,
            owner,
            stats,
            wire,
            scope,
        }
    }

    async fn stop(self) {
        let Self {
            native,
            endpoints,
            owner,
            stats,
            scope,
            ..
        } = self;
        let budget = scope.budget();
        native.drain();
        endpoints.close();
        tokio::time::timeout(TIMEOUT, owner.run())
            .await
            .unwrap()
            .unwrap();
        native.join().await.unwrap();
        assert!(stats.tun_json().is_none());
        drop((endpoints, scope));
        assert_eq!(budget.used(), 0);
    }

    fn tcp(&self, dst: SocketAddr, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
        let mut packet = [0; 2048];
        let n = tcp::emit_packet(
            &mut packet[VNET_BYTES..],
            "192.0.2.1".parse().unwrap(),
            dst.ip(),
            &tcp::Header {
                src_port: 41111,
                dst_port: dst.port(),
                seq,
                ack,
                flags,
                window: u16::MAX,
                urgent: 0,
                options: Default::default(),
            },
            [payload, &[]],
        )
        .unwrap();
        self.wire.send(&packet[..n + VNET_BYTES]).unwrap();
    }

    fn receive(&self) -> (tcp::Header, Vec<u8>) {
        let mut record = [0; 2048];
        let n = self.wire.recv(&mut record).unwrap();
        let (packet, _) = decode_record(&record[..n]).unwrap();
        let l4 = &packet[wire::parse_ip(packet).unwrap().payload];
        let (header, len) = tcp::parse(l4).unwrap();
        (header, l4[len..].to_vec())
    }
}

#[tokio::test]
async fn native_active_tx_retains_lease_and_resumes_on_epollout() {
    let queue = Queue::new(true).await;
    let client = "192.0.2.1:5333".parse().unwrap();
    let sender = queue
        .scope
        .datagram_sender("203.0.113.1:53".parse().unwrap());
    assert_eq!(sender.send_to(b"once", client).await.unwrap(), 4);
    drop(sender);
    // No ingress or deadline can rescue a missing writable edge.
    tokio::time::sleep(Duration::from_millis(20)).await;
    queue
        .wire
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let mut buf = [0; 128];
    loop {
        let n = queue
            .wire
            .recv(&mut buf)
            .expect("EPOLLOUT failed to resume queued reply");
        if n != 1 {
            assert_eq!(&buf[VNET_BYTES + 28..n], b"once");
            break;
        }
    }
    queue.wire.set_nonblocking(true).unwrap();
    assert_eq!(
        queue.wire.recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    queue.stop().await;
}

#[tokio::test]
async fn native_owner_shutdown_drains_direct_before_closing_fd() {
    let queue = Queue::new(false).await;
    let fd = Arc::downgrade(&queue.native.devices[0]);
    let lease = queue.native.gate.fence.hold_for_test().unwrap();
    queue.native.drain();
    assert!(
        queue.native.gate.fence.hold_for_test().is_none(),
        "Direct fence admitted after drain"
    );
    let mut joining = Box::pin(queue.stop());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut joining)
            .await
            .is_err(),
        "worker joined with a live Direct lease"
    );
    assert!(
        fd.upgrade().is_some(),
        "TUN FD closed before Direct retirement"
    );
    drop(lease);
    tokio::time::timeout(TIMEOUT, joining).await.unwrap();
    assert!(fd.upgrade().is_none());
}

// Exercise the unwind path after binding the TLS ring, without closing a borrowed FD.
struct Probe {
    fd: UnixDatagram,
    panic: bool,
    first: AtomicBool,
}
impl AsFd for Probe {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
impl AsRawFd for Probe {
    fn as_raw_fd(&self) -> RawFd {
        if self.first.swap(false, Ordering::Relaxed) {
            // SAFETY: pthread_getattr_np initializes attr on success; both queries borrow
            // it on the calling thread, then pthread_attr_destroy consumes it once.
            unsafe {
                let mut attr = std::mem::MaybeUninit::uninit();
                assert_eq!(
                    libc::pthread_getattr_np(libc::pthread_self(), attr.as_mut_ptr()),
                    0
                );
                let mut attr = attr.assume_init();
                let (mut size, mut guard) = (0, 0);
                assert_eq!(libc::pthread_attr_getstacksize(&attr, &mut size), 0);
                assert_eq!(libc::pthread_attr_getguardsize(&attr, &mut guard), 0);
                assert_eq!(libc::pthread_attr_destroy(&mut attr), 0);
                println!("native worker stack={size} guard={guard}");
                // musl includes TLS and alignment in the reported mapping.
                assert!((TUN_WORKER_STACK..TUN_WORKER_STACK + 64 * 1024).contains(&size));
                assert!(guard > 0);
            }
        } else if self.panic {
            panic!("owner panic after ring bind");
        }
        self.fd.as_raw_fd()
    }
}

#[tokio::test]
async fn native_worker_fatal_or_panic_joins_cleanly_without_deadlock_or_tid_panic() {
    // glibc can reuse a larger cached stack from an unrelated test in this process.
    let name = "tun::worker::tests::native_worker_fatal_or_panic_joins_cleanly_without_deadlock_or_tid_panic";
    if crate::test_support::run_exact_in_child("HONK_TUN_STACK_CHILD", name) {
        return;
    }
    for panic in [false, true] {
        let (ep, mut owner, driver, admission) = prepare().await;
        let scope = driver.owner_scope().clone();
        let budget = scope.budget();
        let (fd, peer) = UnixDatagram::pair().unwrap();
        fd.set_nonblocking(true).unwrap();
        let probe = Arc::new(Probe {
            fd,
            panic,
            first: true.into(),
        });
        let mut worker = TunWorkers::new(vec![probe], admission.clone(), &budget).unwrap();
        worker.start(vec![driver], &ep, false).await.unwrap();
        if !panic {
            poll_fn(|cx| owner.poll_ready(cx)).await.unwrap();
            admission.store(true, Ordering::Release);
            ep.capture_ready().unwrap();
            worker.activate(&StatsManager::new()).unwrap();
            peer.send(&[]).unwrap();
        }
        tokio::time::timeout(TIMEOUT, worker.stopped())
            .await
            .unwrap();
        ep.close();
        let outcome = tokio::time::timeout(TIMEOUT, owner.run())
            .await
            .expect("parked owner deadlocked");
        let failure = tokio::time::timeout(TIMEOUT, worker.join())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            scope.local_failed(),
            "fatal driver abandoned without failing local applications"
        );
        assert!(!admission.load(Ordering::Acquire));
        assert!(outcome.is_err());
        assert!(
            failure
                .to_string()
                .contains(if panic { "worker panicked" } else { "EOF" }),
            "{failure:#}"
        );
        drop((scope, ep));
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn native_setup_failure_returns_all_fixed_and_floor_grants() {
    let (ep, owner, driver, admission) = prepare().await;
    let budget = driver.owner_scope().budget();
    let stats = StatsManager::new();
    let file = Arc::new(std::fs::File::open("/dev/null").unwrap());
    let mut worker = TunWorkers::new(vec![file], admission.clone(), &budget).unwrap();
    assert!(
        worker.start(vec![driver], &ep, false).await.is_err(),
        "epoll accepted a non-pollable file"
    );
    worker.drain();
    ep.close();
    assert!(
        tokio::time::timeout(TIMEOUT, owner.run())
            .await
            .unwrap()
            .is_err()
    );
    assert!(worker.join().await.is_err());
    drop(ep);
    assert!(!admission.load(Ordering::Acquire));
    assert!(stats.tun_json().is_none());
    assert_eq!(budget.used(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn native_direct_udp_active_exchange() {
    let queue = Queue::new(false).await;
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut buf = [0; 160];
    let n = wire::udp::emit_packet(
        &mut buf[VNET_BYTES..],
        "192.0.2.1:43210".parse().unwrap(),
        upstream.local_addr().unwrap(),
        b"request",
    )
    .unwrap();
    queue.wire.send(&buf[..n + VNET_BYTES]).unwrap();
    let (len, from) = upstream.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"request");
    upstream.send_to(b"response", from).unwrap();
    let len = queue.wire.recv(&mut buf).unwrap();
    assert_eq!(&buf[VNET_BYTES + 28..len], b"response");
    queue.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn native_tun_worker_advances_acks_and_timers_under_outbound_tokio_stall() {
    let queue = Queue::new(false).await;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dst = listener.local_addr().unwrap();
    queue.tcp(dst, 100, 0, tcp::SYN, &[]);
    let (synack, _) = queue.receive();
    assert_eq!(synack.flags & (tcp::SYN | tcp::ACK), tcp::SYN | tcp::ACK);
    let ack = synack.seq.wrapping_add(1);
    queue.tcp(dst, 101, ack, tcp::ACK, b"a");
    listener.set_nonblocking(true).unwrap();
    let mut upstream = tokio::time::timeout(
        TIMEOUT,
        tokio::net::TcpListener::from_std(listener)
            .unwrap()
            .accept(),
    )
    .await
    .unwrap()
    .unwrap()
    .0
    .into_std()
    .unwrap();
    upstream.set_nonblocking(false).unwrap();
    upstream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut first = [0];
    upstream.read_exact(&mut first).unwrap();
    assert_eq!(first, *b"a");
    upstream.write_all(b"preflight").unwrap();
    loop {
        let (header, data) = queue.receive();
        if !data.is_empty() {
            assert_eq!(data, b"preflight");
            assert_eq!(header.ack, 102);
            break;
        }
    }
    let next = ack.wrapping_add(9);
    queue.tcp(dst, 102, next, tcp::ACK, &[]);
    let (signal, wait) = std::sync::mpsc::channel();
    let stall = tokio::spawn(async move {
        let start = Instant::now();
        signal.send(start).unwrap();
        std::thread::sleep(Duration::from_millis(10));
        start.elapsed()
    });
    let start = wait.recv_timeout(TIMEOUT).unwrap();
    queue.tcp(dst, 102, next, tcp::ACK, b"b");
    upstream.read_exact(&mut first).unwrap();
    assert_eq!(first, *b"b");
    upstream.write_all(b"probe").unwrap();
    loop {
        let (h, data) = queue.receive();
        if !data.is_empty() {
            assert_eq!(data, b"probe");
            assert_eq!(h.ack, 103);
            break;
        }
    }
    let elapsed = start.elapsed();
    let stalled = stall.await.unwrap();
    println!("outbound stall={stalled:?}, Direct round trip with ACK={elapsed:?}");
    assert!(stalled >= Duration::from_millis(10));
    assert!(
        elapsed < Duration::from_millis(2),
        "Direct ACK stalled {elapsed:?}"
    );
    // With no SACK and a loopback RTT the timer is the 200 ms minimum RTO.
    // Straddle its expiry with another stall; no ingress may rescue the driver.
    let due = start + elapsed + Duration::from_millis(200);
    std::thread::sleep((due - Duration::from_millis(5)).saturating_duration_since(Instant::now()));
    let stall = tokio::spawn(async {
        let from = Instant::now();
        std::thread::sleep(Duration::from_millis(10));
        (from, Instant::now())
    });
    let (rtx, data) = queue.receive();
    let received = Instant::now();
    let (from, until) = stall.await.unwrap();
    assert!(from < due && until > due, "stall missed the RTO");
    let lateness = received.saturating_duration_since(due);
    println!(
        "RTO stall={:?}, retransmit lateness={lateness:?}",
        until - from
    );
    assert!(
        lateness < Duration::from_millis(2) && received < until,
        "late retransmit"
    );
    assert_eq!(rtx.seq, next);
    assert_eq!(data, b"probe");
    drop(upstream);
    queue.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn plain_tun_auto_defaults_epoll_and_explicit_io_uring_opts_in() {
    let name = "tun::worker::tests::plain_tun_auto_defaults_epoll_and_explicit_io_uring_opts_in";
    let case_env = "HONK_TUN_BACKEND_CASE";
    let Ok(case) = std::env::var(case_env) else {
        for (case, value) in [
            ("unset", None),
            ("auto", Some("auto")),
            ("epoll", Some("epoll")),
            ("io_uring", Some("io_uring")),
        ] {
            run_backend_child(name, case_env, case, value.map(AsRef::as_ref));
        }
        return;
    };

    let before_fds = count_io_uring_fds();
    let queue = Queue::new(false).await;
    let during_fds = count_io_uring_fds();
    let tun_json = serde_json::to_value(queue.stats.tun_json().unwrap()).unwrap();
    let reported = tun_json["queues"][0]["udp_io_backend"].as_str().unwrap();

    if case == "io_uring" {
        match queue.scope.bound_native_udp_buffers().unwrap() {
            Ok(_) => {
                assert_eq!(reported, "io_uring");
                assert_eq!(
                    during_fds,
                    before_fds + 1,
                    "explicit io_uring opt-in must allocate one io_uring FD"
                );
            }
            Err(Some(libc::EPERM | libc::ENOSYS)) => {
                assert_eq!(reported, "epoll");
                assert_eq!(during_fds, before_fds);
            }
            Err(other) => panic!("unexpected io_uring opt-in failure: {other:?}"),
        }
    } else {
        assert_eq!(
            reported, "epoll",
            "plain 1q TUN under case={case} must default Direct UDP to epoll"
        );
        assert_eq!(
            during_fds, before_fds,
            "plain 1q TUN under case={case} must not open an io_uring FD"
        );
    }

    // Verify active Direct UDP datagram exchange on the selected backend.
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut buf = [0; 160];
    let n = wire::udp::emit_packet(
        &mut buf[VNET_BYTES..],
        "192.0.2.1:43211".parse().unwrap(),
        upstream.local_addr().unwrap(),
        b"ping",
    )
    .unwrap();
    queue.wire.send(&buf[..n + VNET_BYTES]).unwrap();
    let (len, from) = upstream.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"ping");
    upstream.send_to(b"pong", from).unwrap();
    let len = queue.wire.recv(&mut buf).unwrap();
    assert_eq!(&buf[VNET_BYTES + 28..len], b"pong");
    queue.stop().await;
}

impl<D> TunWorkers<D> {
    pub(in crate::tun) fn fence(&self) -> &Arc<DirectRelayFence> {
        &self.gate.fence
    }
    pub(in crate::tun) fn handoffs(&self) -> &Handoffs {
        &self.gate.handoffs
    }
    pub(in crate::tun) fn exited(&self, index: usize) -> bool {
        self.threads[index].is_finished()
    }
}
