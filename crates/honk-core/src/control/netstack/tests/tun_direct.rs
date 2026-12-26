use super::*;
use crate::control::direct_io::tcp::{DirectAttach, DirectObserver, DirectOutcome, DirectReactor};
use crate::relay::RelayProgress;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::task::Wake;

impl PacketDriver {
    pub(in crate::control) fn use_one_tun_tcp_slot(&mut self) -> io::Result<()> {
        self.tun_pump = Some(Box::new(DirectReactor::new(1, |bytes| {
            self.scope.0.budget.reserve(bytes)
        })?));
        Ok(())
    }
}

struct Reentrant(PacketScope, AtomicUsize);
impl Wake for Reentrant {
    fn wake(self: Arc<Self>) {
        assert!(
            self.0.0.inner.try_lock().is_some(),
            "Direct observer reentered the locked shard"
        );
        self.1.fetch_add(1, Ordering::SeqCst);
    }
}

fn prepare_direct(driver: &mut PacketDriver, budget: &Arc<MemoryBudget>) -> Arc<DirectRelayFence> {
    PacketDriver::prepare_tun_direct(std::slice::from_mut(driver), budget)
        .unwrap()
        .unwrap()
}

fn connected(budget: &Arc<MemoryBudget>) -> (DirectAttach, DirectObserver, TcpStream, u64) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let cookie = socket2::SockRef::from(&socket).cookie().unwrap();
    let peer = listener.accept().unwrap().0;
    socket.set_nonblocking(true).unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let progress = RelayProgress {
        upload: Arc::default(),
        download: Arc::default(),
        outbound: None,
        first_response: None,
        on_transfer: None,
    };
    let credit = DirectAttach::credit(|n| budget.reserve(n)).unwrap();
    let (attach, observer) = DirectAttach::new_with_ack(socket, &progress, credit, true, true);
    (attach, observer, peer, cookie)
}

#[tokio::test]
async fn shared_direct_rechecks_pending_work_and_publishes_unlocked() {
    let now = Instant::now();
    let client = "192.0.2.1:40000".parse().unwrap();
    let (scope, owner, budget) = runtime(now);
    let (flow, ack) = handshake(&scope, now, client, 90);
    let mut driver = owner.hand_off();
    let before = budget.used();
    driver.prepare_tun_output().unwrap();
    let chunk = flow.tx_chunk_size().unwrap();
    // Startup must fund just the device bank, not holders for every possible pool chunk.
    assert!((chunk..=3 * chunk).contains(&(budget.used() - before)));
    let fence = prepare_direct(&mut driver, &budget);
    let lease = fence.try_join_lease().unwrap();
    let (attach, mut observer, mut peer, _) = connected(&budget);
    let reentrant = Arc::new(Reentrant(scope.clone(), 0.into()));
    let waker = Waker::from(reentrant.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(observer.poll_update(&mut cx).is_pending());
    driver.begin_turn(now);
    flow.submit_tun_direct(attach);
    for class in [TxClass::Control, TxClass::Bulk] {
        loop {
            if matches!(
                driver.write_tun(now, class, |_, _, _| Ok(())).unwrap(),
                TunOutput::Idle
            ) {
                break;
            }
        }
    }
    let before = reentrant.1.load(Ordering::SeqCst);
    driver.finish_turn(&mut cx, now);
    assert!(
        reentrant.1.load(Ordering::SeqCst) > before,
        "request queued during the last output pass must wake the queue"
    );
    driver.service_tun_direct(&mut cx, now).unwrap();
    assert!(matches!(observer.poll_update(&mut cx),Poll::Ready((s,None)) if s.attached));
    assert!(observer.poll_update(&mut cx).is_pending());
    driver.service_tun_direct(&mut cx, now).unwrap();
    assert_eq!(
        scope.receive(&segment(client, 91, ack, tcp::ACK, b"later"), now),
        Rx::Consumed
    );
    driver.service_tun_direct(&mut cx, now).unwrap();
    assert_eq!(scope.0.protocol().unwrap().shared_apps, 0);
    let mut buf = [0; 5];
    peer.read_exact(&mut buf)
        .expect("Stack readability must resume pump without a socket edge");
    assert_eq!(&buf, b"later");
    assert!(
        matches!(observer.poll_update(&mut cx),Poll::Ready((s,None)) if s.upload==5 && s.first_upload.is_some())
    );
    assert!(observer.poll_update(&mut cx).is_pending());
    peer.write_all(b"plain").unwrap();
    let mut received = Vec::new();
    for _ in 0..BATCH {
        driver.service_tun_direct(&mut cx, now).unwrap();
        driver
            .write_tun(now, TxClass::Bulk, |_, parts, _| {
                assert!(
                    scope.0.inner.try_lock().is_none(),
                    "pure Direct unnecessarily staged"
                );
                for part in parts {
                    received.extend_from_slice(part);
                }
                Ok(())
            })
            .unwrap();
        if received.len() == 5 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(received, b"plain");
    assert_eq!(
        scope
            .0
            .protocol()
            .unwrap()
            .tun_payload
            .as_ref()
            .unwrap()
            .payload_len(),
        0
    );
    let _ = observer.poll_update(&mut cx);
    scope.shutdown(true);
    driver.service_tun_direct(&mut cx, now).unwrap();
    assert!(matches!(
        observer.poll_update(&mut cx),
        Poll::Ready((_, Some(DirectOutcome::Cancelled)))
    ));
    assert!(observer.poll_update(&mut cx).is_pending());
    assert!(fence.try_join_lease().is_none());
    drop(lease);
    fence.join_closed().await;
    drop((driver, flow, observer, waker, reentrant, fence));
    owner.run().await;
    drop(scope);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn closed_half_open_cancels_direct_without_attaching_the_socket() {
    let now = Instant::now();
    let client = "192.0.2.1:40010".parse().unwrap();
    let (scope, owner, budget) = runtime(now);
    assert_eq!(
        scope.receive(&segment(client, 45, 0, tcp::SYN, &[]), now),
        Rx::Consumed
    );
    let (syn, flow) = scope.poll_accept().unwrap();
    scope.drive(now);
    let syn_ack = output(&scope);
    assert_eq!(decode(&syn_ack).0.flags, tcp::SYN | tcp::ACK);
    syn_ack.release();
    let mut driver = owner.hand_off();
    let fence = prepare_direct(&mut driver, &budget);
    let (attach, mut observer, _peer, _) = connected(&budget);
    flow.submit_tun_direct(attach);
    driver.service_tun_direct(&mut context(), now).unwrap();
    assert!(observer.poll_update(&mut context()).is_pending());
    let state = || {
        scope
            .0
            .protocol()
            .unwrap()
            .stack
            .as_ref()
            .unwrap()
            .tcp_state(syn.id)
    };
    assert_eq!(state(), Some(honk_netstack::TcpState::SynReceived));
    // Unlike local tcp_abort, a peer reset retains the error for the open application.
    assert_eq!(
        scope.receive(&segment(client, 46, 0, tcp::RST, &[]), now),
        Rx::Consumed
    );
    assert_eq!(state(), Some(honk_netstack::TcpState::Closed));
    driver.service_tun_direct(&mut context(), now).unwrap();
    assert!(
        matches!(observer.poll_update(&mut context()), Poll::Ready((s,Some(DirectOutcome::Cancelled))) if !s.attached)
    );
    assert!(!driver.tun_direct_attached());
    scope.shutdown(true);
    drop((flow, observer, driver, fence));
    owner.run().await;
    drop(scope);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn shared_direct_refusal_returns_original_cookie_before_any_io() {
    let now = Instant::now();
    let (scope, owner, budget) = runtime(now);
    let (flow, _) = handshake(&scope, now, "192.0.2.1:43000".parse().unwrap(), 14);
    let mut driver = owner.hand_off();
    let _fence = prepare_direct(&mut driver, &budget);
    let (attach, mut observer, mut peer, cookie) = connected(&budget);
    peer.write_all(b"early").unwrap();
    driver.tun_pump.as_mut().unwrap().close();
    flow.submit_tun_direct(attach);
    driver.service_tun_direct(&mut context(), now).unwrap();
    let (s, Some(DirectOutcome::Fallback(mut socket))) =
        std::future::poll_fn(|cx| observer.poll_update(cx)).await
    else {
        panic!("refused socket lost")
    };
    assert!(!s.attached && s.first_response.is_none());
    assert_eq!((s.upload, s.download), (0, 0));
    assert_eq!(socket2::SockRef::from(&socket).cookie().unwrap(), cookie);
    let mut bytes = [0; 5];
    socket.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"early");
    socket.write_all(b"reply").unwrap();
    peer.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"reply");
    assert!(observer.poll_update(&mut context()).is_pending());
}

#[tokio::test]
async fn optional_second_queue_budget_refusal_refunds_the_first() {
    let now = Instant::now();
    let (one, o1, budget) = runtime(now);
    let (two, o2) = PacketScope::new(config(), budget.clone(), limits(), now).unwrap();
    let mut drivers = [o1.hand_off(), o2.hand_off()];
    let baseline = budget.used();
    let fence = PacketDriver::prepare_tun_direct(&mut drivers[..1], &budget)
        .unwrap()
        .unwrap();
    let first = budget.used() - baseline;
    drivers[0].close_tun_direct();
    drop(fence);
    assert_eq!(budget.used(), baseline);
    let held = budget.reserve(budget.limit() - baseline - first).unwrap();
    let pressured = budget.used();
    assert!(
        PacketDriver::prepare_tun_direct(&mut drivers, &budget)
            .unwrap()
            .is_none()
    );
    assert_eq!(budget.used(), pressured);
    for d in &drivers {
        assert!(d.tun_pump.is_none());
        assert!(d.scope.0.protocol().unwrap().tun_direct.is_none());
    }
    drop(held);
    let dst = "192.0.2.1:53".parse().unwrap();
    for s in [&one, &two] {
        assert_eq!(
            s.datagram_sender("203.0.113.1:53".parse().unwrap())
                .send_to(b"ok", dst)
                .await
                .unwrap(),
            2
        );
        s.shutdown(true);
    }
    drop(drivers);
    o1.run().await;
    o2.run().await;
    drop((one, two));
    assert_eq!(budget.used(), 0);
}

struct Edge(tokio::sync::Notify);
impl Wake for Edge {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

struct Reply(TcpStream);
impl Wake for Reply {
    fn wake(self: Arc<Self>) {
        (&self.0).write_all(b"y").unwrap();
    }
}

impl FlowIo {
    pub(crate) fn connect_tun_peer(
        &self,
        budget: &Arc<MemoryBudget>,
    ) -> (DirectObserver, TcpStream, std::os::fd::RawFd) {
        let (attach, observer, peer, _) = connected(budget);
        let socket = crate::control::direct_io::tcp::tests::attachment_fd(&attach);
        peer.set_nodelay(true).unwrap();
        self.submit_tun_direct(attach);
        (observer, peer, socket)
    }
}

#[tokio::test]
async fn active_tun_direct_defers_published_replies_until_sleep_arm() {
    use crate::control::direct_io::tcp::tests::wait_for_fd;
    use nix::sys::socket::{MsgFlags, send};
    let now = Instant::now();
    let (scope, owner, budget) = runtime(now);
    let client = "192.0.2.1:40012".parse().unwrap();
    let (flow, ack) = handshake(&scope, now, client, 90);
    let mut driver = owner.hand_off();
    let _fence = prepare_direct(&mut driver, &budget);
    driver.enable_tun_direct_active_poll();
    driver.register_tun_direct(&mut context()).unwrap();
    let (mut observer, mut peer, socket) = flow.connect_tun_peer(&budget);
    let progress = observer.copy_progress();
    assert!(!driver.service_tun_direct(&mut context(), now).unwrap());
    assert!(observer.poll_update(&mut context()).is_ready());
    // Force the first upload to arm EPOLLOUT before the peer opens its window.
    let mut queued = 0;
    loop {
        match send(socket, &[0; 64 << 10], MsgFlags::MSG_DONTWAIT) {
            Ok(n) => queued += n,
            Err(nix::errno::Errno::EAGAIN) => break,
            Err(e) => panic!("preloading socket: {e}"),
        }
    }
    assert_eq!(
        scope.receive(&segment(client, 91, ack, tcp::ACK, b"q"), now),
        Rx::Consumed
    );
    assert!(driver.service_tun_direct(&mut context(), now).unwrap());
    assert!(!driver.service_tun_direct(&mut context(), now).unwrap());
    assert_eq!(progress.upload.load(Ordering::Relaxed), 0);
    peer.read_exact(&mut vec![0; queued]).unwrap();
    wait_for_fd(socket, libc::POLLOUT);
    assert!(!driver.service_tun_direct(&mut context(), now).unwrap());
    let mut byte = [0];
    peer.read_exact(&mut byte).unwrap();
    assert_eq!(&byte, b"q");
    assert!(observer.poll_update(&mut context()).is_ready());
    let reply = Waker::from(Arc::new(Reply(peer.try_clone().unwrap())));
    assert!(
        observer
            .poll_update(&mut Context::from_waker(&reply))
            .is_pending()
    );

    // No Tokio turn between the first reply and the progress callback's reply.
    peer.write_all(b"x").unwrap();
    wait_for_fd(socket, libc::POLLIN);
    assert!(!driver.service_tun_direct(&mut context(), now).unwrap());
    assert_eq!(progress.download.load(Ordering::Relaxed), 1);
    wait_for_fd(socket, libc::POLLIN);
    assert!(driver.arm_tun_direct_sleep(&mut context()).unwrap());
    assert!(!driver.service_tun_direct(&mut context(), now).unwrap());
    assert_eq!(progress.download.load(Ordering::Relaxed), 2);

    let edge = Arc::new(Edge(Notify::new()));
    let waker = Waker::from(edge.clone());
    assert!(
        !driver
            .arm_tun_direct_sleep(&mut Context::from_waker(&waker))
            .unwrap()
    );
    peer.write_all(b"z").unwrap();
    edge.0.notified().await;
    assert!(!driver.service_tun_direct(&mut context(), now).unwrap());
    assert_eq!(progress.download.load(Ordering::Relaxed), 3);
    scope.shutdown(true);
    driver.close_tun_direct();
    drop((driver, observer, flow));
    owner.run().await;
}

#[tokio::test]
async fn tun_direct_first_service_consumes_each_notified_tcp_edge() {
    let now = Instant::now();
    let (scope, owner, budget) = runtime(now);
    let (flow, _) = handshake(&scope, now, "192.0.2.1:40011".parse().unwrap(), 90);
    let mut driver = owner.hand_off();
    let fence = prepare_direct(&mut driver, &budget);
    let (attach, mut observer, mut peer, _) = connected(&budget);
    let progress = observer.copy_progress();
    flow.submit_tun_direct(attach);
    let edge = Arc::new(Edge(tokio::sync::Notify::new()));
    let waker = Waker::from(edge.clone());
    let mut cx = Context::from_waker(&waker);
    peer.set_nodelay(true).unwrap();
    while driver.service_tun_direct(&mut cx, now).unwrap() {}
    assert!(observer.poll_update(&mut cx).is_ready());
    let reply = Waker::from(Arc::new(Reply(peer.try_clone().unwrap())));
    assert!(
        observer
            .poll_update(&mut Context::from_waker(&reply))
            .is_pending()
    );
    for count in [1, 3] {
        while driver.service_tun_direct(&mut cx, Instant::now()).unwrap() {}
        peer.write_all(b"x").unwrap();
        tokio::time::timeout(Duration::from_secs(2), edge.0.notified())
            .await
            .expect("epoll waiter must rearm");
        let more = driver.service_tun_direct(&mut cx, Instant::now()).unwrap();
        // Publishing the first download synchronously made the socket readable again.
        assert_eq!(more, count == 1, "only a fresh edge merits another turn");
        assert_eq!(
            progress.download.load(Ordering::Relaxed),
            count,
            "notified TCP byte must be consumed on the first service"
        );
    }
    scope.shutdown(true);
    driver.close_tun_direct();
    drop((driver, observer, flow, fence));
    owner.run().await;
}

#[tokio::test]
async fn idle_direct_skips_protocol_lock_but_observes_graceful_close() {
    let now = Instant::now();
    let (scope, owner, budget) = runtime(now);
    let mut driver = owner.hand_off();
    let fence = prepare_direct(&mut driver, &budget);
    std::thread::scope(|s| {
        let runtime = tokio::runtime::Handle::current();
        let state = scope.0.inner.lock();
        let (done, wait) = std::sync::mpsc::channel();
        let driver = &mut driver;
        s.spawn(move || {
            let _entered = runtime.enter();
            let idle = !driver.service_tun_direct(&mut context(), now).unwrap();
            let _ = done.send(idle);
        });
        let idle = wait.recv_timeout(Duration::from_secs(2));
        drop(state);
        assert!(idle.expect("idle service took protocol mutex"));
    });
    scope.shutdown(false);
    assert!(scope.0.stack_present.load(Ordering::Acquire));
    assert!(!driver.service_tun_direct(&mut context(), now).unwrap());
    assert!(driver.tun_pump.is_none());
    assert!(fence.try_join_lease().is_none());
    drop(driver);
    owner.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_keeps_scatter_output_while_a_proxy_writes() {
    use std::pin::Pin;
    let now = Instant::now();
    let (scope, owner, budget) = tso_runtime(now);
    let mut driver = owner.hand_off();
    driver.prepare_tun_output().unwrap();
    let (direct, _) = handshake(&scope, now, "192.0.2.1:40000".parse().unwrap(), 101);
    let (mut proxy, _) = handshake_with_class(
        &scope,
        now,
        "192.0.2.1:40001".parse().unwrap(),
        201,
        TxClass::Bulk,
    );
    let fence = prepare_direct(&mut driver, &budget);
    let (attach, mut observer, mut peer, _) = connected(&budget);
    peer.write_all(&[11; 8192]).unwrap();
    direct.submit_tun_direct(attach);
    let mut progress = 0;
    for _ in 0..BATCH {
        driver.service_tun_direct(&mut context(), now).unwrap();
        if let Poll::Ready((s, None)) = observer.poll_update(&mut context()) {
            progress = s.download;
        }
        if progress == 8192 {
            break;
        }
        // A runtime worker must poll epoll before the socket reads as ready.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(progress, 8192);
    assert_eq!(scope.0.protocol().unwrap().shared_apps, 1);
    driver.begin_turn(now);
    let mut sent = 0;
    let out = bulk(&mut driver, now, |_, parts, tx| {
        assert_eq!(tx.flow, Some(direct.flow_id()));
        assert!(tx.gso.is_some());
        assert!(parts.len() >= 2, "co-resident proxy forced Direct staging");
        std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    assert!(scope.0.inner.try_lock().is_some());
                    assert!(matches!(
                        Pin::new(&mut proxy).poll_write(&mut context(), b"p"),
                        Poll::Ready(Ok(1))
                    ));
                })
                .join()
                .unwrap()
        });
        for part in parts {
            assert!(part.iter().all(|&b| b == 11));
            sent += part.len();
        }
        Ok(())
    })
    .unwrap();
    assert!(matches!(out, TunOutput::Packet(_)));
    assert!(sent > 4096);
    scope.shutdown(true);
    drop((driver, observer, direct, proxy, peer, fence, owner, scope));
    assert_eq!(budget.used(), 0);
}
