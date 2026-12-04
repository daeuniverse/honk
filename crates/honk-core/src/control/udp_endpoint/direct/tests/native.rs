use super::*;

struct Fixture {
    device: Device,
    pool: Arc<UdpEndpointPool>,
    peer: std::net::UdpSocket,
    scope: PacketScope,
    stats: Arc<StatsManager>,
    published_peer: Option<crate::xdp::worker::PeerHold>,
    alive: Arc<honk_outbound::alive::AliveDialerSet>,
}

struct Flow {
    client: SocketAddr,
    socket: Arc<Socket>,
    endpoint: Arc<UdpEndpoint>,
    handle: driver::UdpDriverHandle,
    generation: u64,
    token: u32,
}

const FIRST: &[u8] = b"first";

fn client(port: u16) -> SocketAddr {
    ([192, 0, 2, 1], port).into()
}

impl Fixture {
    async fn new() -> Option<Self> {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let dst = peer.local_addr().unwrap();
        let (device, sender) = Device::new(0, client(41000), dst, false);
        let scope = device.scopes[0].clone();
        if !native_available(&scope) {
            drop((scope, sender));
            device.stop().await;
            return None;
        }
        let pool = Arc::new(
            UdpEndpointPool::with_packet_reply_factory(
                8,
                Arc::new(Reply(sender, dst)),
                scope.budget(),
            )
            .unwrap(),
        );
        Some(Self {
            device,
            peer,
            scope,
            pool,
            stats: Arc::new(StatsManager::new()),
            published_peer: None,
            alive: Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        })
    }

    fn enqueue(&self, client: SocketAddr, data: &[u8]) -> EndpointReservation {
        self.pool.reserve_or_enqueue_at(
            self.scope.scope(),
            client,
            self.peer.local_addr().unwrap(),
            data,
            None,
            UdpFlowOwner::packet(),
            self.pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &self.stats,
        )
    }

    fn reactor(&mut self) -> &mut DirectUdpReactor {
        self.device.drivers[0].direct_udp_for_test()
    }

    async fn start(&mut self, port: u16) -> Flow {
        self.start_with(port, FIRST).await
    }

    async fn start_with(&mut self, port: u16, first: &[u8]) -> Flow {
        let client = client(port);
        let dst = self.peer.local_addr().unwrap();
        let (socket, endpoint) = direct_endpoint(&self.scope, &self.pool, dst).await;
        let EndpointReservation::Initializing(mut lease) = self.enqueue(client, first) else {
            panic!("new flow refused")
        };
        let reply = if port == 41000 {
            self.pool.create_reply_socket(self.scope.scope(), dst, None)
        } else {
            let hold = self.scope.hold_udp_source(client).unwrap().with_peer(
                self.published_peer
                    .take()
                    .expect("first published physical peer"),
            );
            self.pool
                .create_reply_socket(self.scope.scope(), dst, Some(&hold))
        }
        .unwrap();
        let reply = Arc::new(reply);
        let mut handle = self.pool.spawn_driver(
            self.scope.scope(),
            client,
            dst,
            lease.generation(),
            lease.decision_token(),
            endpoint.clone(),
            lease.take_queue_receiver().unwrap(),
            reply,
            self.alive.clone(),
            self.stats.clone(),
            self.stats
                .outbound_tracker("direct", crate::stats::OutboundKind::Node),
        );
        self.device.tick();
        handle.wait_ready().await.unwrap();
        assert!(lease.commit_ready(endpoint.clone()));
        handle
            .start_with_followers(lease.take_first().unwrap(), vec![])
            .unwrap();
        Flow {
            client,
            socket,
            endpoint,
            handle,
            generation: lease.generation(),
            token: lease.decision_token(),
        }
    }

    async fn active(&mut self, port: u16) -> (Flow, SocketAddr) {
        let mut f = self.start(port).await;
        self.device
            .until(|| f.endpoint.byte_counters().0.load(Ordering::Relaxed) == FIRST.len() as u64)
            .await;
        f.handle.wait_first_ack().await.unwrap();
        let mut buf = [0; 32];
        let (n, addr) = self.peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], FIRST);
        (f, addr)
    }

    fn place(&mut self) -> ring::Place {
        self.reactor().native.as_ref().unwrap().0
    }

    // Split the issuer's normal turn at the harvest boundary so a real CQE can arrive
    // before the deadline but be consumed after it. No timer or syscall sleeps 5 seconds.
    fn service_ready(&mut self, socket: &Socket, now: Instant) {
        socket.wake();
        let place = self.place();
        place.with(|n| {
            self.reactor()
                .service_ready(&mut Context::from_waker(Waker::noop()), now, Some(n))
        });
    }

    fn submit_before_timeout(&mut self, s: &Socket, linked: bool) -> Instant {
        let now = Instant::now();
        let place = self.place();
        if linked {
            place.with(|n| n.test_link_cancelled_send());
        }
        self.service_ready(s, now);
        place.with(|n| {
            assert_eq!(n.entry(s).offered, 1);
            n.flush(None, now, &mut None);
        });
        now + TRANSPORT_SEND_TIMEOUT
    }

    fn publish(&mut self) -> (u16, Vec<u8>) {
        let mut frame = [0; 1500];
        let mut output = None;
        self.scope.with_udp_replies(1, |q| {
            assert!(
                q.emit(
                    &mut self.device.drivers[0],
                    Some(&mut frame),
                    |tx, owner| {
                        output = Some((tx.len, owner));
                        Ok(())
                    }
                )
                .unwrap()
            )
        });
        let (n, mut owner) = output.unwrap();
        let ip = wire::parse_ip(&frame[..n]).unwrap();
        let udp = &frame[ip.payload];
        self.published_peer = self.device.drivers[0].local_peer_hold(client(41000).ip());
        assert!(self.device.drivers[0].complete_local(&mut owner));
        (u16::from_be_bytes([udp[2], udp[3]]), udp[8..].to_vec())
    }

    async fn close(self, flows: Vec<Flow>) {
        let Self {
            mut device,
            pool,
            scope,
            peer,
            published_peer,
            ..
        } = self;
        drop(published_peer);
        let budget = scope.budget();
        let dst = peer.local_addr().unwrap();
        for f in &flows {
            pool.close_exact(scope.scope(), f.client, dst, f.token, f.generation, None);
        }
        device
            .until(|| flows.iter().all(|f| f.endpoint.ref_count() == 0))
            .await;
        drop(flows);
        for _ in 0..8 {
            device.tick();
        }
        assert!(pool.shutdown().await.joined);
        drop((pool, scope));
        device.stop().await;
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn backpressured_flow_leaves_provided_buffers_for_another_flow() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    assert_eq!(f.reactor().native.as_ref().unwrap().buffer_count(), 8);
    let (a, aa) = f.active(41000).await;
    let scope = f.scope.clone();
    f.peer.send_to(b"prime", aa).unwrap();
    f.device
        .until(|| scope.with_udp_replies(usize::MAX, |q| q.queued()) == 1)
        .await;
    assert_eq!(f.publish(), (41000, b"prime".to_vec()));
    f.device
        .until(|| a.endpoint.byte_counters().1.load(Ordering::Relaxed) == 5)
        .await;
    f.peer.send_to(b"hold", aa).unwrap();
    f.device
        .until(|| scope.with_udp_replies(usize::MAX, |q| q.queued()) == 1)
        .await;
    let (b, ba) = f.active(41001).await;
    let q = a.socket.watch.queue.clone();
    let i = a.socket.watch.signal.index;
    for n in 0..20 {
        f.peer.send_to(&[n], aa).unwrap();
        f.device.tick();
    }
    for _ in 0..4 {
        f.device.tick();
    }
    let resident = || {
        q.table.lock().slots[i]
            .flow
            .as_mut()
            .unwrap()
            .as_mut()
            .borrow_mut()
            .selected_count()
    };
    assert_eq!(resident(), 4);
    f.peer.send_to(b"b", ba).unwrap();
    f.device
        .until(|| scope.with_udp_replies(usize::MAX, |q| q.queued()) == 2)
        .await;
    assert_eq!(resident(), 4);
    assert_eq!(f.publish(), (41000, b"hold".to_vec()));
    assert_eq!(f.publish(), (41001, b"b".to_vec()));
    f.device
        .until(|| scope.with_udp_replies(usize::MAX, |q| q.queued()) == 4)
        .await;
    for n in 0..4 {
        assert_eq!(f.publish(), (41000, vec![n]));
    }
    f.device
        .until(|| {
            a.endpoint.byte_counters().1.load(Ordering::Relaxed) == 13
                && b.endpoint.byte_counters().1.load(Ordering::Relaxed) == 1
        })
        .await;
    assert_eq!(resident(), 0);
    drop((scope, q));
    f.close(vec![a, b]).await;
}

#[tokio::test]
async fn timeout_waits_for_both_receipts_and_preserves_followup_udp() {
    for receipt_first in [true, false] {
        let Some(mut f) = Fixture::new().await else {
            return;
        };
        let (a, addr) = f.active(41000).await;
        assert!(matches!(
            f.enqueue(a.client, b"cancel"),
            EndpointReservation::Enqueued
        ));
        let due = f.submit_before_timeout(&a.socket, true);
        f.service_ready(&a.socket, due);
        let place = f.place();
        assert!(place.with(|n| n.entry(&a.socket).timed_out));
        let first = place.with(|n| n.test_tx_receipt(&a.socket, receipt_first));
        f.service_ready(&a.socket, due);
        assert_eq!(
            place.with(|n| n.entry(&a.socket).offered),
            1,
            "one CQE cannot settle the timeout"
        );
        let second = place.with(|n| n.test_tx_receipt(&a.socket, receipt_first));
        assert_eq!(if receipt_first { second } else { first }, -libc::ECANCELED);
        f.service_ready(&a.socket, due);
        assert_eq!(a.endpoint.byte_counters().0.load(Ordering::Relaxed), 5);
        assert!(!f.alive.has_udp_state(a.endpoint.node_id));
        assert!(matches!(
            f.enqueue(a.client, b"next"),
            EndpointReservation::Enqueued
        ));
        f.device
            .until(|| a.endpoint.byte_counters().0.load(Ordering::Relaxed) == 9)
            .await;
        let mut data = [0; 32];
        let (n, src) = f.peer.recv_from(&mut data).unwrap();
        assert_eq!((&data[..n], src), (&b"next"[..], addr));
        f.peer.send_to(b"reply", addr).unwrap();
        let scope = f.scope.clone();
        f.device
            .until(|| scope.with_udp_replies(usize::MAX, |q| q.queued()) == 1)
            .await;
        assert_eq!(f.publish(), (41000, b"reply".to_vec()));
        drop(scope);
        f.close(vec![a]).await;
    }
}

#[tokio::test]
async fn first_timeout_obeys_the_actual_target_and_stop() {
    for (data, cancel, stop) in [
        (FIRST, false, false),
        (FIRST, true, false),
        (&[0; 65508][..], false, false),
        (FIRST, true, true),
    ] {
        let Some(mut f) = Fixture::new().await else {
            return;
        };
        let mut a = f.start_with(41000, data).await;
        let due = f.submit_before_timeout(&a.socket, cancel);
        let mut wire = [0; 32];
        if !cancel && data == FIRST {
            let (n, _) = f.peer.recv_from(&mut wire).unwrap();
            assert_eq!(&wire[..n], FIRST);
        }
        f.service_ready(&a.socket, due);
        if stop {
            a.socket.watch.signal.stopped.store(true, Ordering::Release);
            // Consume the linked TX's genuine CQEs before requesting whole-socket teardown.
        }
        let place = f.place();
        let target = place.with(|n| n.test_tx_receipt(&a.socket, false));
        place.with(|n| n.test_tx_receipt(&a.socket, false));
        f.service_ready(&a.socket, due);
        if stop {
            f.device.until(|| a.endpoint.ref_count() == 0).await;
        }
        let ack = a.handle.wait_first_ack().await;
        if stop {
            assert!(ack.is_err());
            assert!(!f.alive.has_udp_state(a.endpoint.node_id));
        } else if cancel {
            assert_eq!(target, -libc::ECANCELED);
            assert_eq!(ack.unwrap_err().kind(), io::ErrorKind::WouldBlock);
            assert!(!f.alive.has_udp_state(a.endpoint.node_id));
        } else if data == FIRST {
            ack.unwrap();
            assert_eq!(target, FIRST.len() as i32);
            assert_eq!(a.endpoint.byte_counters().0.load(Ordering::Relaxed), 5);
            assert!(matches!(
                f.enqueue(a.client, b"next"),
                EndpointReservation::Enqueued
            ));
            f.device
                .until(|| a.endpoint.byte_counters().0.load(Ordering::Relaxed) == 9)
                .await;
            let (n, _) = f.peer.recv_from(&mut wire).unwrap();
            assert_eq!(&wire[..n], b"next");
        } else {
            assert_eq!(target, -libc::EMSGSIZE);
            assert_eq!(
                ack.unwrap_err().kind(),
                io::Error::from_raw_os_error(libc::EMSGSIZE).kind()
            );
        }
        f.close(vec![a]).await;
    }
}

#[tokio::test]
async fn finished_send_refunds_payload_and_counts_bytes_without_reviving_flow() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    let permits = f.pool.global_payload_bytes.available_permits();
    let mut a = f.start(41000).await;
    let due = f.submit_before_timeout(&a.socket, false);
    let mut b = [0; 16];
    let (n, _) = f.peer.recv_from(&mut b).unwrap();
    assert_eq!(&b[..n], FIRST);
    let q = a.socket.watch.queue.clone();
    let i = a.socket.watch.signal.index;
    let place = f.place();
    assert!(place.with(|n| n.retain(i)));
    let end = Instant::now() + Duration::from_secs(2);
    place.with(|n| {
        while !n.send_drained(&a.socket) {
            assert!(Instant::now() < end);
            n.flush(None, Instant::now(), &mut None);
            n.harvest(&q);
        }
    });
    let mut flow = {
        let mut table = q.table.lock();
        table.ready.retain(|slot| *slot != i);
        table.slots[i].queued = false;
        table.slots[i].flow.take().unwrap()
    };
    a.endpoint.expire_for_test();
    let nat = a.endpoint.expires_at.load(Ordering::Relaxed);
    let tracker = f
        .stats
        .outbound_tracker("direct", crate::stats::OutboundKind::Node);
    let turn = Turn {
        now: due,
        ns: monotonic_nanos(),
        packets: 0,
        bytes: 0,
    };
    {
        let mut ack = std::pin::pin!(a.handle.wait_first_ack());
        let state = flow.as_mut().borrow_mut();
        let deadline = state.deadline();
        assert!(futures::poll!(&mut ack).is_pending());
        assert!(f.pool.global_payload_bytes.available_permits() < permits);
        for _ in 0..2 {
            place.with(|n| state.settle_closing(n, &turn));
            assert_eq!(
                a.endpoint.byte_counters().0.load(Ordering::Relaxed),
                FIRST.len() as u64
            );
            assert_eq!(tracker.tx_bytes.load(Ordering::Relaxed), FIRST.len() as u64);
            assert_eq!(
                a.endpoint.expires_at.load(Ordering::Relaxed),
                nat,
                "late receipt refreshed NAT"
            );
            assert_eq!(state.deadline(), deadline);
            assert!(!q.table.lock().slots[i].queued);
            assert!(futures::poll!(&mut ack).is_pending());
            assert_eq!(f.pool.global_payload_bytes.available_permits(), permits);
        }
    }
    q.table.lock().slots[i].flow = Some(flow);
    a.socket.wake();
    drop(q);
    f.close(vec![a]).await;
}

pub(super) async fn allocations() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    let (a, addr) = f.active(41000).await;
    let (up, down) = a.endpoint.byte_counters();
    let mut cx = Context::from_waker(Waker::noop());
    for seq in 0..8u8 {
        assert!(matches!(
            f.enqueue(a.client, &[seq]),
            EndpointReservation::Enqueued
        ));
        f.peer.send_to(&[seq], addr).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let mut published = false;
        loop {
            let now = Instant::now();
            assert!(now < until, "warmed ring stalled");
            let reactor = f.reactor();
            let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
            let more = reactor.service(&mut cx, now);
            let delta = region.change();
            if seq != 0 {
                assert_eq!(
                    (delta.allocations, delta.reallocations),
                    (0, 0),
                    "steady Direct UDP turn {seq}"
                );
            }
            if !published && f.scope.with_udp_replies(1, |q| q.queued()) != 0 {
                assert_eq!(f.publish(), (a.client.port(), vec![seq]));
                published = true;
                continue;
            }
            if published
                && down.load(Ordering::Relaxed) == u64::from(seq) + 1
                && up.load(Ordering::Relaxed) == FIRST.len() as u64 + u64::from(seq) + 1
            {
                break;
            }
            if !more {
                let mut events = [libc::epoll_event { events: 0, u64: 0 }; 8];
                let n = f
                    .device
                    .epoll
                    .as_ref()
                    .unwrap()
                    .wait(Some(until), Instant::now(), &mut events)
                    .unwrap();
                for e in &events[..n] {
                    f.device.drivers[0].direct_socket_ready(e.u64, e.events);
                }
            }
        }
        let mut byte = [0; 1];
        assert_eq!(f.peer.recv_from(&mut byte).unwrap(), (1, addr));
        assert_eq!(byte, [seq]);
    }
    f.close(vec![a]).await;
    println!("HOST_URING_DIRECT_ALLOC_FREE_EXECUTED");
}
