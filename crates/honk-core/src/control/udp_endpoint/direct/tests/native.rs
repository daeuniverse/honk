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
        Self::with_device(|dst| Device::new(0, client(41000), dst, false)).await
    }

    async fn wide() -> Option<Self> {
        let mut f = Self::with_device(|dst| {
            let budget = MemoryBudget::new(CAPTURE_MEMORY);
            let (_, owners) =
                crate::control::netstack::capture_realm(1280, 64, 64, 1, 1, &budget).unwrap();
            let mut driver = owners[0].hand_off();
            driver.make_local(1).unwrap();
            let epoll = Poller::new(&budget, 0).unwrap();
            driver.enable_generated_udp();
            driver.bind_worker_epoll(epoll.fd.clone(), 0, None).unwrap();
            Self::bound_device(driver, epoll, owners, dst)
        })
        .await?;
        assert_eq!(f.reactor().native.as_ref().unwrap().buffer_count(), 64);
        Some(f)
    }

    fn bound_device(
        driver: PacketDriver,
        epoll: Poller,
        owners: Vec<PacketOwner>,
        dst: SocketAddr,
    ) -> (Device, DatagramSender) {
        let scope = driver.owner_scope().clone();
        let src = client(41000);
        let peer = crate::xdp::worker::PeerAuthority::test_open(&scope.budget())
            .retain(
                scope.scope(),
                honk_netstack::ValidatedSource {
                    src,
                    dst,
                    protocol: 17,
                    tcp_flags: None,
                },
                crate::xdp::ReturnPath {
                    realm: 1,
                    device: 0,
                    mac: [2, 0, 0, 0, 0, 1],
                    vlan_tci: [0; 2],
                    vlan_proto: [0; 2],
                    vlan_count: 0,
                },
                Instant::now(),
                false,
            )
            .unwrap();
        let sender = scope
            .datagram_sender_for(dst, scope.hold_udp_source(src).unwrap().with_peer(peer))
            .unwrap();
        (
            Device {
                epoll: Some(epoll),
                index: 0,
                drivers: vec![driver],
                scopes: vec![scope],
                owners,
            },
            sender,
        )
    }

    async fn with_device(
        setup: impl FnOnce(SocketAddr) -> (Device, DatagramSender),
    ) -> Option<Self> {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let dst = peer.local_addr().unwrap();
        let (device, sender) = setup(dst);
        let scope = device.scopes[0].clone();
        if !native_available(&scope) {
            drop((scope, sender));
            device.stop().await;
            return None;
        }
        let pool = Arc::new(
            UdpEndpointPool::with_packet_reply_factory(
                (8, None),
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

    #[track_caller]
    fn enqueue_ready(&self, flow: &Flow, data: &[u8]) {
        assert!(matches!(
            self.enqueue(flow.client, data),
            EndpointReservation::Enqueued
        ));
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
                    .clone()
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
        self.active_with(port, FIRST).await
    }

    async fn active_with(&mut self, port: u16, first: &[u8]) -> (Flow, SocketAddr) {
        let mut f = self.start_with(port, first).await;
        self.device
            .until(|| f.endpoint.byte_counters().0.load(Ordering::Relaxed) == first.len() as u64)
            .await;
        f.handle.wait_first_ack().await.unwrap();
        let mut buf = [0; 32];
        let (n, addr) = self.peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], first);
        (f, addr)
    }

    fn place(&mut self) -> ring::Place {
        self.reactor().native.as_ref().unwrap().0
    }

    fn cqes(&mut self) -> usize {
        let fd = self.place().with(|n| n.ring_fd());
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        info.lines()
            .find_map(|line| line.strip_prefix("CQEs:"))
            .expect("io_uring CQ occupancy")
            .trim()
            .parse()
            .unwrap()
    }

    fn burst(&mut self, to: SocketAddr, count: u8) {
        assert_eq!(self.cqes(), 0);
        let deadline = Instant::now() + Duration::from_secs(3);
        for seq in 0..count {
            self.peer.send_to(&[seq], to).unwrap();
            // One real CQE per datagram, independent of loopback GRO and task-work timing.
            while self.cqes() < usize::from(seq) + 1 {
                assert!(Instant::now() < deadline, "missing RX completion {seq}");
                std::thread::yield_now();
            }
        }
    }

    fn turn(&mut self) -> bool {
        self.reactor().service(
            &mut Context::from_waker(Waker::noop()),
            Instant::now(),
            &mut Default::default(),
            None,
        )
    }

    fn queued(&self) -> usize {
        self.scope.with_udp_replies(usize::MAX, |q| q.queued())
    }

    fn rx_counts(&mut self, flow: &Flow) -> (usize, usize) {
        let socket = &flow.socket;
        let count = socket.watch.queue.table.lock().slots[socket.watch.signal.index]
            .flow
            .as_deref_mut()
            .unwrap()
            .borrow_mut()
            .selected_count();
        (count, self.place().with(|n| n.entry(socket).received))
    }

    // Split the issuer's normal turn at the harvest boundary so a real CQE can arrive
    // before the deadline but be consumed after it. No timer or syscall sleeps 5 seconds.
    fn service_ready(&mut self, socket: &Socket, now: Instant) {
        socket.wake();
        let place = self.place();
        place.with(|n| {
            self.reactor().service_ready(
                &mut Context::from_waker(Waker::noop()),
                now,
                &mut Default::default(),
                Some(n),
                None,
            )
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
            n.flush(None, now, &mut None, &mut Default::default());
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
        let budget = self.scope.budget();
        self.retire(flows).await.stop().await;
        assert_eq!(budget.used(), 0);
    }

    async fn retire(self, flows: Vec<Flow>) -> Device {
        let Self {
            mut device,
            pool,
            scope,
            peer,
            published_peer,
            ..
        } = self;
        drop(published_peer);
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
        device
    }
}

impl PacketDriver {
    pub(crate) async fn check_bound_udp_exchange(
        self,
        epoll: Poller,
        endpoints: &crate::control::packet_endpoint::PacketEndpoints,
    ) {
        let mut f = Fixture::with_device(|dst| Fixture::bound_device(self, epoll, vec![], dst))
            .await
            .expect("the granted worker must retain its native reactor");
        let seq = 0x0102_0304u32.to_be_bytes();
        let (flow, addr) = f.active_with(41000, &seq).await;
        let reply = 0x0102_0305u32.to_be_bytes();
        f.peer.send_to(&reply, addr).unwrap();
        let scope = f.scope.clone();
        f.device
            .until(|| scope.with_udp_replies(1, |q| q.queued()) == 1)
            .await;
        assert_eq!(f.publish(), (41000, reply.to_vec()));
        f.device
            .until(|| flow.endpoint.byte_counters().1.load(Ordering::Relaxed) == reply.len() as u64)
            .await;
        drop(scope);
        let device = f.retire(vec![flow]).await;
        endpoints.close();
        device.stop().await;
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
async fn tx_wake_preserves_carried_rx_during_another_flows_borrow() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    assert_eq!(f.reactor().native.as_ref().unwrap().buffer_count(), 8);
    let (a, aa) = f.active(41000).await;
    f.burst(aa, 1);
    f.turn();
    assert_eq!(f.publish(), (41000, vec![0]));
    f.turn();
    let (b, ba) = f.active(41001).await;
    f.burst(aa, 1);
    f.turn();
    f.burst(aa, 4);
    f.turn();
    assert_eq!(f.rx_counts(&a).0, 4);

    f.enqueue_ready(&a, b"tx");
    a.socket.wake();
    f.burst(ba, 1);
    f.turn();
    assert_eq!(f.queued(), 2, "B must deliver in the borrowing turn");
    assert_eq!(f.rx_counts(&a).0, 4, "borrower trimmed A's carried tail");
    let mut tx = [0; 2];
    assert_eq!(f.peer.recv_from(&mut tx).unwrap(), (2, aa));
    assert_eq!(&tx, b"tx");
    assert_eq!(f.publish(), (41000, vec![0]));
    assert_eq!(f.publish(), (41001, vec![0]));
    let scope = f.scope.clone();
    f.device
        .until(|| scope.with_udp_replies(usize::MAX, |q| q.queued()) == 4)
        .await;
    for seq in 0..4 {
        assert_eq!(f.publish(), (41000, vec![seq]));
    }
    drop(scope);
    f.close(vec![a, b]).await;
    println!("HOST_URING_CARRIED_TAIL_EXECUTED");
}

#[tokio::test]
async fn tun_harvest_leaves_the_unfunded_suffix_on_the_cq() {
    let Some(mut f) = Fixture::wide().await else {
        return;
    };
    let (a, aa) = f.active(41000).await;
    f.burst(aa, 1);
    f.turn();
    assert_eq!(f.publish(), (41000, vec![0]));
    f.turn();
    let (b, ba) = f.active(41001).await;
    // Reproduce a TX-heavy turn with 24 of 32 TUN RX credits already spoken for.
    f.burst(aa, 24);
    let q = &a.socket.watch.queue;
    f.place().with(|n| n.harvest(q, true));
    assert_eq!(f.rx_counts(&a), (24, 24));
    f.burst(ba, 24);
    f.place().with(|n| n.harvest(q, true));
    assert_eq!(f.rx_counts(&b), (8, 8), "overharvested the carried batch");
    assert_eq!(f.cqes(), 16);
    // A full credit window still permits CQ progress past an RX record.
    f.place().with(|n| n.harvest(q, true));
    assert_eq!(f.cqes(), 15);
    let mut next = [0u8; 2];
    for _ in 0..4 {
        f.turn();
        while f.queued() != 0 {
            let (port, data) = f.publish();
            let seq = &mut next[usize::from(port - 41000)];
            assert_eq!(data, [*seq]);
            *seq += 1;
        }
    }
    assert_eq!(next, [24, 24]);
    f.close(vec![a, b]).await;
}

#[tokio::test]
async fn burst_keeps_visible_cq_tail_for_the_next_turn() {
    let Some(mut f) = Fixture::wide().await else {
        return;
    };
    let (a, addr) = f.active(41000).await;
    f.burst(addr, 50);
    let more = f.turn();
    assert_eq!(f.queued(), 32, "first receive batch");
    assert_eq!(f.cqes(), 18, "the unconsumed tail stays in the kernel CQ");
    assert!(more, "visible CQ must schedule the next turn");
    for seq in 0..32 {
        assert_eq!(f.publish(), (41000, vec![seq]));
    }
    f.turn();
    assert_eq!(f.queued(), 18);
    for seq in 32..50 {
        assert_eq!(f.publish(), (41000, vec![seq]));
    }
    f.turn();
    assert_eq!(a.endpoint.byte_counters().1.load(Ordering::Relaxed), 50);
    f.close(vec![a]).await;
    println!("HOST_URING_VISIBLE_BURST_EXECUTED");
}

#[tokio::test]
async fn interleaved_senders_batch_without_stranding_a_short_send_or_reply() {
    let Some(mut f) = Fixture::wide().await else {
        return;
    };
    let (receiver, addr) = f.active(41000).await;
    f.burst(addr, 1);
    f.turn();
    assert_eq!(f.publish(), (41000, vec![0]));
    f.turn();
    let mut flows = vec![receiver];
    for port in 41001..=41007 {
        flows.push(f.active(port).await.0);
    }
    f.turn();

    let mut cx = Context::from_waker(Waker::noop());
    // Eight short sends fit in one worker turn and need no further input.
    for flow in &flows {
        f.enqueue_ready(flow, &[0]);
    }
    let mut counts = DirectUdpCounters::default();
    f.reactor()
        .service(&mut cx, Instant::now(), &mut counts, None);
    assert_eq!(counts.submitted_packets, 0, "pending SQEs are not receipts");
    assert!(f.reactor().queue.table.lock().ready.is_empty());
    f.reactor()
        .service(&mut cx, Instant::now(), &mut counts, None);
    assert_eq!((counts.send_batches, counts.submitted_packets), (8, 8));

    let mut counts = DirectUdpCounters::default();
    for seq in 0..3 {
        // Six busy senders, then one single datagram and one reverse-only flow.
        for _ in 0..6 {
            for flow in &flows[1..=6] {
                f.enqueue_ready(flow, &[seq]);
            }
        }
        if seq == 0 {
            f.enqueue_ready(&flows[7], &[seq]);
            f.burst(addr, 1);
        }
        assert!(
            f.reactor()
                .service(&mut cx, Instant::now(), &mut counts, None)
        );
    }
    // The turn budget covers both collected receipts and still-pending prefixes.
    f.place().with(|n| {
        for flow in &flows {
            let pending = n.entry(&flow.socket).offered;
            if pending != 0 {
                counts.submitted(pending, pending > 1);
            }
        }
    });
    // Four runs of six, then two turns of paired twelves and the singleton.
    assert_eq!((counts.send_batches, counts.submitted_packets), (9, 73));
    assert_eq!((counts.gso_batches, counts.gso_packets), (8, 72));
    f.turn();
    assert_eq!(f.publish(), (41000, vec![0]));
    f.device
        .until(|| {
            flows[1..].iter().all(|flow| {
                let sent = if flow.client.port() == 41007 { 1 } else { 18 };
                flow.endpoint.byte_counters().0.load(Ordering::Relaxed)
                    == (FIRST.len() + 1 + sent) as u64
            })
        })
        .await;
    f.close(flows).await;
}

#[tokio::test]
async fn rejected_gso_counts_only_plain_receipts() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    let (a, _) = f.active(41000).await;
    honk_io::udp::test_reject_gso(&a.socket);
    for payload in [b"one".as_slice(), b"two", b"!"] {
        f.enqueue_ready(&a, payload);
    }
    f.device.tick();
    assert_eq!(f.place().with(|n| n.entry(&a.socket).offered), 3);
    f.device
        .until(|| a.endpoint.byte_counters().0.load(Ordering::Relaxed) == (FIRST.len() + 7) as u64)
        .await;
    let counts = f.device.drivers[0].direct_udp_counters().unwrap();
    assert_eq!((counts.send_batches, counts.submitted_packets), (4, 4));
    assert_eq!((counts.gso_batches, counts.gso_packets), (0, 0));
    f.close(vec![a]).await;
}

#[tokio::test]
async fn resident_limit_preserves_healthy_progress_and_unchecked_fifo() {
    let Some(mut f) = Fixture::wide().await else {
        return;
    };
    let (a, aa) = f.active(41000).await;
    f.burst(aa, 1);
    f.turn();
    assert_eq!(f.publish(), (41000, vec![0]));
    f.turn();
    let (b, ba) = f.active(41001).await;
    let (c, ca) = f.active(41002).await;
    let (d, da) = f.active(41003).await;
    for addr in [aa, ba, ca] {
        f.burst(addr, 1);
        f.turn();
    }
    assert_eq!(f.queued(), 3);
    f.burst(aa, 32);
    f.turn();
    assert_eq!(f.rx_counts(&a), (32, 32));
    f.burst(ba, 20);
    f.turn();
    assert_eq!(f.rx_counts(&b), (16, 16), "carry only the oldest prefix");
    f.burst(ba, 2);
    f.place().with(|n| n.harvest(&b.socket.watch.queue, false));
    assert_eq!(f.rx_counts(&b), (16, 16), "carried flow used the reserve");
    f.burst(ca, 4);
    f.turn();
    assert_eq!(f.rx_counts(&c), (0, 0), "no unchecked tail after trim");

    // Spend the turn on an earlier TX slot; even a borrower not serviced must settle.
    for _ in 0..TURN {
        f.enqueue_ready(&d, b"u");
    }
    d.socket.wake();
    f.burst(ca, 4);
    assert!(f.turn());
    assert_eq!(f.place().with(|n| n.entry(&d.socket).offered), TURN);
    assert_eq!(f.rx_counts(&c), (0, 0));
    for _ in 0..TURN {
        let mut byte = [0];
        assert_eq!(f.peer.recv_from(&mut byte).unwrap(), (1, da));
        assert_eq!(byte, *b"u");
    }
    f.device
        .until(|| {
            d.endpoint.byte_counters().0.load(Ordering::Relaxed) == (FIRST.len() + TURN) as u64
        })
        .await;

    // Two established senders reach the batching cutoff with eight credits left for D.
    for flow in [&a, &b] {
        for _ in 0..12 {
            f.enqueue_ready(flow, b"u");
        }
    }
    f.burst(da, 4);
    f.turn();
    for flow in [&a, &b] {
        assert_eq!(f.place().with(|n| n.entry(&flow.socket).offered), 12);
    }
    assert_eq!(f.queued(), 7, "healthy flow must not wait for A/B credit");
    assert_eq!(f.rx_counts(&a), (32, 32));
    assert_eq!(f.rx_counts(&b), (16, 16));
    assert_eq!(f.rx_counts(&d), (0, 0));
    for port in 41000..=41002 {
        assert_eq!(f.publish(), (port, vec![0]));
    }
    for seq in 0..4 {
        assert_eq!(f.publish(), (41003, vec![seq]));
    }
    let mut seen = [0u8; 2];
    for _ in 0..48 {
        f.turn();
        let (port, data) = f.publish();
        let next = &mut seen[usize::from(port - 41000)];
        assert_eq!(data, [*next]);
        *next += 1;
    }
    assert_eq!(seen, [32, 16]);
    f.burst(ca, 2);
    f.turn();
    for seq in 0..2 {
        assert_eq!(f.publish(), (41002, vec![seq]));
    }
    f.turn();
    assert_eq!(c.endpoint.byte_counters().1.load(Ordering::Relaxed), 3);
    assert_eq!(d.endpoint.byte_counters().1.load(Ordering::Relaxed), 4);
    f.close(vec![a, b, c, d]).await;
    println!("HOST_URING_RESIDENT_RESERVE_EXECUTED");
}

#[tokio::test]
async fn timeout_waits_for_both_receipts_and_preserves_followup_udp() {
    for receipt_first in [true, false] {
        let Some(mut f) = Fixture::new().await else {
            return;
        };
        let (a, addr) = f.active(41000).await;
        f.enqueue_ready(&a, b"cancel");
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
        assert!(!f.alive.store().has_udp_state(a.endpoint.node_id));
        f.enqueue_ready(&a, b"next");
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
            assert!(!f.alive.store().has_udp_state(a.endpoint.node_id));
        } else if cancel {
            assert_eq!(target, -libc::ECANCELED);
            assert_eq!(ack.unwrap_err().kind(), io::ErrorKind::WouldBlock);
            assert!(!f.alive.store().has_udp_state(a.endpoint.node_id));
        } else if data == FIRST {
            ack.unwrap();
            assert_eq!(target, FIRST.len() as i32);
            assert_eq!(a.endpoint.byte_counters().0.load(Ordering::Relaxed), 5);
            f.enqueue_ready(&a, b"next");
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

#[tokio::test(flavor = "current_thread")]
async fn reactor_drop_drains_live_first_cqe_without_confirming() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    let permits = f.pool.global_payload_bytes.available_permits();
    let mut a = f.start(41000).await;
    f.submit_before_timeout(&a.socket, false);
    let mut buf = [0; 16];
    let (n, _) = f.peer.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], FIRST);
    let q = a.socket.watch.queue.clone();
    let end = Instant::now() + Duration::from_secs(2);
    f.place().with(|ring| {
        while !ring.send_drained(&a.socket) {
            assert!(Instant::now() < end);
            ring.flush(None, Instant::now(), &mut None, &mut Default::default());
            ring.harvest(&q, false);
        }
        let entry = ring.entry(&a.socket);
        assert!(!entry.finished);
        assert_eq!(entry.offered, 1);
    });
    assert!(!a.socket.stopped() && !a.endpoint.retired());
    assert!(!a.endpoint.has_sent_datagram.load(Ordering::Acquire));
    a.endpoint.expire_for_test();
    let expiry = a.endpoint.expires_at.load(Ordering::Acquire);
    let tracker = f
        .stats
        .outbound_tracker("direct", crate::stats::OutboundKind::Node);
    // No scheduling turn for the asynchronous stop witness before drain.
    drop(f.device.drivers.pop().unwrap());
    assert!(q.table.lock().closed);
    let ack = tokio::time::timeout(Duration::from_secs(2), a.handle.wait_first_ack())
        .await
        .expect("retired ACK");
    assert!(
        matches!(ack, Err(ref e) if e.kind() == io::ErrorKind::ConnectionAborted),
        "closing receipt stole retired ACK: {ack:?}"
    );
    assert_eq!(
        a.endpoint.expires_at.load(Ordering::Acquire),
        expiry,
        "closing receipt refreshed NAT"
    );
    assert!(a.endpoint.has_sent_datagram.load(Ordering::Acquire));
    assert_eq!(
        a.endpoint.upload.load(Ordering::Acquire),
        FIRST.len() as u64
    );
    assert_eq!(tracker.tx_bytes.load(Ordering::Acquire), FIRST.len() as u64);
    assert_eq!(f.stats.udp_snapshot().first_send_latency.count, 1);
    assert_eq!(f.stats.udp_snapshot().first_send_failures, 0);
    assert_eq!(f.pool.global_payload_bytes.available_permits(), permits);
    drop((a, q));
    assert!(
        tokio::time::timeout(Duration::from_secs(5), f.pool.shutdown())
            .await
            .expect("pool shutdown")
            .joined
    );
    // The reply factory holds a source lease until the pool drops.
    drop((f.pool, f.scope, f.published_peer));
    tokio::time::timeout(Duration::from_secs(5), f.device.stop())
        .await
        .expect("device shutdown");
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
            n.flush(None, Instant::now(), &mut None, &mut Default::default());
            n.harvest(&q, false);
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
        assert_eq!(state.deadline(), Some(due));
        assert!(futures::poll!(&mut ack).is_pending());
        assert!(f.pool.global_payload_bytes.available_permits() < permits);
        let mut counts = DirectUdpCounters::default();
        for _ in 0..2 {
            place.with(|n| state.settle_closing(n, &turn, &mut counts));
            assert_eq!((counts.send_batches, counts.submitted_packets), (1, 1));
            assert!(a.endpoint.has_sent_datagram.load(Ordering::Acquire));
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
            assert_eq!(
                state.deadline(),
                None,
                "late CQE retained the send deadline"
            );
            assert_eq!(f.stats.udp_snapshot().first_send_latency.count, 1);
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
        f.enqueue_ready(&a, &[seq]);
        f.peer.send_to(&[seq], addr).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let mut published = false;
        loop {
            let now = Instant::now();
            assert!(now < until, "warmed ring stalled");
            let reactor = f.reactor();
            let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
            let more = reactor.service(&mut cx, now, &mut Default::default(), None);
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
                    .wait(
                        Some((until, WaitCause::Driver)),
                        Instant::now(),
                        &mut events,
                        &mut Default::default(),
                    )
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
