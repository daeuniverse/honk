use super::*;

struct Fixture {
    device: Device,
    pool: Arc<UdpEndpointPool>,
    peer: std::net::UdpSocket,
    scope: PacketScope,
    stats: Arc<StatsManager>,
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
    async fn new() -> Self {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let dst = peer.local_addr().unwrap();
        let (device, sender) = Device::new(0, client(41000), dst, false);
        let scope = device.scopes[0].clone();
        let pool = Arc::new(
            UdpEndpointPool::with_packet_reply_factory(
                8,
                Arc::new(Reply(sender, dst)),
                scope.budget(),
            )
            .unwrap(),
        );
        Self {
            device,
            peer,
            scope,
            pool,
            stats: Arc::new(StatsManager::new()),
            alive: Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        }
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
        let client = client(port);
        let dst = self.peer.local_addr().unwrap();
        let (socket, endpoint) = direct_endpoint(&self.scope, &self.pool, dst).await;
        let EndpointReservation::Initializing(mut lease) = self.enqueue(client, FIRST) else {
            panic!("new flow refused")
        };
        let reply = if port == 41000 {
            self.pool.create_reply_socket(self.scope.scope(), dst, None)
        } else {
            let hold = self
                .scope
                .hold_udp_source(client)
                .unwrap()
                .with_peer(self.device.drivers[0].local_peer_hold(client.ip()).unwrap());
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

    fn publish(&mut self) -> (u16, Vec<u8>) {
        let mut frame = [0; 1500];
        let mut output = None;
        self.scope.with_udp_replies(|q| {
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
        assert!(self.device.drivers[0].complete_local(&mut owner));
        (u16::from_be_bytes([udp[2], udp[3]]), udp[8..].to_vec())
    }

    async fn close(self, flows: Vec<Flow>) {
        let Self {
            mut device,
            pool,
            scope,
            peer,
            ..
        } = self;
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
    let mut f = Fixture::new().await;
    assert_eq!(f.reactor().native.as_ref().unwrap().buffer_count(), 8);
    let (a, aa) = f.active(41000).await;
    let scope = f.scope.clone();
    f.peer.send_to(b"prime", aa).unwrap();
    f.device
        .until(|| scope.with_udp_replies(|q| q.queued()) == 1)
        .await;
    assert_eq!(f.publish(), (41000, b"prime".to_vec()));
    f.device
        .until(|| a.endpoint.byte_counters().1.load(Ordering::Relaxed) == 5)
        .await;
    f.peer.send_to(b"hold", aa).unwrap();
    f.device
        .until(|| scope.with_udp_replies(|q| q.queued()) == 1)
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
        .until(|| scope.with_udp_replies(|q| q.queued()) == 2)
        .await;
    assert_eq!(resident(), 4);
    assert_eq!(f.publish(), (41000, b"hold".to_vec()));
    assert_eq!(f.publish(), (41001, b"b".to_vec()));
    f.device
        .until(|| scope.with_udp_replies(|q| q.queued()) == 4)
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
