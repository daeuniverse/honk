use super::*;
use crate::control::tests::support::tun::{nonblocking_pair, test_tun_config};
use crate::control::{
    netstack::{CAPTURE_MEMORY, capture_tun_realm},
    packet_endpoint::PacketEndpointOwner,
};
use crate::stats::StatsManager;
use crate::tun::{
    linux::STANDALONE_TX_CAPS,
    pump::{
        RX_BYTES, ReceiveBuffer, VNET_BYTES, decode_record, write_output_turn, write_packet_iov,
    },
    worker::{DeviceRx, Output, TunWorkers},
};
use honk_io::epoll::{Poller, TOKEN_WAKE};
use honk_netstack::Csum;
use std::sync::atomic::Ordering::Acquire;
use std::sync::atomic::Ordering::Relaxed;
use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    os::{fd::AsRawFd, unix::net::UnixDatagram},
    task::{Context, Waker},
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    time::timeout,
};

const TIMEOUT: Duration = Duration::from_secs(5);

struct Setup {
    devices: Vec<Arc<UnixDatagram>>,
    peers: Vec<UnixDatagram>,
    drivers: Vec<PacketDriver>,
    realm: PacketRealm,
    endpoints: PacketEndpoints,
    owner: PacketEndpointOwner,
    admission: Arc<AtomicBool>,
    budget: Arc<MemoryBudget>,
    _health: TcpListener,
}

impl Setup {
    async fn new() -> Self {
        let budget = MemoryBudget::new(CAPTURE_MEMORY);
        let (realm, owners) = capture_tun_realm(
            1280,
            3,
            STANDALONE_TX_CAPS,
            honk_netstack::CongestionControl::Cubic,
            &budget,
        )
        .unwrap();
        let admission = Arc::new(AtomicBool::new(false));
        realm.install_admission_fence(admission.clone()).unwrap();
        let mut config = test_tun_config();
        config.global.dial_mode = "ip".into();
        let plane = crate::control::tests::support::control_plane(config);
        let health = TcpListener::bind("127.0.0.1:0").await.unwrap();
        plane
            .alive_set()
            .set_direct_check_addr(health.local_addr().unwrap().to_string());
        let (endpoints, owner, drivers) = PacketEndpoints::start_driven(
            plane,
            vec![(realm.clone(), owners)],
            4,
            None,
            realm.scope(),
        )
        .await
        .unwrap();
        let (devices, peers) = (0..3)
            .map(|_| {
                let (device, peer) = nonblocking_pair();
                peer.set_nonblocking(true).unwrap();
                (device, peer)
            })
            .unzip();
        Self {
            devices,
            peers,
            drivers,
            realm,
            endpoints,
            owner,
            admission,
            budget,
            _health: health,
        }
    }

    fn client(&self, owner: usize) -> SocketAddr {
        self.client_on("192.0.2.10".parse().unwrap(), owner)
    }

    fn client_on(&self, address: std::net::IpAddr, owner: usize) -> SocketAddr {
        (41000..=u16::MAX)
            .map(|port| SocketAddr::new(address, port))
            .find(|&client| self.realm.worker_for_udp(client) == owner)
            .unwrap()
    }

    async fn start(&mut self) -> TunWorkers<UnixDatagram> {
        let mut native = TunWorkers::new(
            std::mem::take(&mut self.devices),
            self.admission.clone(),
            &self.budget,
        )
        .unwrap();
        native
            .start(std::mem::take(&mut self.drivers), &self.endpoints, false)
            .await
            .unwrap();
        native
    }

    async fn activate(&mut self, native: &TunWorkers<UnixDatagram>, stats: &StatsManager) {
        poll_fn(|cx| self.owner.poll_ready(cx)).await.unwrap();
        assert!(native.starting());
        self.admission.store(true, Ordering::Release);
        self.endpoints.capture_ready().unwrap();
        native.activate(stats).unwrap();
    }
}

// Step real local owners on the issuing thread to examine each intermediate
// handoff, including records the running owner would immediately consume.
struct Fixture {
    setup: Setup,
    handoffs: Handoffs,
    pollers: Vec<Poller>,
    rx: Vec<ReceiveBuffer>,
    inputs: Vec<DeviceRx>,
}
impl std::ops::Deref for Fixture {
    type Target = Setup;
    fn deref(&self) -> &Setup {
        &self.setup
    }
}

impl Fixture {
    async fn new() -> Self {
        let mut setup = Setup::new().await;
        let handoffs = Handoffs::prepare(3, &setup.budget).unwrap();
        let mut pollers = Vec::new();
        let mut floors = Vec::new();
        for (index, driver) in setup.drivers.iter_mut().enumerate() {
            floors.push(driver.make_local_tun(3).unwrap());
            let poller = Poller::new(&setup.budget, 1).unwrap();
            poller
                .add_fd(
                    setup.devices[index].as_raw_fd(),
                    (libc::EPOLLIN | libc::EPOLLET) as u32,
                    1,
                )
                .unwrap();
            driver
                .bind_worker_epoll(poller.fd.clone(), 0, None)
                .unwrap();
            handoffs.register(index, poller.wake.clone());
            pollers.push(poller);
        }
        let inputs = setup
            .devices
            .iter()
            .map(|fd| DeviceRx {
                fd: fd.as_raw_fd(),
                rx_due: true,
            })
            .collect();
        let rx = (0..3)
            .map(|_| ReceiveBuffer::new(RX_BYTES, false))
            .collect();
        poll_fn(|cx| setup.owner.poll_ready(cx)).await.unwrap();
        setup.admission.store(true, Ordering::Release);
        setup.endpoints.capture_ready().unwrap();
        Self {
            setup,
            handoffs,
            pollers,
            inputs,
            rx,
        }
    }

    fn inbox(&self, index: usize) -> parking_lot::MutexGuard<'_, VecDeque<Record>> {
        self.handoffs.inboxes[index].records.lock()
    }

    fn turn(&mut self, index: usize, ingress: Instant) {
        let f = &mut self.setup;
        let driver = &mut f.drivers[index];
        let fd = f.devices[index].as_raw_fd();
        let poller = &self.pollers[index];
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 32];
        let n = poller.poll_nonblocking(&mut events).unwrap();
        for event in &events[..n] {
            if event.u64 == 1 {
                self.inputs[index].rx_due |=
                    event.events & (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) as u32 != 0;
            } else if event.u64 != TOKEN_WAKE {
                driver.direct_socket_ready(event.u64, event.events);
            }
        }
        poller.wake.drain().unwrap();
        let wake = Waker::from(poller.wake.clone());
        let mut cx = Context::from_waker(&wake);
        driver.begin_local_turn(&cx, Instant::now());
        self.handoffs
            .receive(
                &mut self.inputs[index],
                &mut self.rx[index],
                driver,
                &f.endpoints,
                &f.admission,
                ingress,
            )
            .unwrap();
        driver.poll_local_io_sync(&mut cx, Instant::now()).unwrap();
        if f.endpoints.is_closing() {
            driver.service_closing(&mut cx, Instant::now());
        } else {
            write_output_turn::<true>(
                std::slice::from_mut(driver),
                &mut 0,
                Some((&mut None, &mut 0)),
                Instant::now(),
                || f.admission.load(Acquire),
                |header, parts, tx| write_packet_iov::<true>(fd, header, parts, tx),
            )
            .unwrap();
            driver.finish_turn(&mut cx, Instant::now());
        }
    }

    fn drain(&mut self, index: usize) {
        self.turn(index, Instant::now());
    }

    fn input(&mut self, index: usize, packet: &[u8], ingress_at: Instant) {
        let mut record = vec![0; VNET_BYTES];
        record[0] = 2;
        record.extend_from_slice(packet);
        assert_eq!(self.peers[index].send(&record).unwrap(), record.len());
        self.turn(index, ingress_at);
    }

    async fn recv(
        &mut self,
        index: usize,
        upstream: &UdpSocket,
        buf: &mut [u8],
    ) -> (usize, SocketAddr) {
        loop {
            self.drain(index);
            match upstream.try_recv_from(buf) {
                Ok(result) => return result,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => tokio::task::yield_now().await,
                Err(e) => panic!("UDP recv: {e}"),
            }
        }
    }

    async fn reply(&mut self, index: usize, buf: &mut [u8]) -> usize {
        loop {
            self.drain(index);
            match self.peers[index].recv(buf) {
                Ok(len) => return len,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => tokio::task::yield_now().await,
                Err(e) => panic!("TUN recv: {e}"),
            }
        }
    }

    async fn finish(mut self) {
        self.admission.store(false, Ordering::Release);
        self.endpoints.close();
        let (plane, joined) = timeout(TIMEOUT, async {
            loop {
                for i in 0..3 {
                    self.drain(i);
                }
                tokio::select! {
                    result = poll_fn(|cx| self.setup.owner.poll_join_plane(cx)) => break result,
                    _ = tokio::time::sleep(Duration::from_millis(1)) => (),
                }
            }
        })
        .await
        .unwrap()
        .unwrap();
        joined.unwrap();
        drop(plane);
        let budget = self.budget.clone();
        drop(self);
        assert_eq!(budget.used(), 0);
    }
}

fn fragments(source: SocketAddr, destination: SocketAddr, body: &[u8]) -> [Vec<u8>; 2] {
    let mut config = honk_netstack::Config::new([19; 32]);
    config.mode = honk_netstack::Mode::Transparent {
        exclude: Default::default(),
    };
    config.mtu = 1280;
    let now = Instant::now();
    let mut sender = honk_netstack::Stack::new(config, now);
    let mut bytes = [0; 1280];
    let len = sender
        .udp_send_from(source, destination, body, &mut bytes)
        .unwrap();
    let first = bytes[..len].to_vec();
    let len = sender.poll_transmit(now, &mut bytes).unwrap();
    let last = bytes[..len].to_vec();
    assert!(sender.poll_transmit(now, &mut bytes).is_none());
    [first, last]
}

#[tokio::test]
async fn cross_queue_fragments_visit_owner_zero_then_deliver_once_on_canonical_fd() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut f = Fixture::new().await;
        for (bind, address) in [("127.0.0.1:0", "192.0.2.10"), ("[::1]:0", "2001:db8::10")] {
            let upstream = UdpSocket::bind(bind).await.unwrap();
            let client = f.client_on(address.parse().unwrap(), 1);
            let body: Vec<_> = (0..1800).map(|i| (i % 251) as u8).collect();
            let [first, last] = fragments(client, upstream.local_addr().unwrap(), &body);
            let now = Instant::now();
            let expired = now - Duration::from_secs(31);
            // An old queued pair must not obtain a new 30s lifetime when queue zero runs.
            f.input(2, &last, expired);
            f.input(1, &first, expired);
            let count = f.inbox(0).len();
            assert_eq!(count, 2, "both foreign FDs hand fragments to owner zero");
            f.drain(0);
            assert!(f.inbox(1).is_empty());

            let latest = now - Duration::from_millis(2);
            let earliest = now - Duration::from_millis(9);
            f.input(2, &last, latest);
            f.input(1, &first, earliest);
            f.rx[1] = ReceiveBuffer::new(RX_BYTES, false);
            f.rx[2] = ReceiveBuffer::new(RX_BYTES, false);
            {
                let fragments = f.inbox(0);
                assert_eq!(fragments.len(), 2);
                assert_eq!(fragments[0].cell, last);
                assert_eq!(fragments[1].cell, first);
                assert_eq!(
                    (fragments[0].ingress_at, fragments[1].ingress_at),
                    (latest, earliest)
                );
            }
            f.drain(0);
            {
                let records = f.inbox(1);
                assert_eq!(records.len(), 1);
                let record = &records[0];
                let packet = record
                    .complete
                    .as_ref()
                    .expect("move the original reassembly, without copying it into the cell");
                assert!(record.cell.is_empty());
                assert!(packet.charged_to(&f.budget));
                assert_eq!(record.meta, RxMeta::VERIFY);
                let observed = (record.ingress_at, packet.completion_ingress());
                assert_eq!(observed, (latest, latest));
            }
            f.drain(1);
            let mut bytes = [0; 2048];
            let (len, source) = f.recv(1, &upstream, &mut bytes).await;
            assert_eq!(&bytes[..len], &body);
            upstream.send_to(b"owner reply", source).await.unwrap();
            let len = f.reply(1, &mut bytes).await;
            let (packet, _) = decode_record(&bytes[..len]).unwrap();
            let ip = wire::parse_ip(packet).unwrap();
            assert_eq!(ip.dst, client.ip());
            let udp = &packet[ip.payload];
            let (_, port, range) = wire::udp::parse(udp).unwrap();
            assert_eq!(port, client.port());
            assert_eq!(&udp[range], b"owner reply");
            for q in [0, 2] {
                f.drain(q);
                let kind = f.peers[q].recv(&mut bytes).unwrap_err().kind();
                assert_eq!(kind, io::ErrorKind::WouldBlock);
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(50), upstream.recv_from(&mut bytes))
                    .await
                    .is_err()
            );
        }
        let handoffs = &f.handoffs;
        let observed = handoffs.inboxes[0].cross[Dispatch::FragmentToOwner0 as usize].load(Relaxed);
        assert_eq!(observed, 8);
        let observed =
            handoffs.inboxes[1].cross[Dispatch::ReassembledToOwner as usize].load(Relaxed);
        assert_eq!(observed, 2);
        let actual = handoffs.inboxes[1].local[Dispatch::Udp as usize].load(Relaxed);
        assert_eq!(actual, 0);
        f.finish().await;
    })
    .await
    .expect("two-stage fragment handoff, one UDP delivery, and owner FD reply");
}

#[tokio::test]
async fn same_queue_raw_is_inline_and_remote_raw_keeps_metadata_and_storage() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut f = Fixture::new().await;
        let upstream = loopback_udp().await;
        let mut bytes = [0; 128];
        let mut received = [0; 128];
        for (fd, body) in [
            (2, b"foreign".as_slice()),
            (2, b"rearmed".as_slice()),
            (1, b"inline".as_slice()),
        ] {
            f.pollers[1].wake.drain().unwrap();
            let len = wire::udp::emit_packet(
                &mut bytes,
                f.client(1),
                upstream.local_addr().unwrap(),
                body,
            )
            .unwrap();
            // Deliberately invalidate a nonzero UDP checksum. DATA_VALID is authoritative for this raw local-device record.
            let bad = (u16::from_be_bytes([bytes[26], bytes[27]]) ^ 0x8000).max(1);
            bytes[26..28].copy_from_slice(&bad.to_be_bytes());
            let at = Instant::now();
            f.input(fd, &bytes[..len], at);
            if fd != 1 {
                assert!(f.pollers[1].wake.is_pending());
                f.rx[fd] = ReceiveBuffer::new(RX_BYTES, false);
                {
                    let records = f.inbox(1);
                    assert_eq!(records.len(), 1);
                    assert_eq!(records[0].cell, bytes[..len]);
                    assert!(records[0].complete.is_none());
                    assert_eq!(records[0].ingress_at, at);
                    assert_eq!(
                        records[0].meta,
                        RxMeta {
                            csum: Csum::Valid,
                            gso: None
                        }
                    );
                }
                let kind = upstream.try_recv_from(&mut received).unwrap_err().kind();
                assert_eq!(kind, io::ErrorKind::WouldBlock);
                f.drain(1);
            }
            assert!((0..3).all(|i| f.inbox(i).is_empty()));
            let (n, _) = f.recv(1, &upstream, &mut received).await;
            assert_eq!(&received[..n], body);
        }
        let observed = f.handoffs.inboxes[1].local[Dispatch::Udp as usize].load(Relaxed);
        assert_eq!(observed, 1);
        let actual = f.handoffs.inboxes[1].cross[Dispatch::Udp as usize].load(Relaxed);
        assert_eq!(actual, 2);
        // Fill the canonical inbox, then drive the foreign FD with a genuine datagram.
        // No FIFO head is evicted and no other Stack may deliver the refused input.
        let now = Instant::now();
        for i in 0..PER_QUEUE {
            f.handoffs
                .send(1, Dispatch::Other, &[i as u8], None, RxMeta::VERIFY, now);
        }
        let len = wire::udp::emit_packet(
            &mut bytes,
            f.client(1),
            upstream.local_addr().unwrap(),
            b"at-capacity",
        )
        .unwrap();
        f.input(2, &bytes[..len], now);
        assert_eq!(f.handoffs.inboxes[1].capacity_drops.load(Relaxed), 1);
        let [first, last] = fragments(f.client(1), upstream.local_addr().unwrap(), &[0x73; 1800]);
        f.input(2, &last, now);
        f.input(0, &first, now);
        assert_eq!(f.handoffs.inboxes[1].capacity_drops.load(Relaxed), 2);
        assert_eq!(f.handoffs.inboxes[1].inbox_full.load(Relaxed), 2);
        assert_eq!(f.handoffs.inboxes[1].pool_empty.load(Relaxed), 0);
        let observed =
            f.handoffs.inboxes[0].local[Dispatch::FragmentToOwner0 as usize].load(Relaxed);
        assert_eq!(observed, 1);
        assert_eq!(f.inbox(1).len(), PER_QUEUE);
        assert!(
            f.inbox(1)
                .iter()
                .enumerate()
                .all(|(i, r)| r.cell == [i as u8] && r.ingress_at == now)
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), upstream.recv_from(&mut received))
                .await
                .is_err()
        );
        // Closed admission leaves the FD untouched, including when last readiness was cached.
        f.admission.store(false, Ordering::Release);
        f.input(2, &bytes[..len], now);
        assert_eq!(f.devices[2].recv(&mut received).unwrap(), len + VNET_BYTES);
        f.finish().await;
    })
    .await
    .expect("raw locality, capacity refusal and closed admission");
}

#[test]
fn queue_capacity_is_prepaid_shared_and_refunded_after_last_owner() {
    let budget = MemoryBudget::new(16 << 20);
    let workers = Arc::new(Handoffs::prepare(8, &budget).unwrap());
    let cost = budget.used();
    assert!(cost > CELLS * MAX_IP_BYTES);
    let too_small = MemoryBudget::new(cost - 1);
    assert!(Handoffs::prepare(8, &too_small).is_err());
    assert_eq!(too_small.used(), 0);
    let ceiling = budget.reserve(budget.limit() - cost).unwrap();
    let shared = workers.clone();
    let wake_budget = MemoryBudget::new(64 << 10);
    for index in 0..8 {
        shared.register(index, Poller::new(&wake_budget, 0).unwrap().wake.clone());
    }
    let mut raw = vec![0; MAX_IP_BYTES];
    let now = Instant::now();
    for target in 0..2 {
        for i in 0..PER_QUEUE {
            raw.fill(i as u8);
            shared.send(target, Dispatch::Other, &raw, None, RxMeta::VERIFY, now);
        }
    }
    shared.send(2, Dispatch::Other, &raw, None, RxMeta::VERIFY, now);
    assert_eq!(shared.inboxes[2].capacity_drops.load(Relaxed), 1);
    assert_eq!(shared.inboxes[2].pool_empty.load(Relaxed), 1);
    assert_eq!(shared.inboxes[2].inbox_full.load(Relaxed), 0);
    assert_eq!(shared.inboxes[0].max_inbox_depth.load(Relaxed), PER_QUEUE);
    assert_eq!(shared.inboxes[2].max_inbox_depth.load(Relaxed), 0);
    assert_eq!(shared.max_pool_in_use.load(Relaxed), CELLS);
    assert!(shared.inboxes[2].records.lock().is_empty());
    assert!(shared.free.lock().is_empty());
    for target in 0..2 {
        let mut records = shared.inboxes[target].records.lock();
        assert_eq!(records.len(), PER_QUEUE);
        for i in 0..PER_QUEUE {
            let record = records.pop_front().unwrap();
            assert_eq!(record.cell.len(), MAX_IP_BYTES);
            assert!(record.cell.iter().all(|&v| v == i as u8));
            shared.free.lock().push(record.cell);
        }
    }
    shared.send(2, Dispatch::Other, &raw, None, RxMeta::VERIFY, now);
    assert_eq!(shared.inboxes[2].records.lock().len(), 1);
    let actual = shared.inboxes[2].cross[Dispatch::Other as usize].load(Relaxed);
    assert_eq!(actual, 1);
    assert_eq!(shared.inboxes[2].max_inbox_depth.load(Relaxed), 1);
    assert_eq!(shared.max_pool_in_use.load(Relaxed), CELLS);
    drop(ceiling);
    drop(workers);
    assert_eq!(budget.used(), cost);
    drop(shared);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn tcp_and_local_reassembly_are_counted_at_the_dispatch_boundary() {
    let mut f = Fixture::new().await;
    let peer = loopback_udp().await;
    let dst = peer.local_addr().unwrap();
    let src = f.client(0);
    let home = f.realm.worker_for_tcp(src, dst);
    let mut bytes = [0; 64];
    let n = wire::tcp::emit_packet(
        &mut bytes,
        src.ip(),
        dst.ip(),
        &wire::tcp::Header {
            src_port: src.port(),
            dst_port: dst.port(),
            seq: 5,
            ack: 1,
            flags: wire::tcp::ACK,
            window: 4096,
            urgent: 0,
            options: Default::default(),
        },
        [&[], &[]],
    )
    .unwrap();
    let now = Instant::now();
    f.input(home, &bytes[..n], now);
    f.input((home + 1) % 3, &bytes[..n], now);
    f.drain(home);
    for packet in fragments(src, dst, &[0x41; 1800]) {
        f.input(0, &packet, now);
    }
    let inboxes = &f.handoffs.inboxes;
    assert_eq!(inboxes[home].local[Dispatch::Tcp as usize].load(Relaxed), 1);
    assert_eq!(inboxes[home].cross[Dispatch::Tcp as usize].load(Relaxed), 1);
    let observed = inboxes[0].local[Dispatch::FragmentToOwner0 as usize].load(Relaxed);
    assert_eq!(observed, 2);
    let actual = inboxes[0].local[Dispatch::ReassembledToOwner as usize].load(Relaxed);
    assert_eq!(actual, 1);
    f.finish().await;
}

#[tokio::test]
async fn cross_queue_handoff_wakes_parked_native_owner() {
    let mut f = Setup::new().await;
    let native = f.start().await;
    let stats = StatsManager::new();
    let upstream = loopback_udp().await;
    let client = f.client(1);
    let mut record = [0; 256];
    let len = wire::udp::emit_packet(
        &mut record[VNET_BYTES..],
        client,
        upstream.local_addr().unwrap(),
        b"only datagram",
    )
    .unwrap();
    f.activate(&native, &stats).await;
    let inbox = &native.handoffs().inboxes[1];
    // No deadline or traffic on owner one. SLEEPING sets WakeFd's pending bit.
    timeout(TIMEOUT, async {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if inbox.wake.get().unwrap().is_pending() {
                break;
            }
        }
    })
    .await
    .expect("target never parked");
    assert!(inbox.records.lock().is_empty());
    f.peers[2].send(&record[..VNET_BYTES + len]).unwrap();
    let (n, from) = timeout(TIMEOUT, upstream.recv_from(&mut record))
        .await
        .expect("single handoff did not wake owner one")
        .unwrap();
    assert_eq!(&record[..n], b"only datagram");
    assert_eq!(inbox.cross[Dispatch::Udp as usize].load(Relaxed), 1);
    upstream.send_to(b"from owner one", from).await.unwrap();
    let peer = tokio::net::UnixDatagram::from_std(f.peers.swap_remove(1)).unwrap();
    let n = timeout(TIMEOUT, peer.recv(&mut record))
        .await
        .unwrap()
        .unwrap();
    let (packet, _) = decode_record(&record[..n]).unwrap();
    let ip = wire::parse_ip(packet).unwrap();
    let udp = &packet[ip.payload];
    let (_, port, payload) = wire::udp::parse(udp).unwrap();
    assert_eq!((ip.dst, port), (client.ip(), client.port()));
    assert_eq!(&udp[payload], b"from owner one");
    native.drain();
    f.endpoints.close();
    timeout(TIMEOUT, f.owner.run()).await.unwrap().unwrap();
    timeout(TIMEOUT, native.join()).await.unwrap().unwrap();
    drop((f.endpoints, f.realm));
    assert!(stats.tun_json().is_none());
    assert_eq!(f.budget.used(), 0);
}

#[tokio::test]
async fn fatal_worker_keeps_all_queue_fds_open_until_withdrawal() {
    let mut f = Setup::new().await;
    let anchors: Vec<_> = f.devices.iter().map(Arc::downgrade).collect();
    let native = f.start().await;
    let stats = StatsManager::new();
    f.activate(&native, &stats).await;
    let lease = native.fence().hold_for_test().unwrap();
    f.peers[1].send(&[]).unwrap();
    timeout(TIMEOUT, native.stopped()).await.unwrap();
    timeout(TIMEOUT, async {
        while !native.exited(1) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("fatal owner waited for join");
    assert!(!f.admission.load(Acquire));
    assert!(f.realm.owners()[1].local_failed());
    assert!(native.fence().hold_for_test().is_none());
    assert!(native.activate(&stats).is_err());
    assert!(anchors.iter().all(|fd| fd.strong_count() > 0));
    for (peer, fd) in f.peers.iter().zip(&anchors) {
        peer.send(b"anchor")
            .expect("queue file closed before withdrawal");
        let mut data = [0; 6];
        assert_eq!(fd.upgrade().unwrap().recv(&mut data).unwrap(), data.len());
        assert_eq!(&data, b"anchor");
    }
    native.drain();
    f.endpoints.close();
    assert!(timeout(TIMEOUT, f.owner.run()).await.unwrap().is_err());
    let mut join = Box::pin(native.join());
    assert!(timeout(Duration::from_millis(50), &mut join).await.is_err());
    assert!(anchors.iter().all(|fd| fd.strong_count() != 0));
    drop(lease);
    let error = timeout(TIMEOUT, join).await.unwrap().unwrap_err();
    assert!(
        error.to_string().contains("reader reached EOF"),
        "{error:#}"
    );
    assert!(anchors.iter().all(|fd| fd.strong_count() == 0));
    drop((f.endpoints, f.realm));
    assert_eq!(f.budget.used(), 0);
}

// Panic on the middle issuer after it owns the Direct reactor, before publication.
#[tokio::test]
async fn panic_after_ring_setup_vetoes_publication_and_refunds_all_queues() {
    use std::os::fd::{AsFd, BorrowedFd, RawFd};
    use std::sync::mpsc;
    struct Device {
        socket: Arc<UnixDatagram>,
        index: usize,
        first: AtomicBool,
        release: Arc<Mutex<mpsc::Receiver<()>>>,
    }
    impl AsFd for Device {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.socket.as_fd()
        }
    }
    impl AsRawFd for Device {
        fn as_raw_fd(&self) -> RawFd {
            let name = format!("honk-tun-q{}", self.index);
            assert_eq!(std::thread::current().name(), Some(name.as_str()));
            if self.index == 1 && !self.first.swap(false, Relaxed) {
                self.release.lock().recv_timeout(TIMEOUT).unwrap();
                panic!("middle issuer after ring setup");
            }
            self.socket.as_raw_fd()
        }
    }
    let f = Setup::new().await;
    let anchors: Vec<_> = f.devices.iter().map(Arc::downgrade).collect();
    let (trigger, release) = mpsc::channel();
    let release = Arc::new(Mutex::new(release));
    let devices = f
        .devices
        .into_iter()
        .enumerate()
        .map(|(index, socket)| {
            Arc::new(Device {
                socket,
                index,
                first: true.into(),
                release: release.clone(),
            })
        })
        .collect();
    let mut workers = TunWorkers::new(devices, f.admission.clone(), &f.budget).unwrap();
    timeout(TIMEOUT, workers.start(f.drivers, &f.endpoints, false))
        .await
        .unwrap()
        .unwrap();
    trigger.send(()).unwrap();
    timeout(TIMEOUT, workers.stopped()).await.unwrap();
    assert!(!workers.starting());
    assert!(!f.admission.load(Acquire));
    assert!(workers.activate(&StatsManager::new()).is_err());
    assert!(anchors.iter().all(|fd| fd.strong_count() > 0));
    workers.drain();
    f.endpoints.close();
    assert!(timeout(TIMEOUT, f.owner.run()).await.unwrap().is_err());
    let result = timeout(TIMEOUT, workers.join()).await.unwrap().unwrap_err();
    assert!(result.to_string().contains("worker panicked"), "{result:#}");
    assert!(anchors.iter().all(|fd| fd.strong_count() == 0));
    drop((f.endpoints, f.realm));
    assert_eq!(f.budget.used(), 0);
}

#[tokio::test]
async fn routes_wait_for_every_queue_and_supervisor() {
    let mut f = Setup::new().await;
    let mut record = [0; 128];
    let upstream = loopback_udp().await;
    let len = wire::udp::emit_packet(
        &mut record[VNET_BYTES..],
        f.client(1),
        upstream.local_addr().unwrap(),
        b"before ready",
    )
    .unwrap();
    f.peers[2].send(&record[..VNET_BYTES + len]).unwrap();
    let native = f.start().await;
    assert!(
        f.realm
            .owners()
            .iter()
            .all(|s| s.bound_native_udp_buffers().is_some())
    );
    assert!(!f.admission.load(Acquire));
    let kind = upstream.try_recv_from(&mut record).unwrap_err().kind();
    assert_eq!(kind, io::ErrorKind::WouldBlock);
    f.activate(&native, &StatsManager::new()).await;
    let (n, _) = timeout(TIMEOUT, upstream.recv_from(&mut record))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&record[..n], b"before ready");
    native.drain();
    f.endpoints.close();
    timeout(TIMEOUT, f.owner.run()).await.unwrap().unwrap();
    native.join().await.unwrap();
    drop((f.endpoints, f.realm));
    assert_eq!(f.budget.used(), 0);
}

#[tokio::test]
async fn failing_second_direct_registration_withholds_ack_and_returns_every_owner() {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    const CHILD: &str = "HONK_TEST_TUN_SECOND_REGISTRATION";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::failing_second_direct_registration_withholds_ack_and_returns_every_owner"
        );
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name.split_once("::").unwrap().1, "--nocapture"])
            .env(CHILD, "1")
            .env("HONK_UDP_IO_BACKEND", "epoll")
            .output()
            .unwrap();
        assert!(
            result.status.success()
                && String::from_utf8_lossy(&result.stdout)
                    .contains("second TUN registration returned EMFILE"),
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let f = Setup::new().await;
    let anchors: Vec<_> = f.devices.iter().map(Arc::downgrade).collect();
    let mut workers = TunWorkers::new(f.devices, f.admission.clone(), &f.budget).unwrap();
    let resource = Resource::RLIMIT_NOFILE;
    let (soft, hard) = getrlimit(resource).unwrap();
    // Allow exactly queue zero's epoll FD and wake FD. Hold all lower FDs.
    let last = std::fs::File::open("/dev/null").unwrap();
    let limit = u64::try_from(last.as_raw_fd() + 3).unwrap();
    setrlimit(resource, limit, hard).unwrap();
    let result = timeout(TIMEOUT, workers.start(f.drivers, &f.endpoints, false)).await;
    setrlimit(resource, soft, hard).unwrap();
    assert!(result.unwrap().is_err());
    timeout(TIMEOUT, workers.stopped()).await.unwrap();
    assert!(workers.handoffs().inboxes[0].wake.get().is_some());
    assert!(workers.handoffs().inboxes[1].wake.get().is_none());
    assert!(!workers.starting());
    assert!(!f.admission.load(Acquire));
    workers.drain();
    f.endpoints.close();
    assert!(timeout(TIMEOUT, f.owner.run()).await.unwrap().is_err());
    let failure = timeout(TIMEOUT, workers.join()).await.unwrap().unwrap_err();
    let errno = failure.downcast_ref::<io::Error>().unwrap().raw_os_error();
    assert_eq!(errno, Some(libc::EMFILE));
    assert!(anchors.iter().all(|fd| fd.strong_count() == 0));
    drop((f.realm, f.endpoints));
    assert_eq!(f.budget.used(), 0);
    println!("second TUN registration returned EMFILE");
}

#[tokio::test]
async fn empty_inbox_skips_lock_and_rearms_on_next_transition() {
    let mut f = Fixture::new().await;
    let inbox = &f.handoffs.inboxes[1];
    let wake = &f.pollers[1].wake;
    wake.drain().unwrap();
    std::thread::scope(|threads| {
        let (locked, ready) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel();
        threads.spawn(move || {
            let _guard = inbox.records.lock();
            locked.send(()).unwrap();
            wait.recv_timeout(TIMEOUT)
                .expect("idle receiver took inbox lock");
        });
        ready.recv().unwrap();
        assert!(!inbox.pending.load(Acquire));
        f.handoffs
            .receive(
                &mut f.inputs[1],
                &mut f.rx[1],
                &mut f.setup.drivers[1],
                &f.setup.endpoints,
                &f.setup.admission,
                Instant::now(),
            )
            .unwrap();
        release.send(()).unwrap();
    });
    for i in 0..2 {
        f.handoffs.send(
            1,
            Dispatch::Other,
            &[i],
            None,
            RxMeta::VERIFY,
            Instant::now(),
        );
        assert_eq!(wake.is_pending(), i == 0);
        wake.drain().unwrap();
    }
    f.drain(1);
    assert!(!f.handoffs.inboxes[1].pending.load(Acquire));
    f.handoffs.send(
        1,
        Dispatch::Other,
        &[0],
        None,
        RxMeta::VERIFY,
        Instant::now(),
    );
    assert!(f.pollers[1].wake.is_pending());
    f.drain(1);
    assert!(f.inbox(1).is_empty());
    f.finish().await;
}

#[tokio::test]
async fn enobufs_streak_arms_output_only_backoff_keeping_rx_live() {
    use honk_io::epoll::{WaitCause, earliest};
    let _serial = crate::stats::lock_tun_write_pressure_drops_for_test().await;
    let mut f = Fixture::new().await;
    let client = f.client(1);
    let sender = f.realm.owners()[1].datagram_sender("203.0.113.9:443".parse().unwrap());
    let batch = [&b""[..]; 6];
    let mut send = Box::pin(sender.send_batch(&batch, client));
    assert!(futures::poll!(&mut send).is_pending());
    let driver = &mut f.setup.drivers[1];
    let poller = &f.pollers[1];
    let wake = Waker::from(poller.wake.clone());
    let mut cx = Context::from_waker(&wake);
    let now = Instant::now();
    driver.begin_local_turn(&cx, now);
    assert_eq!(send.await.accepted, 6);
    let mut output = Output::default();
    let mut attempts = 0;
    let before = crate::stats::tun_write_pressure_drops();
    poller.wake.drain().unwrap();
    assert!(
        !output
            .turn::<true>(
                driver,
                &mut cx,
                now,
                || true,
                |_, _, _| {
                    attempts += 1;
                    Err(io::Error::from_raw_os_error(libc::ENOBUFS))
                }
            )
            .unwrap()
    );
    assert_eq!(attempts, 4);
    assert_eq!(crate::stats::tun_write_pressure_drops() - before, 4);
    let due = output.retry.expect("no output pressure deadline");
    assert!(due >= now + Duration::from_millis(1));
    assert!(!poller.wake.is_pending(), "TX self-woke during backoff");
    let actual = earliest(driver.deadline(), output.retry, None, None);
    assert_eq!(actual, Some((due, WaitCause::Retry)));
    let mut record = [0; 128];
    let n = wire::udp::emit_packet(
        &mut record[VNET_BYTES..],
        f.setup.client(2),
        "127.0.0.1:9".parse().unwrap(),
        b"still receiving",
    )
    .unwrap();
    f.peers[1].send(&record[..VNET_BYTES + n]).unwrap();
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
    let n = poller.poll_nonblocking(&mut events).unwrap();
    assert!(
        events[..n]
            .iter()
            .any(|e| e.u64 == 1 && e.events & libc::EPOLLIN as u32 != 0)
    );
    f.inputs[1].rx_due |= events[..n]
        .iter()
        .any(|e| e.u64 == 1 && e.events & libc::EPOLLIN as u32 != 0);
    let driver = &mut f.setup.drivers[1];
    driver.begin_local_turn(&cx, now);
    f.handoffs
        .receive(
            &mut f.inputs[1],
            &mut f.rx[1],
            driver,
            &f.setup.endpoints,
            &f.setup.admission,
            now,
        )
        .unwrap();
    assert!(
        !output
            .turn::<true>(
                driver,
                &mut cx,
                due - Duration::from_nanos(1),
                || true,
                |_, _, _| panic!("retried before deadline")
            )
            .unwrap()
    );
    assert_eq!(f.inbox(2).len(), 1);
    assert!(!f.pollers[1].wake.is_pending());
    let fd = f.setup.devices[1].as_raw_fd();
    let driver = &mut f.setup.drivers[1];
    driver.begin_local_turn(&cx, due);
    output
        .turn::<true>(
            driver,
            &mut cx,
            due,
            || true,
            |header, parts, tx| write_packet_iov::<true>(fd, header, parts, tx),
        )
        .unwrap();
    assert!(output.retry.is_none());
    drop((wake, sender));
    for _ in 0..2 {
        assert!(f.peers[1].recv(&mut record).unwrap() > VNET_BYTES);
    }
    f.finish().await;
}

#[tokio::test]
async fn enobufs_pressure_streak_persists_across_turns_and_resets_on_packet() {
    let _serial = crate::stats::lock_tun_write_pressure_drops_for_test().await;
    let mut f = Fixture::new().await;
    let client = f.client(1);
    let sender = f.realm.owners()[1].datagram_sender("203.0.113.10:443".parse().unwrap());
    let driver = &mut f.setup.drivers[1];
    let wake = Waker::from(f.pollers[1].wake.clone());
    let mut cx = Context::from_waker(&wake);
    let mut output = Output::default();
    let enobufs = || Err(io::Error::from_raw_os_error(libc::ENOBUFS));

    async fn enqueue(
        sender: &crate::control::netstack::DatagramSender,
        client: SocketAddr,
        driver: &mut PacketDriver,
        cx: &Context<'_>,
        now: Instant,
        count: usize,
    ) {
        let batch = vec![&b""[..]; count];
        let mut send = Box::pin(sender.send_batch(&batch, client));
        let sent = match futures::poll!(&mut send) {
            std::task::Poll::Ready(sent) => {
                driver.begin_local_turn(cx, now);
                sent
            }
            std::task::Poll::Pending => {
                driver.begin_local_turn(cx, now);
                send.await
            }
        };
        assert_eq!(sent.accepted, count);
    }

    // (a) 2 ENOBUFS drops in turn 1 + 2 ENOBUFS drops in turn 2 arms 1ms retry
    // and leaves the 3rd queued packet in turn 2 untouched until the retry deadline.
    let now = Instant::now();
    enqueue(&sender, client, driver, &cx, now, 2).await;
    let mut attempts = 0;
    assert!(
        !output
            .turn::<true>(
                driver,
                &mut cx,
                now,
                || true,
                |_, _, _| {
                    attempts += 1;
                    enobufs()
                }
            )
            .unwrap()
    );
    assert_eq!(attempts, 2);
    assert!(output.retry.is_none());

    enqueue(&sender, client, driver, &cx, now, 3).await;
    let mut attempts = 0;
    assert!(
        !output
            .turn::<true>(
                driver,
                &mut cx,
                now,
                || true,
                |_, _, _| {
                    attempts += 1;
                    enobufs()
                }
            )
            .unwrap()
    );
    assert_eq!(attempts, 2);
    let due = output
        .retry
        .expect("2 + 2 cross-turn ENOBUFS drops must arm retry");

    // Drain the 1 remaining packet at the retry deadline.
    let mut sent = 0;
    driver.begin_local_turn(&cx, due);
    output
        .turn::<true>(
            driver,
            &mut cx,
            due,
            || true,
            |_, _, _| {
                sent += 1;
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(sent, 1);
    assert!(output.retry.is_none());

    // (b) 2 drops + 1 successful packet + 2 drops must NOT arm retry because the
    // intervening packet resets the streak.
    enqueue(&sender, client, driver, &cx, due, 2).await;
    output
        .turn::<true>(driver, &mut cx, due, || true, |_, _, _| enobufs())
        .unwrap();
    assert!(output.retry.is_none());

    enqueue(&sender, client, driver, &cx, due, 1).await;
    output
        .turn::<true>(driver, &mut cx, due, || true, |_, _, _| Ok(()))
        .unwrap();
    assert!(output.retry.is_none());

    enqueue(&sender, client, driver, &cx, due, 2).await;
    output
        .turn::<true>(driver, &mut cx, due, || true, |_, _, _| enobufs())
        .unwrap();
    assert!(output.retry.is_none());

    drop((wake, sender));
    f.finish().await;
}

impl Handoffs {
    pub(in crate::tun) fn post_inbox(&self) {
        self.send(
            0,
            Dispatch::Other,
            &[0],
            None,
            RxMeta::VERIFY,
            Instant::now(),
        );
    }

    pub(in crate::tun) fn local_udp(&self) -> u64 {
        self.inboxes[0].local[Dispatch::Udp as usize].load(Relaxed)
    }

    pub(in crate::tun) fn inbox_empty(&self) -> bool {
        self.inboxes[0].records.lock().is_empty()
    }
}

async fn loopback_udp() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}
