use super::*;
use crate::control::netstack::{
    CAPTURE_MEMORY, DatagramSender, PacketDriver, PacketOwner, capture_tun_realm,
};
use honk_datapath::buffer::TxClass;
use honk_io::epoll::{Poller, WaitCause};
use honk_netstack::{TxCaps, TxCsum, wire};
use tokio::net::UdpSocket;

pub(in crate::control) mod meter;

#[test]
fn a_tight_queue_funds_fewer_complete_receive_buffers() {
    for (kib, expected) in [
        (1100, Some(16)),
        (600, Some(8)),
        (400, Some(4)),
        (100, Some(1)),
        (64, None),
    ] {
        let budget = MemoryBudget::new(kib << 10);
        let root = MemoryBudget::new(2 << 20);
        let grant = Buffers::reserve(&root, Some(&budget), 32, false).map(BatchGrant::allocate);
        assert_eq!(grant.as_ref().map(|(buffers, _)| buffers.len()), expected);
        if let Some((buffers, _)) = &grant {
            assert!(budget.used() > buffers.len() * budget::RECEIVE_BYTES);
        }
        assert_eq!(root.used(), budget.used());
        drop(grant);
        assert_eq!(root.used(), 0);
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn four_queues_fit_full_receive_vectors_under_six_mib() {
    let root = MemoryBudget::new(24 << 20);
    let cap = MemoryBudget::new(root.limit() / 4);
    let queues: [_; 4] = std::array::from_fn(|_| {
        Buffers::reserve(&root, Some(&cap), 256, false)
            .unwrap()
            .allocate()
    });
    assert!(queues.iter().all(|(cells, _)| cells.len() == 16));
    assert_eq!(root.used(), cap.used());
    drop(queues);
    assert_eq!((root.used(), cap.used()), (0, 0));

    let (bare_cells, bare_credit) = Buffers::reserve(&root, Some(&cap), 256, true)
        .unwrap()
        .allocate();
    let count = bare_cells.len();
    assert_eq!(count, 4, "bare TUN DirectUdp must cap at 4 slabs");
    assert!(cap.used() <= 300 << 10);
    drop((bare_cells, bare_credit));
    assert_eq!((root.used(), cap.used()), (0, 0));
}

#[tokio::test]
async fn four_tun_queues_fund_two_reply_batches_on_one_busy_flow() {
    let client = "192.0.2.1:41832".parse().unwrap();
    let (mut device, sender) = Device::new(4, client, "198.51.100.4:53".parse().unwrap(), false);
    let budget = device.scopes[device.index].budget();
    let index = device.index;
    for n in 0..(2 * crate::tun::pump::BATCH) {
        let mut send = std::pin::pin!(sender.send_to(&[1], client));
        assert!(futures::poll!(&mut send).is_pending());
        device.drivers[index].service(&mut Context::from_waker(Waker::noop()), Instant::now());
        assert!(
            matches!(futures::poll!(&mut send), std::task::Poll::Ready(Ok(1))),
            "bulk credit ran out at reply {n}"
        );
    }
    {
        let mut send = std::pin::pin!(sender.send_to(&[1], client));
        assert!(futures::poll!(&mut send).is_pending());
        device.drivers[index].service(&mut Context::from_waker(Waker::noop()), Instant::now());
        assert!(futures::poll!(&mut send).is_pending());
    }
    drop(sender);
    device.stop().await;
    assert_eq!(budget.used(), 0);
}

fn host_unavailable(errno: Option<i32>) -> bool {
    matches!(
        errno,
        Some(libc::EPERM | libc::EACCES | libc::ENOSYS | libc::EOPNOTSUPP)
    )
}

pub(super) fn native_available(scope: &PacketScope) -> bool {
    let q = scope.direct_udp_queue().unwrap();
    if q.backend == BackendKind::IoUring {
        return true;
    }
    assert!(
        host_unavailable(q.probe_errno),
        "native ring missing without an unavailable-host errno: {:?}",
        q.probe_errno
    );
    eprintln!(
        "SKIPPED_HOST_UNAVAILABLE: {}",
        io::Error::from_raw_os_error(q.probe_errno.unwrap())
    );
    false
}

#[test]
fn ring_setup_invalid_or_out_of_memory_must_fail() {
    for errno in [libc::EINVAL, libc::ENOMEM] {
        assert!(
            !host_unavailable(Some(errno)),
            "unexpected skip for errno {errno}"
        );
    }
    assert!(!host_unavailable(None));
}

#[test]
fn provided_buffers_step_down_only_as_far_as_the_budget_requires() {
    let watch_budget = MemoryBudget::new(8192);
    let epoll = Poller::new(&watch_budget, 0).unwrap();
    let mut limit = CAPTURE_MEMORY;
    for expected in [64, 32, 16, 8] {
        let budget = MemoryBudget::new(limit);
        let owner = match ring::Owner::open(&budget, None, &epoll.fd, 0, 64, 64) {
            Ok(owner) => owner,
            Err(e) if expected == 64 && host_unavailable(e.raw_os_error()) => {
                assert_eq!(budget.used(), 0);
                eprintln!("SKIPPED_HOST_UNAVAILABLE: {e}");
                return;
            }
            Err(e) => panic!("{expected}-buffer ring: {e}"),
        };
        assert_eq!(owner.buffer_count(), expected);
        // One byte below the actual successful grant excludes just this rung.
        limit = budget.used() - 1;
        drop(owner);
        assert_eq!(budget.used(), 0);
    }
    let budget = MemoryBudget::new(limit);
    assert!(
        matches!(ring::Owner::open(&budget,None,&epoll.fd,0,64,64),Err(e) if e.kind()==io::ErrorKind::OutOfMemory)
    );
    assert_eq!(budget.used(), 0);
    drop(epoll);
    assert_eq!(watch_budget.used(), 0);
    println!("HOST_URING_PBUF_LADDER_EXECUTED 64/32/16/8, all grants refunded");
}

#[derive(Debug)]
enum Reply {
    Peer(DatagramSender, SocketAddr),
    Tun(PacketScope),
}

impl UdpReplySocketFactory for Reply {
    fn uses_fd(&self) -> bool {
        false
    }

    fn create(
        &self,
        scope: ScopeId,
        source: SocketAddr,
        work: Option<&SourceWork>,
    ) -> io::Result<ReplySocketFd> {
        let (sender, expected) = match self {
            Self::Peer(s, dst) => (s, *dst),
            Self::Tun(s) => return Ok(ReplySocketFd::Packet(s.datagram_sender(source))),
        };
        assert_eq!(source, expected, "unregistered peer reached the reply sink");
        assert_eq!(scope, sender.scope());
        Ok(ReplySocketFd::Packet(match work {
            Some(work) => work.owner().datagram_sender_for(source, work.clone())?,
            None => sender.clone(),
        }))
    }
}

pub(super) struct Device {
    epoll: Option<Poller>,
    index: usize,
    pub(super) drivers: Vec<PacketDriver>,
    pub(super) scopes: Vec<PacketScope>,
    owners: Vec<PacketOwner>,
}

impl Device {
    pub(super) fn new(
        queues: usize,
        client: SocketAddr,
        dst: SocketAddr,
        uso: bool,
    ) -> (Self, DatagramSender) {
        if queues == 0 {
            let path = crate::xdp::ReturnPath {
                realm: 1,
                device: 0,
                mac: [2, 0, 0, 0, 0, 1],
                vlan_tci: [0; 2],
                vlan_proto: [0; 2],
                vlan_count: 0,
            };
            let (scope, owner, mut driver, sender) =
                PacketScope::udp_reply_fixture(client, dst, path, honk_netstack::TxCaps::NONE);
            let epoll = Poller::new(&scope.budget(), 0).unwrap();
            driver.enable_generated_udp();
            driver.bind_worker_epoll(epoll.fd.clone(), 0, None).unwrap();
            (
                Self {
                    epoll: Some(epoll),
                    index: 0,
                    drivers: vec![driver],
                    scopes: vec![scope],
                    owners: vec![owner],
                },
                sender,
            )
        } else {
            let budget = MemoryBudget::new(CAPTURE_MEMORY);
            let (realm, owners) = capture_tun_realm(
                1500,
                queues,
                TxCaps {
                    udp_csum4: true,
                    udp_csum6: true,
                    uso4: uso,
                    uso6: uso,
                    ..TxCaps::NONE
                },
                honk_netstack::CongestionControl::Cubic,
                &budget,
            )
            .unwrap();
            let index = realm.worker_for_udp(client);
            let scopes = realm.owners().to_vec();
            let mut drivers: Vec<_> = owners.iter().map(PacketOwner::hand_off).collect();
            let poll = Poller::new(&budget, 0).unwrap();
            drop(drivers[index].make_local_tun(queues).unwrap());
            drivers[index]
                .bind_worker_epoll(poll.fd.clone(), 0, None)
                .unwrap();
            let sender = scopes[index]
                .datagram_sender_for(dst, scopes[index].hold_udp_source(client).unwrap())
                .unwrap();
            (
                Self {
                    epoll: Some(poll),
                    index,
                    drivers,
                    scopes,
                    owners,
                },
                sender,
            )
        }
    }

    fn tick(&mut self) {
        self.tick_at(Instant::now());
    }

    fn tick_at(&mut self, now: Instant) {
        let driver = &mut self.drivers[self.index];
        let mut cx = Context::from_waker(Waker::noop());
        if let Some(poll) = &self.epoll {
            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 16];
            let n = poll.poll_nonblocking(&mut events).unwrap();
            for e in &events[..n] {
                driver.direct_socket_ready(e.u64, e.events);
            }
            driver.poll_local_io_sync(&mut cx, now).unwrap();
        }
    }

    fn readable_ring_turn(&mut self, tag: u64) {
        let epoll = self.epoll.as_ref().unwrap();
        let driver = &mut self.drivers[self.index];
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 16];
        loop {
            let now = Instant::now();
            assert!(now < deadline, "missing ring EPOLLIN");
            let count = epoll
                .wait(
                    Some((deadline, WaitCause::Driver)),
                    now,
                    &mut events,
                    &mut Default::default(),
                )
                .unwrap();
            if let Some(event) = events[..count]
                .iter()
                .find(|e| e.u64 == tag | ring::TOKEN && e.events & libc::EPOLLIN as u32 != 0)
            {
                driver.direct_socket_ready(event.u64, event.events);
                break;
            }
        }
        driver
            .poll_local_io_sync(&mut Context::from_waker(Waker::noop()), Instant::now())
            .unwrap();
    }

    async fn until(&mut self, mut ready: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                self.tick();
                if ready() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("bound device turn must make progress");
    }

    pub(super) async fn stop(self) {
        for scope in &self.scopes {
            scope.shutdown(true);
        }
        for mut driver in self.drivers {
            driver.service_closing(&mut Context::from_waker(Waker::noop()), Instant::now());
        }
        for owner in self.owners {
            owner.run().await;
        }
    }
}

mod native;
pub(in crate::control) mod turns;

async fn direct_candidate(dst: SocketAddr) -> (DirectUdpCandidate, uuid::Uuid) {
    let mut config = honk_config::Config::default();
    config.ensure_builtin_nodes();
    let generation =
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap());
    let direct = honk_outbound::group::OwnedTarget::node(
        config
            .nodes
            .into_iter()
            .find(|n| n.protocol() == honk_config::types::NodeProtocol::Direct)
            .unwrap(),
    );
    let candidate = honk_outbound::ProxyRegistry::default_resolver()
        .unwrap()
        .prepare_direct_udp(generation, &direct, dst, None)
        .await
        .unwrap()
        .unwrap();
    (candidate, direct.node.id)
}

async fn direct_endpoint(
    scope: &PacketScope,
    pool: &Arc<UdpEndpointPool>,
    dst: SocketAddr,
) -> (Arc<Socket>, Arc<UdpEndpoint>) {
    let (candidate, node) = direct_candidate(dst).await;
    let socket = scope
        .direct_udp_queue()
        .unwrap()
        .register(candidate, pool, None)
        .ok()
        .expect("funded Direct watch");
    let endpoint = Arc::new(UdpEndpoint::new_direct(
        socket.clone(),
        node,
        honk_outbound::alive::IpVersion::V4,
        None,
    ));
    (socket, endpoint)
}

#[tokio::test]
async fn direct_watch_and_buffer_credit_follow_the_live_pool() {
    let dst = "127.0.0.1:12345".parse().unwrap();
    let (device, sender) = Device::new(1, "192.0.2.1:41234".parse().unwrap(), dst, false);
    let scope = &device.scopes[device.index];
    let root = scope.budget();
    let pool = Arc::new(
        UdpEndpointPool::with_packet_reply_factory(
            (2, None),
            Arc::new(Reply::Peer(sender, dst)),
            root.clone(),
        )
        .unwrap(),
    );
    let cap = pool.live_cap.as_ref().unwrap().clone();
    let queue = scope.direct_udp_queue().unwrap();
    let (candidate, _) = direct_candidate(dst).await;
    let baseline = root.used();
    let full = cap.reserve(cap.limit()).unwrap();
    let candidate = queue
        .register(candidate, &pool, None)
        .err()
        .expect("unfunded UDP watch");
    assert_eq!(root.used(), baseline);
    assert_eq!(queue.occupied.load(Ordering::Acquire), 0);
    drop(full);
    let socket = queue.register(candidate, &pool, None).ok().unwrap();
    assert_eq!(root.used() - baseline, cap.used());
    assert!(cap.used() > budget::RECEIVE_BYTES);
    drop(socket);
    drop(queue);
    assert!(pool.shutdown().await.joined);
    drop(pool);
    device.stop().await;
    assert_eq!(cap.used(), 0);
    assert_eq!(root.used(), 0);
}

async fn exchange(queues: usize, uso: bool, check: Option<turns::Check>) {
    run_exchange(queues, uso, check, false, None).await;
}

pub(in crate::control) async fn run_exchange(
    queues: usize,
    uso: bool,
    check: Option<turns::Check>,
    same_turn: bool,
    http: Option<meter::HttpSetup>,
) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = peer.local_addr().unwrap();
    let client = "192.0.2.1:41832".parse().unwrap();
    let (mut device, sender) = Device::new(queues, client, dst, uso);
    let scope = device.scopes[device.index].clone();
    let budget = scope.budget();
    if same_turn && !native_available(&scope) {
        drop((scope, sender));
        device.stop().await;
        assert_eq!(budget.used(), 0);
        return;
    }
    let pool = Arc::new(
        UdpEndpointPool::with_packet_reply_factory(
            (2, None),
            Arc::new(Reply::Peer(sender, dst)),
            budget.clone(),
        )
        .unwrap(),
    );
    let (socket, endpoint) = direct_endpoint(&scope, &pool, dst).await;
    let stats = Arc::new(StatsManager::new());
    let enqueue = |data: &[u8]| {
        pool.reserve_or_enqueue_at(
            scope.scope(),
            client,
            dst,
            data,
            None,
            UdpFlowOwner::packet(),
            pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &stats,
        )
    };
    let EndpointReservation::Initializing(mut lease) = enqueue(b"first") else {
        panic!("no initializer")
    };
    let observed = enqueue(b"follower");
    assert!(matches!(observed, EndpointReservation::Enqueued));
    let mut rx = lease.take_queue_receiver().unwrap();
    let follower = rx.try_recv().unwrap();
    let reply = Arc::new(pool.create_reply_socket(scope.scope(), dst, None).unwrap());
    let mut handle = pool.spawn_driver(
        scope.scope(),
        client,
        dst,
        lease.generation(),
        lease.decision_token(),
        endpoint.clone(),
        rx,
        reply,
        Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        stats.clone(),
        stats.outbound_tracker("direct", crate::stats::OutboundKind::Node),
    );
    device.tick();
    handle.wait_ready().await.unwrap();
    assert!(lease.commit_ready(endpoint.clone()));
    let mut meter = if queues <= 1 && check.is_none() {
        Some(
            meter::Meter::start(
                &pool,
                &endpoint,
                scope.scope(),
                client,
                dst,
                lease.generation(),
                http,
            )
            .await,
        )
    } else {
        None
    };
    if let Some(meter) = &meter {
        meter.check(Some((0, 0)), (0, 0)).await;
    }
    let flags = &socket.watch.signal.interest;
    socket
        .watch
        .retry(io::ErrorKind::WouldBlock.into(), WRITE, Instant::now())
        .unwrap();
    handle
        .start_with_followers(lease.take_first().unwrap(), vec![follower])
        .unwrap();
    drop(lease);
    assert!(matches!(enqueue(b""), EndpointReservation::Enqueued));
    let mut ack = std::pin::pin!(handle.wait_first_ack());
    assert!(futures::poll!(&mut ack).is_pending());
    assert_eq!(endpoint.byte_counters().0.load(Ordering::Relaxed), 0);
    let now = Instant::now();
    let observed = socket
        .watch
        .retry(io::Error::from_raw_os_error(libc::ENOBUFS), WRITE, now)
        .unwrap();
    assert_eq!(observed, Some(now + Duration::from_millis(1)));
    // The real initial writable edge may already have been consumed when the driver announced Ready.
    flags.fetch_or(WRITE, Ordering::Relaxed);
    socket.watch.signal.schedule();
    if queues == 0 {
        println!("XDP_DIRECT_UDP_EXECUTED {:?}", socket.watch.queue.backend);
        if socket.watch.queue.backend == BackendKind::IoUring {
            device.tick();
            assert!(futures::poll!(&mut ack).is_pending());
            let observed = endpoint.byte_counters().0.load(Ordering::Relaxed);
            assert_eq!(observed, 0, "submission is not completion");
        }
    }
    device
        .until(|| endpoint.byte_counters().0.load(Ordering::Relaxed) == 13)
        .await;
    ack.await.unwrap();
    let mut buf = [0; 64];
    let mut addr = None;
    for expected in [b"first".as_slice(), b"follower", b""] {
        let (n, source) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], expected);
        assert_eq!(*addr.get_or_insert(source), source);
    }
    let addr = addr.unwrap();
    if let Some(check) = check {
        let (tx, mut removed) = mpsc::channel(1);
        pool.set_remove_sink(tx);
        turns::exercise(
            device.drivers[device.index].tun_replies(),
            check,
            &socket,
            &endpoint,
            &peer,
            addr,
            |b| {
                assert!(matches!(enqueue(b), EndpointReservation::Enqueued));
            },
        )
        .await;
        let watch = Arc::downgrade(&socket);
        drop((socket, endpoint));
        let removal = removed.recv().await.unwrap();
        assert!(pool.wait_removal_io(&removal).await);
        pool.finish_removal(&removal, true);
        assert!(pool.shutdown().await.joined);
        drop((pool, scope));
        device.stop().await;
        assert!(watch.upgrade().is_none());
        assert_eq!(budget.used(), 0);
        return;
    }
    if same_turn {
        device.tick();
    } else {
        foreign.send_to(b"wrong", addr).await.unwrap();
    }
    peer.send_to(b"real", addr).await.unwrap();
    if uso {
        for i in 1..=13u32 {
            peer.send_to(&i.to_be_bytes(), addr).await.unwrap();
        }
        peer.send_to(b"!", addr).await.unwrap();
    }
    if queues == 0 {
        if same_turn {
            device.readable_ring_turn(socket.watch.queue.tag);
            assert_eq!(
                scope.with_udp_replies(usize::MAX, |batch| batch.queued()),
                1
            );
        } else {
            peer.send_to(b"next!", addr).await.unwrap();
            device
                .until(|| scope.with_udp_replies(usize::MAX, |batch| batch.queued()) == 2)
                .await;
        }
        assert!(!endpoint.has_reply());
        assert_eq!(endpoint.byte_counters().1.load(Ordering::Relaxed), 0);
        let mut retained = None;
        let mut packet = [0; 1500];
        scope.with_udp_replies(1, |batch| {
            assert!(
                batch
                    .emit(&mut device.drivers[0], Some(&mut packet), |n, owner| {
                        retained = Some((n.len, owner));
                        Ok(())
                    })
                    .unwrap()
            );
        });
        let (n, mut owner) = retained.unwrap();
        let ip = wire::parse_ip(&packet[..n]).unwrap();
        assert_eq!(&packet[ip.payload.start + 8..n], b"real");
        if same_turn {
            // Harvesting the network CQE does not acknowledge an unpublished XDP packet.
            // Collect only the real output receipt, without another epoll poll or I/O turn.
            let q = &socket.watch.queue;
            let index = socket.watch.signal.index;
            let mut flow = q.table.lock().slots[index].flow.take().unwrap();
            flow.as_mut()
                .direct_mut()
                .collect_published_reply()
                .unwrap();
            q.table.lock().slots[index].flow = Some(flow);
            let actual = endpoint.byte_counters().1.load(Ordering::Relaxed);
            assert_eq!(actual, b"real".len() as u64);
            println!(
                "HOST_URING_SAME_TURN_EXECUTED ring EPOLLIN, one I/O poll, four published reply bytes"
            );
            peer.send_to(b"next!", addr).await.unwrap();
            device
                .until(|| scope.with_udp_replies(usize::MAX, |batch| batch.queued()) == 1)
                .await;
        } else {
            device.until(|| endpoint.has_reply()).await;
        }
        assert_eq!(endpoint.byte_counters().1.load(Ordering::Relaxed), 4);
        if let Some(meter) = &mut meter {
            meter.check(Some((13, 4)), (13, 4)).await;
            meter.reload().await;
            meter.check(Some((13, 4)), (0, 0)).await;
        }
        device.tick_at(Instant::now() + Duration::from_secs(121));
        assert!(!endpoint.retired());
        assert!(device.drivers[0].complete_local(&mut owner));
        let mut tail = None;
        scope.with_udp_replies(1, |batch| {
            assert!(
                batch
                    .emit(&mut device.drivers[0], Some(&mut packet), |n, owner| {
                        tail = Some((n.len, owner));
                        Ok(())
                    })
                    .unwrap()
            );
        });
        let (n, mut owner) = tail.unwrap();
        let ip = wire::parse_ip(&packet[..n]).unwrap();
        assert_eq!(&packet[ip.payload.start + 8..n], b"next!");
        device
            .until(|| endpoint.byte_counters().1.load(Ordering::Relaxed) == 9)
            .await;
        if let Some(meter) = &meter {
            meter.check(Some((13, 9)), (0, 0)).await;
        }
        assert!(device.drivers[0].complete_local(&mut owner));
    } else {
        device.until(|| endpoint.has_reply()).await;
        device.drivers[device.index]
            .write_tun(Instant::now(), TxClass::Bulk, |hdr, _, tx| {
                if uso {
                    let mut expected = b"real".to_vec();
                    for i in 1..=13u32 {
                        expected.extend(i.to_be_bytes());
                    }
                    expected.push(b'!');
                    assert_eq!(&hdr[28..], expected);
                    let gso = tx
                        .gso
                        .expect("fifteen Direct replies share one funded frame");
                    assert_eq!(
                        (gso.kind, gso.size, gso.hdr_len),
                        (honk_netstack::GsoKind::UdpL4, 4, 28)
                    );
                } else {
                    assert_eq!(&hdr[28..], b"real");
                    assert_eq!(tx.gso, None);
                }
                assert_eq!(
                    tx.csum,
                    TxCsum::Partial {
                        start: 20,
                        offset: 6
                    }
                );
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(
        endpoint.byte_counters().1.load(Ordering::Relaxed),
        if queues == 0 {
            9
        } else if uso {
            57
        } else {
            4
        }
    );
    endpoint.expire_for_test();
    let observed = pool.janitor_cycle();
    assert_eq!(
        observed, 0,
        "live receiver still owns its 30s-expired mapping"
    );
    assert!(matches!(enqueue(b"again"), EndpointReservation::Enqueued));
    device
        .until(|| endpoint.byte_counters().0.load(Ordering::Relaxed) == 18)
        .await;
    let (n, same) = peer.recv_from(&mut buf).await.unwrap();
    assert_eq!((&buf[..n], same), (b"again".as_slice(), addr));
    if queues == 0 {
        let before = device.drivers[0].direct_udp_counters().unwrap();
        assert_eq!(before.submitted_packets, 4);
        assert_eq!(before.gso_packets, 0);
        let batch = [b"abc".as_slice(), b"def", b"!"];
        for payload in batch {
            assert!(matches!(enqueue(payload), EndpointReservation::Enqueued));
        }
        device
            .until(|| endpoint.byte_counters().0.load(Ordering::Relaxed) == 25)
            .await;
        let after = device.drivers[0].direct_udp_counters().unwrap();
        assert_eq!(after.send_batches - before.send_batches, 1);
        assert_eq!(after.submitted_packets - before.submitted_packets, 3);
        assert_eq!((after.gso_batches, after.gso_packets), (1, 3));
        for payload in batch {
            let (n, from) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!((&buf[..n], from), (payload, addr));
        }
    } else {
        let prepare = device.drivers[device.index]
            .write_tun(Instant::now(), TxClass::Control, |_, _, _| {
                panic!("no TCP input yet")
            })
            .unwrap();
        assert!(matches!(
            prepare,
            crate::control::netstack::TunOutput::Progress
                | crate::control::netstack::TunOutput::Idle
        ));
        let mut challenge = [0; 80];
        let n = wire::tcp::emit_packet(
            &mut challenge,
            client.ip(),
            dst.ip(),
            &wire::tcp::Header {
                src_port: client.port(),
                dst_port: dst.port(),
                seq: 3,
                ack: 73,
                flags: wire::tcp::ACK,
                window: 512,
                urgent: 0,
                options: Default::default(),
            },
            [&[], &[]],
        )
        .unwrap();
        assert_eq!(
            device.drivers[device.index]
                .receive_tun_local(
                    &challenge[..n],
                    honk_netstack::RxMeta::VERIFY,
                    Instant::now(),
                    Instant::now()
                )
                .unwrap()
                .0,
            honk_netstack::Rx::Dropped(honk_netstack::DropReason::NoFlow)
        );
        for i in 0..40u8 {
            assert!(matches!(enqueue(&[i]), EndpointReservation::Enqueued));
        }
        device.tick();
        let sent = endpoint.byte_counters().0.load(Ordering::Relaxed) - 18;
        assert!(
            (1..=32).contains(&sent),
            "UDP exceeded its turn or made no progress: {sent}"
        );
        let output = device.drivers[device.index]
            .write_tun(Instant::now(), TxClass::Control, |header, _, _| {
                let ip = wire::parse_ip(header).unwrap();
                let (tcp, _) = wire::tcp::parse(&header[ip.payload]).unwrap();
                assert_ne!(tcp.flags & wire::tcp::RST, 0);
                assert_eq!(tcp.seq, 73);
                Ok(())
            })
            .unwrap();
        let observed = output;
        assert!(matches!(
            observed,
            crate::control::netstack::TunOutput::Packet(_)
        ));
        device
            .until(|| endpoint.byte_counters().0.load(Ordering::Relaxed) == 58)
            .await;
        for i in 0..40u8 {
            let (n, from) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!((&buf[..n], from), (&[i][..], addr));
        }
    }
    let (tx, mut removed) = mpsc::channel(1);
    pool.set_remove_sink(tx);
    assert!(pool.close_exact(scope.scope(), client, dst, 0, 1, None));
    device.until(|| endpoint.ref_count() == 0).await;
    drop((socket, endpoint));
    let removal = removed.recv().await.unwrap();
    assert!(pool.wait_removal_io(&removal).await);
    if let Some(meter) = meter {
        meter
            .finish(
                removal.conn_id,
                if queues == 0 {
                    (0, 0)
                } else if uso {
                    (58, 57)
                } else {
                    (58, 4)
                },
            )
            .await;
    }
    pool.finish_removal(&removal, true);
    assert!(pool.shutdown().await.joined);
    drop((pool, scope));
    device.stop().await;
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn tun_uso_credit_and_retry_preserve_the_exact_logical_prefix() {
    use crate::control::netstack::{RuntimeLimits, direct_reply::DirectReplySink};
    let budget = MemoryBudget::new(8 << 20);
    let mut cfg = honk_netstack::Config::new([7; 32]);
    cfg.mode = honk_netstack::Mode::Transparent {
        exclude: Default::default(),
    };
    cfg.mtu = 1500;
    cfg.max_flows = 4;
    cfg.memory_limit = 2 << 20;
    let (scope, owner) = PacketScope::new_with_output(
        cfg,
        budget.clone(),
        RuntimeLimits {
            max_slots: 4,
            control_frames: 1,
            bulk_frames: 1,
            max_waiters: 2,
        },
        Instant::now(),
        TxCaps {
            uso4: true,
            ..TxCaps::NONE
        },
        65535,
    )
    .unwrap();
    let mut driver = owner.hand_off();
    let sender = scope.datagram_sender("198.51.100.2:4040".parse().unwrap());
    let mut sink = DirectReplySink::new(&sender, "192.0.2.1:4041".parse().unwrap(), 0).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let parts: &[&[u8]] = &[b"abc", b"DEF", b"x", b"", b"z"];
    let p = sink.submit(parts, &mut cx, None);
    assert_eq!((p.consumed, p.accepted, p.error.is_none()), (3, 3, true));
    let attempt = driver.write_tun(Instant::now(), TxClass::Bulk, |b, _, t| {
        assert_eq!(&b[28..t.len], b"abcDEFx");
        assert_eq!(t.gso.unwrap().size, 3);
        Err(io::ErrorKind::WouldBlock.into())
    });
    assert!(matches!(attempt, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    let p = sink.submit(&parts[3..], &mut cx, None);
    assert_eq!((p.consumed, p.accepted, p.error.is_none()), (0, 0, true));
    for (i, expected) in [b"abcDEFx".as_slice(), b"", b"z"].into_iter().enumerate() {
        if i != 0 {
            let p = sink.submit(&parts[2 + i..], &mut cx, None);
            assert_eq!((p.consumed, p.accepted, p.error.is_none()), (1, 1, true));
        }
        let out = driver
            .write_tun(Instant::now(), TxClass::Bulk, |b, _, t| {
                assert_eq!(&b[28..t.len], expected);
                assert_eq!(t.gso.is_some(), i == 0);
                Ok(())
            })
            .unwrap();
        let observed = out;
        assert!(matches!(
            observed,
            crate::control::netstack::TunOutput::Packet(_)
        ));
    }
    drop((sink, sender));
    scope.shutdown(true);
    driver.service_closing(&mut cx, Instant::now());
    drop(driver);
    owner.run().await;
    drop(scope);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn tun_worker_uso_coalesces_fifteen_replies_after_one_foreign_drop() {
    for queues in [1, 4] {
        exchange(queues, true, None).await;
    }
}

#[tokio::test]
async fn io_uring_readable_turn_delivers_reply_without_extra_spin() {
    run_exchange(0, false, None, true, None).await;
}

#[test]
fn io_uring_warmed_direct_exchange_allocates_nothing() {
    let name =
        "control::udp_endpoint::direct::tests::io_uring_warmed_direct_exchange_allocates_nothing";
    if !crate::test_support::run_exact_in_child("HONK_URING_DIRECT_ALLOC_CHILD", name) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(native::allocations());
    }
}

#[test]
fn io_uring_worker_epoll_wakes_on_delayed_reply_while_blocked() {
    std::thread::spawn(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(blocked_worker_exchange());
    })
    .join()
    .unwrap();
}

async fn blocked_worker_exchange() {
    use std::{fs, thread};

    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let dst = peer.local_addr().unwrap();
    let clients = [41832, 41833].map(|port| SocketAddr::from(([192, 0, 2, 1], port)));
    let (mut device, sender) = Device::new(0, clients[0], dst, false);
    let scope = device.scopes[0].clone();
    let budget = scope.budget();
    if !native_available(&scope) {
        drop((sender, scope));
        device.stop().await;
        assert_eq!(budget.used(), 0);
        return;
    }
    let pool = Arc::new(
        UdpEndpointPool::with_packet_reply_factory(
            (2, None),
            Arc::new(Reply::Peer(sender, dst)),
            budget.clone(),
        )
        .unwrap(),
    );
    let stats = Arc::new(StatsManager::new());
    let (tx, mut removed) = mpsc::channel(2);
    pool.set_remove_sink(tx);
    let mut saved_peer = None;
    let mut first_port = None;
    let mut live = Vec::with_capacity(2);
    for (i, client) in clients.into_iter().enumerate() {
        let (socket, endpoint) = direct_endpoint(&scope, &pool, dst).await;
        let EndpointReservation::Initializing(mut lease) = pool.reserve_or_enqueue_at(
            scope.scope(),
            client,
            dst,
            &[i as u8],
            None,
            UdpFlowOwner::packet(),
            pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &stats,
        ) else {
            panic!("distinct flow was not admitted")
        };
        live.push((
            client,
            lease.decision_token(),
            lease.generation(),
            endpoint.clone(),
        ));
        let work = saved_peer
            .take()
            .map(|hold| scope.hold_udp_source(client).unwrap().with_peer(hold));
        let reply = Arc::new(
            pool.create_reply_socket(scope.scope(), dst, work.as_ref())
                .unwrap(),
        );
        let mut handle = pool.spawn_driver(
            scope.scope(),
            client,
            dst,
            lease.generation(),
            lease.decision_token(),
            endpoint.clone(),
            lease.take_queue_receiver().unwrap(),
            reply,
            Arc::new(honk_outbound::alive::AliveDialerSet::new()),
            stats.clone(),
            stats.outbound_tracker("direct", crate::stats::OutboundKind::Node),
        );
        device.tick();
        handle.wait_ready().await.unwrap();
        assert!(lease.commit_ready(endpoint.clone()));
        handle
            .start_with_followers(lease.take_first().unwrap(), vec![])
            .unwrap();
        drop(lease);
        device
            .until(|| endpoint.byte_counters().0.load(Ordering::Relaxed) == 1)
            .await;
        handle.wait_first_ack().await.unwrap();
        let mut request = [0; 1];
        let (len, addr) = peer.recv_from(&mut request).unwrap();
        assert_eq!((len, request), (1, [i as u8]));
        assert_ne!(first_port.replace(addr), Some(addr));
        let nonce = format!("blocked:{client}:{addr}");
        if i == 0 {
            peer.send_to(nonce.as_bytes(), addr).unwrap();
            device
                .until(|| scope.with_udp_replies(usize::MAX, |b| b.queued()) == 1)
                .await;
        } else {
            let poll = device.epoll.as_ref().unwrap();
            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 8];
            let observed = poll.poll_nonblocking(&mut events).unwrap();
            assert_eq!(observed, 0, "stale worker event");
            let place = device.drivers[0]
                .direct_udp_for_test()
                .native
                .as_ref()
                .unwrap()
                .0;
            let tag = socket.watch.queue.tag | ring::TOKEN;
            // A foreign source gives the ring a real, discardable CQE without publishing a reply.
            let foreign = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            for errno in [libc::EAGAIN, libc::EBUSY] {
                foreign.send_to(b"backoff", addr).unwrap();
                let now = Instant::now();
                let due = now + Duration::from_secs(2);
                let n = poll
                    .wait(
                        Some((due, WaitCause::Driver)),
                        now,
                        &mut events,
                        &mut Default::default(),
                    )
                    .unwrap();
                assert!(events[..n].iter().any(|e| e.u64 == tag));
                place.with(|r| {
                    r.readable = false;
                    r.inject_drive_error(now, errno);
                    r.prepare(now + Duration::from_micros(999), &mut Default::default());
                    let actual = poll.poll_nonblocking(&mut events).unwrap();
                    assert_eq!(actual, 0, "ring watch stayed readable during RetryAt");
                    r.prepare(now + Duration::from_millis(1), &mut Default::default());
                });
                let n = poll.poll_nonblocking(&mut events).unwrap();
                assert!(events[..n].iter().any(|e| e.u64 == tag));
                device.drivers[0].direct_socket_ready(tag, libc::EPOLLIN as u32);
                device.drivers[0]
                    .poll_local_io_sync(&mut Context::from_waker(Waker::noop()), Instant::now())
                    .unwrap();
            }
            let fd = poll.fd.as_raw_fd();
            let task = fs::read_link("/proc/thread-self").unwrap();
            let task = std::path::Path::new("/proc").join(task);
            thread::scope(|threads| {
                let sent = threads.spawn(|| {
                    let until = std::time::Instant::now() + Duration::from_secs(1);
                    let fd_arg = format!("{fd:#x}");
                    loop {
                        let call = fs::read_to_string(task.join("syscall")).unwrap();
                        let mut words = call.split_whitespace();
                        let nr = words.next().and_then(|n| n.parse::<libc::c_long>().ok());
                        let is_wait =
                            matches!(nr, Some(libc::SYS_epoll_pwait | libc::SYS_epoll_pwait2));
                        #[cfg(any(
                            target_arch = "x86_64",
                            target_arch = "x86",
                            target_arch = "arm",
                            target_arch = "powerpc64",
                            target_arch = "s390x"
                        ))]
                        let is_wait = is_wait || nr == Some(libc::SYS_epoll_wait);
                        if is_wait
                            && words.next() == Some(fd_arg.as_str())
                            && fs::read_to_string(task.join("wchan")).unwrap().trim() == "ep_poll"
                        {
                            break;
                        }
                        assert!(std::time::Instant::now() < until);
                        thread::yield_now();
                    }
                    assert_eq!(peer.send_to(nonce.as_bytes(), addr).unwrap(), nonce.len());
                });
                device.readable_ring_turn(socket.watch.queue.tag);
                sent.join().unwrap();
            });
        }
        let mut packet = [0; 1500];
        let mut published = None;
        scope.with_udp_replies(usize::MAX, |batch| {
            assert_eq!(batch.queued(), 1, "missing reply in the waking turn");
            assert!(
                batch
                    .emit(&mut device.drivers[0], Some(&mut packet), |tx, owner| {
                        published = Some((tx.len, owner));
                        Ok(())
                    })
                    .unwrap()
            );
        });
        let (n, mut owner) = published.unwrap();
        let ip = wire::parse_ip(&packet[..n]).unwrap();
        let udp = &packet[ip.payload];
        assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), client.port());
        assert_eq!(&udp[8..], nonce.as_bytes());
        if i == 0 {
            saved_peer = Some(device.drivers[0].local_peer_hold(client.ip()).unwrap());
        }
        assert!(device.drivers[0].complete_local(&mut owner));
        device
            .until(|| endpoint.byte_counters().1.load(Ordering::Relaxed) == nonce.len() as u64)
            .await;
    }
    for (client, token, generation, _) in &live {
        assert!(pool.close_exact(scope.scope(), *client, dst, *token, *generation, None));
    }
    device
        .until(|| live.iter().all(|(_, _, _, ep)| ep.ref_count() == 0))
        .await;
    drop(live);
    for _ in clients {
        device.until(|| !removed.is_empty()).await;
        let item = removed.recv().await.unwrap();
        assert!(pool.wait_removal_io(&item).await);
        pool.finish_removal(&item, true);
    }
    assert!(pool.shutdown().await.joined);
    drop((pool, scope));
    device.stop().await;
    assert_eq!(budget.used(), 0);
    println!("HOST_URING_WORKER_EPOLL_BLOCKED_WAKE_EXECUTED");
}

#[tokio::test]
async fn xdp_direct_only_credits_registered_peer_after_publication() {
    exchange(0, false, None).await;
}

#[tokio::test]
async fn tun_worker_scalar_retains_order_and_scope_on_one_and_four_queues() {
    for queues in [1, 4] {
        exchange(queues, false, None).await;
    }
}

#[tokio::test]
async fn bare_udp_direct_mmsg_uses_delivered_reply_deadlines() {
    use crate::control::netstack::capture_scope_with_output;
    for (before, after, bare, pressure) in [
        (10, 30, true, true),
        (10, 30, true, false),
        (40, 3, true, false),
        (120, 120, false, false),
    ] {
        let root = MemoryBudget::new(24 << 20);
        let (scope, owner) = capture_scope_with_output(
            1500,
            1,
            if pressure { 1 } else { 64 },
            1500,
            TxCaps::NONE,
            honk_netstack::CongestionControl::Cubic,
            &root,
        )
        .unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = peer.local_addr().unwrap();
        let idle = bare.then_some(ReplyIdle {
            unreplied: Duration::from_secs(before),
            replied: Duration::from_secs(after),
        });
        let pool = UdpEndpointPool::with_packet_reply_factory(
            (2, idle),
            Arc::new(Reply::Peer(scope.datagram_sender(dst), dst)),
            root.clone(),
        )
        .unwrap();
        let pool = Arc::new(pool);
        let cap = pool.live_cap.clone().unwrap();
        let mut drivers = vec![owner.hand_off()];
        drivers[0].udp_live_cap = Some(cap.clone());
        let poll = Poller::new(&root, 0).unwrap();
        drivers[0]
            .make_local_with(crate::control::netstack::local::LocalOwnerProfile::bare_tun(&root))
            .unwrap();
        drivers[0]
            .bind_worker_epoll(poll.fd.clone(), 0, None)
            .unwrap();
        let mut device = Device {
            epoll: Some(poll),
            index: 0,
            drivers,
            scopes: vec![scope.clone()],
            owners: vec![owner],
        };
        let now = Instant::now();
        let stats = Arc::new(StatsManager::new());
        let mut flows = Vec::new();
        for port in [41111, 41112] {
            let client = SocketAddr::from(([192, 0, 2, 1], port));
            let (socket, endpoint) = direct_endpoint(&scope, &pool, dst).await;
            let mut lease = super::super::tests::reserve_lease(
                &pool,
                &stats,
                scope.scope(),
                client,
                dst,
                b"first",
            );
            let reply = Arc::new(pool.create_reply_socket(scope.scope(), dst, None).unwrap());
            let mut handle = pool.spawn_driver(
                scope.scope(),
                client,
                dst,
                lease.generation(),
                lease.decision_token(),
                endpoint.clone(),
                lease.take_queue_receiver().unwrap(),
                reply,
                Arc::new(honk_outbound::alive::AliveDialerSet::new()),
                stats.clone(),
                stats.outbound_tracker("direct", crate::stats::OutboundKind::Node),
            );
            device.tick_at(now);
            handle.wait_ready().await.unwrap();
            assert!(lease.commit_ready(endpoint.clone()));
            handle.start(lease.take_first().unwrap()).unwrap();
            device.tick_at(now);
            handle.wait_first_ack().await.unwrap();
            let (_, addr) = peer.recv_from(&mut [0; 32]).await.unwrap();
            flows.push((socket, endpoint, addr));
        }
        let [(sa, a, aa), (sb, b, ab)] = <[_; 2]>::try_from(flows).ok().unwrap();
        assert!(cap.used() > budget::RECEIVE_BYTES && cap.used() <= cap.limit());
        let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        if bare {
            foreign.send_to(b"filtered", aa).await.unwrap();
        }
        peer.send_to(b"reply", ab).await.unwrap();
        if pressure {
            peer.send_to(b"blocked suffix", ab).await.unwrap();
        }
        let reply_at = now + Duration::from_secs(2);
        for _ in 0..8 {
            device.tick_at(reply_at);
        }
        assert!(!a.has_reply() && b.has_reply());
        if pressure {
            // The first datagram is committed. Neither the rest of its batch
            // nor the other flow's first reply has an output frame.
            peer.send_to(b"blocked first", aa).await.unwrap();
            // Supply the new epoll edge without relying on a runtime turn.
            sa.watch.signal.interest.fetch_or(READ, Ordering::Relaxed);
            sa.watch.wake();
            for _ in 0..8 {
                device.tick_at(reply_at);
            }
            assert!(*a.send_gate.lock() == DeliveryState::Delivering);
            assert!(*b.send_gate.lock() == DeliveryState::Delivering);
            assert_eq!(b.byte_counters().1.load(Ordering::Relaxed), 5);
        }
        let mut expiry = [
            (now + Duration::from_secs(before), &a),
            (reply_at + Duration::from_secs(after), &b),
        ];
        expiry.sort_by_key(|(due, _)| *due);
        for (due, endpoint) in expiry {
            device.tick_at(due - Duration::from_millis(1));
            assert!(!endpoint.retired());
            device.tick_at(due + Duration::from_millis(1));
            assert!(
                endpoint.retired(),
                "Direct reply-idle window missed: {before}/{after}"
            );
        }
        if pressure {
            let mut cx = Context::from_waker(Waker::noop());
            let Some(out) = device.drivers[0].take_output(&mut cx) else {
                panic!("lost committed prefix")
            };
            assert!(out.packet().ends_with(b"reply"));
            out.release();
            device.tick_at(reply_at + Duration::from_secs(after + 1));
            assert!(device.drivers[0].take_output(&mut cx).is_none());
            assert!(!a.has_reply() && b.has_reply());
        }
        drop((sa, a, sb, b, scope));
        assert!(pool.shutdown().await.joined);
        drop(pool);
        device.stop().await;
        assert_eq!((cap.used(), root.used()), (0, 0));
    }
}

#[cfg(target_os = "linux")]
pub(super) fn run_exact_in_child_with_udp_backend(
    guard_env: &str,
    name: &str,
    backend: Option<&std::ffi::OsStr>,
) -> bool {
    if std::env::var(guard_env).as_deref() == Ok(name) {
        return false;
    }
    let executable = std::env::current_exe().unwrap();
    let listed = std::process::Command::new(&executable)
        .args(["--exact", name, "--list", "--format", "terse"])
        .output()
        .unwrap();
    assert!(listed.status.success());
    let actual = String::from_utf8(listed.stdout).unwrap();
    assert_eq!(actual.trim(), format!("{name}: test"));
    crate::control::tests::support::tun::run_backend_child(name, guard_env, name, backend);
    true
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn plain_tun_invalid_env_and_optin_setup_failure_warn_and_use_epoll() {
    use crate::control::tests::support::{
        UdpDecisionLog,
        tun::{count_io_uring_fds, run_backend_child},
    };
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let name = "control::udp_endpoint::direct::tests::plain_tun_invalid_env_and_optin_setup_failure_warn_and_use_epoll";
    let case_env = "HONK_UDP_TUN_WARN_CASE";
    let Ok(case) = std::env::var(case_env) else {
        let cases: [(&str, &OsStr); 3] = [
            ("invalid", OsStr::new("bogus")),
            ("non_utf8", OsStr::from_bytes(b"\xff")),
            ("setup_fail", OsStr::new("io_uring")),
        ];
        for (case, value) in cases {
            run_backend_child(name, case_env, case, Some(value));
        }
        return;
    };
    let before = count_io_uring_fds();
    let budget = MemoryBudget::new(64 << 20);
    let (realm, mut owners) = capture_tun_realm(
        1500,
        1,
        TxCaps::NONE,
        honk_netstack::CongestionControl::Cubic,
        &budget,
    )
    .unwrap();
    let owner = owners.pop().unwrap();
    let mut driver = owner.hand_off();
    let floor = driver.make_local_tun(1).unwrap();
    if case == "setup_fail" {
        // Large enough for Queue + Slots (~16 KiB), too small for MIN_SLABS * Buffer (~512 KiB).
        driver.udp_live_cap = Some(MemoryBudget::new(64 << 10));
    }
    let poller = Poller::new(&budget, 1).unwrap();
    let logs = UdpDecisionLog::default();
    tracing::subscriber::with_default(logs.warnings(), || {
        driver
            .bind_worker_epoll(poller.fd.clone(), 0, None)
            .unwrap();
    });
    let observed = driver.udp_backend();
    assert_eq!(observed, Some(BackendKind::Epoll), "case={case}");
    let observed = count_io_uring_fds();
    assert_eq!(
        observed, before,
        "unexpected io_uring FD opened in case={case}"
    );
    let output = logs.text();
    assert!(
        output.contains("UDP I/O backend request unavailable; using epoll"),
        "missing warning in case={case}: {output}"
    );
    assert!(
        output.contains("NativeThread"),
        "warning lost NativeThread owner in case={case}: {output}"
    );
    drop(floor);
    driver.owner_scope().shutdown(true);
    driver.service_closing(&mut Context::from_waker(Waker::noop()), Instant::now());
    drop((driver, poller, realm));
    owner.run().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn xdp_physical_worker_auto_still_selects_io_uring() {
    let name =
        "control::udp_endpoint::direct::tests::xdp_physical_worker_auto_still_selects_io_uring";
    if run_exact_in_child_with_udp_backend("HONK_UDP_XDP_AUTO_CHILD", name, None) {
        return;
    }
    let budget = MemoryBudget::new(64 << 20);
    let (_, owners) = crate::control::netstack::capture_realm(1280, 16, 16, 1, 1, &budget).unwrap();
    let mut xdp_driver = owners[0].hand_off();
    xdp_driver.make_local(1).unwrap();
    let xdp_poll = Poller::new(&budget, 0).unwrap();
    xdp_driver.enable_generated_udp();
    xdp_driver
        .bind_worker_epoll(xdp_poll.fd.clone(), 0, None)
        .unwrap();
    match xdp_driver.owner_scope().bound_native_udp_buffers().unwrap() {
        Ok(_) => assert_eq!(xdp_driver.udp_backend(), Some(BackendKind::IoUring)),
        Err(Some(libc::EPERM | libc::ENOSYS)) => {
            assert_eq!(xdp_driver.udp_backend(), Some(BackendKind::Epoll));
        }
        Err(other) => panic!("unexpected XDP auto backend result: {other:?}"),
    }
    xdp_driver.owner_scope().shutdown(true);
    xdp_driver.service_closing(&mut Context::from_waker(Waker::noop()), Instant::now());
    drop((xdp_driver, xdp_poll));
    for owner in owners {
        owner.run().await;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum ProxyCase {
    Normal,
    Refuse,
    Gro,
    Cancel,
    DelayedAck,
}
#[tokio::test]
async fn local_proxy_source_loopback() -> anyhow::Result<()> {
    use ProxyCase::*;
    for (ss, case) in [
        (false, Normal),
        (true, Normal),
        (false, Refuse),
        (true, Refuse),
        (false, Gro),
        (false, Cancel),
        (false, DelayedAck),
    ] {
        tokio::time::timeout(Duration::from_secs(6), proxy_case(ss, case)).await??;
    }
    Ok(())
}
async fn proxy_case(ss: bool, case: ProxyCase) -> anyhow::Result<()> {
    use ProxyCase::*;
    let refuse = case == Refuse;
    let cancel = case == Cancel;
    use super::super::{source_shared_tests::native::accept_udp, tests::start_driver};
    use crate::control::netstack::TunOutput;
    use honk_config::node::Node;
    use honk_outbound::runtime::OutboundRuntimeRegistry;
    let client = "192.0.2.1:41832".parse().unwrap();
    let [a, b, foreign] = [53, 80, 443].map(|p| SocketAddr::from(([198, 51, 100, 1], p)));
    let (mut dev, sender) = Device::new(1, client, a, true);
    let scope = dev.scopes[0].clone();
    let budget = scope.budget();
    let queue = scope.direct_udp_queue().unwrap();
    if refuse {
        queue.fence.close();
    }
    let idle = ReplyIdle {
        unreplied: Duration::from_secs(if cancel { 2 } else { 40 }),
        replied: Duration::from_secs(10),
    };
    let replies = Arc::new(Reply::Tun(scope.clone()));
    let cap = 2;
    let pool =
        UdpEndpointPool::with_packet_reply_factory((cap, Some(idle)), replies, budget.clone())?;
    let pool = Arc::new(pool);
    let relay = UdpSocket::bind("127.0.0.1:0").await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = relay.local_addr()?.port().to_be_bytes();
    let server = [listener.local_addr()?, relay.local_addr()?][usize::from(ss)];
    let scheme = ["socks5://", "ss://YWVzLTEyOC1nY206dGVzdC1wYXNzd29yZA@"][usize::from(ss)];
    let node = Node::from_share_link(&format!("{scheme}{server}#relay"))?;
    let nodes = std::slice::from_ref(&node);
    let generation = Arc::new(OutboundRuntimeRegistry::build(nodes)?);
    let registry = honk_outbound::ProxyRegistry::default_resolver().unwrap();
    let stats = Arc::new(StatsManager::new());
    let tracker = || stats.outbound_tracker("test", crate::stats::OutboundKind::Node);
    let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
    let family = honk_outbound::alive::IpVersion::V4;
    let timeout = Duration::from_secs(2);
    let mut control = Vec::new();
    let mut views: Vec<Arc<UdpEndpoint>> = Vec::new();
    let mut peer = None;
    let mut buf = [0; 2048];
    let take_flow = || {
        let mut table = queue.table.lock();
        let i = table.slots.iter().position(|s| s.flow.is_some()).unwrap();
        let slot = &mut table.slots[i];
        (i, slot.signal.upgrade().unwrap(), slot.flow.take().unwrap())
    };
    let write = |dev: &mut Device| {
        let out = dev.drivers[0]
            .write_tun(Instant::now(), TxClass::Bulk, |_, _, _| Ok(()))
            .unwrap();
        matches!(out, TunOutput::Packet(_))
    };
    let enqueue = |client, target, data: &[u8]| {
        pool.reserve_payload_or_enqueue_at(
            scope.scope(),
            client,
            target,
            DatagramPayload::Borrowed(data),
            None,
            UdpFlowOwner::packet(),
            pool.initialization_epoch(),
            Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            queue_now(),
            &stats,
            Some(scope.hold_udp_source(client).unwrap()),
        )
    };
    let fresh = || Turn {
        now: Instant::now(),
        ns: monotonic_nanos(),
        packets: TURN,
        bytes: TURN_BYTES,
    };
    let run = |dev: &mut Device, flags, turn: &mut Turn| {
        let (i, signal, mut flow) = take_flow();
        signal.interest.store(flags, Ordering::Relaxed);
        let free = (0..6).map(|_| Buffer::new(65536)).collect();
        let waiting = Vec::new();
        let mut drive = Drive {
            sent_established: false,
            counts: &mut Default::default(),
            buffers: &mut Buffers { free, waiting },
            native: None,
            tun_reply: Some(dev.drivers[0].tun_replies()),
        };
        assert!(flow.service(&mut drive, turn));
        let due = flow.deadline();
        queue.table.lock().slots[i].flow = Some(flow);
        due
    };
    let block = async |dev: &mut Device,
                       addr: SocketAddr,
                       buf: &[u8],
                       views: &[Arc<UdpEndpoint>]|
           -> anyhow::Result<Turn> {
        let mut tun = dev.drivers[0].tun_replies();
        let mut fill = || tun.send_cpu_batch(&sender, client, &[b"fill"], Waker::noop());
        while fill().accepted != 0 {}

        let mut turn = fresh();
        let next = enqueue(client, a, b"more");
        assert!(matches!(next, EndpointReservation::Enqueued));
        turn.packets = 2;
        let mut pair = buf[..14].repeat(2);
        pair[8..10].copy_from_slice(&a.port().to_be_bytes());
        let mut gso = true;
        let n = queue
            .backend
            .send_segmented(&relay, &addr.into(), &pair, 14, &mut gso)?;
        assert!(gso && n == 2);
        run(dev, READ, &mut turn);
        assert!(views[0].begin_delivery().is_err());
        Ok(turn)
    };
    let targets = [a, b, b];
    let n = if cancel || case == Gro { 3 } else { 2 };
    for (index, &target) in targets[..n].iter().enumerate() {
        if case == Gro && index == 2 {
            let mut turn = fresh();
            let (tx, mut rx) = mpsc::channel(1);
            pool.set_remove_sink(tx);
            pool.remove(scope.scope(), client, b);
            let old = views.pop().unwrap();
            run(&mut dev, WRITE, &mut turn);
            assert_eq!(Arc::weak_count(&old), 0);
            drop(old);
            let removed = rx.try_recv()?;
            let released = futures::poll!(std::pin::pin!(pool.wait_removal_io(&removed)));
            assert_eq!(released, std::task::Poll::Ready(true));
            pool.finish_removal(&removed, true);
            *pool.remove_sink.lock() = None;
        }

        if index == 2 && cancel {
            dev.tick_at(Instant::now() + Duration::from_secs(3));
            assert!(views.pop().unwrap().retired());
        }
        let EndpointReservation::Initializing(mut lease) = enqueue(client, target, b"ping") else {
            panic!("no view")
        };
        let prep = pool.prepare_source(
            scope.scope(),
            &registry,
            generation.clone(),
            generation.get(&node.id).unwrap(),
            client,
            SharedSourceKey::Shared,
            None,
            target,
            None,
            timeout,
            alive.clone(),
            stats.clone(),
            family,
            false,
            Some(scope.hold_udp_source(client)?),
        );
        let prep = if !ss && target == a {
            let (prep, stream) = tokio::join!(prep, accept_udp(&listener, port));
            control.push(stream);
            prep
        } else {
            prep.await
        };
        let attachment = prep?.commit(&pool).await?;
        assert_eq!(attachment.owner().inbox().is_none(), refuse);
        assert!(lease.bind_selected(node.id, None));
        let reply = Arc::new(pool.create_reply_socket(scope.scope(), target, None)?);
        let ep = Arc::new(UdpEndpoint::new_source_scored(
            attachment,
            target,
            None,
            reply.clone(),
            tracker(),
            node.id,
            family,
            None,
        ));
        if index == 2 {
            block(&mut dev, peer.unwrap(), &buf, &views).await?;
            if cancel {
                break;
            }
        }
        let mut driver = start_driver(
            &pool,
            &mut lease,
            ep.clone(),
            reply,
            alive.clone(),
            &stats,
            "test",
        )
        .await;
        dev.until(|| ep.has_sent_datagram.load(Ordering::Acquire))
            .await;
        driver.wait_first_ack().await?;
        let (n, from) = relay.recv_from(&mut buf).await?;
        assert_eq!(*peer.get_or_insert(from), from);
        if !refuse && target == a {
            relay.send_to(&buf[..n], from).await?;
            dev.until(|| ep.has_reply()).await;
        }
        views.push(ep);
    }
    if case == DelayedAck {
        let (tx, mut rx) = mpsc::channel(1);
        pool.set_remove_sink(tx);
        views[1].kill(false);
        drop(views.pop());
        dev.tick();
        let removed = rx.try_recv()?;
        assert_eq!(removed.dst, b);
        assert!(pool.wait_removal_io(&removed).await);
        assert_eq!(pool.native_peers.load(Ordering::Acquire), 1);
        if case == DelayedAck {
            block(&mut dev, peer.unwrap(), &buf, &views).await?;
        }
        let key = EndpointKey::new(scope.scope(), client, b, None);
        assert!(matches!(
            &*pool.endpoints.get(&key).unwrap(),
            EndpointEntry::Retiring { io: Some(_), .. }
        ));
        pool.finish_removal(&removed, true);
        *pool.remove_sink.lock() = None;
    }
    if cancel || case == DelayedAck {
        let addr = peer.unwrap();
        assert!(
            pool.endpoints
                .get(&EndpointKey::new(scope.scope(), client, b, None))
                .is_none()
        );
        while write(&mut dev) {}
        dev.tick();
        dev.tick();
        assert!(write(&mut dev) && !write(&mut dev));
        relay.send_to(&buf[..14], addr).await?;
        dev.tick();
        assert!(write(&mut dev));
    }
    if case == Gro {
        while write(&mut dev) {}
        dev.tick_at(Instant::now() + Duration::from_secs(4));
        dev.tick();
        assert!(write(&mut dev));
        assert_eq!(views[1].reply_epoch.load(Ordering::Acquire), 0);
        assert_eq!(views[1].byte_counters().1.load(Ordering::Relaxed), 0);
        assert!(!views[0].retired());
        assert!(!write(&mut dev));
        buf[8..10].copy_from_slice(&b.port().to_be_bytes());
        for frame in [&buf[..14], &[0, 0, 0, 42]] {
            relay.send_to(frame, peer.unwrap()).await?;
        }
        dev.until(|| pool.sources.is_empty()).await;
        assert_eq!(views[1].reply_epoch.load(Ordering::Acquire), 1);
        assert!(write(&mut dev));
        assert!(!write(&mut dev));
    } else if !matches!(case, Normal) {
        views.iter().for_each(|ep| ep.kill(true));
        dev.tick();
    } else {
        let n = if ss {
            let dial = registry.dial_udp_transport(&node, foreign, None, timeout);
            dial.await?.send_packet(b"pong").await?;
            relay.recv_from(&mut buf).await?.0
        } else {
            buf[8..10].copy_from_slice(&foreign.port().to_be_bytes());
            14
        };
        relay.send_to(&buf[..n], peer.unwrap()).await?;
        for expected in [a, foreign] {
            dev.tick();
            let sent = dev.drivers[0].write_tun(Instant::now(), TxClass::Bulk, |p, _, _| {
                assert_eq!(u16::from_be_bytes([p[20], p[21]]), expected.port());
                assert_eq!(p.len(), 32);
                Ok(())
            })?;
            assert!(matches!(sent, TunOutput::Packet(_)));
        }
        dev.tick_at(Instant::now() + Duration::from_secs(12));
        assert!(views[0].retired() && !views[1].retired());
        if ss {
            views[1].kill(true);
        } else {
            drop(control);
        }
        dev.until(|| pool.sources.is_empty()).await;
        assert!(views[1].retired());
    }
    assert!(pool.shutdown().await.joined);
    assert_eq!(pool.native_peers.load(Ordering::Acquire), 0);
    drop((pool, views, scope, sender, queue));
    dev.stop().await;
    assert_eq!(budget.used(), 0);
    Ok(())
}
