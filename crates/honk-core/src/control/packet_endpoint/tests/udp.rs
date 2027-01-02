use super::*;
use crate::control::tests::support::{canonical_socks5, dns_query_payload};
#[cfg(target_os = "linux")]
use crate::{
    control::{
        netstack::{CAPTURE_MEMORY, PhysicalPacket, capture_realm},
        udp_endpoint::UdpEndpoint,
    },
    xdp::{ReturnPath, worker::PeerAuthority},
};
use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};
#[cfg(target_os = "linux")]
use std::future::poll_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

struct Peer {
    group: String,
    node: honk_config::node::Node,
    seen: mpsc::Receiver<Vec<u8>>,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Peer {
    async fn start(name: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let node = canonical_socks5(
            &format!("node-{name}"),
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
            None,
        );
        let (events, seen) = mpsc::channel(32);
        let (stop, mut stopping) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut controls = tokio::task::JoinSet::new();
            let mut packet = vec![0; 65_536];
            loop {
                tokio::select! {
                    _ = &mut stopping => break,
                    Some(result) = controls.join_next(), if !controls.is_empty() => { result.unwrap(); },
                    accepted = listener.accept() => {
                        let (mut stream, _) = accepted.unwrap();
                        controls.spawn(async move {
                            let mut greeting = [0; 3];
                            if stream.read_exact(&mut greeting).await.is_err() { return; }
                            assert_eq!(greeting, [5, 1, 0]);
                            stream.write_all(&[5, 0]).await.unwrap();
                            let mut request = [0; 4];
                            stream.read_exact(&mut request).await.unwrap();
                            assert_eq!(&request[..3], &[5, 3, 0]);
                            let address_length = match request[3] {
                                1 => 6,
                                4 => 18,
                                3 => usize::from(stream.read_u8().await.unwrap()) + 2,
                                other => panic!("unexpected associate address {other}"),
                            };
                            stream.read_exact(&mut vec![0; address_length]).await.unwrap();
                            let mut response = vec![5, 0, 0, 1, 127, 0, 0, 1];
                            response.extend_from_slice(&relay_port.to_be_bytes());
                            stream.write_all(&response).await.unwrap();
                            let _ = stream.read(&mut [0; 1]).await;
                        });
                    }
                    received = relay.recv_from(&mut packet) => {
                        let (length, client) = received.unwrap();
                        assert_eq!(&packet[..3], &[0, 0, 0]);
                        let offset = match packet[3] {
                            1 => 10,
                            4 => 22,
                            3 => usize::from(packet[4]) + 7,
                            other => panic!("unexpected UDP address {other}"),
                        };
                        assert!(length >= offset);
                        let port = u16::from_be_bytes(packet[offset - 2..offset].try_into().unwrap());
                        if port == 53 {
                            events.send(packet[offset..length].to_vec()).await.unwrap();
                        } else if length >= offset + 12 {
                            packet[offset + 2] |= 0x80;
                        }
                        relay.send_to(&packet[..length], client).await.unwrap();
                    }
                }
            }
            controls.abort_all();
            while let Some(result) = controls.join_next().await {
                assert!(result.is_ok() || result.unwrap_err().is_cancelled());
            }
        });
        Self {
            group: name.to_owned(),
            node,
            seen,
            stop,
            task,
        }
    }

    async fn close(self) {
        let _ = self.stop.send(());
        self.task.await.unwrap();
    }
}

fn config(peers: &[&Peer]) -> honk_config::Config {
    let mut config = honk_config::Config::default();
    config.ensure_builtin_nodes();
    config.global.dial_mode = "ip".into();
    config.global.tcp_check_url.clear();
    config.global.udp_check_dns = Some(vec!["127.0.0.1:9".into()]);
    config.global.preconnect_node_count = 0;
    config.global.udp_warm_node_count = 0;
    for peer in peers {
        config.nodes.push(peer.node.clone());
        config.groups.push(honk_config::node::Group {
            name: peer.group.clone(),
            nodes: vec![peer.node.id],
            ..Default::default()
        });
    }
    config
}

fn loopback_dns(config: &mut honk_config::Config, socket: &UdpSocket, outbound: Option<String>) {
    config.dns.upstream = vec![honk_config::dns::DnsUpstream {
        name: "loopback".into(),
        address: socket.local_addr().unwrap().to_string(),
        protocol: honk_config::types::DnsProtocol::Udp,
        tls_server_name: None,
        outbound,
    }];
    config.dns.routing.fallback = "loopback".into();
}

async fn plane(config: honk_config::Config) -> (ControlPlane, TcpListener) {
    let resolver = crate::dns::DnsResolver::new(&config.dns).unwrap();
    let forwarder = resolver.service().resources();
    let router = crate::routing::Router::from_config(&config.routing).unwrap();
    let plane = ControlPlane::new_with_dns(
        config,
        Box::new(crate::ebpf::mock::MockEbpfBackend::new()),
        router,
        Arc::new(honk_outbound::proxy::ProxyRegistry::default_resolver().unwrap()),
        forwarder,
    )
    .unwrap();
    let health = TcpListener::bind("127.0.0.1:0").await.unwrap();
    plane
        .alive_set
        .set_direct_check_addr(health.local_addr().unwrap().to_string());
    (plane, health)
}

fn inject(
    ep: &PacketEndpoints,
    scope: &PacketScope,
    src: SocketAddr,
    dst: SocketAddr,
    dscp: u8,
    body: &[u8],
) {
    let wire = packet(src, dst, dscp, body);
    ep.receive(scope.scope(), &wire, Instant::now()).unwrap();
}
fn packet(source: SocketAddr, destination: SocketAddr, dscp: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; payload.len() + 64];
    let length = wire::udp::emit_packet(&mut packet, source, destination, payload).unwrap();
    packet.truncate(length);
    assert!(source.is_ipv4());
    packet[1] = dscp << 2;
    packet[10..12].fill(0);
    let mut sum: u32 = packet[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u32::from(u16::from_be_bytes(*word)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

async fn reply_payload(
    scope: &PacketScope,
    source: SocketAddr,
    destination: SocketAddr,
) -> Vec<u8> {
    let output = scope.next_output().await.unwrap();
    let payload = wire_reply_payload(output.packet(), source, destination).to_vec();
    output.release();
    payload
}

pub(super) fn wire_reply_payload(
    packet: &[u8],
    source: SocketAddr,
    destination: SocketAddr,
) -> &[u8] {
    let ip = wire::parse_ip(packet).unwrap();
    assert_eq!((ip.src, ip.dst), (destination.ip(), source.ip()));
    let udp = &packet[ip.payload];
    assert!(wire::udp::verify_checksum(ip.src, ip.dst, udp));
    let (from, to, payload) = wire::udp::parse(udp).unwrap();
    assert_eq!((from, to), (destination.port(), source.port()));
    &udp[payload]
}

async fn reply(scope: &PacketScope, source: SocketAddr, destination: SocketAddr, expected: &[u8]) {
    assert_eq!(reply_payload(scope, source, destination).await, expected);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn standalone_tun_admits_dns_without_gateway_hold_credit() {
    use crate::control::netstack::capture_scope_with_output;
    let budget = MemoryBudget::new(64 << 20);
    let (tun, tun_owner) = capture_scope_with_output(
        1280,
        2,
        2,
        u16::MAX as usize,
        honk_netstack::TxCaps::NONE,
        honk_netstack::CongestionControl::Cubic,
        &budget,
    )
    .unwrap();
    let (realm, mut owners) = capture_realm(1280, 2, 2, 1, 2, &budget).unwrap();
    let physical = realm.owner(0).unwrap().clone();
    let (plane, _health) = local_plane().await;
    let (endpoints, owner) = PacketEndpoints::new(
        plane,
        vec![
            (tun.clone(), tun_owner),
            (physical.clone(), owners.pop().unwrap()),
        ],
        2,
    )
    .await
    .unwrap();
    let client = "192.0.2.1:41000".parse().unwrap();
    let dns = "198.51.100.53:53".parse().unwrap();
    let other = "198.51.100.54:53".parse().unwrap();
    let query = dns_query_payload();
    let mut body = Some(FundedDatagram::copy_from(&query, &budget).unwrap());
    // Only the DNS index would need new credit: the datagram already owns its bytes.
    let pressure = budget.reserve(budget.limit() - budget.used()).unwrap();
    let admitted = endpoints.queue_datagram(&tun, client, dns, 0, None, None, None, |_, _| {
        body.take().map(DatagramPayload::Funded)
    });
    assert!(
        matches!(admitted, Ok((false, true))),
        "standalone TUN DNS admission required gateway hold credit: {admitted:?}"
    );
    assert!(!endpoints.retains_gateway_flow(tun.scope(), client, dns, wire::PROTO_UDP));
    drop(pressure);
    endpoints
        .queue_datagram(&physical, client, dns, 0, None, None, None, |_, _| {
            Some(DatagramPayload::Borrowed(&query))
        })
        .unwrap();
    assert!(endpoints.retains_gateway_flow(physical.scope(), client, dns, wire::PROTO_UDP));
    assert!(!endpoints.retains_gateway_flow(physical.scope(), client, other, wire::PROTO_UDP));
    endpoints.shutdown().await.unwrap();
    owner.run().await.unwrap();
    drop((endpoints, realm, tun, physical));
    assert_eq!(budget.used(), 0);
}

#[cfg(target_os = "linux")]
async fn drive_close<T>(
    driver: &mut PacketDriver,
    done: impl Future<Output = anyhow::Result<T>>,
) -> T {
    let mut done = std::pin::pin!(done);
    poll_fn(|cx| {
        driver.service_closing(cx, Instant::now());
        done.as_mut().poll(cx)
    })
    .await
    .unwrap()
}

#[cfg(target_os = "linux")]
async fn service_until_ready(driver: &mut PacketDriver, owner: &mut PacketEndpointOwner) {
    poll_fn(|cx| {
        driver.service(cx, Instant::now());
        owner.poll_ready(cx)
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn unsniffed_direct_first_flight_uses_the_queue_for_any_payload() {
    use crate::control::netstack::capture_tun_realm;
    use socket2::{Domain, Socket, Type};

    tokio::time::timeout(Duration::from_secs(10), async {
        let (plane, _health) = local_plane_with(|config| {
            config.routing.default_outbound = "direct".into();
        })
        .await;
        // This mock plane permits an unmarked socket, but the queue requires proof.
        let mark = honk_outbound::util::bypass_mark();
        assert_ne!(mark, 0);
        let probe = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let expected = match probe.set_mark(mark) {
            Ok(()) => {
                assert_eq!(probe.mark().unwrap(), mark);
                "queue_direct"
            }
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(libc::EPERM));
                assert_eq!(probe.mark().unwrap(), 0);
                "flow_driver"
            }
        };
        drop(probe);
        let budget = MemoryBudget::new(CAPTURE_MEMORY);
        let (realm, owners) = capture_tun_realm(
            1500,
            1,
            honk_netstack::TxCaps::NONE,
            honk_netstack::CongestionControl::Cubic,
            &budget,
        )
        .unwrap();
        let scope = realm.scope();
        let (endpoints, mut owner, mut drivers) =
            PacketEndpoints::start_driven(plane, vec![(realm, owners)], 4, None, ScopeId::HOST)
                .await
                .unwrap();
        let poll = honk_io::epoll::Poller::new(&budget, 0).unwrap();
        drop(drivers[0].make_local_tun(1).unwrap());
        drivers[0]
            .bind_worker_epoll(poll.fd.clone(), 0, None)
            .unwrap();
        let driver = &mut drivers[0];
        service_until_ready(driver, &mut owner).await;
        endpoints.capture_ready().unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = server.local_addr().unwrap();
        let initial = crate::control::quic::test_utils::rfc9001_client_initial();
        for (i, data) in [b"\xc8".as_slice(), &initial, b""].into_iter().enumerate() {
            let client = SocketAddr::from(([192, 0, 2, 10], 41000 + i as u16));
            endpoints
                .receive_local_tun_on(
                    driver,
                    &packet(client, dst, 0, data),
                    RxMeta::VERIFY,
                    Instant::now(),
                )
                .unwrap();
            let mut buf = [0; 1500];
            let (n, _) = {
                let mut rx = std::pin::pin!(server.recv_from(&mut buf));
                poll_fn(|cx| {
                    driver.poll_worker(&poll, cx, Instant::now());
                    rx.as_mut().poll(cx)
                })
                .await
                .unwrap()
            };
            assert_eq!(&buf[..n], data);
            let flow = endpoints.shared.udp_pool.get(scope, client, dst).unwrap();
            assert_eq!(flow.executor_name(), expected);
        }
        endpoints.close();
        drive_close(driver, endpoints.shutdown()).await;
        owner.run().await.unwrap();
        eprintln!("DIRECT_FIRST_FLIGHT_EXECUTOR={expected}");
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sharded_udp_client_keeps_one_mapping_and_receives_foreign_replies() {
    use crate::control::netstack::capture_tun_realm;
    use crate::control::tests::support::{QuicUdpMode, QuicUdpPeer};

    tokio::time::timeout(Duration::from_secs(15), async {
        for (queues, bind, client_ip) in [
            (4, "127.0.0.1:0", "192.0.2.10"),
            (8, "[::1]:0", "2001:db8::10"),
        ] {
            let bind: SocketAddr = bind.parse().unwrap();
            let mut peer = QuicUdpPeer::start(QuicUdpMode::TuicDatagram, bind)
                .await
                .unwrap();
            let (plane, _health) = local_plane_with(|config| {
                // The peer's FIFO is the oracle for this application's two destinations.
                config.global.udp_check_dns = Some(Vec::new());
                config.nodes.push(peer.node.clone());
                config.groups.push(honk_config::node::Group {
                    name: "eim".into(),
                    nodes: vec![peer.node.id],
                    ..Default::default()
                });
                config.routing.default_outbound = "eim".into();
            })
            .await;
            let budget = MemoryBudget::new(CAPTURE_MEMORY);
            let (realm, owners) = capture_tun_realm(
                1280,
                queues,
                honk_netstack::TxCaps::NONE,
                honk_netstack::CongestionControl::Cubic,
                &budget,
            )
            .unwrap();
            let worker = queues - 1;
            let client = udp_client_on(&realm, client_ip.parse().unwrap(), worker);
            let (endpoints, mut supervisor, _) = PacketEndpoints::start(
                &mut Some(plane),
                vec![(realm.clone(), owners)],
                (4, None),
                false,
                None,
                ScopeId::HOST,
            )
            .await
            .unwrap();
            std::future::poll_fn(|cx| supervisor.poll_ready(cx))
                .await
                .unwrap();
            let a = UdpSocket::bind(bind).await.unwrap();
            let b = UdpSocket::bind(bind).await.unwrap();
            let foreign = UdpSocket::bind(bind).await.unwrap();
            let mut mapping = None;
            for (socket, payload) in [(&a, b"first".as_slice()), (&b, b"second")] {
                let destination = socket.local_addr().unwrap();
                let mut packet = [0; 128];
                let n = wire::udp::emit_packet(&mut packet, client, destination, payload).unwrap();
                endpoints
                    .receive(realm.scope(), &packet[..n], Instant::now())
                    .unwrap();
                let Some(event) = peer.packets.recv().await else {
                    panic!(
                        "{queues}-queue TUIC peer closed before forwarding to {destination}: {:?}",
                        peer.close().await
                    );
                };
                assert_eq!(
                    (event.target, event.payload.as_slice()),
                    (destination, payload)
                );
                let mut incoming = [0; 32];
                let (len, source) = socket.recv_from(&mut incoming).await.unwrap();
                assert_eq!((&incoming[..len], source), (payload, event.mapping));
                let identity = (event.connection, event.session, source);
                assert_eq!(*mapping.get_or_insert(identity), identity);
                socket.send_to(payload, source).await.unwrap();
                reply(realm.owner(worker).unwrap(), client, destination, payload).await;
            }
            foreign
                .send_to(b"unsolicited", mapping.unwrap().2)
                .await
                .unwrap();
            reply(
                realm.owner(worker).unwrap(),
                client,
                foreign.local_addr().unwrap(),
                b"unsolicited",
            )
            .await;
            assert!(!endpoints.retained_transport(
                realm.scope(),
                client,
                foreign.local_addr().unwrap(),
                wire::PROTO_UDP
            ));
            endpoints.shutdown().await.unwrap();
            supervisor.run().await.unwrap();
            peer.close().await.unwrap();
        }
    })
    .await
    .expect("shared-source traffic must reach the selected worker and join");
}

#[cfg(target_os = "linux")]
const UDP_PATH: ReturnPath = ReturnPath {
    realm: 1,
    device: 0,
    mac: [2; 6],
    vlan_count: 0,
    vlan_tci: [0; 2],
    vlan_proto: [0; 2],
};

#[cfg(target_os = "linux")]
async fn loopback_endpoint(dst: SocketAddr) -> UdpEndpoint {
    use honk_outbound::proxy::UdpSocketTransport;
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    UdpEndpoint::new(
        Arc::new(UdpSocketTransport::new(socket, dst)),
        dst,
        uuid::Uuid::nil(),
    )
}

#[cfg(target_os = "linux")]
async fn start_physical_udp(
    budget: &Arc<MemoryBudget>,
) -> (
    PacketEndpoints,
    PacketEndpointOwner,
    PacketDriver,
    TcpListener,
) {
    let (realm, owners) = capture_realm(1280, 1, 1, 1, 1, budget).unwrap();
    let (plane, health) = local_plane().await;
    let (ep, owner, mut drivers) =
        PacketEndpoints::start_driven(plane, vec![(realm, owners)], 2, None, ScopeId::HOST)
            .await
            .unwrap();
    (ep, owner, drivers.pop().unwrap(), health)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn ready_udp_credits_precede_payload_copy_and_refund_every_refusal() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (realm, mut owners) = capture_realm(1280, 1, 1, 1, 1, &budget).unwrap();
    let scope = realm.owner(0).unwrap();
    let (plane, _health) = local_plane().await;
    let (mut ep, owner) =
        PacketEndpoints::new(plane, vec![(scope.clone(), owners.pop().unwrap())], 4)
            .await
            .unwrap();
    // Keep the actual initializer in this task until its follower is queued.
    let (initializers, mut cold) = mpsc::channel(2);
    ep.initializers = initializers;
    let pool = &ep.shared.udp_pool;
    let peers = PeerAuthority::test_open(&budget);
    let src = "192.0.2.10:41000".parse().unwrap();
    let dst = "198.51.100.1:443".parse().unwrap();
    let mut endpoint = loopback_endpoint(dst).await;
    let now = Instant::now();
    let send = |bytes: &[u8]| {
        let mut wire = packet(src, dst, 0, bytes);
        let parsed = PhysicalPacket::parse(&wire);
        let report = ep.receive_on_timed(scope, &parsed, now, now, false, |source, pending| {
            peers.retain(scope.scope(), source, UDP_PATH, now, pending)
        });
        wire.fill(0);
        report.map(|r| (r.qualified_rx, r.taken_over))
    };
    let counters = || {
        let s = ep.shared.stats.udp_snapshot();
        (
            s.endpoint_hits,
            s.endpoint_misses,
            s.flow_queue_full,
            s.global_payload_full,
            s.queue_full,
            s.queue_closed,
            s.queue_accepted,
        )
    };
    let clones = FundedDatagram::clone_count();
    assert_eq!(send(b"first").unwrap(), (false, true));
    let mut lease = cold.try_recv().unwrap().lease;
    assert_eq!(send(b"follower").unwrap(), (false, true));
    assert!(cold.try_recv().is_err());
    let first = lease.first_payload();
    assert_eq!(&first[..], b"first");
    let mut queue = lease.take_queue_receiver().unwrap();
    endpoint
        .bind_packet_source(lease.packet_source().cloned())
        .unwrap();
    let endpoint = Arc::new(endpoint);
    assert!(lease.commit_ready(endpoint.clone()));
    let (sender, flow, global) = pool.ready_queue_credits(&lease);
    drop(lease);
    assert_eq!(queue.try_recv().unwrap().payload(), b"follower");
    let credit = || {
        (
            sender.capacity(),
            flow.available_permits(),
            global.available_permits(),
        )
    };
    let free = credit();
    assert_eq!(free, (64, 64, 8 << 20));
    let charged = budget.used();
    assert_eq!(send(b"ready").unwrap(), (true, true));
    assert_eq!(credit(), (63, 63, free.2 - 5));
    assert_eq!(queue.try_recv().unwrap().payload(), b"ready");
    assert_eq!(budget.used(), charged);
    let all_bytes = global.try_acquire_many(free.2 as u32).unwrap();
    assert_eq!(send(b"").unwrap(), (true, true));
    assert_eq!(credit(), (63, 63, 0));
    assert!(queue.try_recv().unwrap().payload().is_empty());
    drop(all_bytes);
    assert_eq!(budget.used(), charged);
    assert_eq!(credit(), free);
    assert_eq!(counters(), (2, 2, 0, 0, 0, 0, 3));

    // A premature copy would report WouldBlock instead of the specific queue refusal.
    let tight = budget.reserve(budget.limit() - charged - 1).unwrap();
    let blocked = || {
        let held = credit();
        let result = send(b"blocked").map_err(|e| (e.kind(), e.to_string()));
        assert_eq!(credit(), held);
        assert!(queue.is_empty());
        result
    };
    assert_eq!(
        blocked(),
        Err((
            io::ErrorKind::WouldBlock,
            "packet ingress memory capacity".into()
        ))
    );
    assert_eq!(counters(), (2, 2, 0, 0, 0, 0, 3));
    assert_eq!(credit(), free);
    assert_eq!(budget.used(), budget.limit() - 1);

    let refused = |expected| {
        assert_eq!(blocked(), Ok((false, false)));
        assert_eq!(counters(), expected);
    };
    let slots = flow.clone().try_acquire_many_owned(free.1 as u32).unwrap();
    refused((3, 2, 1, 0, 1, 0, 3));
    drop(slots);
    let reserved = sender.try_reserve_many(free.0).unwrap();
    refused((4, 2, 2, 0, 2, 0, 3));
    let bytes = global.try_acquire_many(free.2 as u32).unwrap();
    refused((5, 2, 2, 1, 3, 0, 3)); // payload refusal wins over channel full
    drop(reserved);
    refused((6, 2, 2, 2, 4, 0, 3));
    drop(bytes);
    assert_eq!(credit(), free);
    assert_eq!(budget.used(), budget.limit() - 1);
    queue.close();
    let closed = |count| {
        assert_eq!(send(b"blocked").unwrap(), (false, false));
        assert_eq!(counters(), (6, 2, 2, 2, 4, count, 3));
    };
    closed(1);
    assert!(pool.get(scope.scope(), src, dst).is_none());
    // The current-thread runtime cannot acknowledge the retirement until we yield.
    closed(2);
    pool.close_packet_admission();
    closed(3);
    assert_eq!(FundedDatagram::clone_count(), clones);
    drop((tight, sender, queue, endpoint, peers, cold));
    ep.shutdown().await.unwrap();
    owner.run().await.unwrap();
    drop((ep, realm));
    let last = first.clone();
    drop(first);
    assert_eq!(&last[..], b"first");
    assert!(budget.used() >= last.len());
    drop(last);
    assert_eq!(budget.used(), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn physical_ready_udp_releases_the_only_receipt_without_cloning() {
    use crate::control::udp_endpoint::queue_now;

    for local in [false, true] {
        let budget = MemoryBudget::new(CAPTURE_MEMORY);
        let (ep, mut owner, mut driver, _health) = start_physical_udp(&budget).await;
        if local {
            driver.make_local(1).unwrap();
        }
        service_until_ready(&mut driver, &mut owner).await;
        ep.capture_ready().unwrap();
        let scope = driver.owner_scope().clone();
        let peers = PeerAuthority::test_open(&budget);
        let src: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let dst = "198.51.100.1:443".parse().unwrap();
        // Pre-bind without a long-lived reply source so a leaked packet hold is visible.
        let pool = &ep.shared.udp_pool;
        let EndpointReservation::Initializing(mut lease) = pool.reserve_or_enqueue_at(
            scope.scope(),
            src,
            dst,
            b"seed",
            None,
            crate::ebpf::UdpFlowOwner::packet(),
            pool.initialization_epoch(),
            ep.shared.udp_slots.clone().try_acquire_owned().unwrap(),
            queue_now(),
            &ep.shared.stats,
        ) else {
            panic!("missing seed lease")
        };
        let mut queue = lease.take_queue_receiver().unwrap();
        let endpoint = loopback_endpoint(dst).await;
        assert!(lease.commit_ready(Arc::new(endpoint)));
        drop(lease);
        let now = Instant::now();
        let body = packet(src, dst, 0, b"ready");
        let retain = |source, pending| peers.retain(scope.scope(), source, UDP_PATH, now, pending);
        let before = ep.shared.stats.udp_snapshot();
        let clones = SourceWork::clone_count();
        let packet = PhysicalPacket::parse(&body);
        let report = if local {
            ep.receive_local_on_timed(&mut driver, &packet, now, now, false, retain)
        } else {
            ep.receive_on_timed(&scope, &packet, now, now, false, retain)
        }
        .unwrap();
        let observed = SourceWork::clone_count();
        assert_eq!(observed, clones, "Ready clone, local={local}");
        assert!(report.qualified_rx && report.taken_over);
        assert_eq!(queue.try_recv().unwrap().payload(), b"ready");
        assert!(!scope.retains_source(src.ip()));
        let after = ep.shared.stats.udp_snapshot();
        assert_eq!(
            (after.endpoint_hits, after.endpoint_misses),
            (before.endpoint_hits + 1, before.endpoint_misses)
        );
        let tight = budget.reserve(budget.limit() - budget.used()).unwrap();
        if local {
            pool.get(scope.scope(), src, dst).unwrap().kill(false);
        } else {
            pool.close_packet_admission();
        }
        let refused = ep
            .queue_datagram(&scope, src, dst, 0, None, None, None, |_, _| {
                Some(DatagramPayload::Borrowed(b"late"))
            })
            .unwrap();
        assert_eq!(refused, (false, false));
        let closed = ep.shared.stats.udp_snapshot();
        assert_eq!(closed.queue_closed, after.queue_closed + 1);
        assert_eq!(closed.queue_full, after.queue_full);
        assert_eq!(closed.endpoint_hits, after.endpoint_hits);
        assert_eq!(closed.endpoint_misses, after.endpoint_misses);
        assert!(queue.is_empty());
        drop((tight, queue));
        ep.close();
        let join = poll_fn(|cx| owner.poll_join_plane(cx));
        let (_, result) =
            tokio::time::timeout(Duration::from_secs(5), drive_close(&mut driver, join))
                .await
                .unwrap();
        result.unwrap();
        drop((driver, scope, peers, ep, owner));
        assert_eq!(budget.used(), 0);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn physical_split_dns_retains_the_peer_for_every_chunk() {
    use honk_io::epoll::Poller;

    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (ep, mut owner, mut driver, _health) = start_physical_udp(&budget).await;
    driver.make_local(1).unwrap();
    let poll = Poller::new(&budget, 0).unwrap();
    driver.enable_generated_udp();
    driver.bind_worker_epoll(poll.fd.clone(), 0, None).unwrap();
    service_until_ready(&mut driver, &mut owner).await;
    ep.capture_ready().unwrap();
    let scope = driver.owner_scope().clone();
    let peers = PeerAuthority::test_open(&budget);
    let src: SocketAddr = "192.0.2.10:41000".parse().unwrap();
    let dst = "198.51.100.53:53".parse().unwrap();
    let now = Instant::now();
    let body = packet(src, dst, 0, b"abcDEFx");
    let retain = |source, pending| peers.retain(scope.scope(), source, UDP_PATH, now, pending);
    let parsed = PhysicalPacket::parse(&body);
    let (rx, report, mut physical) = driver
        .receive_realm_timed(&parsed, now, now, &mut None, false, retain)
        .unwrap();
    // Physical verification normally yields a scalar; exercise split dispatch with its genuine hold.
    let Rx::Transparent { payload, dscp, .. } = rx else {
        panic!("expected physical UDP")
    };
    let split = Rx::TransparentSplit {
        src,
        dst,
        dscp,
        payload,
        size: 3,
    };
    let (sender, mut queries) = mpsc::channel(4);
    let (initializers, mut cold) = mpsc::channel(2);
    let ingress = PacketEndpoints {
        shared: ep.shared.clone(),
        sender,
        initializers,
    };
    let received = ingress
        .dispatch_received::<true>(
            &scope,
            &body,
            split,
            report,
            &mut physical,
            None,
            None,
            None,
        )
        .unwrap();
    assert!(received.taken_over && !received.qualified_rx);
    let mut dns_work = || match queries.try_recv().unwrap() {
        Work::Udp(d) => d,
        _ => panic!("expected DNS work"),
    };
    for (index, expected) in [b"abc".as_slice(), b"DEF", b"x"].into_iter().enumerate() {
        let d = dns_work();
        assert_eq!(&*d.bytes, expected);
        let observed = d.source_work.source_mac();
        assert_eq!(
            observed,
            Some(UDP_PATH.mac),
            "physical source lost at chunk {index}"
        );
        assert_eq!(d.source_work.plain_client(), Some(src));
        assert!(d.source_work.direct_udp_owner(src));
        assert!(Arc::ptr_eq(
            &d.source_work.udp_queue(src).unwrap(),
            &scope.direct_udp_queue().unwrap()
        ));
    }
    assert!(physical.is_some());
    drop(physical);
    assert!(!scope.retains_source(src.ip()));
    let mut single = |dst| {
        let before = SourceWork::clone_count();
        let bytes = packet(src, dst, 0, b"one");
        let parsed = PhysicalPacket::parse(&bytes);
        let r = ingress
            .receive_local_on_timed(&mut driver, &parsed, now, now, false, retain)
            .unwrap();
        assert_eq!(SourceWork::clone_count(), before);
        assert!(r.taken_over && !r.qualified_rx);
    };
    single(dst);
    assert_eq!(dns_work().source_work.source_mac(), Some(UDP_PATH.mac));
    let ordinary = SocketAddr::new(dst.ip(), 443);
    single(ordinary);
    let lease = cold.try_recv().unwrap().lease;
    let work = lease.packet_source().unwrap();
    assert_eq!(work.source_mac(), Some(UDP_PATH.mac));
    assert!(work.udp_queue(src).is_some());
    single(ordinary);
    let mut queue = lease.take_queue_receiver().unwrap();
    assert_eq!(queue.try_recv().unwrap().payload(), b"one");
    drop(queue);
    ep.close();
    let mut shutdown = std::pin::pin!(ep.shutdown());
    assert!(futures::poll!(&mut shutdown).is_pending());
    assert!(scope.retains_source(src.ip()));
    drop(lease);
    tokio::time::timeout(Duration::from_secs(5), drive_close(&mut driver, shutdown))
        .await
        .unwrap();
    assert!(!scope.retains_source(src.ip()));
    owner.run().await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn local_packet_udp_and_dns_replies_return_driver_credit_on_close() {
    use honk_datapath::buffer::TxClass;
    use std::task::Poll;

    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut plane, _health) =
            local_plane_with(|config| loopback_dns(config, &dns, None)).await;
        let native = crate::observe::test_support::attach(&mut plane).await;
        native.flows.set_recording(true);
        let budget = MemoryBudget::new(CAPTURE_MEMORY);
        let (realm, owners) = capture_realm(1280, 1, 1, 1, 1, &budget).unwrap();
        let gate = Arc::new(AtomicBool::new(false));
        realm.install_admission_fence(Arc::clone(&gate)).unwrap();
        let peers = PeerAuthority::new(Arc::clone(&gate), Default::default(), &budget).unwrap();
        let (endpoints, mut owner, mut drivers) =
            PacketEndpoints::start_driven(plane, vec![(realm, owners)], 2, None, ScopeId::HOST)
                .await
                .unwrap();
        let mut driver = drivers.pop().unwrap();
        driver.make_local(1).unwrap();
        let scope = driver.owner_scope().clone();
        service_until_ready(&mut driver, &mut owner).await;
        gate.store(true, Ordering::Release);
        endpoints.capture_ready().unwrap();

        let receive = |driver: &mut PacketDriver, source, destination, path, payload: &[u8]| {
            let now = Instant::now();
            let packet = packet(source, destination, 0, payload);
            let (selected, claim) = endpoints
                .execution_owner(scope.scope(), wire::PacketView::from_slice(&packet))
                .unwrap();
            assert!(claim.is_none() && selected.same_owner(driver.owner_scope()));
            let report = endpoints
                .receive_local_on_timed(
                    driver,
                    &PhysicalPacket::parse(&packet),
                    now,
                    now,
                    false,
                    |source, pending| peers.retain(scope.scope(), source, path, now, pending),
                )
                .unwrap();
            assert!(report.taken_over);
            report.qualified_rx
        };
        let take_reply = async |driver: &mut PacketDriver| {
            poll_fn(|cx| {
                driver.service(cx, Instant::now());
                let mut output = [None];
                match driver.poll_outputs_class(cx, TxClass::Bulk, &mut output) {
                    Poll::Ready(Some(1)) => Poll::Ready(output[0].take().unwrap()),
                    Poll::Pending => Poll::Pending,
                    _ => panic!("expected one local UDP reply"),
                }
            })
            .await
        };

        let client: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let target = upstream.local_addr().unwrap();
        let path = ReturnPath {
            mac: [2, 0, 0, 0, 0, 1],
            ..UDP_PATH
        };
        let payload = b"driver UDP echo\0\xff";
        assert!(!receive(&mut driver, client, target, path, payload));
        let mut bytes = [0; 1024];
        let (length, sender) = upstream.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], payload);
        upstream.send_to(&bytes[..length], sender).await.unwrap();
        let udp_reply = take_reply(&mut driver).await;
        assert_eq!(udp_reply.peer_hold().unwrap().original_path(), path);
        let observed = wire_reply_payload(udp_reply.packet(), client, target);
        assert_eq!(observed, payload);
        assert!(receive(&mut driver, client, target, path, payload));
        let (length, _) = upstream.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], payload);

        let dns_client: SocketAddr = "192.0.2.11:41001".parse().unwrap();
        let dns_target = "198.51.100.53:53".parse().unwrap();
        let dns_path = ReturnPath {
            mac: [2, 0, 0, 0, 0, 2],
            ..path
        };
        let query = dns_query_payload();
        assert!(!receive(
            &mut driver,
            dns_client,
            dns_target,
            dns_path,
            &query
        ));
        let (length, sender) = dns.recv_from(&mut bytes).await.unwrap();
        assert!(endpoints.retains_gateway_flow(scope.scope(), dns_client, dns_target, 17));
        assert!(!endpoints.retains_gateway_flow(
            scope.scope(),
            dns_client,
            "198.51.100.54:53".parse().unwrap(),
            17
        ));
        let question = honk_dns::wire::parse_dns_question(&query);
        let observed = honk_dns::wire::parse_dns_question(&bytes[..length]);
        assert_eq!(observed, question);
        let mut response = bytes[..length].to_vec();
        response[2..4].copy_from_slice(&[0x81, 0x80]);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 99]);
        dns.send_to(&response, sender).await.unwrap();

        // The DNS reply cannot use the sole bulk frame until the UDP consumer releases it.
        udp_reply.release();
        let dns_reply = take_reply(&mut driver).await;
        assert_eq!(dns_reply.peer_hold().unwrap().original_path(), dns_path);
        let received = wire_reply_payload(dns_reply.packet(), dns_client, dns_target);
        assert_eq!(&received[..2], &query[..2]);
        assert_ne!(received[2] & 0x80, 0);
        assert_eq!(received[3] & 0x0f, 0);
        assert_eq!(honk_dns::wire::parse_dns_question(received), question);
        let observed = honk_dns::wire::extract_ips_from_dns_response(received);
        assert_eq!(
            observed,
            vec!["203.0.113.99".parse::<std::net::IpAddr>().unwrap()]
        );
        let filters =
            crate::observe::flows::read::Filters::new("udp".into(), "all".into(), None, true, 2);
        let page = native.flows.page(filters, None).unwrap();
        for (source, expected) in [
            (client, "02:00:00:00:00:01"),
            (dns_client, "02:00:00:00:00:02"),
        ] {
            let input = page
                .flows
                .iter()
                .filter_map(|row| row.input.as_ref())
                .find(|input| input.src == source)
                .unwrap();
            assert_eq!(input.src_mac.as_deref(), Some(expected), "{source}");
        }
        endpoints.close();
        {
            let mut shutdown = std::pin::pin!(endpoints.shutdown());
            assert!(scope.retains_source(dns_client.ip()));
            assert!(futures::poll!(&mut shutdown).is_pending());
            dns_reply.release();
            drive_close(&mut driver, shutdown).await;
        }
        owner.run().await.unwrap();
        assert!(!scope.retains_source(dns_client.ip()));
        assert!(!scope.retains_source(client.ip()));
        drop((driver, scope, peers, endpoints));
        assert_eq!(budget.used(), 0);
    })
    .await
    .expect("local UDP and DNS owners must retire with their reply credit");
}

#[tokio::test]
async fn raw_udp53_dscp_change_cannot_reuse_the_previous_outbound() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut alpha = Peer::start("alpha").await;
        let beta = Peer::start("beta").await;
        let mut config = config(&[&alpha, &beta]);
        config.routing.default_outbound = "alpha".into();
        config.routing.rules.push(RoutingRule {
            name: "dscp-beta".into(),
            condition: RoutingCondition {
                dscp: vec!["46".into()],
                ..Default::default()
            },
            outbound: RoutingOutbound::Simple("beta".into()),
            priority: 0,
            must: false,
            mark: None,
        });
        let (plane, _health) = plane(config).await;
        let stats = Arc::clone(&plane.stats);
        let budget = MemoryBudget::new(32 << 20);
        let (scope, scope_owner) = scope(&budget);
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 4)
            .await
            .unwrap();
        let source = "192.0.2.10:41000".parse().unwrap();
        let destination = "198.51.100.53:53".parse().unwrap();
        inject(&endpoints, &scope, source, destination, 0, b"first");
        assert_eq!(alpha.seen.recv().await.unwrap(), b"first");
        reply(&scope, source, destination, b"first").await;
        inject(&endpoints, &scope, source, destination, 46, b"wrong-owner");
        inject(&endpoints, &scope, source, destination, 0, b"same-owner");
        assert_eq!(alpha.seen.recv().await.unwrap(), b"same-owner");
        reply(&scope, source, destination, b"same-owner").await;
        let counts = stats.udp_snapshot();
        assert_eq!((counts.endpoint_hits, counts.endpoint_misses), (1, 1));
        let ordinary: SocketAddr = "198.51.100.53:5353".parse().unwrap();
        for data in [b"cold".as_slice(), b"warm"] {
            inject(&endpoints, &scope, source, ordinary, 0, data);
            reply(&scope, source, ordinary, data).await;
        }
        let counts = stats.udp_snapshot();
        assert_eq!((counts.endpoint_hits, counts.endpoint_misses), (2, 2));
        let refused = endpoints
            .queue_datagram(&scope, source, ordinary, 0, None, None, None, |_, _| None)
            .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
        let counts = stats.udp_snapshot();
        assert_eq!((counts.endpoint_hits, counts.endpoint_misses), (2, 2));
        let slots = &endpoints.shared.udp_slots;
        let held = slots
            .clone()
            .try_acquire_many_owned(slots.available_permits().try_into().unwrap())
            .unwrap();
        let cold = SocketAddr::new(ordinary.ip(), ordinary.port() + 1);
        let queue = |dst| {
            endpoints
                .queue_datagram(&scope, source, dst, 0, None, None, None, |_, _| {
                    Some(DatagramPayload::Borrowed(b"q"))
                })
                .unwrap()
        };
        assert_eq!(queue(cold), (false, false));
        drop(held);
        let counts = stats.udp_snapshot();
        assert_eq!((counts.endpoint_hits, counts.endpoint_misses), (2, 3));
        let mut accepted = 0;
        while queue(ordinary) == (true, true) {
            accepted += 1;
            assert!(accepted < 1024);
        }
        let full = stats.udp_snapshot();
        assert!(accepted > 0);
        assert_eq!(
            (full.endpoint_hits, full.endpoint_misses, full.queue_full),
            (3 + accepted, 3, counts.queue_full + 1)
        );
        endpoints.shared.udp_pool.close_packet_admission();
        assert_eq!(queue(ordinary), (false, false));
        let closed = stats.udp_snapshot();
        assert_eq!(
            (
                closed.endpoint_hits,
                closed.endpoint_misses,
                closed.queue_closed
            ),
            (full.endpoint_hits, 3, full.queue_closed + 1)
        );
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
        alpha.close().await;
        beta.close().await;
    })
    .await
    .expect("raw DNS route identity must reject a changed DSCP decision");
}

#[tokio::test]
async fn nonfinal_raw_udp53_keeps_sniffing_but_cannot_alias_a_must_route() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let alpha = Peer::start("alpha").await;
        let mut beta = Peer::start("beta").await;
        let mut config = config(&[&alpha, &beta]);
        config.global.dial_mode = "domain++".into();
        config.routing.default_outbound = "alpha".into();
        config.routing.rules.push(RoutingRule {
            name: "must-alpha".into(),
            condition: RoutingCondition {
                dscp: vec!["46".into()],
                ..Default::default()
            },
            outbound: RoutingOutbound::Simple("alpha".into()),
            priority: 0,
            must: true,
            mark: None,
        });
        config.routing.rules.push(RoutingRule {
            name: "sniff-beta".into(),
            condition: RoutingCondition {
                domain: vec!["example.com".into()],
                ..Default::default()
            },
            outbound: RoutingOutbound::Simple("beta".into()),
            priority: 1,
            must: false,
            mark: None,
        });
        let (plane, _health) = plane(config).await;
        let budget = MemoryBudget::new(32 << 20);
        let (scope, scope_owner) = scope(&budget);
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 4)
            .await
            .unwrap();
        let source = "192.0.2.10:41000".parse().unwrap();
        let destination = "198.51.100.53:53".parse().unwrap();
        let initial = crate::control::quic::test_utils::rfc9001_client_initial();
        inject(&endpoints, &scope, source, destination, 0, &initial);
        assert_eq!(beta.seen.recv().await.unwrap(), initial);
        reply(&scope, source, destination, &initial).await;
        inject(&endpoints, &scope, source, destination, 46, b"must-alpha");
        inject(&endpoints, &scope, source, destination, 0, b"still-beta");
        assert_eq!(beta.seen.recv().await.unwrap(), b"still-beta");
        reply(&scope, source, destination, b"still-beta").await;
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
        alpha.close().await;
        beta.close().await;
    })
    .await
    .expect("fallback identity must preserve sniffing and must finality");
}

#[tokio::test(flavor = "current_thread")]
async fn dns_reply_credit_precedes_optional_flow_evidence() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client: SocketAddr = "192.0.2.10:41000".parse().unwrap();
    let destination = "198.51.100.53:53".parse().unwrap();
    let query = dns_query_payload();
    let exchange = async |record: bool, rules: usize, headroom: Option<usize>| {
        let (mut plane, _health) = local_plane_with(|config| {
            loopback_dns(config, &upstream, None);
            config.routing.default_outbound = "direct".into();
            config.routing.rules = (0..rules)
                .map(|i| RoutingRule {
                    name: format!("non-dns-{i}"),
                    condition: RoutingCondition {
                        port: vec!["54".into()],
                        ..Default::default()
                    },
                    outbound: RoutingOutbound::Simple("block".into()),
                    priority: i as u32,
                    must: false,
                    mark: None,
                })
                .collect();
        })
        .await;
        let native = crate::observe::test_support::attach(&mut plane).await;
        native.flows.set_recording(record);
        let budget = MemoryBudget::new(32 << 20);
        let (scope, scope_owner) = scope(&budget);
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 2)
            .await
            .unwrap();
        assert!(
            endpoints
                .receive_with_source(
                    scope.scope(),
                    &packet(client, destination, 0, &query),
                    Instant::now(),
                    false,
                    |_, _| true
                )
                .unwrap()
                .taken_over
        );
        assert!(scope.retains_source(client.ip()));
        // No yield since enqueue: the payload is already funded and the dispatcher has not run.
        let available = budget.limit() - budget.used();
        let hold = headroom.map(|bytes| budget.reserve(available - bytes).unwrap());
        let initial = budget.used();
        let mut response = [0; 512];
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                biased;
                msg = upstream.recv_from(&mut response) => Some(msg.unwrap()),
                () = async { while scope.retains_source(client.ip()) { tokio::task::yield_now().await; } } => None,
            }
        }).await.expect("query must reach the upstream or release its actual source owner");
        let work = budget.used().saturating_sub(initial);
        let answer = if let Some((n, peer)) = result {
            let observed = honk_dns::wire::parse_dns_question(&response[..n]);
            assert_eq!(observed, Some(("a.com".into(), 1)));
            response[2..4].copy_from_slice(&[0x81, 0x80]);
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            let rr = [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 99];
            response[n..n + rr.len()].copy_from_slice(&rr);
            upstream
                .send_to(&response[..n + rr.len()], peer)
                .await
                .unwrap();
            let reply = tokio::time::timeout(
                Duration::from_secs(5),
                reply_payload(&scope, client, destination),
            )
            .await
            .expect("client must receive the complete answer under pressure");
            assert_eq!(&reply[..2], &query[..2]);
            assert_ne!(reply[2] & 0x80, 0);
            assert_eq!(reply[3] & 15, 0);
            assert_eq!(
                honk_dns::wire::extract_ips_from_dns_response(&reply),
                vec!["203.0.113.99".parse::<std::net::IpAddr>().unwrap()]
            );
            if record {
                let flows = &native.flows;
                let page = flows
                    .page(
                        crate::observe::flows::read::Filters::new(
                            "udp".into(),
                            "all".into(),
                            None,
                            false,
                            1,
                        ),
                        None,
                    )
                    .unwrap();
                let detail = flows.test_detail(&page.flows[0].summary.id);
                assert!(detail["input"]["src_mac"].is_null());
                let steps = detail["trace"]["steps"].as_array().unwrap();
                assert!(
                    steps
                        .iter()
                        .any(|s| s["stage"] == "route" && s["data"]["outbound"] == "direct")
                );
                assert!(steps.iter().any(|s| s["stage"] == "dns"));
                assert!(
                    steps
                        .iter()
                        .any(|s| s["data"]["reason"] == "dns_query_completed")
                );
            }
            Some(reply)
        } else {
            None
        };
        eprintln!(
            "DNS53 record={record} rules={rules} headroom={headroom:?} held={} resident_work={work} slow_accepted={} answered={}",
            hold.as_ref().map_or(0, MemoryReservation::bytes),
            endpoints.shared.stats.udp_snapshot().slow_permit_accepted,
            answer.is_some()
        );
        drop(hold);
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
        drop((endpoints, scope, native));
        assert_eq!(budget.used(), 0);
        (work, answer)
    };
    let mut paired = Vec::new();
    for rules in [0, 48] {
        let (necessary, reference) = exchange(false, rules, None).await;
        assert!(necessary >= 65536 && reference.is_some());
        for record in [false, true] {
            assert!(exchange(record, rules, Some(65535)).await.1.is_none());
            let answer = exchange(record, rules, Some(necessary)).await.1;
            paired.push((record, rules, answer == reference));
        }
    }
    assert!(
        paired.iter().all(|p| p.2),
        "recording displaced a real DNS answer: {paired:?}"
    );
}

#[tokio::test]
async fn packet_udp_dns_policy_and_controller_preserve_wire_reply_ownership() {
    // Other tests install tracing subscribers concurrently. Isolate the DEBUG capture,
    // not the control suite, and keep all seven cases in the same child.
    if crate::test_support::run_exact_in_child(
        "HONK_UDP_DECISION_LOG_CHILD",
        "control::packet_endpoint::tests::udp::packet_udp_dns_policy_and_controller_preserve_wire_reply_ownership",
    ) {
        return;
    }
    tokio::time::timeout(Duration::from_secs(20), async {
        for disposition in ["controller", "block", "must", "quota", "runtime_capacity", "pname_raw", "missing_pname_controller"] {
            let (decisions, _guard) = crate::control::tests::support::UdpDecisionLog::capture();
            let mut proxy = Peer::start("dns-raw").await;
            let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut config = config(&[&proxy]);
            loopback_dns(&mut config, &dns, None);
            config.routing.default_outbound = if disposition == "block" {
                "block"
            } else {
                "direct"
            }
            .into();
            config.routing.rules.push(RoutingRule {
                name: "projected-domain".into(),
                condition: RoutingCondition {
                    domain: vec!["a.com".into()],
                    ..Default::default()
                },
                outbound: RoutingOutbound::Simple("direct".into()),
                priority: 0,
                must: false,
                mark: None,
            });
            if disposition == "must" {
                config.routing.rules.push(RoutingRule {
                    name: "raw-must".into(),
                    condition: RoutingCondition {
                        protocol: vec!["udp".into()],
                        ..Default::default()
                    },
                    outbound: RoutingOutbound::Simple("dns-raw".into()),
                    priority: 0,
                    must: true,
                    mark: None,
                });
            }
            if matches!(disposition, "pname_raw" | "missing_pname_controller") {
                config.routing = honk_config::parser::parse_dae_config(
                    "routing {\n pname(curl) -> dns-raw(must)\n !pname(curl) -> direct\n fallback: block\n}",
                ).unwrap().routing;
            }
            let (plane, _health) = plane(config).await;
            let (plane, recorded) = {
                let mut plane = plane;
                let handle = if disposition == "controller" {
                    let native = crate::observe::test_support::attach(&mut plane).await;
                    native.flows.set_recording(true);
                    Some(plane.spawn_handle())
                } else { None };
                (plane, handle)
            };
            let backend = Arc::clone(&plane.ebpf);
            let projection = plane.dns_controller.routing_projection();
            let stats = Arc::clone(&plane.stats);
            let drain = Arc::clone(&plane.drain_tracker);
            let dns_api = {
                let api = Arc::new(crate::observe::DnsRecorder::new("packet-dns".into(), std::sync::Weak::new(), true));
                plane
                    .dns_controller
                    .dns_service()
                    .observer.attach(&api);
                api
            };
            let held_queries: Vec<_> = match disposition {
                "quota" => (0..crate::control::dns_control::MAX_UDP_CLIENT_QUERIES)
                    .map(|_| plane.dns_controller.try_admit_query(true).unwrap())
                    .collect(),
                "runtime_capacity" => (0..2048)
                    .map(|_| plane.dns_controller.try_admit_query(false).unwrap())
                    .collect(),
                _ => Vec::new(),
            };
            let budget = MemoryBudget::new(32 << 20);
            let (scope, scope_owner) = scope(&budget);
            let (endpoints, owner) =
                PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 2)
                    .await
                    .unwrap();
            let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
            let destination = "198.51.100.53:53".parse().unwrap();
            let query = dns_query_payload();
            if matches!(disposition, "pname_raw" | "missing_pname_controller") {
                let name = if disposition == "pname_raw" { "curl" } else { "" };
                let process = crate::control::netstack::ProcessMeta::test_gateway(417, name);
                let work = scope.hold_udp_source(source).unwrap().with_process_input(process);
                let received = endpoints.queue_datagram(&scope, source, destination, 0, None,
                    PacketSource::completed(&mut Some(work)), None,
                    |_, _| Some(DatagramPayload::Borrowed(&query)),
                ).unwrap();
                assert_eq!(received, (false, true));
            } else {
                let packet = packet(source, destination, 0, &query);
                let admission = if let Some(handle) = &recorded {
                    let held = budget.reserve(budget.limit() - budget.used() - 64).unwrap();
                    let snapshot = handle.prepare_packet_routing_snapshot(Some(&scope), source, destination, "udp", 0, None, None, (true, Some(&budget))).await.unwrap();
                    assert!(snapshot.decision.trace_overflow);
                    drop(held);
                    Some(EndpointAdmission::new(snapshot, &budget).unwrap())
                } else { None };
                let received = match admission {
                    Some(admission) => endpoints.receive_admitted_with_source(scope.scope(), &packet, Instant::now(), admission, false, |_, _| true),
                    None => endpoints.receive_with_source(scope.scope(), &packet, Instant::now(), false, |_, _| true),
                }.unwrap();
                assert!(received.taken_over, "actual DNS queue owns {disposition} work");
                assert!(!received.qualified_rx, "DNS policy is unresolved at queue takeover");
            }
            if matches!(disposition, "controller" | "missing_pname_controller") {
                let mut response = [0; 1024];
                let (length, sender) = dns.recv_from(&mut response).await.unwrap();
                assert_eq!(stats.udp_snapshot().slow_permit_accepted, 1);
                assert_eq!(drain.active_count(), 1);
                assert!(endpoints.retains_source(scope.scope(), source.ip()));
                let observed = honk_dns::wire::parse_dns_question(&response[..length]);
                assert_eq!(observed, Some(("a.com".to_owned(), 1)));
                response[2] = 0x81;
                response[3] = 0x80;
                response[6..8].copy_from_slice(&1u16.to_be_bytes());
                let answer = [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 99];
                response[length..length + answer.len()].copy_from_slice(&answer);
                dns.send_to(&response[..length + answer.len()], sender)
                    .await
                    .unwrap();
                let received = reply_payload(&scope, source, destination).await;
                assert_eq!(&received[..2], &query[..2]);
                assert_ne!(received[2] & 0x80, 0);
                assert_eq!(received[3] & 0x0f, 0);
                let observed = honk_dns::wire::parse_dns_question(&received);
                assert_eq!(observed, Some(("a.com".to_owned(), 1)));
                assert_eq!(
                    honk_dns::wire::extract_ips_from_dns_response(&received),
                    vec!["203.0.113.99".parse::<std::net::IpAddr>().unwrap()]
                );
            } else if matches!(disposition, "must" | "pname_raw") {
                let mut unexpected = [0; 1024];
                tokio::select! {
                    received = proxy.seen.recv() => assert_eq!(received.unwrap(), query),
                    received = dns.recv_from(&mut unexpected) => {
                        panic!("must UDP query reached the DNS controller: {received:?}");
                    }
                }
                reply(&scope, source, destination, &query).await;
            } else if disposition == "runtime_capacity" {
                let received = reply_payload(&scope, source, destination).await;
                assert_eq!(&received[..2], &query[..2]);
                assert_eq!(received[3] & 0x0f, 5);
            } else {
                // Block and quota produce no reply. The queued datagram holds its source
                // until dispatch finishes; silence alone does not prove a decision was made.
                assert!(scope.retains_source(source.ip()));
                tokio::select! {
                    biased;
                    _ = scope.next_output() => panic!("unexpected UDP reply for {disposition}"),
                    () = async {
                        while scope.retains_source(source.ip()) {
                            tokio::task::yield_now().await;
                        }
                    } => {}
                }
            }
            let blocked = decisions.matching("UDP blocked:");
            assert_eq!(blocked.len(), usize::from(disposition == "block"));
            if let Some(row) = blocked.first() {assert_eq!(row["dscp"], "Some(0)");assert_eq!(row["domain_verification"], "not_required");assert_eq!(row["ip"], destination.to_string());}
            assert!(dns.try_recv_from(&mut [0; 1024]).is_err());
            crate::dns::projection::flush_for_test(&projection, &backend).await;
            let rows = backend.read().await.projection_map_snapshot();
            if disposition == "controller" {
                let answer = "203.0.113.99".parse().unwrap();
                let key = crate::ebpf::maps::lpm_key_bytes(&crate::ebpf::maps::ip_addr_to_lpm_key(answer));
                assert!(matches!(rows.as_slice(), [(ip, bits)] if *ip == key && bits.bitmap[0] != 0));
            } else {
                assert!(rows.is_empty(), "unexpected domain projection for {disposition}");
            }
            assert_eq!(
                stats.udp_snapshot().slow_permit_accepted,
                u64::from(matches!(
                    disposition,
                    "controller" | "must" | "runtime_capacity" | "pname_raw" | "missing_pname_controller"
                ))
            );
            let observed = stats.udp_snapshot().slow_permit_rejected;
            assert_eq!(observed, u64::from(disposition == "quota"));
            let counts = stats.udp_snapshot();
            assert_eq!((counts.endpoint_hits, counts.endpoint_misses), (0, u64::from(matches!(disposition, "must" | "pname_raw"))));
            drop(held_queries);
            endpoints.shutdown().await.unwrap();
            owner.run().await.unwrap();
            if matches!(disposition, "controller" | "runtime_capacity") {
                let log = dns_api.view();
                assert_eq!(log.len(), 1);
                assert_eq!(log[log.len()-1].source.unwrap().to_string(), source.to_string());
                assert_eq!(
                    honk_dns::response::presentation::answers::status(&log[log.len()-1].response),
                    if disposition == "controller" {
                        "NOERROR"
                    } else {
                        "REFUSED"
                    }
                );
            }
            assert_eq!(drain.active_count(), 0);
            proxy.close().await;
        }
    })
    .await
    .expect("UDP53 policy must precede controller and raw transport admission");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn auxiliary_pause_cancels_a_running_controller_dns_query() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = config(&[]);
        loopback_dns(&mut config, &upstream, None);
        config.routing.default_outbound = "direct".into();
        let (plane, _health) = plane(config).await;
        let budget = MemoryBudget::new(32 << 20);
        let (scope, owner) = crate::control::netstack::auxiliary_scope(
            1500,
            honk_netstack::CongestionControl::Cubic,
            &budget,
        )
        .unwrap();
        let id = scope.scope();
        let (endpoints, mut supervisor, mut drivers) =
            PacketEndpoints::start_driven(plane, vec![(scope, owner)], 2, None, ScopeId::HOST)
                .await
                .unwrap();
        let driver = drivers.first_mut().unwrap();
        service_until_ready(driver, &mut supervisor).await;
        endpoints.resume_auxiliary(driver, 1500).unwrap();

        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let destination = "198.51.100.53:53".parse().unwrap();
        let query = packet(source, destination, 0, &dns_query_payload());
        endpoints.receive(id, &query, Instant::now()).unwrap();
        upstream.recv_from(&mut [0; 512]).await.unwrap();
        assert!(endpoints.retains_source(id, source.ip()));
        assert!(endpoints.retains_gateway_flow(id, source, destination, wire::PROTO_UDP));
        assert!(!endpoints.retains_gateway_flow(
            id,
            source,
            "198.51.100.54:53".parse().unwrap(),
            wire::PROTO_UDP
        ));

        tokio::time::timeout(Duration::from_secs(1), endpoints.pause_auxiliary(driver))
            .await
            .expect("the old DNS application must exit before the unanswered exchange times out")
            .unwrap();
        assert!(!endpoints.retains_source(id, source.ip()));
        assert!(!endpoints.retains_gateway_flow(id, source, destination, wire::PROTO_UDP));

        endpoints.close();
        let (_, result) = std::future::poll_fn(|cx| {
            driver.service(cx, Instant::now());
            supervisor.poll_join_plane(cx)
        })
        .await
        .unwrap();
        result.unwrap();
    })
    .await
    .expect("the upstream must receive the real auxiliary DNS query");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn physical_wan_answers_dns_without_projecting_or_consuming_facts() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let destination: SocketAddr = "198.51.100.20:40000".parse().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port().to_be_bytes();
        let node = canonical_socks5(
            "numeric-peer",
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
            None,
        );
        let controls = tokio::spawn(async move {
            use futures::{StreamExt, stream::FuturesUnordered};
            let mut associations = FuturesUnordered::new();
            loop {
                let (mut stream, _) = tokio::select! {
                    accepted = listener.accept() => accepted.unwrap(),
                    Some(()) = associations.next(), if !associations.is_empty() => continue,
                };
                associations.push(async move {
                    let mut greeting = [0; 3];
                    if stream.read_exact(&mut greeting).await.is_err() {
                        return;
                    }
                    assert_eq!(greeting, [5, 1, 0]);
                    stream.write_all(&[5, 0]).await.unwrap();
                    let mut request = [0; 10];
                    stream.read_exact(&mut request).await.unwrap();
                    assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
                    stream
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, relay_port[0], relay_port[1]])
                        .await
                        .unwrap();
                    let _ = stream.read(&mut [0]).await;
                });
            }
        });
        let recv = async |buf: &mut [u8]| {
            let (n, sender) = loop {
                let (n, sender) = relay.recv_from(buf).await.unwrap();
                // An empty `udp_check_dns` falls back to the default probe
                // target, so health probes share this relay; skip them.
                if buf[..n].starts_with(&[0, 0, 0, 1, 8, 8, 8, 8, 0, 53]) {
                    continue;
                }
                break (n, sender);
            };
            let packet = &buf[..n];
            assert_eq!(&packet[..8], &[0, 0, 0, 1, 198, 51, 100, 20]);
            assert_eq!(packet[8..10], destination.port().to_be_bytes());
            (n, sender)
        };
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = config(&[]);
        // Health probes (default target 8.8.8.8:53) are not observations of the
        // four application flows; the relay `recv` skips them.
        config.global.udp_check_dns = Some(Vec::new());
        config.groups.push(honk_config::node::Group {
            name: "fallback-peer".into(),
            nodes: vec![node.id],
            ..Default::default()
        });
        config.nodes.push(node);
        config.routing.default_outbound = "fallback-peer".into();
        loopback_dns(&mut config, &dns, Some("direct".into()));
        config.routing.rules = vec![
            RoutingRule {
                name: "ordered-direct".into(),
                condition: RoutingCondition {
                    dscp: vec!["46".into()],
                    ..Default::default()
                },
                outbound: RoutingOutbound::Simple("fallback-peer".into()),
                priority: 0,
                must: true,
                mark: None,
            },
            RoutingRule {
                name: "learned-block".into(),
                condition: RoutingCondition {
                    domain: vec!["a.com".into()],
                    port: vec![destination.port().to_string()],
                    ..Default::default()
                },
                outbound: RoutingOutbound::Simple("block".into()),
                priority: 1,
                must: false,
                mark: None,
            },
        ];
        let (plane, _health) = plane(config).await;
        let projection = plane.packet_routing_projection();
        let current = Arc::clone(
            plane
                .dns_controller
                .runtime_provider()
                .current()
                .routing_projection(),
        );
        let bank =
            crate::xdp::gateway::dns::GatewayDnsBank::in_memory([0; 32], projection.structure());
        assert!(projection.activate_gateway_dns(
            Some(Arc::clone(&bank)),
            current.generation(),
            || true
        ));
        let budget = MemoryBudget::new(64 << 20);
        let physical = |role| {
            let (realm, mut owners) = crate::control::netstack::capture_realm_for_workers(
                1280,
                2,
                8,
                1,
                2,
                false,
                role,
                honk_netstack::TxCaps::NONE,
                honk_netstack::CongestionControl::Cubic,
                &budget,
            )
            .unwrap();
            (realm.owner(0).unwrap().clone(), owners.pop().unwrap())
        };
        let first = physical(crate::xdp::InterfaceRole::Lan);
        let second = physical(crate::xdp::InterfaceRole::Wan);
        let learned = first.0.clone();
        let unrelated = second.0.clone();
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![first, second], 8)
            .await
            .unwrap();
        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        inject(&endpoints, &learned, source, destination, 0, b"before-dns");
        let mut received = [0; 1024];
        let (length, sender) = recv(&mut received).await;
        assert_eq!(&received[10..length], b"before-dns");
        relay.send_to(&received[..length], sender).await.unwrap();
        reply(&learned, source, destination, b"before-dns").await;

        let dns_destination = "198.51.100.53:53".parse().unwrap();
        let query = dns_query_payload();
        let sentinel = std::net::IpAddr::from([198, 51, 100, 2]);
        let mut wan_query = query.clone();
        wan_query[13] = b'w';
        inject(
            &endpoints,
            &unrelated,
            source,
            dns_destination,
            0,
            &wan_query,
        );
        let (n, sender) = dns.recv_from(&mut received).await.unwrap();
        received[2..4].copy_from_slice(&[0x81, 0x80]);
        received[6..8].copy_from_slice(&1u16.to_be_bytes());
        let rr = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 2];
        received[n..n + rr.len()].copy_from_slice(&rr);
        dns.send_to(&received[..n + rr.len()], sender)
            .await
            .unwrap();
        let observed = honk_dns::wire::extract_ips_from_dns_response(
            &reply_payload(&unrelated, source, dns_destination).await,
        );
        assert_eq!(observed, [sentinel]);
        assert!(
            !projection
                .project(&current)
                .iter()
                .any(|(ip, _)| *ip == sentinel),
            "physical WAN DNS created a routing fact"
        );
        assert!(bank.live_fact(sentinel).is_none());
        inject(&endpoints, &learned, source, dns_destination, 0, &query);
        let (length, sender) = dns.recv_from(&mut received).await.unwrap();
        let observed = honk_dns::wire::parse_dns_question(&received[..length]);
        assert_eq!(observed, Some(("a.com".to_owned(), 1)));
        received[2] = 0x81;
        received[3] = 0x80;
        received[6..8].copy_from_slice(&1u16.to_be_bytes());
        let answer = [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 20];
        received[length..length + answer.len()].copy_from_slice(&answer);
        dns.send_to(&received[..length + answer.len()], sender)
            .await
            .unwrap();
        let response = reply_payload(&learned, source, dns_destination).await;
        assert_eq!(&response[..2], &query[..2]);
        let observed = honk_dns::wire::extract_ips_from_dns_response(&response);
        assert_eq!(observed, vec![destination.ip()]);

        let fresh = SocketAddr::new(source.ip(), source.port() + 1);
        let ordered = SocketAddr::new(source.ip(), source.port() + 2);
        for (scope, client, dscp, payload) in [
            (&learned, fresh, 0, b"must-block".as_slice()),
            (&learned, source, 0, b"retained-owner".as_slice()),
            (&unrelated, fresh, 0, b"other-scope".as_slice()),
            (&learned, ordered, 46, b"ordered-direct".as_slice()),
        ] {
            inject(&endpoints, scope, client, destination, dscp, payload);
        }
        let mut delivered = Vec::new();
        for _ in 0..3 {
            let (length, sender) = recv(&mut received).await;
            assert_ne!(&received[10..length], b"must-block");
            delivered.push((received[..length].to_vec(), sender));
        }
        delivered.sort_by(|left, right| left.0.cmp(&right.0));
        for ((frame, sender), (scope, client, expected)) in delivered.iter().zip([
            (&learned, ordered, b"ordered-direct".as_slice()),
            (&unrelated, fresh, b"other-scope".as_slice()),
            (&learned, source, b"retained-owner".as_slice()),
        ]) {
            assert_eq!(&frame[10..], expected);
            relay.send_to(frame, sender).await.unwrap();
            reply(scope, client, destination, expected).await;
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), recv(&mut received))
                .await
                .is_err(),
            "the blocked numeric datagram must not arrive after the positive controls",
        );
        inject(&endpoints, &unrelated, source, dns_destination, 0, &query);
        let cached = reply_payload(&unrelated, source, dns_destination).await;
        let observed = honk_dns::wire::extract_ips_from_dns_response(&cached);
        assert_eq!(observed, vec![destination.ip()]);
        assert!(dns.try_recv_from(&mut received).is_err());
        let cached_fresh = SocketAddr::new(source.ip(), source.port() + 3);
        for (client, payload) in [
            (cached_fresh, b"wan-direct".as_slice()),
            (fresh, b"retained-after-cache".as_slice()),
        ] {
            inject(&endpoints, &unrelated, client, destination, 0, payload);
        }
        let mut delivered = Vec::new();
        for _ in 0..2 {
            let (length, _) = recv(&mut received).await;
            delivered.push(received[10..length].to_vec());
        }
        delivered.sort();
        assert_eq!(
            delivered,
            [b"retained-after-cache".to_vec(), b"wan-direct".to_vec()]
        );
        assert!(bank.live_fact(destination.ip()).is_some());
        let shard = honk_ebpf_common::xdp_gateway::gateway_dns_epoch_shard(
            &honk_ebpf_common::xdp_gateway::LocalAddressKey::from(destination.ip()).address,
        );
        bank.renew(shard, bank.ticket_for_shard(shard).unwrap())
            .unwrap();
        let fresh = SocketAddr::new(source.ip(), source.port() + 4);
        inject(
            &endpoints,
            &unrelated,
            fresh,
            destination,
            0,
            b"no-hot-fill",
        );
        let (n, _) = recv(&mut received).await;
        assert_eq!(&received[10..n], b"no-hot-fill");
        assert!(!bank.has_fills());
        assert!(bank.live_fact(destination.ip()).is_none());
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
        controls.abort();
        assert!(controls.await.unwrap_err().is_cancelled());
    })
    .await
    .expect("learned domain routing must preserve the fallback controls");
}

fn fragments(source: SocketAddr, destination: SocketAddr, payload: &[u8]) -> Vec<Vec<u8>> {
    let now = Instant::now();
    let mut config = StackConfig::new([91; 32]);
    config.mode = Mode::Transparent {
        exclude: ExcludeSet::default(),
    };
    config.mtu = 1280;
    let mut sender = honk_netstack::Stack::new(config, now);
    let mut output = [0; 1280];
    let first = sender
        .udp_send_from(source, destination, payload, &mut output)
        .unwrap();
    let mut packets = vec![output[..first].to_vec()];
    while let Some(length) = sender.poll_transmit(now, &mut output) {
        packets.push(output[..length].to_vec());
    }
    packets
}

#[test]
fn owned_reassembly_bytes_outlive_initializer_pool_and_stack_without_copy() {
    let budget = MemoryBudget::new(32 << 20);
    let (scope, owner) = scope(&budget);
    let source = "192.0.2.10:41000".parse().unwrap();
    let destination = "198.51.100.1:443".parse().unwrap();
    let body = vec![0x5a; 4000];
    let now = Instant::now();
    let mut completed = None;
    for packet in fragments(source, destination, &body) {
        match scope.receive(&packet, now) {
            Rx::Consumed => {}
            Rx::TransparentOwned {
                packet, payload, ..
            } => completed = Some((packet, payload)),
            other => panic!("unexpected reassembly result {other:?}"),
        }
    }
    let (packet, payload) = completed.unwrap();
    let packet_bytes = packet.len();
    let original = packet[payload.clone()].as_ptr();
    let data = FundedDatagram::from_packet(packet, payload, &budget).unwrap();
    let pool = Arc::new(
        UdpEndpointPool::with_packet_reply_factory(
            (1, None),
            Arc::new(Replies(Arc::from([
                PacketRealm::singleton(scope.clone()).unwrap()
            ]))),
            Arc::clone(&budget),
        )
        .unwrap(),
    );
    let (removed, mut removals) = mpsc::channel(1);
    pool.set_remove_sink(removed);
    let stats = crate::stats::StatsManager::new();
    let EndpointReservation::Initializing(lease) = pool.reserve_payload_or_enqueue_at(
        scope.scope(),
        source,
        destination,
        DatagramPayload::Funded(data),
        None,
        crate::ebpf::UdpFlowOwner::packet(),
        pool.initialization_epoch(),
        Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap(),
        super::super::super::udp_endpoint::queue_now(),
        &stats,
        None,
    ) else {
        panic!("owned packet admission refused")
    };
    let retained = lease.first_payload();
    assert_eq!(retained.as_ptr(), original);
    drop(lease);
    pool.finish_removal(&removals.try_recv().unwrap(), true);
    drop(pool);
    drop(owner);
    drop(scope);
    assert_eq!(retained.as_ref(), body);
    assert!(budget.used() >= packet_bytes);
    let clone = retained.clone();
    drop(retained);
    assert!(budget.used() >= packet_bytes);
    drop(clone);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn fragmented_packet_udp_reaches_real_outbound_and_returns_every_byte() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = upstream.local_addr().unwrap();
        let source = "192.0.2.10:41000".parse().unwrap();
        let body: Vec<u8> = (0..4000).map(|index| (index % 251) as u8).collect();
        let budget = MemoryBudget::new(32 << 20);
        let (scope, scope_owner) = scope(&budget);
        let (plane, _health) = local_plane().await;
        let projection = plane.dns_controller.routing_projection();
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 1)
            .await
            .unwrap();
        let now = Instant::now();
        for packet in fragments(source, destination, &body) {
            let result = endpoints
                .receive_with_source(scope.scope(), &packet, now, false, |_, _| true)
                .unwrap();
            assert!(!result.qualified_rx);
        }
        let mut received = [0; 8192];
        let (length, peer) = upstream.recv_from(&mut received).await.unwrap();
        assert_eq!(&received[..length], body);
        upstream.send_to(&received[..length], peer).await.unwrap();
        let mut config = StackConfig::new([92; 32]);
        config.mode = Mode::Transparent {
            exclude: ExcludeSet::default(),
        };
        let mut receiver = honk_netstack::Stack::new(config, Instant::now());
        loop {
            let output = scope.next_output().await.unwrap();
            let result = receiver.receive(Instant::now(), output.packet());
            output.release();
            match result {
                Rx::Consumed => {}
                Rx::TransparentOwned {
                    src,
                    dst,
                    packet,
                    payload,
                    ..
                } => {
                    assert_eq!((src, dst), (destination, source));
                    assert_eq!(&packet[payload], body);
                    break;
                }
                other => panic!("unexpected reply fragment {other:?}"),
            }
        }
        let fragments = fragments(source, destination, &body);
        for (index, packet) in fragments.iter().enumerate() {
            let result = endpoints
                .receive_with_source(scope.scope(), packet, now, false, |_, _| true)
                .unwrap();
            let complete = index + 1 == fragments.len();
            assert_eq!(result.source.is_some(), complete);
            assert_eq!(result.qualified_rx, complete);
        }
        let (length, _) = upstream.recv_from(&mut received).await.unwrap();
        assert_eq!(&received[..length], body);
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
        drop(endpoints);
        drop(scope);
        projection.shutdown(Duration::from_secs(1)).await;
        drop(projection);
        assert_eq!(budget.used(), 0);
    })
    .await
    .expect("owned reassembly must traverse the actual UDP dispatcher");
}

#[tokio::test]
async fn admitted_udp_keeps_route_and_mode_after_publication() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let budget = MemoryBudget::new(32 << 20);
        let (scope, scope_owner) = scope(&budget);
        let (mut plane, _health) = local_plane().await;
        let mode = Arc::new(parking_lot::RwLock::new(crate::mode::ModeState::new(
            "Rule", "block",
        )));
        plane.set_mode_state(Arc::clone(&mode));
        let hold = {
            let native = crate::observe::test_support::attach(&mut plane).await;
            native.flows.set_recording(true);
            budget.reserve(budget.limit() - budget.used() - 64).unwrap()
        };
        let handle = plane.spawn_handle();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let source = "192.0.2.10:41000".parse().unwrap();
        let destination = upstream.local_addr().unwrap();
        let mut snapshot = handle
            .prepare_packet_routing_snapshot(
                Some(&scope),
                source,
                destination,
                "udp",
                0,
                None,
                None,
                (true, Some(&budget)),
            )
            .await
            .unwrap();
        {
            assert!(snapshot.decision.trace_overflow);
            drop(hold);
        }
        snapshot.admission_final = true;
        let admission = EndpointAdmission::new(snapshot, &budget).unwrap();
        let mut next = (*handle.published.load().config.clone()).clone();
        next.routing.default_outbound = "block".into();
        handle.published.update_for_test(|g| {
            g.router = Arc::new(crate::routing::Router::from_config(&next.routing).unwrap())
        });
        handle
            .published
            .update_for_test(|g| g.config = Arc::new(next));
        *mode.write() = crate::mode::ModeState::new("Global", "block");
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 1)
            .await
            .unwrap();
        let owner = tokio::spawn(owner.run());
        let mut packet = [0; 128];
        let length = wire::udp::emit_packet(&mut packet, source, destination, b"admitted").unwrap();
        endpoints
            .receive_admitted_with_source(
                scope.scope(),
                &packet[..length],
                Instant::now(),
                admission,
                false,
                |_, _| true,
            )
            .unwrap();
        assert!(endpoints.retains(scope.scope(), source, destination, 17));
        assert!(!endpoints.retains(ScopeId::HOST, source, destination, 17));
        assert!(!endpoints.retains(scope.scope(), destination, source, 17));
        let mut bytes = [0; 32];
        let (length, _) = upstream.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], b"admitted");
        endpoints.shutdown().await.unwrap();
        assert!(!endpoints.retains(scope.scope(), source, destination, 17));
        owner.await.unwrap().unwrap();
    })
    .await
    .expect("delayed UDP must retain its admitted execution");
}

#[tokio::test]
async fn queued_udp_owner_is_exactly_retired_on_close_and_not_created_on_queue_refusal() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let budget = MemoryBudget::new(32 << 20);
        let (scope, scope_owner) = scope(&budget);
        let (plane, _health) = local_plane().await;
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 1)
            .await
            .unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = upstream.local_addr().unwrap();
        let source = "192.0.2.10:41000".parse().unwrap();
        let mut packet = [0; 128];
        let length = wire::udp::emit_packet(&mut packet, source, destination, b"queued").unwrap();
        let producers: Vec<_> = (0..INGRESS_CAPACITY)
            .map(|_| endpoints.sender.try_reserve().unwrap())
            .collect();
        let mut validated = false;
        let error = endpoints
            .receive_with_source(
                scope.scope(),
                &packet[..length],
                Instant::now(),
                false,
                |_, _| {
                    validated = true;
                    true
                },
            )
            .unwrap_err();
        assert!(validated);
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(!endpoints.retains(scope.scope(), source, destination, 17));
        drop(producers);
        endpoints
            .receive(scope.scope(), &packet[..length], Instant::now())
            .unwrap();
        assert!(endpoints.retains(scope.scope(), source, destination, 17));
        endpoints.close();
        assert!(endpoints.retains(scope.scope(), source, destination, 17));
        endpoints.shutdown().await.unwrap();
        assert!(!endpoints.retains(scope.scope(), source, destination, 17));
        owner.run().await.unwrap();
    })
    .await
    .expect("closing queued UDP joins the original lease retirement");
}

#[tokio::test]
async fn admitted_udp_keeps_route_after_fact_withdrawal() {
    use crate::dns::projection::{ProjectionObservation, RoutingProjectionSnapshot};
    use honk_outbound::alive::IpVersion;

    tokio::time::timeout(Duration::from_secs(15), async {
        let budget = MemoryBudget::new(32 << 20);
        let (scope, scope_owner) = scope(&budget);
        let config = honk_config::parser::parse_dae_config(
            "routing { domain(suffix: admitted.test) -> direct\n fallback: block }",
        )
        .unwrap();
        let (plane, _health) = local_plane_with(|current| current.routing = config.routing).await;
        let projection = plane.dns_controller.routing_projection();
        let current = {
            let router = plane.published.load().router.clone();
            let generation = plane.published.load().generation.checked_add(1).unwrap();
            let current = Arc::new(RoutingProjectionSnapshot::new(generation, router));
            plane
                .published
                .update_for_test(|g| g.generation = generation);
            plane
                .dns_controller
                .prepare_projection_publication()
                .commit(Arc::clone(&current), None);
            current
        };
        let handle = plane.spawn_handle();
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 1)
            .await
            .unwrap();
        let owner = tokio::spawn(owner.run());
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let source = "192.0.2.10:41000".parse().unwrap();
        let destination = upstream.local_addr().unwrap();
        projection.submit(
            Arc::clone(&current),
            ProjectionObservation::Positive {
                domain: "admitted.test",
                family: IpVersion::V4,
                ips: &[destination.ip()],
                expires_at: tokio::time::Instant::now() + Duration::from_secs(30),
                source: Default::default(),
            },
        );
        let mut snapshot = handle
            .prepare_packet_routing_snapshot(
                Some(&scope),
                source,
                destination,
                "udp",
                0,
                None,
                None,
                (false, None),
            )
            .await
            .unwrap();
        assert_eq!(snapshot.decision.outbound, "direct");
        snapshot.admission_final = true;
        let admission = EndpointAdmission::new(snapshot, &budget).unwrap();
        projection.submit(
            current,
            ProjectionObservation::Clear {
                domain: "admitted.test",
                family: IpVersion::V4,
            },
        );
        let fresh = handle
            .prepare_packet_routing_snapshot(
                Some(&scope),
                source,
                destination,
                "udp",
                0,
                None,
                None,
                (false, None),
            )
            .await
            .unwrap();
        assert_eq!(fresh.decision.outbound, "block");
        drop(fresh);
        let mut packet = [0; 128];
        let length = wire::udp::emit_packet(&mut packet, source, destination, b"admitted").unwrap();
        endpoints
            .receive_admitted_with_source(
                scope.scope(),
                &packet[..length],
                Instant::now(),
                admission,
                false,
                |_, _| true,
            )
            .unwrap();
        assert!(endpoints.retains(scope.scope(), source, destination, 17));
        let mut bytes = [0; 32];
        let (length, _) = upstream.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], b"admitted");
        endpoints.shutdown().await.unwrap();
        owner.await.unwrap().unwrap();
        drop(endpoints);
        drop(scope);
        projection.shutdown(Duration::from_secs(1)).await;
        drop(handle);
        drop(projection);
        assert_eq!(budget.used(), 0);
    })
    .await
    .expect("already committed UDP must not be re-decided after fact withdrawal");
}

#[cfg(all(feature = "embedded", target_os = "linux"))]
pub(in crate::control) mod unreachable {
    use super::*;
    use crate::control::netstack::OutputLease;
    use honk_outbound::util::{ProtectPolicy, SocketProtector};
    use std::cell::RefCell;
    use std::task::{Context, Waker};

    // Only substitute a send to this test's loopback peer. Keep the real selector,
    // protected socket, executor, queue admission, settlement and output ledger.
    struct Probe {
        peer: SocketAddr,
        reject: bool,
        registered: Option<u16>,
        errno: Option<i32>,
        calls: Vec<(&'static str, Vec<u8>)>,
        offered: usize,
    }
    thread_local! {
        static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
    }
    pub(in crate::control) fn reject_registration(
        candidate: &honk_outbound::proxy::direct::DirectUdpCandidate,
    ) -> bool {
        PROBE.with_borrow_mut(|p| {
            let Some(p) = p.as_mut().filter(|p| p.peer == candidate.target()) else {
                return false;
            };
            p.registered = Some(candidate.socket().local_addr().unwrap().port());
            p.reject
        })
    }
    pub(in crate::control) fn send_error(
        peer: SocketAddr,
        path: &'static str,
        data: &[&[u8]],
    ) -> Option<io::Error> {
        PROBE.with_borrow_mut(|p| {
            let p = p.as_mut().filter(|p| p.peer == peer)?;
            p.offered = data.len();
            p.calls.push((path, data[0].to_vec()));
            p.errno.map(io::Error::from_raw_os_error)
        })
    }
    fn probe<R>(f: impl FnOnce(&mut Probe) -> R) -> R {
        PROBE.with_borrow_mut(|p| f(p.as_mut().unwrap()))
    }
    struct Protect;
    impl SocketProtector for Protect {
        fn protect(&self, _: std::os::fd::RawFd) -> io::Result<()> {
            Ok(())
        }
    }
    struct Fixture {
        poll: honk_io::epoll::Poller,
        ep: PacketEndpoints,
        owner: PacketEndpointOwner,
        scope: PacketScope,
        driver: PacketDriver,
        budget: Arc<MemoryBudget>,
        server: UdpSocket,
        src: SocketAddr,
        dst: SocketAddr,
        published: crate::control::PublishedGenerationHandle,
        tracker: Arc<crate::connection_tracker::ConnectionTracker>,
        flags: crate::mode::DatapathFlagsHandle,
        commands: mpsc::Sender<crate::control::ControlCommand>,
    }
    impl Fixture {
        async fn new(v6: bool, route: &str) -> Self {
            let budget = MemoryBudget::new(24 << 20);
            let (scope, owner) = scope(&budget);
            let server = UdpSocket::bind(if v6 { "[::1]:0" } else { "127.0.0.1:0" })
                .await
                .unwrap();
            let dst = server.local_addr().unwrap();
            let (mut plane, _health) = local_plane_with(|cfg| {
                if route == "dns" {
                    cfg.dns.upstream = vec![honk_config::dns::DnsUpstream {
                        name: "loopback".into(),
                        address: dst.to_string(),
                        protocol: honk_config::types::DnsProtocol::Udp,
                        tls_server_name: None,
                        outbound: None,
                    }];
                    cfg.dns.routing.fallback = "loopback".into();
                }
                cfg.groups[0].nodes.truncate(1);
                cfg.routing.default_outbound = if route == "group" {
                    "packet-control"
                } else {
                    "direct"
                }
                .into();
                if route == "sniff" {
                    cfg.global.dial_mode = "domain".into();
                }
            })
            .await;
            plane.resource_budget = crate::control::ResourceBudget::for_nofile(8192);
            let tracker = plane.connection_tracker.clone();
            let mode = Arc::new(parking_lot::RwLock::new(crate::mode::ModeState::new(
                "Rule", "",
            )));
            plane.set_mode_state(mode);
            let flags = plane.ensure_datapath_flags_coordinator().unwrap();
            let published = plane.published();
            let commands = plane.command_sender();
            let idle = ReplyIdle {
                unreplied: Duration::from_secs(10),
                replied: Duration::from_secs(30),
            };
            let (ep, mut owner, mut drivers) = PacketEndpoints::start_bare(
                &mut Some(plane),
                &mut None,
                (scope.clone(), owner),
                (8, idle),
                Arc::from([]),
            )
            .await
            .unwrap();
            let poll = drivers[0].bind_bare(&budget);
            owner.bare_ready().await.unwrap();
            ep.capture_ready().unwrap();
            let src = if v6 {
                "[2001:db8::10]:41000"
            } else {
                "192.0.2.10:41000"
            }
            .parse()
            .unwrap();
            PROBE.replace(Some(Probe {
                peer: dst,
                reject: route == "reject",
                registered: None,
                offered: 0,
                errno: None,
                calls: vec![],
            }));
            Self {
                ep,
                owner,
                poll,
                scope,
                driver: drivers.pop().unwrap(),
                budget,
                server,
                src,
                dst,
                published,
                tracker,
                flags,
                commands,
            }
        }
        fn packet(&self, payload: &[u8], id: u16) -> Vec<u8> {
            let mut pkt = vec![0; payload.len() + 64];
            let n = wire::udp::emit_packet(&mut pkt, self.src, self.dst, payload).unwrap();
            pkt.truncate(n);
            if self.src.is_ipv6() {
                pkt.splice(40..40, [17, 0, 0, 0, 0, 0, 0, 0]);
                pkt[6] = 60;
                pkt[2..4].copy_from_slice(&id.to_be_bytes());
                pkt[4..6].copy_from_slice(&((n - 32) as u16).to_be_bytes());
            } else {
                pkt.splice(20..20, [1, 1, 0, 0]);
                pkt[0] = 0x46;
                pkt[2..4].copy_from_slice(&((n + 4) as u16).to_be_bytes());
                pkt[4..6].copy_from_slice(&id.to_be_bytes());
                pkt[10..12].fill(0);
                let sum = wire::checksum::checksum(&pkt[..24]);
                pkt[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            pkt
        }
        fn receive(&mut self, bytes: &[u8]) {
            let mut pump = bytes.to_vec();
            self.ep
                .receive_local_tun_on(&mut self.driver, &pump, RxMeta::VERIFY, Instant::now())
                .unwrap();
            pump.fill(0xaa);
        }
        fn turn(&mut self) {
            let mut cx = Context::from_waker(Waker::noop());
            self.driver.poll_worker(&self.poll, &mut cx, Instant::now());
        }
        fn output(&mut self) -> Option<OutputLease> {
            self.turn();
            self.driver
                .take_output(&mut Context::from_waker(Waker::noop()))
        }
        async fn sent(&mut self, count: usize) {
            while probe(|p| p.calls.len()) < count {
                self.turn();
                tokio::task::yield_now().await;
            }
        }
        async fn settled(&mut self) {
            while self
                .ep
                .shared
                .udp_pool
                .contains(self.scope.scope(), self.src, self.dst, None)
            {
                self.turn();
                tokio::task::yield_now().await;
            }
            self.turn();
        }
        fn check(&mut self, original: &[u8]) {
            let output = self
                .output()
                .expect("missing ICMP for failed direct UDP head");
            assert_eq!(output.class(), honk_datapath::buffer::TxClass::Control);
            assert_eq!(output.flow_id(), None);
            assert_eq!(output.transmit().csum, honk_netstack::TxCsum::Full);
            assert_eq!(output.transmit().gso, None);
            let ip = wire::parse_ip(output.packet()).unwrap();
            assert_eq!((ip.src, ip.dst), (self.dst.ip(), self.src.ip()));
            let msg = &output.packet()[ip.payload];
            assert_eq!(
                (ip.proto, msg[0], msg[1]),
                if ip.src.is_ipv6() {
                    (58, 1, 3)
                } else {
                    (1, 3, 1)
                }
            );
            let err = wire::icmp::parse(ip.src, ip.dst, msg).unwrap().unwrap();
            let quote = &msg[err.quoted];
            assert_eq!(quote, original, "wrong datagram quoted");
            let inner = wire::parse_ip(quote).unwrap();
            let udp = &quote[inner.payload];
            assert_eq!(udp[..2], self.src.port().to_be_bytes());
            assert_eq!(udp[2..4], self.dst.port().to_be_bytes());
            assert_eq!(udp[4..6], (udp.len() as u16).to_be_bytes());
            assert!(wire::udp::verify_checksum(inner.src, inner.dst, udp));
            output.release();
        }
        async fn finish(mut self) {
            assert!(self.output().is_none(), "unexpected ICMP output");
            PROBE.take();
            self.ep.close();
            let mut join = std::pin::pin!(self.owner.run());
            std::future::poll_fn(|cx| {
                self.driver.service(cx, Instant::now());
                join.as_mut().poll(cx)
            })
            .await
            .unwrap();
            drop((self.ep, self.scope, self.driver, self.published, self.poll));
            assert_eq!(self.budget.used(), 0);
        }
    }
    const LIMIT: Duration = Duration::from_secs(10);
    fn child(name: &str) -> bool {
        if crate::test_support::run_exact_in_child(
            "HONK_UDP_ICMP_CHILD",
            &format!("control::packet_endpoint::tests::udp::unreachable::{name}"),
        ) {
            return true;
        }
        ProtectPolicy::Active(Arc::new(Protect)).install(None, false);
        false
    }

    #[tokio::test]
    async fn bare_udp_icmp_wire() {
        if child("bare_udp_icmp_wire") {
            return;
        }
        for route in ["queue", "reject", "sniff"] {
            for v6 in [false, true] {
                for errno in [
                    libc::ENETUNREACH,
                    libc::EHOSTUNREACH,
                    libc::ENETDOWN,
                    libc::EHOSTDOWN,
                ] {
                    tokio::time::timeout(LIMIT, async {
                        let mut f = Fixture::new(v6, route).await;
                        probe(|p| p.errno = Some(errno));
                        let packet = f.packet(b"datagram", 0x4532);
                        f.receive(&packet);
                        f.sent(1).await;
                        f.settled().await;
                        let path = if route == "queue" {
                            "queue_direct"
                        } else {
                            "flow_driver"
                        };
                        assert_eq!(probe(|p| p.calls.clone()), [(path, b"datagram".to_vec())]);
                        assert_eq!(probe(|p| p.registered.is_some()), route != "sniff");
                        f.check(&packet);
                        let stats = f.ep.shared.stats.snapshot();
                        assert_eq!((stats["direct"].tx_bytes, stats["direct"].rx_bytes), (0, 0));
                        assert_eq!(f.ep.shared.stats.udp_snapshot().first_send_failures, 1);
                        f.finish().await;
                    })
                    .await
                    .unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn bare_udp_icmp_hot() {
        if child("bare_udp_icmp_hot") {
            return;
        }
        for route in ["queue", "reject", "sniff"] {
            for v6 in [false, true] {
                tokio::time::timeout(LIMIT, async {
                    let mut f = Fixture::new(v6, route).await;
                    f.receive(&f.packet(b"first", 1));
                    f.sent(1).await;
                    let mut buf = [0; 128];
                    let (n, peer) = f.server.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], b"first");
                    if route != "sniff" {
                        assert_eq!(probe(|p| p.registered), Some(peer.port()));
                    }
                    assert!(f.output().is_none());
                    probe(|p| p.errno = Some(libc::EHOSTUNREACH));
                    let second = f.packet(b"different second", 2);
                    f.receive(&second);
                    f.sent(2).await;
                    f.settled().await;
                    assert_eq!(probe(|p| p.calls[1].1.clone()), b"different second");
                    f.check(&second);
                    let stats = f.ep.shared.stats.snapshot();
                    assert_eq!((stats["direct"].tx_bytes, stats["direct"].rx_bytes), (5, 0));
                    assert_eq!(f.ep.shared.stats.udp_snapshot().first_send_failures, 0);
                    f.finish().await;
                })
                .await
                .unwrap();
            }
        }
    }

    #[tokio::test]
    async fn bare_udp_icmp_exclusions() {
        if child("bare_udp_icmp_exclusions") {
            return;
        }
        tokio::time::timeout(LIMIT, async {
            for route in ["queue", "reject"] {
                for errno in [
                    libc::EAGAIN,
                    libc::EINTR,
                    libc::ENOBUFS,
                    libc::ENFILE,
                    libc::EMFILE,
                    libc::ENOMEM,
                    libc::EACCES,
                    libc::EPERM,
                    libc::EINVAL,
                    libc::EADDRNOTAVAIL,
                    libc::EAFNOSUPPORT,
                    libc::EMSGSIZE,
                    libc::ETIMEDOUT,
                    libc::ECANCELED,
                    libc::EIO,
                    libc::ENOPROTOOPT,
                    libc::EOPNOTSUPP,
                    libc::ECONNREFUSED,
                ] {
                    let mut f = Fixture::new(false, route).await;
                    probe(|p| p.errno = Some(errno));
                    f.receive(&f.packet(b"local error", 1));
                    f.sent(1).await;
                    if route != "queue"
                        || !matches!(errno, libc::EAGAIN | libc::EINTR | libc::ENOBUFS)
                    {
                        f.settled().await;
                    }
                    f.finish().await;
                }
            }
            // Group selecting Direct must not emit ICMP.
            for reject in [false, true] {
                let mut f = Fixture::new(false, "group").await;
                probe(|p| {
                    p.reject = reject;
                    p.errno = Some(libc::ENETUNREACH);
                });
                f.receive(&f.packet(b"indirect", 1));
                f.sent(1).await;
                f.settled().await;
                assert_eq!(
                    probe(|p| p.calls[0].0),
                    if reject {
                        "flow_driver"
                    } else {
                        "queue_direct"
                    }
                );
                assert!(probe(|p| p.registered.is_some()));
                assert!(f.output().is_none());
                f.finish().await;
            }
            // Fragmented or GSO-split packets without an original frame must not emit ICMP.
            for route in ["queue", "reject"] {
                for split in [false, true] {
                    let mut f = Fixture::new(false, route).await;
                    probe(|p| p.errno = Some(libc::ENETUNREACH));
                    let data = vec![0x35; 3000];
                    if split {
                        let meta = RxMeta {
                            gso: Some(honk_netstack::GsoRx {
                                kind: honk_netstack::GsoKind::UdpL4,
                                size: 1000,
                            }),
                            ..RxMeta::VERIFY
                        };
                        f.ep.receive_local_tun_on(
                            &mut f.driver,
                            &packet(f.src, f.dst, 0, &data),
                            meta,
                            Instant::now(),
                        )
                        .unwrap();
                    } else {
                        let parts = fragments(f.src, f.dst, &data);
                        assert!(parts.len() > 1);
                        for part in parts.iter().rev() {
                            f.receive(part);
                        }
                    }
                    f.sent(1).await;
                    f.settled().await;
                    assert_eq!(
                        probe(|p| p.calls[0].1.len()),
                        if split { 1000 } else { 3000 }
                    );
                    f.finish().await;
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_udp_icmp_credit_and_limiter() {
        if child("bare_udp_icmp_credit_and_limiter") {
            return;
        }
        tokio::time::timeout(LIMIT, async {
            for route in ["queue", "reject"] {
                let mut f = Fixture::new(false, route).await;
                let mut held = Vec::new();
                probe(|p| p.errno = Some(libc::ENETUNREACH));
                for id in 1..=9 {
                    f.src.set_port(41000 + id);
                    let pkt = f.packet(b"rate", id);
                    f.receive(&pkt);
                    f.sent(usize::from(id)).await;
                    f.settled().await;
                    match id {
                        1 | 2 => held.push(f.output().expect("paid control frame")),
                        3 => {
                            assert!(f.output().is_none(), "no control credit");
                            held.clear();
                        }
                        4..=7 => f.check(&pkt),
                        _ => assert!(f.output().is_none(), "per-source burst exceeded six"),
                    }
                }
                // Suppression must release the reservation for the next source.
                f.src = "192.0.2.12:43000".parse().unwrap();
                let pkt = f.packet(b"after", 10);
                f.receive(&pkt);
                f.sent(10).await;
                f.settled().await;
                f.check(&pkt);
                f.finish().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_udp_ready_routing_identity() {
        if child("bare_udp_ready_routing_identity") {
            return;
        }
        tokio::time::timeout(LIMIT, async {
            for (route, path) in [("queue", "queue_direct"), ("reject", "flow_driver")] {
                for change in ["reload", "diagnostics", "target", "aba", "app"] {
                    let mut f = Fixture::new(false, route).await;
                    f.flags
                        .set_global_selection("a".repeat(65536))
                        .await
                        .unwrap();
                    f.flags.set_mode("Direct").await.unwrap();
                    if change == "app" {
                        f.tracker
                            .app_routes
                            .replace(
                                Some(crate::control::AppRoutingPolicy {
                                    unknown_uid: crate::control::AppAction::Direct,
                                    ..Default::default()
                                }),
                                None,
                            )
                            .await
                            .unwrap();
                    }
                    f.receive(&f.packet(b"first", 1));
                    f.sent(1).await;
                    let mut buf = [0; 16];
                    let (n, peer) = f.server.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], b"first");
                    let endpoint = || {
                        f.ep.shared
                            .udp_pool
                            .get(f.scope.scope(), f.src, f.dst)
                            .unwrap()
                    };
                    let ready = Arc::downgrade(&endpoint());
                    let cap = f.ep.shared.udp_pool.live_cap.as_ref().unwrap().clone();
                    assert_eq!(cap.limit(), 6 << 20);
                    assert!((1..=cap.limit()).contains(&cap.used()));
                    assert!(f.budget.used() <= f.budget.limit());
                    match change {
                        "reload" => {
                            let old = f.published.load();
                            let generation = Arc::downgrade(&old);
                            let router = Arc::downgrade(&old.router);
                            let config = Arc::downgrade(&old.config);
                            let mut next = (*old.config).clone();
                            drop(old);
                            next.routing = honk_config::parser::parse_dae_config(
                                "routing { l4proto(udp) -> direct\n fallback: block }",
                            )
                            .unwrap()
                            .routing;
                            // Rotate the DNS projection too: it owns the bootstrap router.
                            let (result, reply) = tokio::sync::oneshot::channel();
                            f.commands
                                .send(crate::control::ControlCommand::ReloadConfig {
                                    request_id: 1,
                                    config: Box::new(next),
                                    diagnostics: Vec::new(),
                                    sources: None,
                                    expected_group_revision: None,
                                    result,
                                })
                                .await
                                .unwrap();
                            let outcome = reply.await.unwrap().outcome;
                            assert!(
                                matches!(outcome, crate::control::ReloadOutcome::Committed { .. }),
                                "{outcome:?}"
                            );
                            assert!(
                                generation.upgrade().is_none(),
                                "old publication pinned by {path}"
                            );
                            assert!(router.upgrade().is_none(), "old router pinned by {path}");
                            assert!(config.upgrade().is_none(), "old config pinned by {path}");
                        }
                        "diagnostics" => f
                            .published
                            .update_for_test(|g| g.diagnostics = Arc::default()),
                        "target" => f
                            .flags
                            .set_global_selection("b".repeat(65536))
                            .await
                            .unwrap(),
                        "aba" | "app" => {
                            f.flags.set_mode("Global").await.unwrap();
                            f.flags.set_mode("Direct").await.unwrap();
                        }
                        _ => unreachable!(),
                    }
                    assert!(Arc::ptr_eq(&ready.upgrade().unwrap(), &endpoint()));
                    f.receive(&f.packet(b"second", 2));
                    f.sent(2).await;
                    let (n, same) = f.server.recv_from(&mut buf).await.unwrap();
                    assert_eq!((same, &buf[..n]), (peer, b"second".as_slice()));
                    f.server.send_to(b"reply", peer).await.unwrap();
                    loop {
                        f.turn();
                        if let Some(out) = f.output() {
                            assert_eq!(wire_reply_payload(out.packet(), f.src, f.dst), b"reply");
                            out.release();
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                    probe(|p| p.errno = Some(libc::EHOSTUNREACH));
                    let failed = f.packet(b"failed", 3);
                    f.receive(&failed);
                    f.sent(3).await;
                    f.settled().await;
                    assert_eq!(
                        probe(|p| p.calls.iter().map(|c| c.0).collect::<Vec<_>>()),
                        [path; 3]
                    );
                    if matches!(change, "diagnostics" | "app") {
                        f.check(&failed);
                    } else {
                        assert!(f.output().is_none(), "obsolete {change} on {path}");
                    }
                    f.finish().await;
                    assert_eq!(cap.used(), 0);
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_udp_icmp_fences() {
        if child("bare_udp_icmp_fences") {
            return;
        }
        tokio::time::timeout(LIMIT, async {
            for route in ["queue", "reject"] {
                for fence in ["network", "routing", "policy", "mode", "closed", "retired"] {
                    let mut f = Fixture::new(false, route).await;
                    f.receive(&f.packet(b"accepted", 1));
                    f.sent(1).await;
                    assert_eq!(f.server.recv(&mut [0; 16]).await.unwrap(), 8);
                    let pool = &f.ep.shared.udp_pool;
                    let endpoint = pool.get(f.scope.scope(), f.src, f.dst).unwrap();
                    probe(|p| p.errno = Some(libc::ENETUNREACH));
                    if fence == "policy" {
                        f.tracker
                            .app_routes
                            .replace(Some(Default::default()), None)
                            .await
                            .unwrap();
                    }
                    f.receive(&f.packet(b"queued", 2));
                    match fence {
                        "network" => {
                            honk_outbound::util::advance_network_epoch();
                        }
                        "routing" => f.published.update_for_test(|g| g.generation += 1),
                        "policy" => (),
                        "mode" => f.flags.set_mode("Direct").await.unwrap(),
                        "closed" => f.scope.close_admission(),
                        "retired" => endpoint.kill(true),
                        _ => unreachable!(),
                    }
                    drop(endpoint);
                    if fence != "retired" {
                        f.sent(2).await;
                    }
                    f.settled().await;
                    assert!(f.output().is_none(), "obsolete {fence} on {route}");
                    f.finish().await;
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_udp_icmp_protection() {
        if child("bare_udp_icmp_protection") {
            return;
        }
        struct Deny(std::sync::atomic::AtomicUsize);
        impl SocketProtector for Deny {
            fn protect(&self, _: std::os::fd::RawFd) -> io::Result<()> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::from_raw_os_error(libc::ENETUNREACH))
            }
        }
        tokio::time::timeout(LIMIT, async {
            for disabled in [false, true] {
                for route in ["queue", "sniff"] {
                    let mut f = Fixture::new(disabled, route).await;
                    let deny = Arc::new(Deny(0.into()));
                    ProtectPolicy::Active(deny.clone()).install(None, disabled);
                    if !disabled {
                        // A non-loopback target reaches protect before socket bind or send.
                        f.dst = "192.0.2.11:443".parse().unwrap();
                    }
                    probe(|p| {
                        p.peer = f.dst;
                        p.errno = Some(libc::ENETUNREACH);
                    });
                    f.receive(&f.packet(b"policy", 1));
                    assert!(
                        f.ep.shared
                            .udp_pool
                            .contains(f.scope.scope(), f.src, f.dst, None)
                    );
                    f.settled().await;
                    assert_eq!(deny.0.load(Ordering::Relaxed), usize::from(!disabled));
                    assert!(probe(|p| p.calls.is_empty()));
                    f.finish().await;
                    ProtectPolicy::Active(Arc::new(Protect)).install(None, false);
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_udp_icmp_dns_and_app() {
        if child("bare_udp_icmp_dns_and_app") {
            return;
        }
        tokio::time::timeout(LIMIT, async {
            let mut f = Fixture::new(false, "dns").await;
            let query = dns_query_payload();
            f.dst.set_port(53);
            probe(|p| {
                p.peer = f.dst;
                p.errno = Some(libc::ENETUNREACH);
            });
            f.receive(&f.packet(&query, 1));
            let mut response = [0; 1024];
            let (n, peer) = f.server.recv_from(&mut response).await.unwrap();
            let observed = honk_dns::wire::parse_dns_question(&response[..n]);
            assert_eq!(observed, Some(("a.com".to_owned(), 1)));
            response[2] = 0x81;
            response[3] = 0x80;
            f.server.send_to(&response[..n], peer).await.unwrap();
            let answer = loop {
                f.turn();
                if let Some(out) = f.output() {
                    break out;
                }
                tokio::task::yield_now().await;
            };
            assert_eq!(
                &wire_reply_payload(answer.packet(), f.src, f.dst)[..2],
                &query[..2]
            );
            answer.release();
            assert!(probe(|p| p.calls.is_empty()));
            f.finish().await;
            let mut f = Fixture::new(false, "group").await;
            f.tracker
                .app_routes
                .replace(
                    Some(crate::control::AppRoutingPolicy {
                        unknown_uid: crate::control::AppAction::Direct,
                        ..Default::default()
                    }),
                    None,
                )
                .await
                .unwrap();
            probe(|p| p.errno = Some(libc::EHOSTDOWN));
            let pkt = f.packet(b"app", 2);
            f.receive(&pkt);
            f.sent(1).await;
            f.settled().await;
            f.check(&pkt);
            f.finish().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_udp_icmp_special_and_batch_head() {
        if child("bare_udp_icmp_special_and_batch_head") {
            return;
        }
        tokio::time::timeout(LIMIT, async {
            let mut f = Fixture::new(false, "queue").await;
            let pkt = f.packet(b"head", 1);
            let special = packet("0.0.0.0:41000".parse().unwrap(), f.dst, 0, b"special");
            let refuse = |original: &[u8], scope, binding| {
                f.scope.udp_refuse(
                    scope,
                    binding,
                    honk_outbound::util::current_network_epoch(),
                    original,
                    honk_netstack::UdpRefuse::HostUnreachable,
                    &f.ep.shared.shutdown,
                )
            };
            refuse(&special, f.scope.scope(), f.scope.binding());
            refuse(&pkt, ScopeId::HOST, f.scope.binding());
            refuse(&pkt, f.scope.scope(), f.scope.binding() + 2);
            assert!(f.output().is_none());
            probe(|p| p.errno = Some(libc::ENETUNREACH));
            f.receive(&pkt);
            f.receive(&f.packet(b"tail", 2));
            f.sent(1).await;
            f.settled().await;
            let actual = probe(|p| p.calls.clone());
            assert_eq!(actual, [("queue_direct", b"head".to_vec())]);
            assert_eq!(probe(|p| p.offered), 2);
            f.check(&pkt);
            f.finish().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_udp_icmp_gso() {
        if child("bare_udp_icmp_gso") {
            return;
        }
        tokio::time::timeout(LIMIT, async {
            let mut f = Fixture::new(false, "queue").await;
            f.receive(&f.packet(b"head", 1));
            f.receive(&f.packet(b"tail", 2));
            f.sent(1).await;
            assert_eq!(probe(|p| (p.calls[0].0, p.offered)), ("queue_direct", 2));
            let mut buf = [0; 64];
            for expected in [b"head", b"tail"] {
                let n = f.server.recv(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], expected);
            }
            let kind = f.server.try_recv(&mut buf).unwrap_err().kind();
            assert_eq!(kind, io::ErrorKind::WouldBlock);
            let stats = f.ep.shared.stats.snapshot();
            assert_eq!((stats["direct"].tx_bytes, stats["direct"].rx_bytes), (8, 0));
            f.finish().await;
        })
        .await
        .unwrap();
    }
}

#[cfg(target_os = "linux")]
mod plain {
    use super::*;
    use crate::control::netstack::capture_tun_realm;
    use honk_io::epoll::Poller;
    use honk_netstack::{CongestionControl, Csum, GsoKind, GsoRx, TxCaps};

    struct Plain {
        ep: PacketEndpoints,
        ingress: PacketEndpoints,
        owner: PacketEndpointOwner,
        driver: PacketDriver,
        cold: mpsc::Receiver<QueuedInitializer>,
        dns: mpsc::Receiver<Work>,
        _floor: Option<MemoryReservation>,
        _poller: Poller,
        _health: TcpListener,
    }

    impl Plain {
        async fn new() -> Self {
            let budget = MemoryBudget::new(CAPTURE_MEMORY);
            let (realm, owners) = capture_tun_realm(
                1280,
                1,
                TxCaps {
                    uso4: true,
                    ..TxCaps::NONE
                },
                CongestionControl::Cubic,
                &budget,
            )
            .unwrap();
            let gate = Arc::new(AtomicBool::new(false));
            realm.install_admission_fence(gate.clone()).unwrap();
            let (plane, health) = local_plane().await;
            let id = realm.scope();
            let (ep, mut owner, mut drivers) =
                PacketEndpoints::start_driven(plane, vec![(realm, owners)], 4, None, id)
                    .await
                    .unwrap();
            let mut driver = drivers.pop().unwrap();
            let floor = Some(driver.make_local_tun(1).unwrap());
            let poll = Poller::new(&budget, 1).unwrap();
            driver.bind_worker_epoll(poll.fd.clone(), 0, None).unwrap();
            service_until_ready(&mut driver, &mut owner).await;
            gate.store(true, Ordering::Release);
            ep.capture_ready().unwrap();
            let (initializers, cold) = mpsc::channel(4);
            let (sender, dns) = mpsc::channel(4);
            let ingress = PacketEndpoints {
                shared: ep.shared.clone(),
                sender,
                initializers,
            };
            Self {
                ep,
                ingress,
                owner,
                driver,
                cold,
                dns,
                _floor: floor,
                _poller: poll,
                _health: health,
            }
        }

        fn split(&mut self, src: SocketAddr, dst: SocketAddr) -> PacketReceive {
            let mut bytes = packet(src, dst, 0, b"abcDEFx");
            bytes[26..28].fill(0);
            let meta = RxMeta {
                csum: Csum::Partial {
                    start: 20,
                    offset: 6,
                },
                gso: Some(GsoRx {
                    kind: GsoKind::UdpL4,
                    size: 3,
                }),
            };
            let now = Instant::now();
            let (rx, received, mut work) = self
                .driver
                .receive_tun_local(&bytes, meta, now, now)
                .unwrap();
            assert!(matches!(rx, Rx::TransparentSplit { .. }));
            assert!(work.is_none(), "standalone split took an eager source hold");
            self.ingress
                .dispatch_received::<true>(
                    self.driver.owner_scope(),
                    &bytes,
                    rx,
                    received,
                    &mut work,
                    None,
                    None,
                    None,
                )
                .unwrap()
        }

        async fn finish(mut self) {
            let budget = self.driver.owner_scope().budget();
            self.ep.close();
            let join = poll_fn(|cx| self.owner.poll_join_plane(cx));
            let (_, result) =
                tokio::time::timeout(Duration::from_secs(5), drive_close(&mut self.driver, join))
                    .await
                    .unwrap();
            result.unwrap();
            drop(self);
            assert_eq!(budget.used(), 0);
        }
    }

    #[tokio::test]
    async fn r1_plain_hits_borrow_but_dns_and_miss_hold() {
        let mut f = Plain::new().await;
        let scope = f.driver.owner_scope().clone();
        let src: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let [dst, dns] = ["198.51.100.1:443", "198.51.100.53:53"].map(|s| s.parse().unwrap());
        assert!(f.split(src, dst).taken_over);
        let mut lease = f.cold.try_recv().unwrap().lease;
        assert_eq!(lease.packet_source().unwrap().plain_client(), Some(src));
        assert_eq!(&*lease.first_payload(), b"abc");
        let mut queue = lease.take_queue_receiver().unwrap();
        assert_eq!(queue.try_recv().unwrap().payload(), b"DEF");
        assert_eq!(queue.try_recv().unwrap().payload(), b"x");
        let mut endpoint = loopback_endpoint(dst).await;
        endpoint
            .bind_packet_source(lease.packet_source().cloned())
            .unwrap();
        assert!(lease.commit_ready(Arc::new(endpoint)));
        drop(lease);
        assert!(scope.retains_source(src.ip()));
        let now = Instant::now();
        let body = packet(src, dst, 0, b"hot");
        let (rx, received, mut work) = f
            .driver
            .receive_tun_local(&body, RxMeta::VERIFY, now, now)
            .unwrap();
        assert!(work.is_none(), "Ready hit acquired SourceWork");
        let report = f
            .ingress
            .dispatch_received::<true>(&scope, &body, rx, received, &mut work, None, None, None)
            .unwrap();
        assert!(report.qualified_rx && report.taken_over);
        assert_eq!(queue.try_recv().unwrap().payload(), b"hot");
        assert!(f.split(src, dst).qualified_rx);
        let parts = [b"abc".as_slice(), b"DEF", b"x"];
        for part in parts {
            assert_eq!(queue.try_recv().unwrap().payload(), part);
        }
        assert!(f.cold.is_empty());
        let client: SocketAddr = "192.0.2.11:41111".parse().unwrap();
        assert!(f.split(client, dns).taken_over);
        for part in parts {
            assert!(scope.retains_source(client.ip()));
            let Work::Udp(d) = f.dns.try_recv().unwrap() else {
                panic!("not DNS")
            };
            assert_eq!(d.source_work.plain_client(), Some(client));
            assert_eq!(&*d.bytes, part);
        }
        assert!(!scope.retains_source(client.ip()));

        let cold = "198.51.100.2:443".parse().unwrap();
        let mut send = |target, bytes: &[u8]| {
            f.ingress
                .receive_local_tun_on(
                    &mut f.driver,
                    &packet(src, target, 0, bytes),
                    RxMeta::VERIFY,
                    Instant::now(),
                )
                .unwrap()
        };
        // Pause at the custody unlock, before closing replies or waking the worker.
        scope.begin_local_shutdown_for_test();
        assert!(scope.local_source_work(src).unwrap().is_none());
        assert!(!send(cold, b"cold").taken_over);
        assert!(!send(dns, b"dns").taken_over);
        assert!(f.cold.is_empty() && f.dns.is_empty());
        let hot = send(dst, b"after-parked-close");
        assert!(
            !hot.qualified_rx && !hot.taken_over && queue.is_empty(),
            "Ready admission bypassed parked.closing: {hot:?}"
        );
        scope.shutdown(false);
        drop((queue, scope));
        f.finish().await;
    }
}
