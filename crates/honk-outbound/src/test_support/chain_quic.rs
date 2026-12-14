use super::socks5;
use crate::bootstrap::{self, BootstrapResolver, NodeHostLookup, NodeHostResolver};
use crate::proxy::{DialRef, ProxyRegistry};
use crate::runtime::OutboundRuntimeRegistry;
use honk_config::group_graph::{Composed, compose};
use honk_config::node::Node;
use std::io;
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Notify;

const WAIT: Duration = Duration::from_secs(3);
const LOCAL: &str = "127.0.0.1:0";
const PRIVATE_HOST: &str = "quic-only-at-hop-zero.invalid";

struct DnsWitness {
    lookups: AtomicUsize,
    socket: UdpSocket,
}

impl NodeHostResolver for DnsWitness {
    fn lookup(&self, host: &str) -> Option<NodeHostLookup> {
        if !host.eq_ignore_ascii_case(PRIVATE_HOST) {
            return None;
        }
        self.lookups.fetch_add(1, SeqCst);
        Some(Box::pin(std::future::ready(Ok(vec![
            std::net::Ipv4Addr::LOCALHOST.into(),
        ]))))
    }
}

impl DnsWitness {
    // Only installed in an isolated test process. A local lookup would lead directly to the bound tripwire.
    async fn install() -> Arc<Self> {
        let socket = UdpSocket::bind(LOCAL).await.unwrap();
        bootstrap::set_global(Some(
            BootstrapResolver::parse(&socket.local_addr().unwrap().to_string()).unwrap(),
        ));
        let witness = Arc::new(Self {
            lookups: AtomicUsize::new(0),
            socket,
        });
        bootstrap::set_node_host_resolver(Some(witness.clone()));
        witness
    }

    fn assert_idle(&self) {
        assert_eq!(
            self.lookups.load(SeqCst),
            0,
            "later server reached the local resolver"
        );
        silence(&self.socket);
    }
}

#[derive(Default)]
struct Witness {
    active: AtomicBool,
    opens: AtomicUsize,
    packets: AtomicUsize,
    largest: AtomicUsize,
    ports: parking_lot::Mutex<Vec<u16>>,
    wrong_port: AtomicBool,
    wrong_name: AtomicBool,
    wrong_reply: Notify,
    closed: Notify,
}

// The public address is a bound tripwire. Only the selected SOCKS association knows the real listener.
async fn relay(
    name: &str,
    server: SocketAddr,
    domain: Option<&'static str>,
    echo_domain: bool,
) -> (Node, Arc<Witness>) {
    let listener = TcpListener::bind(LOCAL).await.unwrap();
    let node = socks5(name, "127.0.0.1", listener.local_addr().unwrap().port());
    let counts = Arc::new(Witness::default());
    let evidence = counts.clone();
    tokio::spawn(async move {
        while let Ok((mut control, _)) = listener.accept().await {
            let evidence = evidence.clone();
            tokio::spawn(async move {
                let mut greeting = [0; 3];
                control.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                control.write_all(&[5, 0]).await.unwrap();
                let mut cmd = [0; 10];
                control.read_exact(&mut cmd).await.unwrap();
                assert_eq!(cmd, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
                let inside = UdpSocket::bind(LOCAL).await.unwrap();
                let outside = UdpSocket::bind(LOCAL).await.unwrap();
                outside.connect(server).await.unwrap();
                let mut reply = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                reply[8..].copy_from_slice(&inside.local_addr().unwrap().port().to_be_bytes());
                control.write_all(&reply).await.unwrap();
                evidence.opens.fetch_add(1, SeqCst);
                let mut wire = vec![0; 65536];
                let mut back = vec![0; 65536];
                let reply_name = domain.filter(|_| echo_domain);
                let port_at = if let Some(name) = reply_name {
                    back[..5].copy_from_slice(&[0, 0, 0, 3, name.len() as u8]);
                    back[5..5 + name.len()].copy_from_slice(name.as_bytes());
                    5 + name.len()
                } else {
                    back[..8].copy_from_slice(&[0, 0, 0, 1, 127, 0, 0, 1]);
                    8
                };
                let header_len = port_at + 2;
                let mut last_port = 0;
                let mut source = None;
                let mut byte = [0];
                loop {
                    tokio::select! {
                        _ = control.read(&mut byte) => break,
                        r = inside.recv_from(&mut wire) => {
                            let (n, from) = r.unwrap();
                            let wire = &wire[..n];
                            let addr_end = if let Some(name) = domain {
                                assert_eq!(&wire[..5], &[0, 0, 0, 3, name.len() as u8]);
                                assert_eq!(&wire[5..5 + name.len()], name.as_bytes());
                                5 + name.len()
                            } else {
                                assert_eq!(&wire[..8], &[0, 0, 0, 1, 127, 0, 0, 1]);
                                8
                            };
                            let (port, payload) = wire[addr_end..].split_at(2);
                            let port = u16::from_be_bytes(port.try_into().unwrap());
                            evidence.packets.fetch_add(1, SeqCst);
                            evidence.largest.fetch_max(payload.len(), SeqCst);
                            {
                                let mut ports = evidence.ports.lock();
                                if !ports.contains(&port) { ports.push(port); }
                            }
                            if evidence.active.load(SeqCst) {
                                last_port = port;
                                source = Some(from);
                                outside.send(payload).await.unwrap();
                            }
                        }
                        r = outside.recv(&mut back[header_len..]), if source.is_some() => {
                            let n = r.unwrap();
                            if evidence.active.load(SeqCst) {
                                let wrong = evidence.wrong_port.load(SeqCst);
                                let port: u16 = if wrong { 0 } else { last_port };
                                back[port_at..header_len].copy_from_slice(&port.to_be_bytes());
                                let wrong_name = evidence.wrong_name.load(SeqCst);
                                if let Some(name) = reply_name {
                                    back[5] = if wrong_name { b'x' } else { name.as_bytes()[0] };
                                }
                                inside.send_to(&back[..header_len+n], source.unwrap()).await.unwrap();
                                if wrong || wrong_name { evidence.wrong_reply.notify_one(); }
                            }
                        }
                    }
                }
                evidence.closed.notify_one();
            });
        }
    });
    (node, counts)
}

pub(crate) async fn exchange(
    registry: &ProxyRegistry,
    generation: &Arc<OutboundRuntimeRegistry>,
    path: DialRef<'_>,
    payload: &[u8],
) {
    let peer = "192.0.2.7:9040".parse().unwrap();
    tokio::time::timeout(WAIT, async {
        let mut tcp = registry
            .dial_ref(generation.clone(), path, peer, None, WAIT)
            .await
            .unwrap()
            .into_boxed_io();
        tcp.write_all(payload).await.unwrap();
        tcp.flush().await.unwrap();
        let mut buf = vec![0; payload.len()];
        tcp.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, payload);
        let packet = match path {
            DialRef::Node(id) => {
                registry
                    .dial_udp_transport_runtime(generation.clone(), id, peer, None, WAIT)
                    .await
            }
            DialRef::Route(route) => {
                registry
                    .dial_udp_route(generation.clone(), route, peer, None, WAIT)
                    .await
            }
        }
        .unwrap();
        let error = packet
            .send_packet_checked(b"revoked", &|| false)
            .await
            .unwrap_err();
        assert_eq!(
            crate::proxy::io_packet_rejection(&error),
            Some(crate::proxy::PacketRejection::Cancelled)
        );
        packet.send_packet_checked(payload, &|| true).await.unwrap();
        buf.fill(0);
        assert_eq!(
            packet.recv_packet(&mut buf).await.unwrap(),
            (payload.len(), peer)
        );
        assert_eq!(buf, payload);
    })
    .await
    .expect("selected prefix must carry both echoes");
}

fn silence(tripwire: &UdpSocket) {
    assert_eq!(
        tripwire.try_recv_from(&mut [0; 2048]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

fn route(leaf: uuid::Uuid, a: &Node, q: &Node) -> honk_config::route::Route {
    match compose(leaf, &[a.id], [q.id]) {
        Composed::Routed(route) => route,
        other => panic!("{other:?}"),
    }
}

pub(crate) async fn active_entry(server: SocketAddr) -> Node {
    let (node, seen) = relay("front-socks", server, None, false).await;
    seen.active.store(true, SeqCst);
    node
}

pub(crate) async fn named_prefixes(mut q: Node, server: SocketAddr, hopping: bool) {
    let dns = DnsWitness::install().await;
    let protocol = q.protocol();
    q.host = PRIVATE_HOST.into();
    prefixes(q, server, hopping).await;
    dns.assert_idle();
    println!(
        "P43_DNS protocol={} local_lookups={} dns_packets=0",
        protocol.as_str(),
        dns.lookups.load(SeqCst)
    );
}

pub(crate) async fn prefixes(mut q: Node, server: SocketAddr, hopping: bool) {
    let base = UdpSocket::bind(LOCAL).await.unwrap();
    let port1 = UdpSocket::bind(LOCAL).await.unwrap();
    let port2 = UdpSocket::bind(LOCAL).await.unwrap();
    q.port = base.local_addr().unwrap().port();
    q.address = format!("{}:{}", q.host(), q.port);
    let ports = [
        port1.local_addr().unwrap().port(),
        port2.local_addr().unwrap().port(),
    ];
    if hopping {
        let hy2 = q.hysteria2_mut().unwrap();
        hy2.port_hopping = Some(format!("{},{}", ports[0], ports[1]));
        hy2.hop_interval = Some(5);
        hy2.quic.mtu = Some(1208);
    }
    q.id = q.derive_id();
    let domain = (q.host() == PRIVATE_HOST).then_some(PRIVATE_HOST);
    let (a, wa) = relay("a", server, domain, false).await;
    let (b, wb) = relay("b", server, domain, true).await;
    let via = Node::chain_from_nodes("configured", &[&a, &q]).unwrap();
    let generation = Arc::new(
        OutboundRuntimeRegistry::build(&[via.clone(), a.clone(), b.clone(), q.clone()]).unwrap(),
    );
    let registry = ProxyRegistry::default_resolver().unwrap();
    wa.active.store(true, SeqCst);
    exchange(
        &registry,
        &generation,
        DialRef::Node(via.id),
        b"configured-a",
    )
    .await;
    exchange(
        &registry,
        &generation,
        DialRef::Route(&route(a.id, &a, &q)),
        b"same-physical-a",
    )
    .await;
    assert_eq!(wa.opens.load(SeqCst), 1);
    assert!(wa.packets.load(SeqCst) > 0);
    assert_eq!(wb.packets.load(SeqCst), 0);
    wa.active.store(false, SeqCst);
    wb.active.store(true, SeqCst);
    exchange(
        &registry,
        &generation,
        DialRef::Route(&route(b.id, &b, &q)),
        b"group-exit-b",
    )
    .await;
    assert_eq!(wb.opens.load(SeqCst), 1);
    assert!(wb.packets.load(SeqCst) > 0);
    if hopping {
        tokio::time::sleep(Duration::from_millis(5050)).await;
        exchange(
            &registry,
            &generation,
            DialRef::Route(&route(b.id, &b, &q)),
            b"after-port-change",
        )
        .await;
        let used = wb.ports.lock();
        assert_eq!(used.len(), 2);
        assert!(ports.iter().all(|p| used.contains(p)));
        assert_eq!(wb.largest.load(SeqCst), 1208);
    }
    let peer = "192.0.2.10:80".parse().unwrap();
    if domain.is_some() {
        let packet = registry
            .dial_udp_route(generation.clone(), &route(b.id, &b, &q), peer, None, WAIT)
            .await
            .unwrap();
        for flag in [&wb.wrong_port, &wb.wrong_name] {
            check_rejected_reply(packet.as_ref(), &wb, flag).await;
        }
    }
    let mut held = registry
        .dial_ref(
            generation.clone(),
            DialRef::Route(&route(b.id, &b, &q)),
            peer,
            None,
            WAIT,
        )
        .await
        .unwrap()
        .into_boxed_io();
    generation.retire_reusable_state().await;
    assert!(generation.route_runtime(&route(b.id, &b, &q)).is_none());
    held.write_all(b"retired").await.unwrap();
    let mut tail = [0; 7];
    tokio::time::timeout(WAIT, held.read_exact(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tail, b"retired");
    drop(held);
    tokio::time::timeout(WAIT, async {
        wa.closed.notified().await;
        wb.closed.notified().await;
    })
    .await
    .unwrap();
    generation.shutdown().await;
    for socket in [&base, &port1, &port2] {
        silence(socket);
    }
    if domain.is_some() {
        println!(
            "P43_DOMAIN protocol={} hop0_a_domain_frames={} hop0_b_domain_frames={} distinct_b_ports={} tcp_echo=true udp_echo=true direct_packets=0",
            q.protocol().as_str(),
            wa.packets.load(SeqCst),
            wb.packets.load(SeqCst),
            wb.ports.lock().len()
        );
    }
}

async fn check_rejected_reply(
    packet: &dyn crate::proxy::PacketTransport,
    witness: &Witness,
    flag: &AtomicBool,
) {
    flag.store(true, SeqCst);
    packet.send_packet_confirmed(b"wrong source").await.unwrap();
    tokio::time::timeout(WAIT, witness.wrong_reply.notified())
        .await
        .expect("relay returned an out-of-scope source");
    assert!(
        tokio::time::timeout(Duration::from_millis(150), packet.recv_packet(&mut [0; 64]))
            .await
            .is_err(),
        "out-of-scope reply delivered"
    );
    flag.store(false, SeqCst);
    packet.send_packet_confirmed(b"in scope").await.unwrap();
    let mut buf = [0; 64];
    let (len, _) = tokio::time::timeout(WAIT, packet.recv_packet(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..len], b"in scope");
}

pub(crate) async fn numeric_hopping_ports(q: Node, server: SocketAddr) {
    let base = UdpSocket::bind(LOCAL).await.unwrap();
    let hop = UdpSocket::bind(LOCAL).await.unwrap();
    let port = hop.local_addr().unwrap().port();
    for host in ["127.0.0.1", "pinned-quic.invalid"] {
        let (entry, witness) = relay("entry", server, None, false).await;
        witness.active.store(true, SeqCst);
        let mut q = q.clone();
        q.host = host.into();
        q.port = base.local_addr().unwrap().port();
        q.address = format!("{host}:{}", q.port);
        q.hysteria2_mut().unwrap().port_hopping = Some(port.to_string());
        q.id = q.derive_id();
        let via = Node::chain_from_nodes("via", &[&entry, &q]).unwrap();
        let id = via.id;
        let generation = Arc::new(OutboundRuntimeRegistry::build(&[entry, q, via]).unwrap());
        generation
            .scope_pinned_dials("pinned-quic.invalid", server.ip(), async {
                let packet = ProxyRegistry::default_resolver()
                    .unwrap()
                    .dial_udp_transport_runtime(
                        generation.clone(),
                        id,
                        "192.0.2.1:80".parse().unwrap(),
                        None,
                        WAIT,
                    )
                    .await
                    .unwrap();
                check_rejected_reply(packet.as_ref(), &witness, &witness.wrong_port).await;
            })
            .await;
        assert_eq!(witness.ports.lock().as_slice(), &[port]);
        generation.shutdown().await;
    }
    silence(&base);
    silence(&hop);
}

pub(crate) async fn overflow(mut q: Node, server: SocketAddr) {
    let (a, w) = relay("entry", server, None, false).await;
    w.active.store(true, SeqCst);
    q.id = q.derive_id();
    let generation = Arc::new(OutboundRuntimeRegistry::build(&[a.clone(), q.clone()]).unwrap());
    for n in 1..=crate::runtime::MAX_ROUTE_RUNTIMES {
        generation
            .route_runtime(&route(uuid::Uuid::from_u128(n as u128), &a, &q))
            .unwrap();
    }
    let route = route(a.id, &a, &q);
    let registry = ProxyRegistry::default_resolver().unwrap();
    for tag in [b"one", b"two"] {
        let peer = "192.0.2.1:80".parse().unwrap();
        let mut stream = registry
            .dial_ref(generation.clone(), DialRef::Route(&route), peer, None, WAIT)
            .await
            .unwrap()
            .into_boxed_io();
        stream.write_all(tag).await.unwrap();
        let mut buf = [0; 3];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, tag);
        drop(stream);
        tokio::time::timeout(WAIT, w.closed.notified())
            .await
            .expect("overflow flow retained its association");
    }
    assert_eq!(w.opens.load(SeqCst), 2);
    generation.shutdown().await;
}

#[tokio::test]
async fn broken_prefix_sends_zero_direct_packets() {
    let server = UdpSocket::bind(LOCAL).await.unwrap();
    let q = Node::from_share_link(&format!(
        "hysteria2://pass@{}#exit",
        server.local_addr().unwrap()
    ))
    .unwrap();
    // Bound but not listening: no race from releasing an ephemeral port.
    let refused = tokio::net::TcpSocket::new_v4().unwrap();
    refused.bind(LOCAL.parse().unwrap()).unwrap();
    let a = socks5("entry", "127.0.0.1", refused.local_addr().unwrap().port());
    let generation = Arc::new(OutboundRuntimeRegistry::build(&[a.clone(), q.clone()]).unwrap());
    let err = ProxyRegistry::default_resolver()
        .unwrap()
        .dial_ref(
            generation.clone(),
            DialRef::Route(&route(a.id, &a, &q)),
            server.local_addr().unwrap(),
            None,
            Duration::from_millis(150),
        )
        .await
        .unwrap_err();
    assert_eq!(
        crate::proxy::failed_hop(&err).map(|h| h.node),
        Some(a.id),
        "{err:#}"
    );
    generation.shutdown().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), server.recv_from(&mut [0; 2048]))
            .await
            .is_err()
    );
}

fn wireguard(port: u16) -> Node {
    Node::from_share_link(&format!("wg://AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE%3D@127.0.0.1:{port}?publickey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI%3D&address=10.0.0.2%2F32#wg")).unwrap()
}

#[tokio::test]
async fn wireguard_later_hop_is_rejected_before_entry_io() {
    let listener = TcpListener::bind(LOCAL).await.unwrap();
    let front = socks5("front", "127.0.0.1", listener.local_addr().unwrap().port());
    let wg = wireguard(51820);
    let generation =
        Arc::new(OutboundRuntimeRegistry::build(&[front.clone(), wg.clone()]).unwrap());
    let error = ProxyRegistry::default_resolver()
        .unwrap()
        .dial_ref(
            generation,
            DialRef::Route(&route(front.id, &front, &wg)),
            "192.0.2.5:80".parse().unwrap(),
            None,
            WAIT,
        )
        .await
        .unwrap_err();
    assert!(crate::proxy::tunnel_unsupported(&error), "{error:#}");
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}

fn assert_local_refusal(error: &anyhow::Error, expected: crate::fault::LocalRefusal) {
    use crate::fault::{FaultOrigin, FaultPhase, HealthEffect};
    let origin = FaultOrigin::from_error(error, FaultPhase::PreSetup);
    assert_eq!(
        origin,
        FaultOrigin::LocalRefusal { kind: expected },
        "{error:#}"
    );
    assert_eq!(
        origin.to_score_outcome(),
        crate::group::ScoreOutcome::Rejected
    );
    assert_eq!(origin.bare_health_effect(), HealthEffect::None);
    assert_eq!(
        crate::proxy::dial_failure_scope(error.as_ref()),
        crate::proxy::DialFailureScope::LocalRejection
    );
}

pub(crate) async fn mtu_floor(mut q: Node) {
    let tripwire = UdpSocket::bind(LOCAL).await.unwrap();
    let (a, w) = relay("entry", tripwire.local_addr().unwrap(), None, false).await;
    q.port = tripwire.local_addr().unwrap().port();
    q.address = tripwire.local_addr().unwrap().to_string();
    q.hysteria2_mut().unwrap().quic.mtu = Some(1207);
    q.id = q.derive_id();
    let generation = Arc::new(OutboundRuntimeRegistry::build(&[a.clone(), q.clone()]).unwrap());
    let error = ProxyRegistry::default_resolver()
        .unwrap()
        .dial_ref(
            generation.clone(),
            DialRef::Route(&route(a.id, &a, &q)),
            "192.0.2.1:80".parse().unwrap(),
            None,
            Duration::from_millis(150),
        )
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("1200-byte QUIC Initial"),
        "{error:#}"
    );
    assert_local_refusal(&error, crate::proxy::PacketRejection::InvalidSize.into());
    generation.shutdown().await;
    assert_eq!(w.packets.load(SeqCst), 0);
    silence(&tripwire);
}

#[tokio::test]
async fn unspecified_quic_peer_never_opens_the_entry() {
    let listener = TcpListener::bind(LOCAL).await.unwrap();
    let front = socks5("front", "127.0.0.1", listener.local_addr().unwrap().port());
    for host in ["0.0.0.0", "[::]", "[::ffff:0.0.0.0]"] {
        let q = Node::from_share_link(&format!("hy2://auth@{host}:443#quic")).unwrap();
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(&[front.clone(), q.clone()]).unwrap());
        let error = ProxyRegistry::default_resolver()
            .unwrap()
            .dial_ref(
                generation,
                DialRef::Route(&route(front.id, &front, &q)),
                "192.0.2.1:80".parse().unwrap(),
                None,
                WAIT,
            )
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("server address is unspecified"),
            "{error:#}"
        );
        assert_local_refusal(&error, crate::fault::LocalRefusal::Capability);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn wireguard_outer_rejects_unresolved_quic_before_entry_io() {
    if bootstrap::run_global_test_in_child(
        "test_support::chain_quic::wireguard_outer_rejects_unresolved_quic_before_entry_io",
    ) {
        return;
    }
    let dns = DnsWitness::install().await;
    let entry = UdpSocket::bind(LOCAL).await.unwrap();
    let direct = UdpSocket::bind(LOCAL).await.unwrap();
    let front = wireguard(entry.local_addr().unwrap().port());
    let q = Node::from_share_link(&format!(
        "hy2://auth@{PRIVATE_HOST}:{}#quic",
        direct.local_addr().unwrap().port()
    ))
    .unwrap();
    let via = Node::chain_from_nodes("configured", &[&front, &q]).unwrap();
    let id = via.id;
    let generation = Arc::new(OutboundRuntimeRegistry::build(&[front, q, via]).unwrap());
    let registry = ProxyRegistry::default_resolver().unwrap();
    let peer = "192.0.2.1:80".parse().unwrap();
    let tcp = registry
        .dial_runtime(generation.clone(), id, peer, None, WAIT)
        .await
        .unwrap_err();
    let udp = registry
        .dial_udp_transport_runtime(generation.clone(), id, peer, None, WAIT)
        .await
        .unwrap_err();
    for error in [tcp, udp] {
        assert!(
            format!("{error:#}").contains("WireGuard requires a numeric or explicitly pinned"),
            "{error:#}"
        );
        assert_local_refusal(&error, crate::fault::LocalRefusal::Capability);
    }
    generation.shutdown().await;
    silence(&entry);
    silence(&direct);
    dns.assert_idle();
    println!(
        "P43_L3 tcp_rejected=true udp_rejected=true entry_packets=0 direct_packets=0 local_lookups=0 dns_packets=0"
    );
}
