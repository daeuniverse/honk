use super::peer::{METHODS_2022, Peer2022};
use super::*;
use crate::proxy::{
    AtomicDatagrams, BatchSendError, PacketRejection, ProxyRegistry, SharedSourceContext,
    io_packet_rejection,
};
use crate::runtime::OutboundRuntimeRegistry;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll};

async fn step<T>(op: impl std::future::Future<Output = io::Result<T>>) -> T {
    tokio::time::timeout(STEP, op).await.unwrap().unwrap()
}

fn assert_invalid_size(err: &io::Error) {
    assert_eq!(io_packet_rejection(err), Some(PacketRejection::InvalidSize));
}

fn exit_node(host: &str, port: u16) -> Node {
    server(host, port, METHODS_2022[0])
}

fn server(host: &str, port: u16, (method, key): (&str, &str)) -> Node {
    let mut node = legacy_node(([192, 0, 2, 1], port).into(), method);
    node.name = format!("{host}:{port}");
    node.host = host.into();
    node.address = format!("{host}:{port}");
    let honk_config::node::OutboundConfig::Shadowsocks(cfg) = &mut node.outbound else {
        unreachable!()
    };
    cfg.password = Some(key.into());
    node.id = node.derive_id();
    node
}

async fn entry() -> (tokio::net::UdpSocket, Node) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    (
        socket,
        server("127.0.0.1", addr.port(), (LEGACY_METHODS[0], PASSWORD)),
    )
}

fn configured(mut nodes: Vec<Node>) -> (Node, Arc<OutboundRuntimeRegistry>) {
    let via = Node::chain_from_nodes("via", &nodes.iter().collect::<Vec<_>>()).unwrap();
    nodes.push(via.clone());
    (
        via,
        Arc::new(OutboundRuntimeRegistry::build(&nodes).unwrap()),
    )
}

#[tokio::test]
async fn native_ss_refusal_is_attributed_to_the_next_hop() {
    use crate::bootstrap::{
        NodeHostLookup, NodeHostResolver, run_global_test_in_child, set_node_host_resolver,
    };
    use crate::proxy::{DialFailureScope, TargetFailure, dial_failure_scope, failed_hop};
    if run_global_test_in_child(
        "proxy::shadowsocks::tests::chain::native_ss_refusal_is_attributed_to_the_next_hop",
    ) {
        return;
    }
    struct Refuse;
    impl NodeHostResolver for Refuse {
        fn lookup(&self, _: &str) -> Option<NodeHostLookup> {
            Some(Box::pin(async {
                Err(io::Error::other(TargetFailure(anyhow::anyhow!("refused"))))
            }))
        }
    }
    let exit = exit_node("192.0.2.2", 9000);
    let id = exit.id;
    let (via, generation) = configured(vec![exit_node("ss.invalid", 8000), exit]);
    set_node_host_resolver(Some(Arc::new(Refuse)));
    let err = ProxyRegistry::default_resolver()
        .unwrap()
        .dial_udp_transport_speculative(
            generation,
            via.id,
            "192.0.2.1:80".parse().unwrap(),
            None,
            STEP,
        )
        .await
        .err()
        .unwrap();
    let hop = failed_hop(&err).unwrap();
    assert_eq!((hop.hop, hop.node), (1, id));
    assert_eq!(
        dial_failure_scope(err.as_ref()),
        DialFailureScope::Prefix(1)
    );
}

#[tokio::test]
async fn chained_ss_udp_leaves_the_exit_name_with_the_entry() {
    for middle in [false, true] {
        let (socket, entry) = entry().await;
        let exit = exit_node("ss.invalid", 8080);
        let mut nodes = vec![entry];
        if middle {
            nodes.push(server(
                "middle.invalid",
                8081,
                (LEGACY_METHODS[0], "middle"),
            ));
        }
        nodes.push(exit);
        let (via, generation) = configured(nodes);
        let registry = ProxyRegistry::default_resolver().unwrap();
        let target = "192.0.2.1:80".parse().unwrap();
        let outer = LegacyPeer::new(LEGACY_METHODS[0], PASSWORD);
        let inner = Peer2022::new(METHODS_2022[0].0);
        let mut sessions = Vec::new();
        let mut buf = vec![0; 65536];
        for _ in 0..2 {
            let prepared = registry
                .dial_udp_transport_speculative(
                    generation.clone(),
                    via.id,
                    target,
                    Some("app.invalid"),
                    STEP,
                )
                .await
                .unwrap();
            let transport = prepared.commit().await.unwrap();
            transport
                .send_packet_checked(b"hello", &|| true)
                .await
                .unwrap();
            let (n, client) = step(socket.recv_from(&mut buf)).await;
            let raw = outer.open(&buf[..n]);
            let relay = LegacyPeer::new(LEGACY_METHODS[0], "middle");
            let raw = if middle {
                relay.open(
                    raw.strip_prefix(&wire_domain("middle.invalid", 8081)[..])
                        .unwrap(),
                )
            } else {
                raw
            };
            let packet = inner.open(
                raw.strip_prefix(wire_domain("ss.invalid", 8080).as_slice())
                    .unwrap(),
            );
            assert_eq!(
                packet.rest,
                [wire_domain("app.invalid", 80).as_slice(), b"hello"].concat()
            );
            sessions.push(packet.session_id);
            let response = inner.seal(
                packet.session_id,
                1,
                0,
                &wire_domain("APP.invalid", 80),
                b"reply",
            );
            let reply = [wire_addr("192.0.2.88:8080".parse().unwrap()), response].concat();
            if middle {
                let sealed = relay.seal(&reply);
                for (port, corrupt) in [(8082, false), (8081, true), (8081, false)] {
                    let mut frame = sealed.clone();
                    if corrupt {
                        frame[0] ^= 1;
                    }
                    let address = wire_addr(([192, 0, 2, 89], port).into());
                    let wire = outer.seal(&[address, frame].concat());
                    socket.send_to(&wire, client).await.unwrap();
                }
            } else {
                socket.send_to(&outer.seal(&reply), client).await.unwrap();
            }
            let mut slots = [crate::proxy::DatagramSlot::new(256)];
            if middle {
                for _ in 0..2 {
                    assert_eq!(step(transport.recv_packets(&mut slots)).await, 1);
                    assert!(slots[0].take_packet().unwrap().is_none());
                }
            }
            assert_eq!(step(transport.recv_packets(&mut slots)).await, 1);
            assert_eq!(
                slots[0].take_packet().unwrap(),
                Some((&b"reply"[..], target))
            );
        }
        assert_ne!(sessions[0], sessions[1]);
    }
}

#[tokio::test]
async fn chained_ss_udp_authenticates_replies_and_keeps_one_source() {
    let (socket, entry) = entry().await;
    let relay: SocketAddr = "192.0.2.1:9000".parse().unwrap();
    let exit = exit_node("192.0.2.1", relay.port());
    let (via, generation) = configured(vec![entry, exit]);
    let runtime = generation.get(&via.id).unwrap();
    let registry = ProxyRegistry::default_resolver().unwrap();
    assert!(registry.has_shared_source_for(&runtime));
    let a: SocketAddr = "192.0.2.2:80".parse().unwrap();
    let b: SocketAddr = "[2001:db8::1]:123".parse().unwrap();
    let transport = registry
        .prepare_shared_source(
            runtime,
            a,
            None,
            STEP,
            false,
            SharedSourceContext {
                domain_id: 0,
                client: "127.0.0.1:4567".parse().unwrap(),
                reply_destination: None,
                packet_source: None,
            },
        )
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    let admitted = AtomicBool::new(false);
    let err = transport
        .send_to_checked(a, None, b"cancel", Some(&admitted), &|| false)
        .await
        .unwrap_err();
    assert_eq!(io_packet_rejection(&err), Some(PacketRejection::Cancelled));
    assert!(!admitted.load(Ordering::Acquire));
    assert!(transport.atomic_datagrams().is_none());
    assert!(transport.size_rejection_is_packet_local());
    let oversize = vec![0; transport.max_payload_size() as usize + 1];
    let err = transport.send_packet(&oversize).await.unwrap_err();
    assert_invalid_size(&err);
    let outer = LegacyPeer::new(LEGACY_METHODS[0], PASSWORD);
    let inner = Peer2022::new(METHODS_2022[0].0);
    let mut buf = vec![0; 65536];
    let mut association = None;
    for (id, target) in [(0, a), (1, b), (2, "192.0.2.3:53".parse().unwrap())] {
        let dns = target.port() == 53;
        let payload = if dns { &b""[..] } else { b"payload" };
        let response = if dns { &b""[..] } else { b"reply" };
        transport
            .send_to_checked(target, None, payload, Some(&admitted), &|| true)
            .await
            .unwrap();
        assert!(admitted.swap(false, Ordering::AcqRel));
        let (n, client) = step(socket.recv_from(&mut buf)).await;
        let raw = outer.open(&buf[..n]);
        let packet = inner.open(raw.strip_prefix(wire_addr(relay).as_slice()).unwrap());
        assert_eq!(packet.packet_id, id);
        assert_eq!(packet.padding > 0, dns);
        assert_eq!(
            packet.rest,
            [wire_addr(target).as_slice(), payload].concat()
        );
        let pair = (client, packet.session_id);
        assert_eq!(*association.get_or_insert(pair), pair);
        let reply = inner.seal(packet.session_id, 42, id, &wire_addr(target), response);
        let wrong: SocketAddr = "192.0.2.9:9000".parse().unwrap();
        let spoof = inner.seal(packet.session_id, 42, id, &wire_addr(target), b"wrong peer");
        for (source, frame) in [
            (wrong, spoof.as_slice()),
            ("192.0.2.1:9001".parse().unwrap(), spoof.as_slice()),
            (relay, &b"bad"[..]),
            (relay, &reply),
        ] {
            socket
                .send_to(
                    &outer.seal(&[wire_addr(source).as_slice(), frame].concat()),
                    client,
                )
                .await
                .unwrap();
        }
        let (n, from) = step(transport.recv_packet(&mut buf)).await;
        assert_eq!(from, target);
        assert_eq!(&buf[..n], response);
        socket
            .send_to(
                &outer.seal(&[wire_addr(relay).as_slice(), &reply].concat()),
                client,
            )
            .await
            .unwrap();
    }
}

#[cfg(feature = "rprx")]
#[test]
fn chained_ss_udp_vision_group_and_configured_chain_agree() {
    use crate::alive::{IpVersion, ProbeDomain};
    use crate::group::{GroupManager, ScoreSelectionContext, SelectionNetwork};
    use honk_config::group::Group;
    for (options, expected) in [
        ("udp=1", true),
        ("udp=0", false),
        ("mux=xray&concurrency=-1&xudpProxyUDP443=reject", false),
    ] {
        let entry = Node::from_share_link(&format!("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:8443?security=tls&flow=xtls-rprx-vision&{options}#entry")).unwrap();
        let exit = exit_node("exit.invalid", 443);
        let via = Node::chain_from_nodes("via", &[&entry, &exit]).unwrap();
        let group = Group {
            name: "route".into(),
            nodes: vec![entry.id],
            exit: Some(exit.name.clone()),
            ..Default::default()
        };
        let nodes = [entry, exit, via];
        let generation = OutboundRuntimeRegistry::build(&nodes).unwrap();
        let manager = GroupManager::new(&[group], &nodes);
        let udp = ScoreSelectionContext::aggregate(
            SelectionNetwork::Udp,
            ProbeDomain::DataUdp,
            IpVersion::V4,
        );
        assert_eq!(generation.udp_capable(&nodes[2]), expected, "{options}");
        let plan = manager.selection_plan_for_target("route", &udp);
        assert_eq!(!plan.entries.is_empty(), expected, "{options}");
        if expected {
            let route = plan.entries[0].route.as_ref().unwrap();
            assert!(generation.route_runtime(route).unwrap().udp_capable());
        }
    }
}

#[cfg(feature = "rprx")]
#[tokio::test]
async fn chained_ss_udp_keeps_size_refusals_local_and_charges_xudp_faults_to_the_entry() {
    use crate::proxy::{DialFailureScope, dial_failure_scope, vless::cool};
    use tokio::io::AsyncWriteExt;
    let (client, mut wire) = tokio::io::duplex(16384);
    let peer = "192.0.2.1:9000".parse().unwrap();
    let target = "192.0.2.2:80".parse().unwrap();
    let io = cool::connect_single_xudp(Box::new(client), peer, None, [0; 8])
        .await
        .unwrap();
    let hops = [exit_node("192.0.2.3", 8000), exit_node("192.0.2.1", 9000)]
        .map(|node| crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap());
    let transport = SsExit::new(&hops, target, None)
        .unwrap()
        .attach(io, 0, false);
    let limit = transport.max_payload_size() as usize;
    assert_eq!(limit, cool::MAX_SINGLE_XUDP_PACKET_SIZE - 50);
    let admitted = AtomicBool::new(false);
    let oversize = vec![0; limit + 1];
    let err = transport
        .send_to_checked(target, None, &oversize, Some(&admitted), &|| true)
        .await
        .unwrap_err();
    assert_invalid_size(&err);
    assert_eq!(dial_failure_scope(&err), DialFailureScope::LocalRejection);
    assert!(!admitted.load(Ordering::Acquire));
    transport
        .send_to_checked(target, None, &oversize[..limit], Some(&admitted), &|| true)
        .await
        .unwrap();
    assert!(admitted.load(Ordering::Acquire));
    // Mux.Cool END | ERROR for the single XUDP stream (id 0).
    wire.write_all(&[0, 4, 0, 0, 3, 2]).await.unwrap();
    let err = tokio::time::timeout(STEP, transport.recv_packet(&mut [0; 128]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(dial_failure_scope(&err), DialFailureScope::Hop(0));
    let err = transport.send_packet(b"late").await.unwrap_err();
    assert_eq!(dial_failure_scope(&err), DialFailureScope::Hop(0));
}

#[test]
fn chained_ss_udp_requires_stock_handlers_for_both_hops() {
    use crate::proxy::{ProtocolEntry, RegisteredProtocol, socks5::Socks5Handler};
    use honk_config::types::NodeProtocol;
    for protocol in [NodeProtocol::Socks5, NodeProtocol::SS] {
        let mut registry = ProxyRegistry::new();
        registry.register(
            ProtocolEntry::new(protocol, Arc::new(Socks5Handler))
                .with_packet(Arc::new(Socks5Handler)),
        );
        RegisteredProtocol::install_stock(&mut registry);
        registry.register_chain();
        let entry = Node::from_share_link("socks5://127.0.0.1:1080#entry").unwrap();
        let exit = exit_node("192.0.2.1", 9000);
        let via = Node::chain_from_nodes("via", &[&entry, &exit]).unwrap();
        let generation = OutboundRuntimeRegistry::build(&[via.clone(), entry, exit]).unwrap();
        assert!(generation.udp_capable(&via));
        assert!(!registry.has_shared_source_for(&generation.get(&via.id).unwrap()));
        assert!(registry.udp_probe_target(&generation, &via).is_err());
    }
}

#[tokio::test]
async fn chained_ss_udp_checks_each_relay_before_delivering_the_inner_reply() {
    for mixed in [false, true] {
        four_hops(mixed).await;
    }
}

async fn four_hops(mixed: bool) {
    let (socket, entry) = entry().await;
    let peers: [SocketAddr; 3] =
        ["192.0.2.1:8081", "192.0.2.2:8082", "192.0.2.3:8083"].map(|s| s.parse().unwrap());
    let legacy = (LEGACY_METHODS[0], PASSWORD);
    let keys = if mixed {
        [METHODS_2022[0], METHODS_2022[1], (legacy.0, "tail")]
    } else {
        [legacy; 3]
    };
    let mut nodes = vec![entry];
    for (addr, key) in peers.into_iter().zip(keys) {
        nodes.push(server(&addr.ip().to_string(), addr.port(), key));
    }
    let (via, generation) = configured(nodes);
    let front = LegacyPeer::new(legacy.0, legacy.1);
    let tail = LegacyPeer::new(keys[2].0, keys[2].1);
    let [first, second] = [0, 1].map(|i| Peer2022::new(METHODS_2022[i].0));
    let registry = ProxyRegistry::default_resolver().unwrap();
    assert!(generation.udp_capable(&via));
    assert!(registry.has_shared_source_for(&generation.get(&via.id).unwrap()));
    let target: SocketAddr = "192.0.2.9:80".parse().unwrap();
    let prepared = registry
        .dial_udp_transport_speculative(generation, via.id, target, None, STEP)
        .await
        .unwrap();
    let io = prepared.commit().await.unwrap();
    let transport = io.multi_target().unwrap();
    let budget = if mixed {
        65507 - 2 * 39 - first.client_overhead() - second.client_overhead()
    } else {
        65507 - 4 * 39
    };
    assert_eq!(transport.max_payload_size() as usize, budget);
    let oversized = vec![0; transport.max_payload_size() as usize + 1];
    let err = transport.send_packet(&oversized).await.unwrap_err();
    assert_invalid_size(&err);
    let mut buf = vec![0; 65536];
    let strip = |body: &[u8], addr| body.strip_prefix(&wire_addr(addr)[..]).unwrap().to_vec();
    for (id, dest) in [(0, target), (1, "[2001:db8::8]:123".parse().unwrap())] {
        transport
            .send_to_checked(dest, None, b"request", None, &|| true)
            .await
            .unwrap();
        let (n, client) = step(socket.recv_from(&mut buf)).await;
        let open = |peer: &Peer2022, frame: Vec<u8>| {
            if mixed {
                let msg = peer.open(&frame);
                assert_eq!(msg.packet_id, id);
                (msg.rest, Some(msg.session_id))
            } else {
                (front.open(&frame), None)
            }
        };
        let (a, session_a) = open(&first, strip(&front.open(&buf[..n]), peers[0]));
        let (b, session_b) = open(&second, strip(&a, peers[1]));
        assert_eq!(strip(&tail.open(&strip(&b, peers[2])), dest), b"request");
        let seal = |peer: &LegacyPeer, addr, body: &[u8]| {
            peer.seal(&[wire_addr(addr).as_slice(), body].concat())
        };
        let send = async |addr, body: Vec<u8>| {
            socket
                .send_to(&seal(&front, addr, &body), client)
                .await
                .unwrap();
        };
        let layer = |peer: &Peer2022, session, server, n, addr, body: &[u8]| match session {
            Some(client) => peer.seal(client, server, id * 16 + n, &wire_addr(addr), body),
            None => seal(&front, addr, body),
        };
        let inner = |n, addr, body: &[u8]| layer(&second, session_b, 42, n, addr, body);
        let outer = |n, addr, body: &[u8]| layer(&first, session_a, 43, n, addr, body);
        let wrong = seal(&tail, dest, b"wrong");
        for i in 0..3 {
            let mut sources = peers;
            sources[i].set_port(9999);
            let n = i as u64;
            let frame = inner(n, sources[2], &wrong);
            send(sources[0], outer(n, sources[1], &frame)).await;
        }
        let wrap = |n, body: &[u8]| outer(n, peers[1], body);
        let invalid = inner(3, peers[2], &wrong);
        for n in 0..4 {
            let mut frame = if n < 2 {
                invalid.clone()
            } else {
                wrap(n + 1, &invalid)
            };
            if n % 2 == 0 {
                frame[0] ^= 1;
            } else {
                frame.truncate(10);
            }
            if n < 2 {
                frame = wrap(5 + n, &frame);
            }
            send(peers[0], frame).await;
        }
        let last = seal(&tail, dest, b"reply");
        let valid = inner(7, peers[2], &last);
        let reply = wrap(7, &valid);
        send(peers[0], reply.clone()).await;
        let (n, from) = step(transport.recv_packet(&mut buf)).await;
        assert_eq!((from, &buf[..n]), (dest, b"reply".as_slice()));
        if !mixed {
            continue;
        }
        // A new outer frame cannot make a spent inner packet fresh again.
        send(peers[0], reply).await;
        send(peers[0], wrap(8, &valid)).await;
        let mut batch = [crate::proxy::DatagramSlot::new(512)];
        for _ in 0..2 {
            assert_eq!(step(transport.recv_packets(&mut batch)).await, 1);
            assert!(batch[0].take_packet().unwrap().is_none());
        }
    }
}

#[derive(Debug)]
struct BatchCarrier {
    addr: SocketAddr,
    budget: std::sync::atomic::AtomicU16,
    sent: std::sync::Mutex<Vec<Vec<u8>>>,
    starts: AtomicUsize,
    atomic: bool,
    polls: AtomicUsize,
}

impl BatchCarrier {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            budget: 1500.into(),
            sent: Default::default(),
            starts: 0.into(),
            atomic: false,
            polls: 0.into(),
        }
    }
}

impl PacketTransport for BatchCarrier {
    fn relay_addr(&self) -> SocketAddr {
        self.addr
    }
    fn multi_target(&self) -> Option<&dyn MultiTargetTransport> {
        Some(self)
    }
    fn frame_stream_torn(&self) -> bool {
        true
    }
    fn size_rejection_is_packet_local(&self) -> bool {
        true
    }
    fn max_payload_size(&self) -> u16 {
        self.budget.load(Ordering::Relaxed)
    }
    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        self.starts.fetch_add(1, Ordering::Relaxed);
        SendUdpFuture::stateful(async move {
            tokio::task::yield_now().await;
            self.sent.lock().unwrap().push(send.data.to_vec());
            Ok(())
        })
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn receive_batch_width(&self, funded: usize, _: &Arc<honk_io::udp::BufferCharge>) -> usize {
        funded / 2
    }
    fn release_receive_batch(&self) -> bool {
        false
    }
    fn receive<'a>(&'a self, slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        RecvUdpFuture::new(async move {
            let PacketSlots::Batch(batch) = slots else {
                panic!("carrier read scalarized")
            };
            assert_eq!(batch.len(), 4);
            Ok((4, None))
        })
    }
}

impl AtomicDatagrams for BatchCarrier {
    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        _: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<Result<usize, BatchSendError>> {
        assert_eq!(target, self.addr);
        assert_eq!(payloads.len(), 1);
        if self.polls.fetch_add(1, Ordering::Relaxed) == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.sent.lock().unwrap().push(payloads[0].to_vec());
        Poll::Ready(Ok(1))
    }
}

impl MultiTargetTransport for BatchCarrier {
    fn atomic_datagrams(&self) -> Option<&dyn AtomicDatagrams> {
        self.atomic.then_some(self)
    }
    fn enable_dialed_domain_reply_ports(&self) {}
    fn carrier_addr(&self) -> Option<SocketAddr> {
        Some(self.addr)
    }
}

#[tokio::test]
async fn chained_send_keeps_authority_and_writer_across_pending() {
    let (relay, target, hops) = batch_path();
    for (native, keep) in [(true, false), (true, true), (false, true)] {
        let carrier = Arc::new(BatchCarrier {
            atomic: true,
            ..BatchCarrier::new(relay)
        });
        let io = SsExit::new(&hops, target, None)
            .unwrap()
            .attach(carrier.clone(), 1, native);
        let admitted = AtomicBool::new(false);
        let live = AtomicBool::new(true);
        let current = || live.load(Ordering::Relaxed);
        let mut send =
            std::pin::pin!(io.send_to_checked(target, None, b"one", Some(&admitted), &current));
        assert!(futures_util::poll!(&mut send).is_pending());
        assert!(!admitted.load(Ordering::Acquire));
        assert!(carrier.sent.lock().unwrap().is_empty());
        assert_eq!(carrier.polls.load(Ordering::Relaxed), usize::from(native));
        assert_eq!(carrier.starts.load(Ordering::Relaxed), usize::from(!native));
        live.store(keep, Ordering::Relaxed);
        let Poll::Ready(result) = futures_util::poll!(&mut send) else {
            panic!("second poll did not finish the original send");
        };
        if keep {
            result.unwrap();
        } else {
            assert_eq!(
                io_packet_rejection(&result.unwrap_err()),
                Some(PacketRejection::Cancelled)
            );
        }
        assert_eq!(admitted.load(Ordering::Acquire), native && keep);
        assert_eq!(carrier.sent.lock().unwrap().len(), usize::from(keep));
        assert_eq!(carrier.starts.load(Ordering::Relaxed), usize::from(!native));
        let polls = carrier.polls.load(Ordering::Relaxed);
        assert_eq!(polls, if native { 1 + usize::from(keep) } else { 0 });
    }
}

fn batch_path() -> (
    SocketAddr,
    SocketAddr,
    [Arc<crate::runtime::NodeRuntime>; 2],
) {
    let relay: SocketAddr = "192.0.2.1:9000".parse().unwrap();
    let target = "192.0.2.2:80".parse().unwrap();
    let mut exit = legacy_node(relay, LEGACY_METHODS[0]);
    exit.host = relay.ip().to_string();
    let hops = [exit_node("192.0.2.3", 8000), exit]
        .map(|node| crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap());
    (relay, target, hops)
}

#[tokio::test]
async fn chained_batch_preserves_valid_slots_and_forwards_carrier_state() {
    let (relay, target, hops) = batch_path();
    let owner = crate::proxy::packet_transport_with_owner(Arc::new(BatchCarrier::new(relay)), ());
    assert!(owner.frame_stream_torn() && owner.size_rejection_is_packet_local());
    assert_eq!(
        owner.multi_target().unwrap().reuse_attachment(),
        Some(Some(relay))
    );
    let peer = LegacyPeer::new(LEGACY_METHODS[0], PASSWORD);
    for native in [false, true] {
        let io = SsExit::new(&hops, target, None)
            .unwrap()
            .attach(owner.clone(), 1, native);
        assert_eq!(io.reuse_attachment(), Some(None));
        assert!(!io.release_receive_batch());
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let credit = Arc::new((
                honk_netstack::MemoryBudget::new(1).reserve(1).unwrap(),
                None,
            ));
            assert_eq!(io.receive_batch_width(8, &credit), 4);
        }
        let mut batch = [0u8, 1, 2, 3].map(|i| {
            let mut slot = crate::proxy::DatagramSlot::new(256);
            let mut frame = peer.seal(&[wire_addr(target), vec![i]].concat());
            if i == 2 {
                frame[0] ^= 1;
            }
            let range = 7..7 + frame.len();
            slot.wire[range.clone()].copy_from_slice(&frame);
            let mut source = relay;
            if i == 1 {
                source.set_port(9001);
            }
            slot.packet = Ok(Some((range, source)));
            slot
        });
        assert_eq!(step(io.recv_packets(&mut batch)).await, 4);
        for (i, slot) in batch.iter_mut().enumerate() {
            let byte = [i as u8];
            assert_eq!(
                slot.take_packet().unwrap(),
                matches!(i, 0 | 3).then_some((&byte[..], target))
            );
        }
    }
}

#[tokio::test]
async fn dns_padding_rejection_spends_no_inner_packet_id() {
    use crate::runtime::NodeRuntime;
    let relay: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let target: SocketAddr = "192.0.2.3:80".parse().unwrap();
    let front = exit_node("127.0.0.1", 8000);
    let inner = Peer2022::new(METHODS_2022[0].0);
    for native in [true, false] {
        let mut hops = vec![NodeRuntime::try_ephemeral(&front).unwrap()];
        if !native {
            hops.push(NodeRuntime::try_ephemeral(&exit_node("192.0.2.1", 8080)).unwrap());
        }
        hops.push(NodeRuntime::try_ephemeral(&exit_node("192.0.2.2", 53)).unwrap());
        let mut exit = SsExit::new(&hops, target, None).unwrap();
        if native {
            exit.entry = Some(Arc::new(
                ShadowsocksHandler::udp_transport(&front, relay, None, STEP)
                    .await
                    .unwrap(),
            ));
        }
        let carrier = Arc::new(BatchCarrier::new(relay));
        let transport = exit.attach(carrier.clone(), 0, native);
        // The fixed headers fit exactly; even the smallest DNS padding cannot.
        let overhead = inner.client_overhead() * (hops.len() - 1);
        carrier
            .budget
            .store((overhead + 1) as u16, Ordering::Relaxed);
        assert_eq!(transport.max_payload_size(), 1);
        let err = transport.send_packet(b"x").await.unwrap_err();
        assert_invalid_size(&err);
        assert!(carrier.sent.lock().unwrap().is_empty());
        carrier.budget.store(1500, Ordering::Relaxed);
        transport.send_packet(b"y").await.unwrap();
        let mut sent = carrier.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let mut wire = sent.pop().unwrap();
        if !native {
            let middle = inner.open(&wire);
            assert!(middle.padding > 0);
            assert_eq!(middle.packet_id, 0);
            wire = middle
                .rest
                .strip_prefix(&wire_addr(relay)[..])
                .unwrap()
                .to_vec();
        }
        let packet = inner.open(&wire);
        assert_eq!(packet.packet_id, 0);
        assert_eq!(packet.rest, [wire_addr(target).as_slice(), b"y"].concat());
    }
}
