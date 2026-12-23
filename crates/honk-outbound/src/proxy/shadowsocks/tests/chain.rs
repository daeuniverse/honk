use super::peer::{METHODS_2022, Peer2022};
use super::*;
use crate::proxy::{PacketRejection, ProxyRegistry, SharedSourceContext, io_packet_rejection};
use crate::runtime::OutboundRuntimeRegistry;

fn exit_node(host: &str, port: u16) -> Node {
    let (method, key) = METHODS_2022[0];
    let mut node = legacy_node(([192, 0, 2, 1], port).into(), method);
    node.name = "exit".into();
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
    let mut entry = legacy_node(addr, LEGACY_METHODS[0]);
    entry.host = addr.ip().to_string();
    entry.address = addr.to_string();
    entry.id = entry.derive_id();
    (socket, entry)
}

#[tokio::test]
async fn chained_ss_udp_leaves_the_exit_name_with_the_entry() {
    let (socket, entry) = entry().await;
    let exit = exit_node("ss.invalid", 8080);
    let via = Node::chain_from_nodes("via", &[&entry, &exit]).unwrap();
    let generation = Arc::new(OutboundRuntimeRegistry::build(&[via.clone(), entry, exit]).unwrap());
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
        let (n, client) = tokio::time::timeout(STEP, socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let raw = outer.open(&buf[..n]);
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
        socket
            .send_to(
                &outer.seal(&[wire_addr("192.0.2.88:8080".parse().unwrap()), response].concat()),
                client,
            )
            .await
            .unwrap();
        let mut slots = [crate::proxy::DatagramSlot::new(256)];
        assert_eq!(
            tokio::time::timeout(STEP, transport.recv_packets(&mut slots))
                .await
                .unwrap()
                .unwrap(),
            1
        );
        assert_eq!(
            slots[0].take_packet().unwrap(),
            Some((&b"reply"[..], target))
        );
    }
    assert_ne!(sessions[0], sessions[1]);
}

#[tokio::test]
async fn chained_ss_udp_authenticates_replies_and_keeps_one_source() {
    let (socket, entry) = entry().await;
    let relay: SocketAddr = "192.0.2.1:9000".parse().unwrap();
    let exit = exit_node("192.0.2.1", relay.port());
    let via = Node::chain_from_nodes("via", &[&entry, &exit]).unwrap();
    let generation = OutboundRuntimeRegistry::build(&[via.clone(), entry, exit]).unwrap();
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
    assert_eq!(
        io_packet_rejection(&err),
        Some(PacketRejection::InvalidSize)
    );
    let outer = LegacyPeer::new(LEGACY_METHODS[0], PASSWORD);
    let inner = Peer2022::new(METHODS_2022[0].0);
    let mut buf = vec![0; 65536];
    let mut association = None;
    for (id, target) in [(0, a), (1, b)] {
        transport
            .send_to_checked(target, None, b"payload", Some(&admitted), &|| true)
            .await
            .unwrap();
        assert!(admitted.swap(false, Ordering::AcqRel));
        let (n, client) = tokio::time::timeout(STEP, socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let raw = outer.open(&buf[..n]);
        let packet = inner.open(raw.strip_prefix(wire_addr(relay).as_slice()).unwrap());
        assert_eq!(
            packet.rest,
            [wire_addr(target).as_slice(), b"payload"].concat()
        );
        let pair = (client, packet.session_id);
        assert_eq!(*association.get_or_insert(pair), pair);
        let reply = inner.seal(packet.session_id, 42, id, &wire_addr(target), b"reply");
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
        let (n, from) = tokio::time::timeout(STEP, transport.recv_packet(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, target);
        assert_eq!(&buf[..n], b"reply");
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
    assert_eq!(
        io_packet_rejection(&err),
        Some(PacketRejection::InvalidSize)
    );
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
    let (socket, entry) = entry().await;
    let peers: [SocketAddr; 3] =
        ["192.0.2.1:8081", "192.0.2.2:8082", "192.0.2.3:8083"].map(|s| s.parse().unwrap());
    let mut nodes = vec![entry];
    for addr in peers {
        let mut node = legacy_node(addr, LEGACY_METHODS[0]);
        node.name = addr.to_string();
        node.host = addr.ip().to_string();
        node.address = addr.to_string();
        node.id = node.derive_id();
        nodes.push(node);
    }
    let via = Node::chain_from_nodes("via", &nodes.iter().collect::<Vec<_>>()).unwrap();
    nodes.push(via.clone());
    let generation = Arc::new(OutboundRuntimeRegistry::build(&nodes).unwrap());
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
    let overhead = 16 + 16 + 7;
    assert_eq!(transport.max_payload_size() as usize, 65507 - 4 * overhead);
    let oversized = vec![0; transport.max_payload_size() as usize + 1];
    let err = transport.send_packet(&oversized).await.unwrap_err();
    assert_eq!(
        io_packet_rejection(&err),
        Some(PacketRejection::InvalidSize)
    );
    let peer = LegacyPeer::new(LEGACY_METHODS[0], PASSWORD);
    let mut buf = vec![0; 65536];
    for dest in [target, "[2001:db8::8]:123".parse().unwrap()] {
        transport
            .send_to_checked(dest, None, b"request", None, &|| true)
            .await
            .unwrap();
        let (n, client) = tokio::time::timeout(STEP, socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let mut body = buf[..n].to_vec();
        for addr in peers.into_iter().chain([dest]) {
            body = peer
                .open(&body)
                .strip_prefix(wire_addr(addr).as_slice())
                .unwrap()
                .to_vec();
        }
        assert_eq!(body, b"request");
        for bad in [Some(0), Some(1), Some(2), None] {
            let data = if bad.is_some() { b"wrong" } else { b"reply" };
            let mut reply = peer.seal(&[wire_addr(dest).as_slice(), data].concat());
            for (index, mut addr) in peers.into_iter().enumerate().rev() {
                if bad == Some(index) {
                    addr.set_port(9999);
                }
                reply = peer.seal(&[wire_addr(addr), reply].concat());
            }
            socket.send_to(&reply, client).await.unwrap();
        }
        let (n, from) = tokio::time::timeout(STEP, transport.recv_packet(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((from, &buf[..n]), (dest, b"reply".as_slice()));
    }
}
