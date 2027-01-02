use super::*;
use crate::proxy::{MultiTargetTransport, SharedSourceContext, SharedSourceOutbound as _};

fn source_context() -> SharedSourceContext {
    SharedSourceContext {
        domain_id: 0,
        client: "127.0.0.1:4567".parse().unwrap(),
        reply_destination: None,
        packet_source: None,
    }
}

async fn shared(
    runtime: Arc<crate::runtime::NodeRuntime>,
    speculative: bool,
) -> Arc<dyn MultiTargetTransport> {
    let target = "192.0.2.1:53".parse().unwrap();
    Hysteria2Handler::new()
        .prepare_shared_source(
            runtime,
            target,
            None,
            Duration::from_secs(5),
            speculative,
            source_context(),
        )
        .await
        .unwrap()
        .commit()
        .await
        .unwrap()
}

async fn receive(transport: &dyn PacketTransport, buf: &mut [u8]) -> (usize, SocketAddr) {
    tokio::time::timeout(Duration::from_secs(5), transport.recv_packet(buf))
        .await
        .unwrap()
        .unwrap()
}

async fn accept_udp_wire_peer(server: &Endpoint) -> crate::quic::QuicConnection {
    let conn = server.accept().await.unwrap().await.unwrap();
    let (send, recv) = conn.accept_bi().await.unwrap();
    handle_server_stream(
        send,
        recv,
        Arc::new(AtomicBool::new(false)),
        TEST_PASSWORD,
        Duration::ZERO,
        0,
        true,
    )
    .await;
    conn
}

#[tokio::test]
async fn hopping_quic_through_hy2_accepts_the_echoed_domain_and_wire_port() {
    use crate::proxy::{DialRef, ProxyRegistry, addr::SocksAddr};
    use tokio::net::UdpSocket;

    let inner = start_server(TEST_PASSWORD).await;
    let (outer, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let mut front = test_node(addr.port(), TEST_PASSWORD);
    front.name = "front".into();
    front.id = front.derive_id();
    let base = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hop = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = hop.local_addr().unwrap().port();
    let mut exit = test_node(base.local_addr().unwrap().port(), TEST_PASSWORD);
    exit.host = "inner.invalid".into();
    exit.address = format!("inner.invalid:{}", exit.port);
    exit.hysteria2_mut().unwrap().port_hopping = Some(port.to_string());
    exit.id = exit.derive_id();
    let chain = Node::chain_from_nodes("via", &[&front, &exit]).unwrap();
    let id = chain.id;
    let generation =
        Arc::new(crate::runtime::OutboundRuntimeRegistry::build(&[chain, front, exit]).unwrap());
    let registry = ProxyRegistry::default_resolver().unwrap();
    let forward = async {
        let conn = accept_udp_wire_peer(&outer).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(inner).await.unwrap();
        let mut session = None;
        let mut packet_id = 0u16;
        let mut defrag = Defragmenter::new(MAX_UDP_SIZE);
        let mut tx = vec![0; MAX_UDP_SIZE];
        let mut rx = vec![0; MAX_UDP_SIZE];
        let echo_name = format!("INNER.invalid:{port}");
        loop {
            tokio::select! {
                data = conn.read_datagram() => {
                    let msg = decode_udp_message(data.unwrap()).unwrap();
                    assert!(matches!(&msg.addr, SocksAddr::Domain(name, p) if name == "inner.invalid" && *p == port));
                    session = Some(msg.session_id);
                    if let Some(packet) = defrag.feed(msg.packet_id, msg.frag_id, msg.frag_total, Some(inner), msg.data, &mut tx) {
                        socket.send(&tx[..packet.unwrap().0]).await.unwrap();
                    }
                }
                n = socket.recv(&mut rx), if session.is_some() => {
                    packet_id = packet_id.wrapping_add(1);
                    let mut frames = fragment_udp_message(session.unwrap(), packet_id, [&echo_name, ""], &rx[..n.unwrap()], conn.max_datagram_size().unwrap()).unwrap();
                    for frame in frames.as_mut_slice() {
                        conn.send_datagram(std::mem::take(frame)).await.unwrap();
                    }
                }
            }
        }
    };
    tokio::select! {
        () = forward => unreachable!(),
        () = crate::test_support::chain_quic::exchange(&registry, &generation, DialRef::Node(id), b"nested hy2") => {}
    }
    generation.shutdown().await;
}

#[tokio::test]
async fn application_batch_prefix_under_quic_pressure() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (server, address) = testutil::server_endpoint(&[b"h3"], true).unwrap();
        let peer = tokio::spawn(async move { accept_udp_wire_peer(&server).await });
        let mut node = test_node(address.port(), TEST_PASSWORD);
        node.id = node.derive_id();
        let mut runtime = crate::runtime::NodeRuntime::try_ephemeral_guarded(&node).unwrap();
        let source = shared(runtime.runtime(), false).await;
        source
            .quic_path()
            .unwrap()
            .1
            .assert_application_prefix(source.as_ref(), &peer.await.unwrap(), |frame| {
                let msg = decode_udp_message_cached(frame, None).unwrap();
                (
                    msg.session_id,
                    msg.packet_id,
                    msg.frag_id,
                    msg.frag_total,
                    msg.data,
                )
            })
            .await;
        drop(source);
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

async fn udp_wire_peer(
    target: SocketAddr,
    domain: Option<&str>,
) -> (
    Endpoint,
    Arc<dyn PacketTransport>,
    crate::quic::QuicConnection,
    u32,
) {
    let (endpoint, address) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let server = endpoint.clone();
    let peer = tokio::spawn(async move {
        let conn = accept_udp_wire_peer(&server).await;
        let first = conn.read_datagram().await.unwrap();
        assert!(first.len() >= 9);
        let session = u32::from_be_bytes(first[..4].try_into().unwrap());
        (conn, session)
    });
    let transport = Hysteria2Handler::new()
        .dial_udp_transport(
            &test_node(address.port(), TEST_PASSWORD),
            target,
            domain,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    transport.send_packet(b"prime").await.unwrap();
    let (conn, session) = tokio::time::timeout(Duration::from_secs(5), peer)
        .await
        .unwrap()
        .unwrap();
    (endpoint, transport, conn, session)
}

#[tokio::test]
async fn udp_send_fragments_against_the_live_quic_limit() {
    let timeout = Duration::from_secs(5);
    tokio::time::timeout(timeout, async {
        const ORIGINAL_MTU: usize = 1252;
        let ceiling = Arc::new(AtomicUsize::new(ORIGINAL_MTU));
        let limit = Arc::clone(&ceiling);
        let endpoint = filtered_endpoint(move |len| len <= limit.load(Ordering::Relaxed));
        let mut node = test_node(endpoint.local_addr().unwrap().port(), TEST_PASSWORD);
        node.hysteria2_mut().unwrap().quic.disable_mtu_discovery = false;
        let handler = Hysteria2Handler::new();
        let client = handler.build_client(&node, None).await.unwrap();
        let (connected, peer) =
            tokio::join!(client.connection(timeout), accept_udp_wire_peer(&endpoint));
        let (conn, _) = connected.unwrap();
        while conn.stats().mtu != ORIGINAL_MTU as u64 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let target = "192.0.2.1:53".parse().unwrap();
        let transport = handler
            .udp_transport_via_client(client, target, None, timeout, true)
            .await
            .unwrap();
        let before = conn.max_datagram_size().unwrap();
        let header = encode_udp_message(0, 0, 0, 1, [&transport.addr, ""], b"").len();
        let payload = vec![b'x'; before - header];

        transport.send_packet(&payload).await.unwrap();
        let first = decode_udp_message(peer.read_datagram().await.unwrap()).unwrap();
        assert_eq!((first.frag_id, first.frag_total), (0, 1));
        assert_eq!(first.data, payload);

        ceiling.store(ORIGINAL_MTU - 1, Ordering::Relaxed);
        assert!(conn.revalidate_pmtu_for_test());
        while conn.stats().mtu != (ORIGINAL_MTU - 1) as u64 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(conn.max_datagram_size(), Some(before - 1));

        transport.send_packet(&payload).await.unwrap();
        let mut fragments = [
            decode_udp_message(peer.read_datagram().await.unwrap()).unwrap(),
            decode_udp_message(peer.read_datagram().await.unwrap()).unwrap(),
        ];
        fragments.sort_unstable_by_key(|m| m.frag_id);
        let [head, tail] = fragments;
        assert_eq!((head.frag_id, tail.frag_id), (0, 1));
        for fragment in [&head, &tail] {
            assert_eq!(fragment.session_id, first.session_id);
            assert_eq!(fragment.packet_id, first.packet_id.wrapping_add(1));
            assert_eq!(fragment.frag_total, 2);
            assert_eq!(fragment.addr, first.addr);
        }
        assert!(!head.data.is_empty() && !tail.data.is_empty());
        assert_eq!(
            (head.data.as_ref(), tail.data.as_ref()),
            payload.split_at(head.data.len())
        );
    })
    .await
    .expect("loopback peer did not receive the two logical sends");
}

fn reply_frame(
    session: u32,
    packet: u16,
    fragment: u8,
    total: u8,
    peer: &str,
    payload: &[u8],
) -> Bytes {
    // Independent short-vstring wire vector, not the production encoder.
    assert!(peer.len() < 64);
    let mut frame = session.to_be_bytes().to_vec();
    frame.extend_from_slice(&packet.to_be_bytes());
    frame.extend_from_slice(&[fragment, total, peer.len() as u8]);
    frame.extend_from_slice(peer.as_bytes());
    frame.extend_from_slice(payload);
    frame.into()
}

#[tokio::test]
async fn udp_reply_source_survives_reassembly() {
    for (target, peer, expected_peer) in [
        ("192.0.2.1:53", "192.0.2.99:5353", "192.0.2.99:5353"),
        (
            "192.0.2.1:53",
            "[::ffff:192.0.2.99]:5353",
            "192.0.2.99:5353",
        ),
        (
            "[2001:db8::1]:53",
            "[2001:db8::99]:5353",
            "[2001:db8::99]:5353",
        ),
    ] {
        let target = target.parse().unwrap();
        let (_endpoint, transport, conn, session) = udp_wire_peer(target, None).await;
        assert!(transport.allows_full_cone_replies());
        for (packet, frames, expected) in [
            (1, vec![(0, 1, b"single".as_slice())], b"single".as_slice()),
            (
                2,
                vec![(1, 2, b"tail".as_slice()), (0, 2, b"head".as_slice())],
                b"headtail".as_slice(),
            ),
        ] {
            for (fragment, total, payload) in frames {
                let peer = if total > 1 && fragment == 0 {
                    expected_peer
                } else {
                    peer
                };
                conn.send_datagram(reply_frame(session, packet, fragment, total, peer, payload))
                    .await
                    .unwrap();
            }
            let mut buf = [0; 32];
            let (n, source) = receive(&*transport, &mut buf).await;
            assert_eq!(
                (source, &buf[..n]),
                (expected_peer.parse().unwrap(), expected)
            );
            assert_eq!(transport.relay_addr(), target);
        }
    }
}

#[tokio::test]
async fn udp_fragments_reject_conflicting_sources() {
    let target = "192.0.2.1:53".parse().unwrap();
    let (_endpoint, transport, conn, session) = udp_wire_peer(target, None).await;
    for (fragment, peer, payload) in [
        (1, "192.0.2.99:5353", b"tail".as_slice()),
        (1, "192.0.2.88:5353", b"duplicate".as_slice()),
        (0, "192.0.2.88:5353", b"wrong".as_slice()),
        (0, "192.0.2.99:5353", b"head".as_slice()),
    ] {
        conn.send_datagram(reply_frame(session, 1, fragment, 2, peer, payload))
            .await
            .unwrap();
    }
    let mut buf = [0; 32];
    let (n, peer) = receive(&*transport, &mut buf).await;
    assert_eq!(
        (peer, &buf[..n]),
        ("192.0.2.99:5353".parse().unwrap(), b"headtail".as_slice())
    );
    conn.send_datagram(reply_frame(session, 2, 0, 1, "192.0.2.88:5353", b"next"))
        .await
        .unwrap();
    let (n, peer) = receive(&*transport, &mut buf).await;
    assert_eq!(
        (peer, &buf[..n]),
        ("192.0.2.88:5353".parse().unwrap(), b"next".as_slice())
    );
}

#[tokio::test]
async fn udp_domain_reply_requires_exact_captured_target() {
    let target = "192.0.2.1:53".parse().unwrap();
    for (domain, reply_domain) in [
        (None, "requested.invalid:53"),
        (None, "ReQuEsTeD.InVaLiD:53"),
        (Some("requested.invalid"), "requested.invalid:53"),
        (Some("requested.invalid"), "ReQuEsTeD.InVaLiD:53"),
    ] {
        let (_endpoint, transport, conn, session) = udp_wire_peer(target, domain).await;
        for (packet, peer, payload) in [
            (1, "FoReIgN.InVaLiD:53", b"foreign".as_slice()),
            (2, "ReQuEsTeD.InVaLiD:54", b"wrong port".as_slice()),
            (3, reply_domain, b"domain".as_slice()),
            (4, "192.0.2.1:53", b"numeric".as_slice()),
        ] {
            conn.send_datagram(reply_frame(session, packet, 0, 1, peer, payload))
                .await
                .unwrap();
        }
        let mut buf = [0; 32];
        let (n, source) = receive(&*transport, &mut buf).await;
        assert_eq!(source, target);
        assert_eq!(
            &buf[..n],
            if domain.is_some() {
                b"domain".as_slice()
            } else {
                b"numeric".as_slice()
            }
        );
    }
}

#[tokio::test]
async fn only_single_target_udp_captures_the_request_observer() {
    use crate::runtime::flow_observation::{FlowContext, FlowEvent, FlowObserver, Milestone};

    for speculative in [Some(false), Some(true), None] {
        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let [a, b, failed] = std::array::from_fn::<_, 3, _>(|_| {
            let events = Arc::clone(&events);
            FlowObserver::new(
                FlowContext {
                    flow_id: uuid::Uuid::new_v4(),
                    generation: 1,
                    attempt_id: None,
                    lookup_id: None,
                    dns_purpose: "proxy_server",
                },
                Arc::new(move |context, event| {
                    if matches!(
                        event,
                        FlowEvent::Milestone {
                            milestone: Milestone::TargetRequestSent
                        }
                    ) {
                        events.lock().push(context.flow_id);
                    }
                }),
            )
        });
        let address = start_server(TEST_PASSWORD).await;
        let mut node = test_node(address.port(), TEST_PASSWORD);
        node.id = node.derive_id();
        let mut runtime = crate::runtime::NodeRuntime::try_ephemeral_guarded(&node).unwrap();
        let handler = Hysteria2Handler::new();
        let target = "192.0.2.1:53".parse().unwrap();
        let other = "192.0.2.2:5353".parse().unwrap();
        let transport = {
            let prepare = async {
                if let Some(speculative) = speculative {
                    shared(runtime.runtime(), speculative).await
                } else {
                    let client = handler
                        .client_for_runtime(&runtime.runtime())
                        .await
                        .unwrap();
                    handler
                        .udp_transport_via_client(
                            client,
                            target,
                            None,
                            Duration::from_secs(5),
                            true,
                        )
                        .await
                        .unwrap() as Arc<dyn crate::proxy::MultiTargetTransport>
                }
            };
            tokio::pin!(prepare);
            a.scope(&mut prepare).await
        };
        assert_eq!(transport.carrier_addr().unwrap(), address);
        assert!(events.lock().is_empty());
        assert!(
            b.scope(transport.send_to(other, None, &vec![0; MAX_UDP_SIZE + 1], false, None))
                .await
                .is_err()
        );
        assert!(events.lock().is_empty());
        transport
            .send_to(other, None, b"unobserved", false, None)
            .await
            .unwrap();
        let mut buf = [0; 32];
        let (n, peer) = receive(&*transport, &mut buf).await;
        assert_eq!((peer, &buf[..n]), (other, b"unobserved".as_slice()));
        if speculative.is_some() {
            assert!(events.lock().is_empty());
        } else {
            assert_eq!(events.lock().as_slice(), &[a.context().flow_id]);
        }
        for (observer, peer) in [(&b, other), (&b, other), (&a, target), (&a, target)] {
            observer
                .scope(transport.send_to(peer, None, b"observed", false, None))
                .await
                .unwrap();
            let (n, source) = receive(&*transport, &mut buf).await;
            assert_eq!((source, &buf[..n]), (peer, b"observed".as_slice()));
        }
        let expected: Vec<_> = speculative
            .is_none()
            .then_some(a.context().flow_id)
            .into_iter()
            .collect();
        assert_eq!(*events.lock(), expected);
        handler
            .client_for_runtime(&runtime.runtime())
            .await
            .unwrap()
            .connection(Duration::from_secs(5))
            .await
            .unwrap()
            .0
            .close(0, b"test closed");
        assert!(
            failed
                .scope(transport.send_to(other, None, b"failed", false, None))
                .await
                .is_err()
        );
        assert_eq!(*events.lock(), expected);
        drop(transport);
        runtime.close().await.unwrap();
    }
}

async fn loopback_udp(target: SocketAddr) -> Arc<Hy2UdpTransport> {
    let address = start_server(TEST_PASSWORD).await;
    let handler = Hysteria2Handler::new();
    let client = handler
        .build_client(&test_node(address.port(), TEST_PASSWORD), None)
        .await
        .unwrap();
    handler
        .udp_transport_via_client(client, target, None, Duration::from_secs(5), true)
        .await
        .unwrap()
}

#[tokio::test]
async fn udp_source_send_to_tracks_physical_admission() {
    let target = "192.0.2.1:53".parse().unwrap();
    let other = "192.0.2.2:5353".parse().unwrap();
    let transport = loopback_udp(target).await;
    let admitted = AtomicBool::new(false);
    assert!(
        transport
            .send_to(other, None, &[0; MAX_UDP_SIZE + 1], Some(&admitted), None)
            .await
            .is_err()
    );
    assert!(!admitted.load(Ordering::Acquire));
    transport
        .send_to(other, None, b"", Some(&admitted), None)
        .await
        .unwrap();
    assert!(admitted.load(Ordering::Acquire));
    admitted.store(false, Ordering::Release);
    transport
        .send_to(other, None, b"other target", Some(&admitted), None)
        .await
        .unwrap();
    assert!(admitted.load(Ordering::Acquire));
    let mut buf = [0; 32];
    let (n, source) = receive(&*transport, &mut buf).await;
    assert_eq!((source, &buf[..n]), (other, b"other target".as_slice()));
    assert_eq!(transport.relay_addr(), target);
    admitted.store(false, Ordering::Release);
    transport.state.conn.close(0, b"test closed");
    assert!(
        transport
            .send_to(other, None, b"next", Some(&admitted), None)
            .await
            .is_err()
    );
    assert!(!admitted.load(Ordering::Acquire));
}

#[tokio::test]
async fn cancelled_receiver_hands_off_with_one_acquisition() {
    let peer = "192.0.2.99:5353";
    let (_endpoint, transport, conn, session) =
        udp_wire_peer("192.0.2.1:53".parse().unwrap(), None).await;
    testutil::check_cancelled_receiver(
        transport.as_ref(),
        async {
            conn.send_datagram(reply_frame(session, 1, 0, 1, peer, b"reply"))
                .await
                .unwrap();
        },
        peer.parse().unwrap(),
    )
    .await;
}

#[test]
fn queued_and_pending_payloads_release_the_receive_batch() {
    let wire = reply_frame(1, 7, 0, 2, "192.0.2.1:53", b"x");
    testutil::check_compact_fragments(
        &wire,
        |view| decode_udp_message(view).unwrap(),
        |msg| msg.data,
    );
}

#[tokio::test]
async fn paused_session_keeps_512_replies_without_drops() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::hysteria2::tests::source_udp::paused_session_keeps_512_replies_without_drops",
    ) {
        return;
    }
    let transport = loopback_udp("192.0.2.1:53".parse().unwrap()).await;
    testutil::check_paused_session(&*transport, &transport.rx, &transport.state.path_health).await;
}

#[tokio::test]
async fn chained_ss_udp_reuses_the_committed_quic_entry() {
    use crate::proxy::ProxyRegistry;
    let addr = start_server(TEST_PASSWORD).await;
    let mut front = test_node(addr.port(), TEST_PASSWORD);
    front.id = front.derive_id();
    let exit = Node::from_share_link("ss://YWVzLTEyOC1nY206cGFzcw@127.0.0.1:8388#exit").unwrap();
    let via = Node::chain_from_nodes("via", &[&front, &exit]).unwrap();
    let id = via.id;
    let generation =
        Arc::new(crate::runtime::OutboundRuntimeRegistry::build(&[via, front, exit]).unwrap());
    let registry = ProxyRegistry::default_resolver().unwrap();
    let target = "192.0.2.1:53".parse().unwrap();
    let timeout = Duration::from_secs(5);
    let flow = registry
        .dial_udp_transport_runtime(generation.clone(), id, target, None, timeout)
        .await
        .unwrap();
    let source = registry
        .prepare_shared_source(
            generation.get(&id).unwrap(),
            target,
            None,
            timeout,
            false,
            source_context(),
        )
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    assert!(std::ptr::eq(
        flow.quic_path().unwrap().0,
        source.quic_path().unwrap().0
    ));
    generation.shutdown().await;
}

#[tokio::test]
async fn ss_udp_route_reuses_authoritative_quic_entry_and_isolates_cold_candidates() {
    use crate::proxy::ProxyRegistry;
    use crate::test_support::chain_relay;
    use honk_config::group_graph::{Composed, compose};
    use honk_config::node::Node;
    use tokio::sync::mpsc;

    let (endpoint, address) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else { continue };
            accepted_tx.send(conn.clone()).unwrap();
            tokio::spawn(handle_connection(
                conn,
                TEST_PASSWORD,
                Duration::ZERO,
                0,
                true,
            ));
        }
    });

    let mut front = test_node(address.port(), TEST_PASSWORD);
    front.name = "front".into();
    front.id = front.derive_id();
    let ss = Node::from_share_link("ss://YWVzLTEyOC1nY206cGFzcw@127.0.0.1:8388#exit").unwrap();
    let relay = chain_relay::quic_relay(address).await;
    let (xhttp, peer, mut closed) = chain_relay::xhttp_relay(address).await;
    let mut trojan = Node::from_share_link("trojan://secret@127.0.0.1:4443#middle").unwrap();
    trojan.tls_mut().unwrap().enabled = false;
    trojan.id = trojan.derive_id();
    let registry = ProxyRegistry::default_resolver().unwrap();
    let target = "192.0.2.1:53".parse().unwrap();
    let timeout = Duration::from_secs(5);
    let mut accepted = async || {
        tokio::time::timeout(timeout, accepted_rx.recv())
            .await
            .unwrap()
            .unwrap()
    };
    for nodes in [
        vec![front.clone(), trojan, ss.clone()],
        vec![relay, front.clone()],
        vec![xhttp, front.clone()],
        vec![front, ss],
    ] {
        let id = nodes[0].id;
        let Composed::Routed(route) = compose(id, &[id], nodes[1..].iter().map(|n| n.id)) else {
            panic!("expected UDP route")
        };
        let generation = Arc::new(crate::runtime::OutboundRuntimeRegistry::build(&nodes).unwrap());
        let prepare = async |cold| {
            registry
                .prepare_udp_route(generation.clone(), &route, target, None, timeout, cold)
                .await
                .unwrap()
        };
        let prefix = generation.get(&id).unwrap();
        let loser = prepare(true).await;
        let conn = accepted().await;
        let nested = nodes[1].hysteria2().is_some();
        let runtime = if nested {
            generation
                .route_runtime(&route)
                .unwrap()
                .quic_hop(1, |_| unreachable!())
                .unwrap()
        } else {
            prefix.clone()
        };
        assert_eq!(runtime.warm_counts().clients, Some(0));
        assert_eq!(prefix.warm_counts().sessions, 0);
        drop(loser);
        if nodes[0].is_xhttp() {
            // Dropping a private H2 session can discard the final QUIC close packet.
            tokio::time::timeout(timeout, closed.recv())
                .await
                .unwrap()
                .unwrap();
            conn.close(0, b"carrier gone");
        } else {
            tokio::time::timeout(timeout, conn.closed())
                .await
                .expect("loser kept its QUIC connection");
        }
        assert_eq!(runtime.warm_counts().clients, Some(0));
        assert_eq!(prefix.warm_counts().sessions, 0);
        if nodes.len() == 2 {
            let first = prepare(nested).await.commit().await.unwrap();
            let incumbent = accepted().await;
            let connection = first.quic_path().unwrap().1.stable_id();
            assert_eq!(runtime.warm_counts().clients, Some(1));
            for cold in [false, true, false] {
                let next = prepare(cold).await.commit().await.unwrap();
                let next_id = next.quic_path().unwrap().1.stable_id();
                if cold {
                    assert_ne!(connection, next_id);
                    accepted().await;
                } else {
                    assert_eq!(connection, next_id);
                    assert!(
                        tokio::time::timeout(Duration::from_millis(100), accepted())
                            .await
                            .is_err()
                    );
                }
                assert!(incumbent.close_reason().is_none());
            }
            if nodes[0].is_xhttp() {
                assert_eq!(prefix.warm_counts().sessions, 0);
                // Only a redial reads the promoted client's prefix mode again.
                incumbent.close(0, b"force redial");
                tokio::time::timeout(timeout, first.quic_path().unwrap().1.closed())
                    .await
                    .unwrap();
                let next = prepare(false).await.commit().await.unwrap();
                accepted().await;
                assert_ne!(connection, next.quic_path().unwrap().1.stable_id());
                assert_eq!(prefix.warm_counts().sessions, 1);
            }
        }
        generation.shutdown().await;
    }
    peer.abort();
    server.abort();
}

#[tokio::test]
async fn high_session_bits_and_empty_body_cannot_alias_a_valid_reply() {
    let addr = "192.0.2.1:53";
    let target = addr.parse().unwrap();
    let (_endpoint, transport, conn, session) = udp_wire_peer(target, None).await;
    for (id, packet, data) in [
        (session ^ (1 << 31), 1, b"foreign".as_slice()),
        (session, 2, b""),
        (session, 3, b"ok"),
    ] {
        conn.send_datagram(reply_frame(id, packet, 0, 1, addr, data))
            .await
            .unwrap();
    }
    let mut buf = [0; 16];
    let (n, peer) = receive(transport.as_ref(), &mut buf).await;
    assert_eq!(peer, target);
    assert_eq!(&buf[..n], b"ok");
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn qb1_direct_demux() {
    let target = "192.0.2.1:53".parse().unwrap();
    let (_server, udp, _peer, _) = udp_wire_peer(target, None).await;
    udp.quic_path().unwrap().1.assert_datagram_reader(true);
}
