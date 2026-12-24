use super::reply::{ReplyNotifications, SourceReplyPipeline};
use super::*;
use honk_outbound::proxy::MAX_NATIVE_DATAGRAMS;

type Burst = ReplyBurst<reply::SourceReplyTarget>;

pub(super) async fn flush(
    pool: &UdpEndpointPool,
    pipe: &mut SourceReplyPipeline<'_>,
    burst: &mut Burst,
) {
    let mut run = [&[][..]; honk_netstack::MAX_USO_TX];
    if burst.retain_current(pool, pipe.owner)
        && let Some((target, peer, n)) = burst.take(&mut run)
    {
        send(
            pool,
            pipe,
            peer,
            target,
            &run[..n],
            &mut ReplyNotifications::default(),
        )
        .await;
    }
}

pub(super) async fn deliver(
    pool: &UdpEndpointPool,
    pipe: &mut SourceReplyPipeline<'_>,
    mut slots: &mut [DatagramSlot],
    burst: &mut Burst,
    burst_candidate: bool,
) -> io::Result<()> {
    let owner = pipe.owner;
    let client = owner.scope.client;
    if burst.retain_current(pool, owner) {
        let (used, room) = burst.extend(client, slots);
        if room && burst_candidate && owner.transport.continue_receive_burst() {
            return Ok(());
        }
        flush(pool, pipe, burst).await;
        slots = &mut slots[used..];
    }
    let n = slots.len();
    let mut notices = ReplyNotifications::default();
    while let Some((slot, tail)) = slots.split_first_mut() {
        slots = tail;
        if !owner.is_ready() {
            break;
        }
        let Some((payload, peer)) = slot.take_packet()? else {
            notices.flush();
            pipe.flush_all().await;
            continue;
        };
        let target = pool.classify_source_reply(owner, peer);
        let mut run = [&[][..]; MAX_NATIVE_DATAGRAMS];
        run[0] = payload;
        let followers = if matches!(target, reply::SourceReplyTarget::Flow { .. }) {
            slots.iter().take(run.len()-1).take_while(|slot| matches!(&slot.packet, Ok(Some((range, next))) if *next == peer && slot.wire.get(range.clone()).is_some())).count()
        } else {
            0
        };
        let (same, tail) = slots.split_at_mut(followers);
        slots = tail;
        for (out, slot) in run[1..].iter_mut().zip(same) {
            *out = slot.take_packet()?.expect("checked same-peer reply").0;
        }
        if burst_candidate
            && n > 1
            && followers + 1 == n
            && !pipe.has_pending()
            && let reply::SourceReplyTarget::Flow { endpoint, source } = &target
            && source.is_ipv4() == client.is_ipv4()
            && owner.transport.continue_receive_burst()
            && burst.start(
                pool,
                endpoint.source_reply_socket(),
                client,
                peer,
                &run[..=followers],
                || reply::SourceReplyTarget::Flow {
                    endpoint: endpoint.clone(),
                    source: *source,
                },
            )
        {
            return Ok(());
        }
        send(pool, pipe, peer, target, &run[..=followers], &mut notices).await;
    }
    Ok(())
}

async fn send(
    pool: &UdpEndpointPool,
    pipe: &mut SourceReplyPipeline<'_>,
    peer: SocketAddr,
    target: reply::SourceReplyTarget,
    run: &[&[u8]],
    notices: &mut ReplyNotifications,
) {
    let owner = pipe.owner;
    let result = deliver_source_reply_batch(pool, pipe, peer, target, run, notices).await;
    match result {
        SourceReplyDisposition::Delivered(now) if owner.is_ready() => {
            owner.report_available(now);
            pipe.last_reply = tokio::time::Instant::now();
        }
        SourceReplyDisposition::Observed if owner.is_ready() => {
            notices.flush();
            owner.note_reply();
            pipe.last_reply = tokio::time::Instant::now();
        }
        _ => notices.flush(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use budget::ReceiveSlots;
    use honk_netstack::MemoryBudget;
    use honk_outbound::proxy::{PacketTransport, ProxyRegistry};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn queued_quic_replies_grow_actual_receive_slots() {
        use crate::control::tests::support::{QuicUdpMode, QuicUdpPeer};
        for mode in [QuicUdpMode::Hysteria2, QuicUdpMode::TuicDatagram] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut peer = QuicUdpPeer::start(mode, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr = target.local_addr().unwrap();
                let generation = Arc::new(
                    OutboundRuntimeRegistry::build(std::slice::from_ref(&peer.node)).unwrap(),
                );
                let registry = ProxyRegistry::default_resolver().unwrap();
                let dial = || {
                    registry.dial_udp_transport_runtime(
                        Arc::clone(&generation),
                        peer.node.id,
                        addr,
                        None,
                        Duration::from_secs(2),
                    )
                };
                let udp = dial().await.unwrap();
                let marker = dial().await.unwrap();
                udp.send_packet(b"data").await.unwrap();
                let data = peer.packets.recv().await.unwrap();
                marker.send_packet(b"marker").await.unwrap();
                let barrier = peer.packets.recv().await.unwrap();
                assert_eq!(data.connection, barrier.connection);
                assert_ne!(data.session, barrier.session);
                let mut slots = ReceiveSlots::new();
                let memory = MemoryBudget::new(4 << 20);
                peer.reply(&data, addr, &[0]).await.unwrap();
                turn(&*udp, &mut slots, &memory, &[0], addr, 1).await;
                for i in 1..=6 {
                    peer.reply(&data, addr, &[i]).await.unwrap();
                }
                // Receiving the later association's marker witnesses dispatch of the burst.
                peer.reply(&barrier, addr, b"m").await.unwrap();
                let mut proof = [0];
                assert_eq!(marker.recv_packet(&mut proof).await.unwrap(), (1, addr));
                assert_eq!(proof, *b"m");
                turn(&*udp, &mut slots, &memory, &[1], addr, 4).await;
                turn(&*udp, &mut slots, &memory, &[2, 3, 4, 5], addr, 16).await;
                turn(&*udp, &mut slots, &memory, &[6], addr, 16).await;
                assert!(!udp.receive_backlog());
                peer.close().await.unwrap();
                assert_eq!(
                    udp.recv_packets(slots.buffers()).await.unwrap_err().kind(),
                    io::ErrorKind::ConnectionAborted
                );
            })
            .await
            .expect("loopback QUIC batch and teardown");
        }
    }

    #[test]
    fn receive_tiers_require_both_budgets_and_refund_together() {
        let root = MemoryBudget::new(384 << 20);
        let cap = MemoryBudget::new(root.limit() / 4);
        let mut slots = ReceiveSlots::new();
        for (old, next, limiting) in [(1, 4, &cap), (4, MAX_NATIVE_DATAGRAMS, &root)] {
            let hold = limiting
                .reserve(limiting.limit() - limiting.used())
                .unwrap();
            let before = (root.used(), cap.used());
            let now = tokio::time::Instant::now();
            slots.grow(
                None,
                old,
                || true,
                Some(&root),
                Some(&cap),
                false,
                Some(now),
            );
            assert_eq!(slots.buffers().len(), old);
            assert_eq!((root.used(), cap.used()), before);
            drop(hold);
            slots.grow(
                None,
                old,
                || true,
                Some(&root),
                Some(&cap),
                false,
                Some(now),
            );
            assert_eq!(slots.buffers().len(), next);
            assert_eq!(root.used(), cap.used());
        }
        drop(slots);
        assert_eq!((root.used(), cap.used()), (0, 0));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(start_paused = true)]
    async fn ss_gro_poll_shrink_releases_buffer_charge_credit() {
        use honk_config::node::Node;
        let remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = remote.local_addr().unwrap();
        let node = Node::from_share_link(&format!(
            "ss://YWVzLTEyOC1nY206dGVzdC1wYXNzd29yZA@{server_addr}"
        ))
        .unwrap();
        let target: SocketAddr = "198.51.100.9:443".parse().unwrap();
        let exit =
            Node::from_share_link("ss://YWVzLTEyOC1nY206dGVzdA@192.0.2.3:8888#exit").unwrap();
        let via = Node::chain_from_nodes("via", &[&node, &exit]).unwrap();
        let registry = ProxyRegistry::default_resolver().unwrap();
        let timeout = Duration::from_secs(2);
        let direct = registry
            .dial_udp_transport(&node, target, None, timeout)
            .await
            .unwrap();
        let id = via.id;
        let generation = Arc::new(OutboundRuntimeRegistry::build(&[node, exit, via]).unwrap());
        let chain = registry
            .dial_udp_transport_runtime(generation, id, target, None, timeout)
            .await
            .unwrap();
        for transport in [direct, chain] {
            let root = MemoryBudget::new(24 << 20);
            let cap = MemoryBudget::new(root.limit() / 4);
            let mut slots = ReceiveSlots::new();
            let t0 = tokio::time::Instant::now();
            // Two full reads unlock the bare tier; sustained pressure cannot grow it further.
            let mut grow = |width| {
                slots.grow(
                    Some(&*transport),
                    width,
                    || true,
                    Some(&root),
                    Some(&cap),
                    true,
                    Some(t0),
                )
            };
            assert_eq!(grow(1), 1);
            assert_eq!(cap.used(), 0);
            assert_eq!(grow(1), 4);
            let grown = cap.used();
            assert!(grown >= 3 * budget::SLOT_BYTES, "tier-0 charge: {grown}");
            let width = slots.buffers().len();
            assert_eq!(
                slots.grow(
                    Some(&*transport),
                    width,
                    || true,
                    Some(&root),
                    Some(&cap),
                    true,
                    Some(t0)
                ),
                4
            );
            assert_eq!(cap.used(), grown);
            // Advance 11s (>= BARE_SHRINK_IDLE 10s), receive a non-full trickle read -> shrinks and
            // drops BOTH ReceiveSlots.grants AND gro::Queue.credits (0 B retained!).
            tokio::time::advance(Duration::from_secs(11)).await;
            let t1 = tokio::time::Instant::now();
            assert_eq!(slots.poll_shrink(Some(&*transport), 1, || false, t1), 1);
            assert_eq!(
                cap.used(),
                0,
                "SsUdpTransport GRO must release Arc<BufferCharge> on poll_shrink (leaked {} B)",
                cap.used()
            );
            assert_eq!(root.used(), 0);
            // Deliver 1 reply AFTER poll_shrink on the shrunk 1-slot receiver and verify budget
            // stays at 0 B while GRO delivers the packet cleanly without retaining slab memory.
            transport.send_packet(b"post-shrink").await.unwrap();
            let mut wire = [0u8; 256];
            let (wire_len, client_peer) = remote.recv_from(&mut wire).await.unwrap();
            remote
                .send_to(&wire[..wire_len], client_peer)
                .await
                .unwrap();
            assert_eq!(transport.recv_packets(slots.buffers()).await.unwrap(), 1);
            assert_eq!(
                slots.buffers()[0].take_packet().unwrap(),
                Some((&b"post-shrink"[..], target))
            );
            assert_eq!(slots.funded_slots(), 1);
            assert_eq!(cap.used(), 0);
            assert_eq!(root.used(), 0);
        }
    }

    async fn turn(
        transport: &dyn PacketTransport,
        slots: &mut ReceiveSlots,
        memory: &Arc<MemoryBudget>,
        expected: &[u8],
        peer: SocketAddr,
        next_capacity: usize,
    ) {
        let count = transport.recv_packets(slots.buffers()).await.unwrap();
        assert_eq!(count, expected.len(), "ordered batch length");
        for (slot, byte) in slots.buffers()[..count].iter_mut().zip(expected) {
            assert_eq!(
                slot.take_packet().unwrap(),
                Some((std::slice::from_ref(byte), peer))
            );
        }
        slots.grow(
            Some(transport),
            count,
            || transport.receive_backlog(),
            Some(memory),
            None,
            false,
            Some(tokio::time::Instant::now()),
        );
        assert_eq!(
            slots.buffers().len(),
            next_capacity,
            "backlog-driven slot capacity"
        );
    }

    async fn anytls_peer() -> (
        honk_config::node::Node,
        impl Future<Output = (tokio_rustls::server::TlsStream<tokio::net::TcpStream>, u32)>,
    ) {
        use honk_config::node::{AnyTlsConfig, Node, OutboundConfig, TlsOptions};
        use tokio_rustls::{TlsAcceptor, rustls};
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = async move {
            let mut wire = TlsAcceptor::from(Arc::new(tls))
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut digest = [0; 32];
            wire.read_exact(&mut digest).await.unwrap();
            let padding = wire.read_u16().await.unwrap();
            wire.read_exact(&mut vec![0; usize::from(padding)])
                .await
                .unwrap();
            let sid = loop {
                let cmd = wire.read_u8().await.unwrap();
                let sid = wire.read_u32().await.unwrap();
                let len = wire.read_u16().await.unwrap();
                wire.read_exact(&mut vec![0; usize::from(len)])
                    .await
                    .unwrap();
                if cmd == 2 {
                    break sid;
                }
            };
            (wire, sid)
        };
        let mut node = Node {
            name: "anytls-burst".into(),
            host: addr.ip().to_string(),
            address: addr.to_string(),
            port: addr.port(),
            outbound: OutboundConfig::AnyTls(AnyTlsConfig {
                password: Some("burst".into()),
                tls: TlsOptions {
                    sni: Some("localhost".into()),
                    skip_cert_verify: true,
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        node.id = node.derive_id();
        (node, accept)
    }

    #[tokio::test]
    async fn anytls_burst_grows_actual_receive_slots() {
        let (node, accept) = anytls_peer().await;
        let (burst, start_burst) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut wire, sid) = accept.await;
            let mut start_burst = Some(start_burst);
            for range in [0..1u8, 1..7] {
                if range.start != 0 {
                    start_burst.take().unwrap().await.unwrap();
                }
                let mut psh = vec![2];
                psh.extend(sid.to_be_bytes());
                psh.extend(((range.len() * 10) as u16).to_be_bytes());
                for byte in range {
                    psh.extend([0, 192, 0, 2, 1, 0, 53, 0, 1, byte]);
                }
                wire.write_all(&psh).await.unwrap();
            }
            wire.shutdown().await.unwrap();
        });
        let peer = "192.0.2.1:53".parse().unwrap();
        let transport = ProxyRegistry::default_resolver()
            .unwrap()
            .dial_udp_transport(&node, peer, None, Duration::from_secs(3))
            .await
            .unwrap();
        let mut slots = ReceiveSlots::new();
        let memory = MemoryBudget::new(4 << 20);
        tokio::time::timeout(Duration::from_secs(3), async {
            turn(&*transport, &mut slots, &memory, &[0], peer, 1).await;
            burst.send(()).unwrap();
            turn(&*transport, &mut slots, &memory, &[1], peer, 4).await;
            turn(&*transport, &mut slots, &memory, &[2, 3, 4, 5], peer, 16).await;
            turn(&*transport, &mut slots, &memory, &[6], peer, 16).await;
        })
        .await
        .unwrap();
        server.await.unwrap();
        drop(slots);
        assert_eq!(memory.used(), 0);
    }
    #[tokio::test]
    async fn available_reports_skip_clean_interval_but_not_the_retirement_fence() {
        use honk_outbound::alive::{AliveDialerSet, HealthSignal, IpVersion, ProbeDomain};
        let (node, accept) = anytls_peer().await;
        let peer = tokio::spawn(accept);
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap());
        let pool = Arc::new(UdpEndpointPool::new());
        let alive = Arc::new(AliveDialerSet::new());
        let domain = ProbeDomain::DataUdp;
        let family = IpVersion::V4;
        let attachment = pool
            .prepare_source(
                ScopeId::HOST,
                &ProxyRegistry::default_resolver().unwrap(),
                generation.clone(),
                generation.get(&node.id).unwrap(),
                "127.0.0.1:4000".parse().unwrap(),
                SharedSourceKey::Shared,
                None,
                "192.0.2.1:53".parse().unwrap(),
                None,
                Duration::from_secs(3),
                alive.clone(),
                Arc::new(StatsManager::new()),
                family,
                false,
                None,
            )
            .await
            .unwrap()
            .commit(&pool)
            .await
            .unwrap();
        let owner = attachment.owner();
        let down = || alive.apply_signal(HealthSignal::ForceDown(node.id, domain, family));
        let up = || alive.store().is_alive_for(node.id, domain, family);
        down();
        assert!(!up());
        owner.report_available(1);
        assert!(up() && owner.has_reply.load(Ordering::Acquire));
        let due = 1 + nanos_from_dur(TRAFFIC_ALIVE_REPORT_INTERVAL);
        down();
        // Hold the publication lock on another thread to detect unnecessary serialization.
        std::thread::scope(|scope| {
            let guard = owner.state.lock();
            let (done, rx) = std::sync::mpsc::channel();
            let owner = &owner;
            scope.spawn(move || {
                owner.report_available(due - 1);
                let _ = done.send(());
            });
            let result = rx.recv_timeout(Duration::from_secs(2));
            drop(guard);
            result.expect("clean interval must not wait for publication");
        });
        assert!(!up());
        owner.report_available(due);
        assert!(up());
        down();
        owner.start_retiring(SourceRetirement::Neutral(ScoreOutcome::Cancelled));
        owner.report_available(due * 2);
        assert!(!up());
        drop((attachment, owner));
        assert!(pool.shutdown().await.joined);
        generation.shutdown().await;
        peer.abort();
        let _ = peer.await;
    }

    #[tokio::test]
    async fn shared_anytls_first_flush_belongs_to_each_view_not_the_opener() {
        use crate::control::udp_endpoint::{
            EndpointObservation,
            tests::{BoundReplies, reserve_lease, start_driver},
        };
        use crate::observe::vocab::Network;
        let (node, accept) = anytls_peer().await;
        let peer = tokio::spawn(accept);
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap());
        let registry = ProxyRegistry::default_resolver().unwrap();
        let runtime = generation.get(&node.id).unwrap();
        let client = "127.0.0.1:30031".parse().unwrap();
        let (bound, targets) =
            BoundReplies::bind("127.0.0.1:0".parse().unwrap(), &[ScopeId::HOST], 2);
        let pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
            2,
            Arc::new(bound),
        ));
        let stats = Arc::new(StatsManager::new());
        let alive = Arc::new(honk_outbound::alive::AliveDialerSet::new());
        let family = honk_outbound::alive::IpVersion::V4;
        let flows = crate::observe::test_support::observation(&honk_config::Config::default())
            .flows
            .clone();
        flows.set_recording(true);
        let mut views = Vec::new();
        for sock in &targets {
            let target = sock.local_addr().unwrap();
            let flow = Arc::new(flows.begin(Network::Udp, client, target).unwrap());
            let opener = flow.observer(5, None, "dial_target").unwrap();
            let prepare = pool.prepare_source(
                ScopeId::HOST,
                &registry,
                generation.clone(),
                runtime.clone(),
                client,
                SharedSourceKey::Shared,
                None,
                target,
                None,
                Duration::from_secs(3),
                alive.clone(),
                stats.clone(),
                family,
                false,
                None,
            );
            let attachment = opener
                .scope(std::pin::pin!(prepare))
                .await
                .unwrap()
                .commit(&pool)
                .await
                .unwrap();
            let owner = attachment.owner();
            let mut lease = reserve_lease(&pool, &stats, ScopeId::HOST, client, target, b"view");
            assert!(lease.bind_selected(node.id, None));
            let reply = Arc::new(
                pool.create_reply_socket(ScopeId::HOST, target, None)
                    .unwrap(),
            );
            let mut view = UdpEndpoint::new_source_scored(
                attachment,
                target,
                None,
                reply.clone(),
                stats.outbound_tracker(&node.name, crate::stats::OutboundKind::Node),
                node.id,
                family,
                None,
            );
            let terminal = lease.set_native_flow(Some(flow.clone())).unwrap();
            terminal.initializer().complete();
            view.native =
                EndpointObservation::new(Some(terminal), flow.observer(7, None, "dial_target"));
            let view = Arc::new(view);
            start_driver(
                &pool,
                &mut lease,
                view,
                reply,
                alive.clone(),
                &stats,
                &node.name,
            )
            .await
            .wait_first_ack()
            .await
            .unwrap();
            views.push((owner, flow));
        }
        assert!(Arc::ptr_eq(&views[0].0, &views[1].0));
        let (mut wire, sid) = peer.await.unwrap();
        for ((_, flow), target) in views.iter().zip(&targets) {
            let data = loop {
                let command = wire.read_u8().await.unwrap();
                let frame_sid = wire.read_u32().await.unwrap();
                let mut data = vec![0; usize::from(wire.read_u16().await.unwrap())];
                wire.read_exact(&mut data).await.unwrap();
                if command == 0 {
                    assert_eq!(frame_sid, 0, "padding must not belong to a stream");
                    continue;
                }
                assert_eq!((command, frame_sid), (2, sid));
                break data;
            };
            let port = target.local_addr().unwrap().port().to_be_bytes();
            assert!(data.ends_with(&[
                0, 127, 0, 0, 1, port[0], port[1], 0, 4, b'v', b'i', b'e', b'w'
            ]));
            let detail = flows.test_detail(flow.id());
            let rows: Vec<_> = detail["trace"]["steps"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|step| step["data"]["milestone"] == "target_request_sent")
                .collect();
            assert_eq!(rows.len(), 1);
            assert!(rows[0]["generation_id"].as_str().unwrap().ends_with(":7"));
        }
        assert!(pool.shutdown().await.joined);
        generation.shutdown().await;
    }
}

#[cfg(all(test, target_os = "linux"))]
mod burst_tests;
