use super::*;

#[tokio::test]
async fn controller_dns_claim_retains_its_actual_source_work() {
    let budget = MemoryBudget::new(32 << 20);
    let (scope, scope_owner) = scope(&budget);
    let (plane, _health) = local_plane().await;
    let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 1)
        .await
        .unwrap();
    let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
    let destination: SocketAddr = "198.51.100.9:53".parse().unwrap();
    assert!(!endpoints.retains(scope.scope(), source, destination, 17));
    let work = scope.hold_udp_source(source).unwrap();
    assert!(endpoints.retains(scope.scope(), source, destination, 17));
    assert!(!endpoints.retained_transport(scope.scope(), source, destination, 17));
    let unrelated = SocketAddr::new(source.ip(), source.port() + 1);
    assert!(endpoints.retains(scope.scope(), unrelated, destination, 17));
    assert!(!endpoints.retained_transport(scope.scope(), unrelated, destination, 17));
    assert!(!endpoints.retained_transport(scope.scope(), source, destination, 6));
    assert!(!endpoints.retains(
        scope.scope(),
        source,
        SocketAddr::new(destination.ip(), 54),
        17
    ));
    drop(work);
    assert!(!endpoints.retains(scope.scope(), source, destination, 17));
    endpoints.shutdown().await.unwrap();
    owner.run().await.unwrap();
}

#[tokio::test]
async fn source_receipts_preserve_udp_queue_pressure_and_reject_unowned_scopes() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let budget = MemoryBudget::new(32 << 20);
        let (scope, scope_owner) = scope(&budget);
        let (plane, _health) = local_plane().await;
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 1)
            .await
            .unwrap();
        let permits: Vec<_> = (0..INGRESS_CAPACITY)
            .map(|_| endpoints.sender.try_reserve().unwrap())
            .collect();
        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.9:443".parse().unwrap();
        let expected = ValidatedSource {
            src: source,
            dst: destination,
            protocol: wire::PROTO_UDP,
            tcp_flags: None,
        };
        let mut packet = [0; 128];
        let length =
            wire::udp::emit_packet(&mut packet, source, destination, b"source-before-work")
                .unwrap();
        let now = Instant::now();
        let mut observed = Vec::new();
        let error = endpoints
            .receive_with_source(scope.scope(), &packet[..length], now, false, |source, _| {
                observed.push(source);
                true
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(
            observed,
            vec![expected],
            "a receipt is validity, not UDP queue admission"
        );
        assert_eq!(
            endpoints
                .receive(scope.scope(), &packet[..length], now)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            endpoints
                .receive_with_source(scope.scope(), &packet[..length], now, false, |_, _| false)
                .unwrap(),
            PacketReceive {
                source: Some(expected),
                source_context: None,
                taken_over: false,
                qualified_rx: false
            }
        );
        assert_eq!(
            endpoints.sender.capacity(),
            0,
            "source refusal must not consume reserved work slots"
        );
        packet[length - 1] ^= 1;
        assert_eq!(
            endpoints
                .receive_with_source(scope.scope(), &packet[..length], now, false, |_, _| panic!(
                    "bad checksum reported a source"
                ))
                .unwrap(),
            PacketReceive::default()
        );
        let foreign = ScopeId::allocate().unwrap();
        assert_eq!(
            endpoints
                .receive_with_source(foreign, &packet[..length], now, false, |_, _| panic!(
                    "unowned scope reached the parser"
                ))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        endpoints.close();
        drop(permits);
        assert!(
            endpoints.capture_ready().is_err(),
            "capture readiness must not reopen closing admission"
        );
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
    })
    .await
    .expect("source receipt pressure fixture must join");
}

#[tokio::test]
async fn trace_pressure_preserves_the_initial_and_sniffed_packet_decisions() {
    use honk_config::types::DialMode;
    let (mut plane, _health) = local_plane_with(|config| {
        config.routing.default_outbound = "direct".into();
        config.routing.default_mark = Some(42);
    })
    .await;
    let _native = crate::observe::test_support::attach(&mut plane).await;
    let handle = plane.spawn_handle();
    let source = "192.0.2.10:41000".parse().unwrap();
    let dst = "198.51.100.9:443".parse().unwrap();
    let prepare = |budget| {
        handle.prepare_packet_routing_snapshot(
            None,
            source,
            dst,
            "tcp",
            0,
            None,
            None,
            (true, Some(budget)),
        )
    };
    let budget = MemoryBudget::new(1 << 20);
    let mut first = prepare(&budget).await.unwrap();
    let initial = budget.used();
    let short = MemoryBudget::new(initial - 1);
    let degraded = prepare(&short).await.unwrap();
    assert!(degraded.decision.trace_overflow);
    assert_eq!(
        (
            degraded.decision.outbound.as_str(),
            degraded.decision.mark,
            degraded.decision.must
        ),
        ("direct", Some(42), false)
    );
    let input = crate::routing::ConnectionInfo {
        domain: Some("sniffed.example".into()),
        dst_ip: dst.ip(),
        dst_port: dst.port(),
        src_ip: source.ip(),
        src_port: source.port(),
        protocol: "tcp",
        process_name: None,
        mac: None,
        dscp: Some(0),
    };
    let hold = budget.reserve(budget.limit() - initial).unwrap();
    handle
        .route_packet_with_sniffed(
            &mut first,
            DialMode::DomainPlusPlus,
            &input,
            true,
            (true, Some(&budget)),
        )
        .await
        .unwrap();
    assert!(first.decision.trace_overflow);
    assert_eq!(first.published.generation, degraded.published.generation);
    assert_eq!(
        (
            first.mode.name.as_str(),
            first.decision.mark,
            first.decision.must
        ),
        ("direct", Some(42), false)
    );
    assert_eq!(short.used(), 0);
    let exhausted = MemoryBudget::new(0);
    assert!(prepare(&exhausted).await.unwrap().decision.trace_overflow);
    let plain = handle
        .prepare_packet_routing_snapshot(
            None,
            source,
            dst,
            "tcp",
            0,
            None,
            None,
            (false, Some(&exhausted)),
        )
        .await
        .unwrap();
    assert!(plain.memory.is_none());
    drop(plain);
    drop((hold, first, degraded));
    assert_eq!((budget.used(), short.used()), (0, 0));
}

#[tokio::test]
async fn admitted_udp_transfers_the_funded_snapshot_without_allocating() {
    if crate::test_support::run_exact_in_child(
        "HONK_UDP_SNAPSHOT_TRANSFER_CHILD",
        "control::packet_endpoint::tests::source::admitted_udp_transfers_the_funded_snapshot_without_allocating",
    ) {
        return;
    }
    let (plane, _health) = local_plane().await;
    let snapshot = plane
        .spawn_handle()
        .prepare_packet_routing_snapshot(
            None,
            "192.0.2.10:41000".parse().unwrap(),
            "198.51.100.9:443".parse().unwrap(),
            "udp",
            0,
            None,
            None,
            (false, None),
        )
        .await
        .unwrap();
    let budget = MemoryBudget::new(1 << 20);
    let admission = EndpointAdmission::new(snapshot, &budget).unwrap();
    let owner = std::ptr::from_ref(admission.snapshot.as_ref());
    let charged = budget.used();
    let count = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
    let moved = std::hint::black_box(admission).into_snapshot();
    let delta = count.change();
    assert_eq!((delta.allocations, delta.reallocations), (0, 0));
    assert!(std::ptr::eq(owner, moved.as_ref()));
    assert_eq!(budget.used(), charged);
    drop(moved);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn observed_routing_admission_funds_its_real_route_and_transfers_the_charge() {
    let (mut plane, _health) = local_plane().await;
    let _native = crate::observe::test_support::attach(&mut plane).await;
    let handle = plane.spawn_handle();
    let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
    let destination: SocketAddr = "198.51.100.9:443".parse().unwrap();
    let budget = MemoryBudget::new(1 << 20);
    let prepare = |record| {
        handle.prepare_packet_routing_snapshot(
            None,
            source,
            destination,
            "tcp",
            0,
            None,
            None,
            (record, None),
        )
    };
    let plain = EndpointAdmission::new(prepare(false).await.unwrap(), &budget).unwrap();
    let plain_bytes = budget.used();
    drop(plain);
    assert_eq!(budget.used(), 0);
    let observed = EndpointAdmission::new(prepare(true).await.unwrap(), &budget).unwrap();
    let charged = budget.used();
    assert!(charged > plain_bytes);
    drop(observed);
    assert_eq!(budget.used(), 0);
    let short = MemoryBudget::new(plain_bytes - 1);
    for record in [false, true] {
        assert!(
            matches!(EndpointAdmission::new(prepare(record).await.unwrap(), &short), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
            "insufficient base credit must refuse admission"
        );
    }
    assert_eq!(short.used(), 0);
    let short = MemoryBudget::new(charged - 1);
    let mut degraded = EndpointAdmission::new(prepare(true).await.unwrap(), &short)
        .unwrap()
        .into_snapshot();
    assert_eq!(short.used(), plain_bytes);
    assert_eq!(degraded.decision.outbound, degraded.mode.name);
    assert!(degraded.decision.trace_overflow);
    _native.flows.set_recording(true);
    let mut evidence = crate::control::connection::observation::ConnectionObservation::begin_in(
        Some(&_native),
        crate::observe::vocab::Network::Tcp,
        source,
        destination,
        None,
    );
    evidence.routed(&mut degraded.decision);
    let detail = _native.flows.test_detail(evidence.flow().unwrap().id());
    assert_eq!(detail["trace_status"], "partial");
    assert!(
        detail["trace"]["missing"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("buffer_overflow"))
    );
    drop(degraded);
    assert_eq!(short.used(), 0);
    let exact = MemoryBudget::new(charged);
    let prepaid = handle
        .prepare_packet_routing_snapshot(
            None,
            source,
            destination,
            "tcp",
            0,
            None,
            None,
            (true, Some(&exact)),
        )
        .await
        .unwrap();
    assert!(exact.used() > 0);
    let snapshot = EndpointAdmission::new(prepaid, &exact)
        .unwrap()
        .into_snapshot();
    assert_eq!(exact.used(), charged);
    drop(snapshot);
    assert_eq!(exact.used(), 0);
}

#[tokio::test]
async fn udp_qualification_requires_ready_enqueue_not_pending_or_refused_work() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = upstream.local_addr().unwrap();
        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let budget = MemoryBudget::new(32 << 20);
        let (scope, scope_owner) = scope(&budget);
        let (plane, _health) = local_plane().await;
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 1)
            .await
            .unwrap();
        let owner = tokio::spawn(owner.run());
        let mut packet = [0; 128];
        let length = wire::udp::emit_packet(&mut packet, source, destination, b"pending").unwrap();
        let receive = |bytes: &[u8]| {
            endpoints
                .receive_with_source(scope.scope(), bytes, Instant::now(), false, |_, _| true)
                .unwrap()
        };
        let slow = Arc::clone(&endpoints.shared.udp_slots)
            .try_acquire_many_owned(endpoints.shared.udp_slots.available_permits() as u32)
            .unwrap();
        let refused = receive(&packet[..length]);
        assert!(refused.source.is_some());
        assert!(
            !refused.qualified_rx,
            "missing slow permit is successful no-op, not admission"
        );
        assert!(
            !refused.taken_over,
            "slow-path refusal cannot transfer ownership"
        );
        drop(slow);
        let initializing = receive(&packet[..length]);
        assert!(
            !initializing.qualified_rx,
            "new initializer has unknown policy"
        );
        assert!(
            initializing.taken_over,
            "actual initializer owns the first datagram"
        );
        let queued = receive(&packet[..length]);
        assert!(!queued.qualified_rx, "Initializing enqueue is not Ready");
        assert!(
            queued.taken_over,
            "initializing owner accepted the queued datagram"
        );
        let mut bytes = [0; 128];
        for _ in 0..2 {
            let (n, _) = upstream.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], b"pending");
        }
        let length = wire::udp::emit_packet(&mut packet, source, destination, &[]).unwrap();
        let slow = Arc::clone(&endpoints.shared.udp_slots)
            .try_acquire_many_owned(endpoints.shared.udp_slots.available_permits() as u32)
            .unwrap();
        let work = endpoints
            .sender
            .try_reserve_many(INGRESS_CAPACITY)
            .expect("saturate the shared TCP/DNS Work queue");
        let before_clones = FundedDatagram::clone_count();
        let ready = receive(&packet[..length]);
        assert_eq!(
            FundedDatagram::clone_count(),
            before_clones,
            "Ready UDP cloned a funded payload"
        );
        assert!(
            ready.qualified_rx,
            "Ready zero-length UDP needs no slow permit"
        );
        assert!(ready.taken_over, "Ready enqueue owns zero-length UDP");
        assert_eq!(endpoints.sender.capacity(), 0);
        drop(work);
        assert_eq!(upstream.recv_from(&mut bytes).await.unwrap().0, 0);
        let mut aggregate = [0; 128];
        let split_len =
            wire::udp::emit_packet(&mut aggregate, source, destination, b"abcDEFx").unwrap();
        let meta = RxMeta {
            csum: honk_netstack::Csum::Partial {
                start: 20,
                offset: 6,
            },
            gso: Some(honk_netstack::GsoRx {
                kind: honk_netstack::GsoKind::UdpL4,
                size: 3,
            }),
        };
        let exhausted = budget.reserve(budget.limit() - budget.used()).unwrap();
        let error = endpoints
            .receive_with_meta_source(
                scope.scope(),
                &aggregate[..split_len],
                meta,
                Instant::now(),
                false,
                |_, _| true,
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        drop(exhausted);
        let before_split = budget.used();
        let received = endpoints
            .receive_with_meta_source(
                scope.scope(),
                &aggregate[..split_len],
                meta,
                Instant::now(),
                false,
                |_, _| true,
            )
            .unwrap();
        assert!(received.source.is_some());
        assert!(
            received.qualified_rx,
            "every split chunk reaches the Ready owner"
        );
        assert!(
            received.taken_over,
            "Ready owner accepted the split datagrams"
        );
        assert!(
            budget.used() > before_split,
            "all copied datagrams are funded"
        );
        aggregate.fill(0);
        for expected in [b"abc".as_slice(), b"DEF", b"x"] {
            let (n, _) = upstream.recv_from(&mut bytes).await.unwrap();
            assert_eq!(
                &bytes[..n],
                expected,
                "RX reuse cannot change queued chunks"
            );
        }
        let mut enqueued = 0;
        for _ in 0..65 {
            let received = receive(&packet[..length]);
            if !received.qualified_rx {
                assert!(
                    !received.taken_over,
                    "full Ready queue did not accept the datagram"
                );
                break;
            }
            assert!(
                received.taken_over,
                "qualified Ready enqueue must own the datagram"
            );
            enqueued += 1;
        }
        assert_eq!(
            enqueued, 64,
            "Some(QueueFull) must not qualify a refused datagram"
        );
        drop(slow);
        let dns: SocketAddr = "198.51.100.1:53".parse().unwrap();
        let length = wire::udp::emit_packet(&mut packet, source, dns, b"unknown-query").unwrap();
        let dns_receive = receive(&packet[..length]);
        assert!(
            !dns_receive.qualified_rx,
            "controller DNS remains per-query unknown"
        );
        assert!(
            dns_receive.taken_over,
            "actual DNS queue owns the query before policy completion"
        );
        endpoints.close();
        assert_eq!(receive(&packet[..length]), PacketReceive::default());
        assert_eq!(
            endpoints
                .queue_datagram(&scope, source, dns, 0, None, None, None, |_, _| Some(
                    DatagramPayload::Borrowed(&[])
                ))
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        endpoints.shutdown().await.unwrap();
        owner.await.unwrap().unwrap();
    })
    .await
    .expect("qualification fixture must join real UDP owners");
}

#[tokio::test]
async fn close_fences_an_already_observed_ready_udp_shard() {
    let budget = MemoryBudget::new(32 << 20);
    let (scope, scoped) = scope(&budget);
    let (plane, _) = local_plane().await;
    let (ep, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scoped)], 1)
        .await
        .unwrap();
    let owner = tokio::spawn(owner.run());
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = peer.local_addr().unwrap();
    let client = "192.0.2.8:40404".parse().unwrap();
    let mut buf = [0; 128];
    let n = wire::udp::emit_packet(&mut buf, client, dst, b"before").unwrap();
    ep.receive(scope.scope(), &buf[..n], Instant::now())
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"before");
    let pool = &ep.shared.udp_pool;
    let epoch = pool.initialization_epoch();
    assert!(pool.get(scope.scope(), client, dst).is_some());
    let guard = pool.bound_packet(scope.scope(), client, dst, None);
    assert!(!guard.needs_initialization());
    std::thread::scope(|threads| {
        let closer = threads.spawn(|| ep.close());
        let until = Instant::now() + Duration::from_secs(3);
        while pool.initialization_epoch_is(epoch) {
            assert!(
                Instant::now() < until,
                "close did not fence packet admission"
            );
            std::thread::yield_now();
        }
        assert!(!closer.is_finished());
        assert!(
            matches!(
                guard.enqueue(
                    DatagramPayload::Borrowed(b"late"),
                    None,
                    super::super::super::udp_endpoint::queue_now(),
                    &ep.shared.stats,
                    None,
                    None
                ),
                Ok((EndpointReservation::QueueClosed, false))
            ),
            "closed Ready guard published a late packet"
        );
        closer.join().unwrap();
    });
    ep.shutdown().await.unwrap();
    owner.await.unwrap().unwrap();
    assert_eq!(
        peer.try_recv_from(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop((scope, ep));
    assert_eq!(budget.used(), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_initializer_keeps_the_physical_peer_mac_on_the_tracked_transport() {
    use crate::connection_tracker::ConnectionFilter;
    use crate::xdp::routing_input::test_peer;
    let budget = MemoryBudget::new(32 << 20);
    let (scope, owner) = scope(&budget);
    let (plane, _health) = local_plane().await;
    let tracker = Arc::clone(&plane.connection_tracker);
    tracker.enable();
    let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), owner)], 2)
        .await
        .unwrap();
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = "192.0.2.1:41000".parse().unwrap();
    for mac in [[2; 6], [4; 6]] {
        let work = scope
            .hold_udp_source(client)
            .unwrap()
            .with_peer(test_peer(1, 0, mac, 7));
        endpoints
            .queue_datagram(
                &scope,
                client,
                upstream.local_addr().unwrap(),
                0,
                None,
                PacketSource::completed(&mut Some(work)),
                None,
                |_, _| Some(DatagramPayload::Borrowed(&mac)),
            )
            .unwrap();
        let mut buf = [0; 6];
        tokio::time::timeout(Duration::from_secs(3), upstream.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf, mac);
    }
    for (mac, count) in [([2; 6], 1), ([4; 6], 0)] {
        let filter = ConnectionFilter {
            mac: Some(mac),
            ..Default::default()
        };
        assert_eq!(tracker.snapshot_close(filter, 1).unwrap().len(), count);
    }
    endpoints.shutdown().await.unwrap();
    owner.run().await.unwrap();
}

#[tokio::test]
async fn udp_initializer_keeps_its_process_on_the_existing_transport() {
    tokio::time::timeout(Duration::from_secs(10), async {
        use crate::control::netstack::ProcessMeta;
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = upstream.local_addr().unwrap();
        let client: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let (plane, _health) =
            local_plane_with(|config| {
                config.routing = honk_config::parser::parse_dae_config(
                "routing {\n pname(curl) -> direct\n !pname(curl) -> block\n fallback: block\n}",
            ).unwrap().routing;
            })
            .await;
        let tracker = Arc::clone(&plane.connection_tracker);
        tracker.enable();
        let budget = MemoryBudget::new(32 << 20);
        let (scope, owner) = scope(&budget);
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), owner)], 2)
            .await
            .unwrap();
        let process = ProcessMeta::test_gateway(417, "curl");
        let missing = ProcessMeta::test_gateway(418, "");
        let submit = |client: SocketAddr, process, payload: &[u8]| {
            let work = scope
                .hold_udp_source(client)
                .unwrap()
                .with_process_input(process);
            endpoints
                .queue_datagram(
                    &scope,
                    client,
                    target,
                    0,
                    None,
                    PacketSource::completed(&mut Some(work)),
                    None,
                    |_, _| Some(DatagramPayload::Borrowed(payload)),
                )
                .unwrap()
        };
        let mut buf = [0; 32];
        assert!(submit(client, process, b"first").1);
        let (n, first_peer) = upstream.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"first");
        assert!(submit(client, missing, b"retained").1);
        let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
        assert_eq!((peer, &buf[..n]), (first_peer, b"retained".as_slice()));
        assert_eq!(tracker.snapshot()[0].process.as_deref(), Some("curl"));
        tracker.visit(|entry| assert_eq!(entry.src_mac, None));
        assert!(
            submit(
                SocketAddr::new(client.ip(), client.port() + 1),
                missing,
                b"blocked"
            )
            .1
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), upstream.recv_from(&mut buf))
                .await
                .is_err()
        );
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
    })
    .await
    .expect("UDP initializer process fixture must join");
}

#[tokio::test]
async fn host_udp_keeps_original_reply_facts_across_snapshot_changes_and_tuple_aliases() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let budget = MemoryBudget::new(64 << 20);
        let (scope, scope_owner) = scope(&budget);
        scope.prepare_host().unwrap();
        let (plane, _health) = local_plane().await;
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 2)
            .await
            .unwrap();
        let owner = tokio::spawn(owner.run());
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = upstream.local_addr().unwrap();
        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let facts = HostSourceFacts {
            netns_cookie: 1,
            attachment: 2,
            socket_cookie: 31,
            return_generation: 3,
            output_ifindex: 4,
            skb_mark: 7,
            socket_mark: 0,
            pid: 0,
            pname: [0; 16],
            flags: 1,
            stage: honk_ebpf_common::host::HOST_STAGE_TUN_EGRESS,
            family: libc::AF_INET as u16,
            operation_incarnation: 1,
        };
        let mut current = facts;
        let mut packet = [0; 128];
        let mut received = [0; 128];
        let mut contexts = Vec::new();
        let mut peers = Vec::new();
        for payload in [b"first".as_slice(), b"changed", b"other"] {
            if payload == b"changed" {
                current.skb_mark = 8;
            }
            if payload == b"other" {
                current.socket_cookie = 32;
            }
            let ingress = HostIngress {
                facts: current,
                source_horizon: Instant::now() + Duration::from_secs(10),
            };
            let length = wire::udp::emit_packet(&mut packet, source, target, payload).unwrap();
            // TUN's owned vnet producer supplies Partial; VERIFY would drop this seed.
            let meta = if payload == b"first" {
                let ip = wire::parse_ip(&packet[..length]).unwrap();
                let start = ip.payload.start;
                let seed = !wire::checksum::Checksum::pseudo(
                    source.ip(),
                    target.ip(),
                    wire::PROTO_UDP,
                    length - start,
                )
                .finish();
                packet[start + 6..start + 8].copy_from_slice(&seed.to_be_bytes());
                honk_netstack::RxMeta {
                    csum: honk_netstack::Csum::Partial {
                        start: start as u16,
                        offset: 6,
                    },
                    gso: None,
                }
            } else {
                honk_netstack::RxMeta::VERIFY
            };
            let report = endpoints
                .receive_host_with_source(
                    scope.scope(),
                    &packet[..length],
                    meta,
                    Instant::now(),
                    &ingress,
                    false,
                    |validated, context, captured, _| {
                        assert_eq!((validated.src, validated.dst), (source, target));
                        assert_eq!(*captured, current);
                        contexts.push(context);
                        true
                    },
                )
                .unwrap();
            assert_eq!(report.source_context, contexts.last().copied());
            assert_eq!(report.qualified_rx, payload == b"changed");
            let (length, peer) = upstream.recv_from(&mut received).await.unwrap();
            assert_eq!(&received[..length], payload);
            peers.push(peer);
        }
        assert_eq!(contexts[0].lineage, contexts[1].lineage);
        assert_ne!(contexts[0].snapshot, contexts[1].snapshot);
        assert_ne!(contexts[0].lineage, contexts[2].lineage);
        assert_eq!(peers[0], peers[1]);
        assert_ne!(peers[0], peers[2]);
        assert!(!endpoints.retains(scope.scope(), source, target, 17));
        for index in [0, 2] {
            assert!(endpoints.retains_with_lineage(
                scope.scope(),
                source,
                target,
                17,
                Some(contexts[index].lineage)
            ));
            upstream.send_to(b"reply", peers[index]).await.unwrap();
            let output = scope.next_output().await.unwrap();
            assert_eq!(output.transmit().source, Some(contexts[index]));
            let expected = if index == 0 { facts } else { current };
            assert_eq!(output.host_return(), Some(expected));
            let ip = wire::parse_ip(output.packet()).unwrap();
            let udp = &output.packet()[ip.payload];
            assert!(wire::udp::verify_checksum(ip.src, ip.dst, udp));
            let (_, _, payload) = wire::udp::parse(udp).unwrap();
            assert_eq!(&udp[payload], b"reply");
        }
        let expired = HostIngress {
            facts,
            source_horizon: Instant::now() - Duration::from_secs(1),
        };
        let length = wire::udp::emit_packet(&mut packet, source, target, b"expired").unwrap();
        assert!(
            endpoints
                .receive_host_with_source(
                    scope.scope(),
                    &packet[..length],
                    honk_netstack::RxMeta::VERIFY,
                    Instant::now(),
                    &expired,
                    false,
                    |_, _, _, _| panic!("expired Host capture reached the source gate")
                )
                .is_err()
        );
        endpoints.shutdown().await.unwrap();
        owner.await.unwrap().unwrap();
    })
    .await
    .expect("Host UDP owners and replies must join");
}

#[tokio::test]
async fn host_dns_rejects_routing_captured_before_source_cell_reuse() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let budget = MemoryBudget::new(64 << 20);
        let (scope, scope_owner) = scope(&budget);
        scope.prepare_host().unwrap();
        let (plane, _health) = local_plane().await;
        let handle = plane.spawn_handle();
        let source = "192.0.2.10:41000".parse().unwrap();
        let destination = "198.51.100.9:53".parse().unwrap();
        let facts = HostSourceFacts {
            netns_cookie: 1,
            attachment: 2,
            socket_cookie: 31,
            return_generation: 3,
            output_ifindex: 4,
            skb_mark: 0,
            socket_mark: 0,
            pid: 0,
            pname: [0; 16],
            flags: 1,
            stage: 1,
            family: libc::AF_INET as u16,
            operation_incarnation: 1,
        };
        let original = scope.hold_host_source(&facts).unwrap();
        let context = original.context();
        let snapshot = handle
            .prepare_packet_routing_snapshot(
                Some(&scope),
                source,
                destination,
                "udp",
                0,
                Some(&original),
                None,
                (false, None),
            )
            .await
            .unwrap();
        let admission = EndpointAdmission::new(snapshot, &budget).unwrap();
        drop(original);
        let mut pressure: Vec<_> = (0..8 + 2 + 2)
            .map(|offset| {
                scope
                    .hold_host_source(&HostSourceFacts {
                        socket_cookie: 100 + offset,
                        ..facts
                    })
                    .unwrap()
            })
            .collect();
        drop(pressure.pop());
        let replacement = scope.hold_host_source(&facts).unwrap();
        assert_ne!(replacement.context(), context);
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 2)
            .await
            .unwrap();
        let owner = tokio::spawn(owner.run());
        let query = crate::control::tests::support::dns_query_payload();
        let result = endpoints.queue_datagram(
            &scope,
            source,
            destination,
            0,
            Some(admission),
            Some(PacketSource::Captured {
                context,
                facts: &facts,
            }),
            None,
            |_, _| Some(DatagramPayload::Borrowed(&query)),
        );
        drop((replacement, pressure));
        endpoints.close();
        owner.await.unwrap().unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    })
    .await
    .expect("rejected DNS source handoff must join");
}
