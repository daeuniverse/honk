use super::*;
use crate::control::netstack::{CAPTURE_MEMORY, DirectRelayFence, capture_realm};
use honk_netstack::FlowId;
use std::future::poll_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::{Builder, Handle};

async fn drive<F: Future>(driver: &mut PacketDriver, operation: F) -> F::Output {
    let mut operation = std::pin::pin!(operation);
    poll_fn(|cx| {
        driver.service(cx, Instant::now());
        operation.as_mut().poll(cx)
    })
    .await
}

fn receive_segment(
    scope: &PacketScope,
    client: SocketAddr,
    destination: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) {
    let mut packet = [0; 128];
    let length = wire::tcp::emit_packet(
        &mut packet,
        client.ip(),
        destination.ip(),
        &wire::tcp::Header {
            src_port: client.port(),
            dst_port: destination.port(),
            seq,
            ack,
            flags,
            window: 4096,
            urgent: 0,
            options: wire::tcp::Options::default(),
        },
        [payload, &[]],
    )
    .unwrap();
    assert_eq!(
        scope.receive(&packet[..length], Instant::now()),
        Rx::Consumed
    );
}

async fn exchange_byte_and_fin(
    driver: &mut PacketDriver,
    scope: &PacketScope,
    listener: &TcpListener,
    client: SocketAddr,
    flow_id: FlowId,
    initial_ack: u32,
    pressure: Option<honk_netstack::MemoryReservation>,
) {
    let mut peer = drive(driver, async {
        loop {
            tokio::select! {
                biased;
                output = scope.next_output() => {
                    let output = output.expect("original flow closed before its Direct dial");
                    let ip = wire::parse_ip(output.packet()).unwrap();
                    assert_eq!(output.flow_id(), Some(flow_id));
                    let (header, _) = wire::tcp::parse(&output.packet()[ip.payload]).unwrap();
                    assert_eq!(header.flags & wire::tcp::RST, 0, "original flow reset before relaying its byte");
                    output.release();
                }
                accepted = listener.accept() => break accepted.unwrap().0,
            }
        }
    })
    .await;
    drop(pressure);
    let destination = listener.local_addr().unwrap();
    // An unread upload would be aborted again during refusal cleanup before
    // the driver could emit the original reset.
    receive_segment(
        scope,
        client,
        destination,
        101,
        initial_ack,
        wire::tcp::ACK | wire::tcp::FIN,
        b"u",
    );
    let acknowledge =
        |ack| receive_segment(scope, client, destination, 103, ack, wire::tcp::ACK, b"");
    let mut byte = [0];
    peer.read_exact(&mut byte)
        .await
        .expect("original upload byte");
    assert_eq!(&byte, b"u");
    assert_eq!(
        peer.read(&mut byte).await.unwrap(),
        0,
        "original FIN with no replay"
    );
    peer.write_all(b"d").await.unwrap();
    peer.shutdown().await.unwrap();

    let mut ack = initial_ack;
    let mut downloaded = false;
    loop {
        let output = drive(driver, scope.next_output())
            .await
            .expect("original download and FIN");
        let ip = wire::parse_ip(output.packet()).unwrap();
        let segment = &output.packet()[ip.payload];
        let (header, offset) = wire::tcp::parse(segment).unwrap();
        assert_eq!(header.flags & wire::tcp::RST, 0);
        let fin = header.flags & wire::tcp::FIN != 0;
        let payload = &segment[offset..];
        if payload.is_empty() && !fin {
            output.release();
            continue;
        }
        assert_eq!(output.flow_id(), Some(flow_id));
        assert_eq!(header.seq, ack);
        if !payload.is_empty() {
            assert!(!downloaded, "replayed download");
            assert_eq!(payload, b"d");
            downloaded = true;
            ack = ack.wrapping_add(1);
        }
        output.release();
        if fin {
            assert!(downloaded, "FIN preceded the original download byte");
            acknowledge(ack.wrapping_add(1));
            break;
        }
        acknowledge(ack);
    }
}

async fn dispatch_charge(
    listener: &TcpListener,
    parked_owner: Option<&Handle>,
    headroom: Option<usize>,
    hold_to_dial: bool,
) -> usize {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (realm, owners) = capture_realm(1280, 1, 2, 1, 1, &budget).unwrap();
    let scope = realm.owner(0).unwrap().clone();
    let (mut plane, _health) = local_plane_with(|config| config.groups.clear()).await;
    assert!(plane.proxy_registry.has_stock_direct());
    assert!(!plane.connection_tracker.is_enabled());
    let router = plane.pause_routing_for_test();
    let draining = Arc::clone(&plane.drain_tracker);
    let permit_target = Arc::clone(&plane.tcp_admission_target);
    let (endpoints, mut supervisor, mut drivers) =
        PacketEndpoints::start_driven(plane, vec![(realm, owners)], 1, None, ScopeId::HOST)
            .await
            .unwrap();
    let driver = drivers.first_mut().unwrap();
    if let Some(owner) = parked_owner {
        let driver_scope = driver.owner_scope();
        assert!(driver_scope.same_owner(&scope));
        driver_scope
            .publish_direct_relay_runtime(owner.clone(), DirectRelayFence::new(&budget).unwrap())
            .unwrap();
    }
    drive(driver, poll_fn(|cx| supervisor.poll_ready(cx)))
        .await
        .unwrap();
    let (flow, ack) = drive(
        driver,
        established_tcp(&scope, listener.local_addr().unwrap()),
    )
    .await;
    assert_eq!(flow.scope(), scope.scope());
    assert_eq!(
        flow.direct_relay_runtime().map(|owner| owner.runtime.id()),
        parked_owner.map(Handle::id),
    );
    let client = flow.peer_addr();
    let id = flow.flow_id();
    let mut retirement = flow.retirement();
    let slots = &endpoints.shared.tcp_slots;
    let slot = Arc::clone(slots).try_acquire_owned().unwrap();
    let route_gate = router.write().await;
    let baseline = budget.used();
    let pressure = headroom.map(|bytes| budget.reserve(budget.limit() - baseline - bytes).unwrap());
    let before_dispatch = budget.used();
    endpoints
        .sender
        .send(Work::Tcp(flow, slot, None))
        .await
        .unwrap();
    // On this current-thread runtime the synchronous Work::Tcp arm completes
    // before the test can regain every queue slot. Keep packet service stopped
    // and routing blocked so only the funded task can change the charge.
    drop(
        endpoints
            .sender
            .reserve_many(INGRESS_CAPACITY)
            .await
            .unwrap(),
    );
    let after_dispatch = budget.used();
    let occupied_slots = permit_target.load(Ordering::Acquire) - slots.available_permits();

    if let Some(ordinary) = headroom {
        drop(route_gate);
        let pressure = if hold_to_dial {
            pressure
        } else {
            drop(pressure);
            None
        };
        exchange_byte_and_fin(driver, &scope, listener, client, id, ack, pressure).await;
        drive(driver, retirement.wait()).await.unwrap();
        assert!(scope.is_protocol_quiescent());
        if !hold_to_dial {
            assert_eq!(after_dispatch - before_dispatch, ordinary);
        }
        assert_eq!(occupied_slots, 1);
    } else {
        assert_eq!(draining.active_count(), 1, "calibration must fund one task");
        // Cancel both calibration tasks at the routing gate, before any dial.
        endpoints.close();
        drive(driver, retirement.wait()).await.unwrap();
        drop(route_gate);
    }
    drop(retirement);
    while draining.active_count() != 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        slots.available_permits(),
        permit_target.load(Ordering::Acquire)
    );
    endpoints.close();
    let (plane, result) = drive(driver, poll_fn(|cx| supervisor.poll_join_plane(cx)))
        .await
        .unwrap();
    result.unwrap();
    endpoints.shutdown().await.unwrap();
    drop((plane, supervisor, endpoints, drivers, scope));
    assert_eq!(budget.used(), 0);
    after_dispatch - before_dispatch
}

#[test]
fn owned_packet_scoped_task_budget_refusal_relays_original_tcp_on_shared() {
    let owner = Builder::new_current_thread().enable_all().build().unwrap();
    let shared = Builder::new_current_thread().enable_all().build().unwrap();
    assert_ne!(owner.handle().id(), shared.handle().id());
    shared.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ordinary = dispatch_charge(&listener, None, None, false).await;
            let scoped = dispatch_charge(&listener, Some(owner.handle()), None, false).await;
            assert!(
                ordinary > 0 && ordinary < scoped,
                "ordinary {ordinary}, scoped {scoped}"
            );
            dispatch_charge(&listener, Some(owner.handle()), Some(ordinary), false).await;
            let listener = listener.into_std().unwrap();
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
                "unexpected additional Direct dial",
            );
        })
        .await
        .expect("the original Direct flow must exchange bytes and retire with the owner unpolled");
    });
}

#[tokio::test(flavor = "current_thread")]
async fn physical_worker_dispatch_copy_budget_boundary() {
    use super::super::worker_copy_tests::{COPY_BYTES, CopyPressure, accept_local_syn};

    tokio::time::timeout(Duration::from_secs(15), async {
        for headroom in [COPY_BYTES - 1, COPY_BYTES] {
            let admit = headroom == COPY_BYTES;
            let budget = MemoryBudget::new(CAPTURE_MEMORY);
            let (realm, owners) = capture_realm(1280, 1, 2, 1, 1, &budget).unwrap();
            let (plane, _health) = local_plane_with(|config| config.groups.clear()).await;
            let draining = Arc::clone(&plane.drain_tracker);
            let permit_target = Arc::clone(&plane.tcp_admission_target);
            let (endpoints, mut supervisor, mut drivers) =
                PacketEndpoints::start_driven(plane, vec![(realm, owners)], 1, None, ScopeId::HOST)
                    .await
                    .unwrap();
            let mut driver = drivers.pop().unwrap();
            driver.make_local(1).unwrap();
            drive(&mut driver, poll_fn(|cx| supervisor.poll_ready(cx)))
                .await
                .unwrap();

            // Park before the handshake ACK so a started task holds its copy and task credits.
            let flow = accept_local_syn(&mut driver, "203.0.113.9:443".parse().unwrap());
            let completion = flow.worker_completion_credit().unwrap().bytes();
            let slots = &endpoints.shared.tcp_slots;
            let slot = Arc::clone(slots).try_acquire_owned().unwrap();
            let baseline = budget.used();
            // Completion is reserved before copy. The probe releases the competing charge
            // after copy succeeds, so the scoped task funds its own future afterwards.
            let pressure = CopyPressure::new(&budget, completion + headroom);
            endpoints
                .sender
                .send(Work::Tcp(flow, slot, None))
                .await
                .unwrap();
            drop(endpoints.sender.reserve_many(INGRESS_CAPACITY).await.unwrap());
            let grant = pressure.granted();
            assert_eq!(grant, admit.then_some(COPY_BYTES), "headroom {headroom}");
            assert_eq!(draining.active_count(), usize::from(admit));
            // The scaler can resize admission while the supervisor handles the flow.
            assert_eq!(
                slots.available_permits() + usize::from(admit),
                permit_target.load(Ordering::Acquire)
            );
            drop(pressure);
            let task = if admit {
                let bytes = budget
                    .used()
                    .checked_sub(baseline + completion + COPY_BYTES)
                    .unwrap();
                assert!(bytes > 0);
                bytes
            } else {
                assert_eq!(budget.used(), baseline);
                0
            };

            endpoints.close();
            let (plane, result) = poll_fn(|cx| {
                driver.service_closing(cx, Instant::now());
                supervisor.poll_join_plane(cx)
            })
            .await
            .unwrap();
            result.unwrap();
            assert_eq!(draining.active_count(), 0);
            assert_eq!(slots.available_permits(), permit_target.load(Ordering::Acquire));
            drop((plane, supervisor, endpoints, driver));
            assert_eq!(budget.used(), 0);
            eprintln!(
                "worker_dispatch_copy_budget headroom={headroom} grant={grant:?} completion={completion} task={task} final_used=0"
            );
        }
    })
    .await
    .expect("physical Worker admissions must retire and refund");
}

#[tokio::test]
async fn auxiliary_pause_cancels_active_tcp_and_dns_and_drains_late_ingress() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let budget = MemoryBudget::new(32 << 20);
        let (scope, owner) = crate::control::netstack::auxiliary_scope(1500, &budget).unwrap();
        let (mut plane, _health) = local_plane().await;
        let router = plane.pause_routing_for_test();
        let (endpoints, mut supervisor, mut drivers) = PacketEndpoints::start_driven(
            plane,
            vec![(scope.clone(), owner)],
            2,
            None,
            ScopeId::HOST,
        )
        .await
        .unwrap();
        let driver = drivers.first_mut().unwrap();
        drive(driver, poll_fn(|cx| supervisor.poll_ready(cx)))
            .await
            .unwrap();
        endpoints.resume_auxiliary(driver, 1500).unwrap();

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut packet = [0; 128];
        let length = syn_packet(upstream.local_addr().unwrap(), &mut packet);
        endpoints
            .receive(scope.scope(), &packet[..length], Instant::now())
            .unwrap();
        let (mut peer, _) = drive(driver, upstream.accept()).await.unwrap();

        let producer = endpoints.sender.try_reserve().unwrap();
        let permit = Arc::clone(&endpoints.shared.tcp_slots)
            .try_acquire_owned()
            .unwrap();
        let late_flow = pending_tcp(&scope, "203.0.113.9:443".parse().unwrap());
        let late_binding = scope.auxiliary_work().unwrap().unwrap();
        let route_gate = router.write().await;
        let length = wire::udp::emit_packet(
            &mut packet,
            "192.0.2.10:41001".parse().unwrap(),
            "198.51.100.53:53".parse().unwrap(),
            &crate::control::tests::support::dns_query_payload(),
        )
        .unwrap();
        endpoints
            .receive(scope.scope(), &packet[..length], Instant::now())
            .unwrap();
        // The supervisor must take the DNS query and park on routing before pause.
        drop(
            endpoints
                .sender
                .reserve_many(INGRESS_CAPACITY - 1)
                .await
                .unwrap(),
        );

        let epoch = endpoints.shared.udp_pool.initialization_epoch();
        {
            let mut pause = std::pin::pin!(endpoints.pause_auxiliary(driver));
            assert!(futures::poll!(&mut pause).is_pending());
            assert!(!late_binding.is_active());
            assert!(
                endpoints
                    .receive(scope.scope(), &packet[..length], Instant::now())
                    .is_err()
            );
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
            producer.send(Work::Tcp(late_flow, permit, Some(late_binding)));
            pause.await.unwrap();
        }
        drop(route_gate);
        assert_eq!(endpoints.shared.udp_pool.initialization_epoch(), epoch);
        endpoints.resume_auxiliary(driver, 1280).unwrap();
        endpoints.close();
        assert!(endpoints.resume_auxiliary(driver, 1500).is_err());
        let (_, result) = drive(driver, poll_fn(|cx| supervisor.poll_join_plane(cx)))
            .await
            .unwrap();
        result.unwrap();
    })
    .await
    .expect("pause must release old auxiliary work while routing is blocked");
}

#[tokio::test]
async fn terminal_shutdown_retires_active_auxiliary_tcp_neutrally() {
    use crate::control::ControlCommand;
    use crate::observe::flows::read::Filters;
    use crate::observe::test_support::attach;

    tokio::time::timeout(Duration::from_secs(5), async {
        let budget = MemoryBudget::new(32 << 20);
        let (scope, owner) = crate::control::netstack::auxiliary_scope(1500, &budget).unwrap();
        let id = scope.scope();
        let (mut plane, _health) = local_plane_with(|config| {
            config.experimental.native_api.record_flows = true;
        })
        .await;
        let native = attach(&mut plane).await;
        native.flows.set_recording(true);
        let commands = plane.command_sender();
        let (endpoints, mut supervisor, mut drivers) =
            PacketEndpoints::start_driven(plane, vec![(scope, owner)], 1, None, ScopeId::HOST)
                .await
                .unwrap();
        let driver = drivers.first_mut().unwrap();
        drive(driver, poll_fn(|cx| supervisor.poll_ready(cx)))
            .await
            .unwrap();
        endpoints.resume_auxiliary(driver, 1500).unwrap();

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut packet = [0; 128];
        let length = syn_packet(upstream.local_addr().unwrap(), &mut packet);
        endpoints
            .receive(id, &packet[..length], Instant::now())
            .unwrap();
        let (mut peer, _) = drive(driver, upstream.accept()).await.unwrap();
        commands.send(ControlCommand::Shutdown).await.unwrap();
        let (_, result) = drive(driver, poll_fn(|cx| supervisor.poll_join_plane(cx)))
            .await
            .unwrap();
        result.unwrap();
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);

        let flows = &native.flows;
        let page = flows
            .page(
                Filters::new("tcp".into(), "all".into(), None, false, 1),
                None,
            )
            .unwrap();
        let detail = flows.test_detail(&page.flows[0].summary.id);
        assert_eq!(detail["state"], "closed");
        let terminal = detail["trace"]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|step| step["data"]["milestone"] == "terminal")
            .unwrap();
        assert_eq!(terminal["data"]["reason"], "intentional_retirement");
    })
    .await
    .expect("shutdown must join the observing TCP task and close its real upstream");
}

#[test]
fn optional_relay_owner_does_not_displace_required_tcp_completion() {
    let owner = Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let shared = Builder::new_current_thread().enable_all().build().unwrap();
    shared.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let available = dispatch_charge(&listener, Some(owner.handle()), None, false).await;
            for runtime in [None, Some(owner.handle())] {
                dispatch_charge(&listener, runtime, Some(available), true).await;
            }
            assert_eq!(
                listener.into_std().unwrap().accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        })
        .await
        .expect("the original flow must complete at the same headroom with or without an owner");
    });
}

#[cfg(feature = "embedded")]
mod bare {
    use super::*;
    use crate::control::netstack::OutputLease;
    use honk_netstack::wire::tcp::{ACK, FIN, RST, SYN};
    use std::task::{Context, Poll, Waker};

    #[tokio::test]
    async fn bare_tun_ten_tcp_per_second_for_two_minutes() {
        use std::os::unix::net::UnixDatagram;
        use tokio::time::{advance, pause};

        async fn until<T>(
            mut turn: impl FnMut(),
            mut ready: impl FnMut() -> Option<T>,
            stage: &str,
        ) -> T {
            let start = Instant::now();
            loop {
                turn();
                if let Some(value) = ready() {
                    return value;
                }
                assert!(start.elapsed() < Duration::from_secs(5), "timeout: {stage}");
                tokio::task::yield_now().await;
            }
        }

        let opts = crate::embed::EmbedOptions::new(".", "main.dae");
        let budget = MemoryBudget::new(opts.tun_memory_budget_bytes);
        let (scope, owner) = PacketScope::bare_tun(1500, &budget).unwrap();
        let (mut plane, _health) = local_plane_with(|cfg| {
            cfg.groups.clear();
            cfg.routing.default_outbound = "direct".into();
        })
        .await;
        plane.resource_budget = crate::control::ResourceBudget::for_nofile(8192);
        let idle = ReplyIdle {
            unreplied: opts.udp_unreplied_timeout,
            replied: opts.udp_replied_timeout,
        };
        let (ep, mut owner, drivers) = PacketEndpoints::start_bare(
            &mut Some(plane),
            (scope.clone(), owner),
            (opts.max_udp_endpoints, idle),
        )
        .await
        .unwrap();
        let (fd, peer) = UnixDatagram::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut pump = TunPump::<false, _, Vec<_>>::from_drivers(
            fd.into(),
            1500,
            drivers,
            ep.clone(),
            scope.scope(),
            Arc::new(AtomicBool::new(true)),
            &budget,
        )
        .unwrap();
        owner.bare_ready().await.unwrap();
        let used = budget.used();
        assert!(budget.limit() - used >= 4 << 20);
        ep.capture_ready().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let dst = listener.local_addr().unwrap();
        let send = |port, ack, flags| {
            let mut packet = [0; 128];
            let len = wire::tcp::emit_packet(
                &mut packet,
                [192, 0, 2, 10].into(),
                dst.ip(),
                &wire::tcp::Header {
                    src_port: port,
                    dst_port: dst.port(),
                    seq: if flags == SYN { 100 } else { 101 },
                    ack,
                    flags,
                    window: 4096,
                    urgent: 0,
                    options: Default::default(),
                },
                [&[], &[]],
            )
            .unwrap();
            assert_eq!(peer.send(&packet[..len]).unwrap(), len);
        };
        let reply = |port, flags, ack| {
            let mut buf = [0; 1500];
            let len = match peer.recv(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return None,
                result => result.unwrap(),
            };
            let ip = wire::parse_ip(&buf[..len]).unwrap();
            let (h, _) = wire::tcp::parse(&buf[ip.payload]).unwrap();
            assert_eq!((h.dst_port, h.flags, h.ack), (port, flags, ack));
            Some(h.seq)
        };
        let mut peak = used;
        let mut max_index = 0;
        let mut last_ack = 0;
        let mut timer = std::pin::pin!(None);
        let mut turn = || {
            peak = peak.max(budget.used());
            if let Poll::Ready(r) =
                pump.poll_turn(&mut Context::from_waker(Waker::noop()), timer.as_mut())
            {
                r.unwrap();
            }
            peak = peak.max(budget.used());
            let s = scope.stats().unwrap();
            assert_eq!(
                s.drops, [0; 16],
                "stack drop at {} tombstones",
                s.timewait_entries
            );
            assert_eq!(s.control_dropped, 0);
            assert_eq!(ep.shared.stats.tcp_admission(), Default::default());
        };
        pause();
        let start = tokio::time::Instant::now();
        for i in 0..1200u16 {
            if i != 0 {
                advance(Duration::from_millis(100)).await;
            }
            assert_eq!(start.elapsed(), Duration::from_millis(u64::from(i) * 100));
            let port = 41000 + i;
            send(port, 0, SYN);
            let seq = until(&mut turn, || reply(port, SYN | ACK, 101), "SYN-ACK").await;
            send(port, seq.wrapping_add(1), ACK);
            let id = until(&mut turn, || scope.attached_tun_flow(), "Direct handoff").await;
            max_index = max_index.max(id.index());
            let (upstream, _) = listener.accept().unwrap();
            upstream.shutdown(std::net::Shutdown::Write).unwrap();
            let fin = until(&mut turn, || reply(port, FIN | ACK, 101), "active FIN").await;
            last_ack = fin.wrapping_add(1);
            send(port, last_ack, FIN | ACK);
            let seq = until(&mut turn, || reply(port, ACK, 102), "final ACK").await;
            assert_eq!(seq, last_ack);
            // The supervisor may release the application after the final ACK is written.
            let s = until(
                &mut turn,
                || scope.stats().filter(|s| s.flows == 0),
                "compact TIME_WAIT",
            )
            .await;
            assert_eq!(s.half_open, 0);
            assert_eq!(
                s.timewait_entries,
                usize::from(i + 1).min(600),
                "port {port}"
            );
            assert!(scope.attached_tun_flow().is_none());
        }
        assert!(max_index >= 256);
        let steady = budget.used();
        // Renew the last tombstone just before its original deadline, then drain it.
        advance(Duration::from_millis(59_900)).await;
        send(42199, last_ack, FIN | ACK);
        assert_eq!(
            until(&mut turn, || reply(42199, ACK, 102), "duplicate FIN ACK").await,
            last_ack
        );
        advance(Duration::from_millis(100)).await;
        turn();
        assert_eq!(scope.stats().unwrap().timewait_entries, 1);
        advance(Duration::from_millis(59_900)).await;
        turn();
        assert_eq!(scope.stats().unwrap().timewait_entries, 0);
        assert_eq!(ep.shared.stats.tcp_snapshot().capacity_rejections, 0);
        eprintln!(
            "bare TCP=1200 step_ms=100 max_index={max_index} ready={used} steady={steady} peak={peak} ratio={:.8}",
            peak as f64 / budget.limit() as f64
        );
        assert!(5 * peak <= 3 * budget.limit());
        pump.shutdown().await.unwrap();
        owner.run().await.unwrap();
        drop((ep, scope));
        assert_eq!(budget.used(), 0);
    }

    struct Peer {
        scope: PacketScope,
        ep: PacketEndpoints,
        owner: PacketEndpointOwner,
        driver: PacketDriver,
        tracker: Arc<crate::connection_tracker::ConnectionTracker>,
        drain: Arc<crate::control::drain::DrainTracker>,
        listener: TcpListener,
        dst: SocketAddr,
        budget: Arc<MemoryBudget>,
    }

    impl Peer {
        async fn new(reactor: bool, sniff: bool) -> Self {
            Self::limited(reactor, sniff, 8, 1024, 1).await
        }

        async fn limited(
            reactor: bool,
            sniff: bool,
            slots: usize,
            half: u32,
            tasks: usize,
        ) -> Self {
            let budget = MemoryBudget::new(32 << 20);
            let (scope, owner) = limited_scope(&budget, slots, half);
            let (mut plane, _health) = local_plane_with(|cfg| {
                cfg.groups.clear();
                cfg.routing.default_outbound = "direct".into();
                if sniff {
                    cfg.global.dial_mode = "domain".into();
                }
            })
            .await;
            plane.resource_budget.active_tcp_flows = tasks;
            // Keep the descriptor scaler from doubling the one-permit test floor.
            plane.resource_budget.fixed_reserve = 0;
            plane.resource_budget.tcp_pool_entries = 0;
            plane.resource_budget.udp_endpoints = 1;
            plane.resource_budget.transient_dials = 1;
            plane.resource_budget.dns_sockets = 0;
            plane.resource_budget.vless_carriers = 0;
            plane.concurrency_limit = Arc::new(tokio::sync::Semaphore::new(1));
            plane.tcp_admission_target.store(tasks, Ordering::Relaxed);
            let tracker = plane.connection_tracker.clone();
            let drain = plane.drain_tracker.clone();
            let idle = ReplyIdle {
                unreplied: Duration::from_secs(10),
                replied: Duration::from_secs(30),
            };
            let (ep, mut owner, mut drivers) =
                PacketEndpoints::start_bare(&mut Some(plane), (scope.clone(), owner), (1, idle))
                    .await
                    .unwrap();
            if reactor {
                PacketDriver::prepare_tun_direct(&mut drivers, &budget)
                    .unwrap()
                    .unwrap();
            }
            owner.bare_ready().await.unwrap();
            ep.capture_ready().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            Self {
                scope,
                ep,
                owner,
                driver: drivers.pop().unwrap(),
                tracker,
                drain,
                dst: listener.local_addr().unwrap(),
                listener,
                budget,
            }
        }
        fn slots(&self) -> usize {
            self.ep.shared.tcp_slots.available_permits()
        }
        fn syn(&self) {
            let mut packet = [0; 128];
            let len = syn_packet(self.dst, &mut packet);
            self.ep
                .receive(self.scope.scope(), &packet[..len], Instant::now())
                .unwrap();
        }
        fn send(&self, seq: u32, ack: u32, flags: u8, data: &[u8]) {
            receive_segment(
                &self.scope,
                "192.0.2.10:41000".parse().unwrap(),
                self.dst,
                seq,
                ack,
                flags,
                data,
            );
        }
        fn turn(&mut self, now: Instant) -> Option<OutputLease> {
            let mut cx = Context::from_waker(Waker::noop());
            self.driver.service_tun_direct(&mut cx, now).unwrap();
            self.driver.service(&mut cx, now);
            match self.scope.poll_output(&mut cx) {
                Poll::Ready(out) => out,
                Poll::Pending => None,
            }
        }
        async fn output(&mut self) -> (OutputLease, wire::tcp::Header) {
            loop {
                if let Some(out) = self.turn(Instant::now()) {
                    let ip = wire::parse_ip(out.packet()).unwrap();
                    let (h, _) = wire::tcp::parse(&out.packet()[ip.payload]).unwrap();
                    return (out, h);
                }
                tokio::task::yield_now().await;
            }
        }
        async fn open(&mut self) -> u32 {
            self.syn();
            self.syn(); // retransmission while the runtime has not polled the work
            assert!(
                self.turn(Instant::now()).is_none(),
                "SYN-ACK before funded task"
            );
            let (out, h) = self.output().await;
            assert_eq!(h.flags & (SYN | ACK | RST), SYN | ACK);
            assert_eq!(h.ack, 101);
            out.release();
            h.seq.wrapping_add(1)
        }
        async fn silent(&mut self) {
            for _ in 0..12 {
                assert!(
                    self.turn(Instant::now()).is_none(),
                    "capacity refusal emitted a segment"
                );
                tokio::task::yield_now().await;
            }
        }
        async fn finish(mut self) {
            self.ep.close();
            self.driver.close_tun_direct();
            drive(&mut self.driver, self.owner.run()).await.unwrap();
            drop((self.ep, self.scope, self.driver));
            assert_eq!(self.budget.used(), 0);
        }
    }

    #[tokio::test]
    async fn bare_application_slot_precedes_exact_retirement() {
        use crate::connection_tracker::{CloseOutcome, ConnectionFilter};
        for path in ["task", "worker", "direct", "fallback", "dns"] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut p = Peer::new(path != "task", path == "worker").await;
                p.tracker.enable();
                let stats = p.ep.shared.stats.clone();
                let outbound =
                    stats.outbound_tracker("direct", crate::stats::OutboundKind::Builtin);
                if path == "fallback" {
                    p.driver.refuse_tun_direct_for_test();
                }
                if path == "dns" {
                    p.dst = "198.51.100.53:53".parse().unwrap();
                }
                let baseline = p.budget.used();
                let ack = p.open().await;
                let mut seq = 101;
                let mut fin_ack = ack;
                if path == "dns" {
                    p.send(seq, ack, ACK | FIN, b"");
                } else {
                    let prefix = if path == "worker" {
                        b"GET / HTTP/1.1\r\nHost: test.example\r\n\r\n".as_slice()
                    } else {
                        b""
                    };
                    p.send(seq, ack, ACK, prefix);
                    seq += prefix.len() as u32;
                    let (mut upstream, _) = p.listener.accept().await.unwrap();
                    if !prefix.is_empty() {
                        let mut bytes = vec![0; prefix.len()];
                        upstream.read_exact(&mut bytes).await.unwrap();
                        assert_eq!(bytes, prefix);
                    }
                    if path == "fallback" {
                        while !p.driver.pending_tun_attach() {
                            tokio::task::yield_now().await;
                        }
                    }
                    if path == "worker" {
                        assert!(!p.driver.pending_tun_attach());
                    }
                    if path == "direct" {
                        while !p.driver.tun_direct_attached() {
                            if let Some(out) = p.turn(Instant::now()) {
                                out.release();
                            }
                            tokio::task::yield_now().await;
                        }
                    }
                    upstream.shutdown().await.unwrap();
                    loop {
                        let (out, h) = p.output().await;
                        assert_eq!(h.flags & (SYN | RST), 0);
                        out.release();
                        if h.flags & FIN != 0 {
                            fin_ack = h.seq.wrapping_add(1);
                            break;
                        }
                    }
                    assert_eq!(p.slots(), 0, "{path}: upstream EOF is not both directions");
                    p.send(seq, fin_ack, ACK | FIN, b"x");
                    if path == "direct" {
                        let mut cx = Context::from_waker(Waker::noop());
                        p.driver
                            .service_tun_direct(&mut cx, Instant::now())
                            .unwrap();
                    }
                    assert_eq!(
                        upstream
                            .read_u8()
                            .await
                            .unwrap_or_else(|e| panic!("{path}: {e}")),
                        b'x'
                    );
                    seq += 1;
                }
                let (held, h) = p.output().await;
                assert_eq!(h.flags & (RST | SYN), 0);
                let id = held.flow_id().unwrap();
                for _ in 0..50 {
                    if let Some(out) = p.turn(Instant::now()) {
                        out.release();
                    }
                    tokio::task::yield_now().await;
                }
                assert_eq!(
                    p.slots(),
                    1,
                    "{path}: application slot retained by protocol"
                );
                assert_eq!(stats.tcp_snapshot().active_flows, 1);
                assert!(
                    p.budget.used() < baseline + crate::relay::COPY_BUFFER_MEMORY,
                    "{path}: copy charge not refunded"
                );
                // A new tuple must get a real SYN-ACK with the original alias
                // and output still held, without advancing the protocol clock.
                let first = p.dst;
                p.dst = "198.51.100.9:53".parse().unwrap();
                let second = p.open().await;
                p.send(101, second, RST | ACK, b"");
                p.silent().await;
                p.dst = first;
                if path != "dns" {
                    assert_eq!(p.scope.stats().unwrap().timewait_entries, 1);
                }
                // An action change must neither wait for this alias nor reset it.
                tokio::time::timeout(
                    Duration::from_millis(500),
                    p.tracker.app_routes.replace(Some(bypass_unknown())),
                )
                .await
                .unwrap_or_else(|_| panic!("{path}: policy waited for TIME_WAIT"))
                .unwrap();
                if path != "dns" {
                    assert_eq!(p.scope.stats().unwrap().timewait_entries, 1);
                    assert_eq!(outbound.snapshot().active_conns, 1);
                    assert_eq!(p.drain.active_count(), 1);
                    let selected = p
                        .tracker
                        .snapshot_close(ConnectionFilter::network("tcp"), 1)
                        .unwrap()
                        .pop()
                        .unwrap();
                    let mut closing = std::pin::pin!(p.tracker.start_close(selected).wait());
                    assert!(futures::poll!(&mut closing).is_pending());
                    p.send(seq, fin_ack, ACK | FIN, b"");
                    let (out, h) = p.output().await;
                    assert_eq!(
                        (out.flow_id(), h.flags & (SYN | ACK | RST)),
                        (Some(id), ACK)
                    );
                    out.release();
                    assert!(p.turn(Instant::now() + Duration::from_secs(65)).is_none());
                    assert!(futures::poll!(&mut closing).is_pending());
                    assert_eq!(stats.tcp_snapshot().active_flows, 1);
                    held.release();
                    assert_eq!(closing.await, CloseOutcome::Closed);
                    assert_eq!(outbound.snapshot().active_conns, 0);
                    assert_eq!(p.drain.active_count(), 0);
                    assert_eq!(stats.tcp_snapshot().active_flows, 0);
                    assert!(p.tracker.snapshot().is_empty());
                } else {
                    held.release();
                }
                assert_eq!(stats.tcp_admission(), Default::default());
                p.finish().await;
            })
            .await
            .unwrap_or_else(|_| panic!("{path} timeout"));
        }
    }

    fn bypass_unknown() -> crate::control::AppRoutingPolicy {
        crate::control::AppRoutingPolicy {
            unknown_uid: crate::control::AppAction::Direct,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn bare_app_cancel_waits_for_reset_not_peer_fin() {
        for path in ["pending", "fallback", "attached"] {
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut p = Peer::new(true, false).await;
                let routes = p.tracker.app_routes.clone();
                routes.replace(Some(bypass_unknown())).await.unwrap();
                if path == "fallback" {
                    p.driver.refuse_tun_direct_for_test();
                }
                let ack = p.open().await;
                p.send(101, ack, ACK, b"");
                let (server, _) = p.listener.accept().await.unwrap();
                while !p.driver.pending_tun_attach() {
                    tokio::task::yield_now().await;
                }
                if path != "pending" {
                    // A byte delivered after attach refusal proves the copy is running.
                    p.send(101, ack, ACK, b"a");
                    loop {
                        if let Some(out) = p.turn(Instant::now()) {
                            out.release();
                        }
                        let mut byte = [0];
                        match server.try_read(&mut byte) {
                            Ok(1) => {
                                assert_eq!(byte, [b'a']);
                                break;
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                tokio::task::yield_now().await
                            }
                            other => panic!("{path}: {other:?}"),
                        }
                    }
                    assert_eq!(p.driver.tun_direct_attached(), path == "attached");
                }
                let mut replacing = std::pin::pin!(routes.replace(None));
                assert!(futures::poll!(&mut replacing).is_pending());
                // Give WorkerDirect the cancellation before the driver takes the request.
                tokio::task::yield_now().await;
                let reset = loop {
                    let (out, h) = p.output().await;
                    assert_eq!(h.flags & FIN, 0, "{path}: policy cancellation sent FIN");
                    if h.flags & RST != 0 {
                        break out;
                    }
                    out.release();
                };
                assert!(
                    futures::poll!(&mut replacing).is_pending(),
                    "{path}: skipped held reset"
                );
                reset.release();
                drive(&mut p.driver, replacing).await.unwrap();
                assert!(p.tracker.snapshot().is_empty());
                assert_eq!(p.scope.stats().unwrap().timewait_entries, 0);
                p.finish().await;
            })
            .await
            .unwrap_or_else(|_| panic!("{path}: policy waited for peer FIN"));
        }
    }

    #[tokio::test]
    async fn bare_direct_policy_interrupts_finished_and_waiting_retirement() {
        for finished_ready in [true, false] {
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut p = Peer::new(true, false).await;
                let routes = p.tracker.app_routes.clone();
                routes.replace(Some(bypass_unknown())).await.unwrap();
                let ack = p.open().await;
                p.send(101, ack, ACK, b"");
                let (server, _) = p.listener.accept().await.unwrap();
                while !p.driver.tun_direct_attached() {
                    if let Some(out) = p.turn(Instant::now()) {
                        out.release();
                    }
                    tokio::task::yield_now().await;
                }
                // An upstream reset publishes Finished(Err) without a client FIN.
                socket2::SockRef::from(&server)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(server);
                while p.driver.tun_direct_attached() {
                    p.driver
                        .service_tun_direct(&mut Context::from_waker(Waker::noop()), Instant::now())
                        .unwrap();
                    if p.driver.tun_direct_attached() {
                        tokio::task::yield_now().await;
                    }
                }
                if !finished_ready {
                    // Let the worker consume Finished and park in exact retirement.
                    let (fin, h) = p.output().await;
                    assert_ne!(h.flags & FIN, 0);
                    fin.release();
                    p.send(101, h.seq.wrapping_add(1), ACK, b"");
                    tokio::task::yield_now().await;
                    assert_eq!(p.slots(), 0);
                }
                // Otherwise this current-thread task has not yielded since publishing
                // Finished: both the policy signal and Finished are ready together.
                let mut replacing = std::pin::pin!(routes.replace(None));
                assert!(futures::poll!(&mut replacing).is_pending());
                tokio::task::yield_now().await;
                loop {
                    let (out, h) = p.output().await;
                    out.release();
                    if h.flags & RST != 0 {
                        break;
                    }
                }
                drive(&mut p.driver, replacing).await.unwrap();
                assert_eq!(p.scope.stats().unwrap().timewait_entries, 0);
                assert!(p.tracker.snapshot().is_empty());
                p.finish().await;
            })
            .await
            .unwrap_or_else(|_| {
                panic!("policy waited for client FIN (Finished ready: {finished_ready})")
            });
        }
    }

    #[tokio::test]
    async fn bare_cancelled_relay_keeps_slot_through_unreturned_fin() {
        use crate::connection_tracker::{CloseOutcome, ConnectionFilter};
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut p = Peer::new(false, false).await;
            let stats = p.ep.shared.stats.clone();
            let ack = p.open().await;
            p.send(101, ack, ACK, b"");
            let (_upstream, _) = p.listener.accept().await.unwrap();
            // Socket accept can win before the dialing task publishes its tracker entry.
            while p.tracker.snapshot().is_empty() {
                tokio::task::yield_now().await;
            }
            let selected = p
                .tracker
                .snapshot_close(ConnectionFilter::network("tcp"), 1)
                .unwrap()
                .pop()
                .unwrap();
            let mut closing = std::pin::pin!(p.tracker.start_close(selected).wait());
            let (held, h) = p.output().await;
            assert_ne!(h.flags & FIN, 0);
            p.send(101, h.seq.wrapping_add(1), ACK | FIN, b"");
            let (out, h) = p.output().await;
            assert_ne!(h.flags & ACK, 0);
            out.release();
            let _ = p.turn(Instant::now() + Duration::from_secs(65));
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert!(futures::poll!(&mut closing).is_pending());
            assert_eq!(p.slots(), 0);
            held.release();
            assert_eq!(closing.await, CloseOutcome::Closed);
            p.finish().await;
            assert_eq!(stats.tcp_admission(), Default::default());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_exact_funding_boundaries_and_worker_retry() {
        // Measure the real first-poll boundary rather than duplicating future sizes.
        async fn attempt(reactor: bool, room: usize) -> (bool, bool) {
            let mut p = Peer::new(reactor, false).await;
            p.dst.set_port(53);
            let free = p.budget.limit() - p.budget.used();
            let hold = p.budget.reserve(free - room).unwrap();
            p.syn();
            let queued = p.slots() == 0;
            assert!(p.turn(Instant::now()).is_none());
            drop(p.ep.sender.reserve_many(INGRESS_CAPACITY).await.unwrap());
            let accepted = p.slots() == 0;
            if accepted {
                let (output, h) = p.output().await;
                assert_eq!(h.flags & (SYN | RST | ACK), SYN | ACK);
                output.release();
            }
            p.silent().await;
            let stats = p.ep.shared.stats.tcp_admission();
            assert_eq!(stats.pre_accept_capacity_drops, u64::from(!accepted));
            assert_eq!(stats.post_accept_budget_aborts, 0);
            drop(hold);
            p.finish().await;
            (queued, accepted)
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut low = 0;
            let mut high = 1 << 20;
            let mut launch = 0;
            while low + 1 < high {
                let room = (low + high) / 2;
                match attempt(false, room).await {
                    (_, true) => high = room,
                    (queued, false) => {
                        low = room;
                        if queued {
                            launch = room;
                        }
                    }
                }
            }
            assert!(launch > 0);
            assert_eq!(attempt(true, high - 1).await, (true, false));
            assert_eq!(attempt(true, high).await, (true, true));
            low = 0;
            while low + 1 < launch {
                let room = (low + launch) / 2;
                if attempt(false, room).await.0 {
                    launch = room;
                } else {
                    low = room;
                }
            }
            assert_eq!(attempt(true, launch - 1).await, (false, false));
            assert_eq!(attempt(true, launch).await, (true, false));
            eprintln!("bare SYN ingress={launch} task-inclusive={high}");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_half_open_alias_and_registry_capacity_are_terminal() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for (slots, half, tasks) in [(8, 1, 1), (1, 8, 1), (8, 8, 0)] {
                let mut p = Peer::limited(false, false, slots, half, tasks).await;
                let stats = p.ep.shared.stats.clone();
                if tasks != 0 {
                    p.ep.shared.tcp_slots.add_permits(1);
                    p.syn();
                    p.syn();
                    assert_eq!(p.slots(), 1);
                    p.dst.set_port(53);
                }
                p.syn();
                assert!(p.turn(Instant::now()).is_none());
                if tasks != 0 {
                    assert_eq!(p.scope.stats().unwrap().half_open, 1);
                    assert_eq!(p.slots(), 1);
                    p.scope.close_admission();
                    p.syn();
                }
                p.silent().await;
                assert!(!p.scope.has_pending_accept());
                p.finish().await;
                assert_eq!(
                    stats.tcp_admission(),
                    crate::stats::TcpAdmissionSnapshot {
                        pre_accept_capacity_drops: 1,
                        post_accept_budget_aborts: 0
                    }
                );
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_post_accept_abort_requires_failed_copy_fallback_credit() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut p = Peer::new(true, false).await;
            let stats = p.ep.shared.stats.clone();
            p.tracker.disable_api(); // Test ControlPlane::spawn_handle enables it.
            assert!(!p.tracker.is_enabled());
            let held = p.ep.shared.tcp_slots.clone().try_acquire_owned().unwrap();
            p.syn();
            p.silent().await;
            drop(held);
            let before = crate::stats::TcpAdmissionSnapshot {
                pre_accept_capacity_drops: 1,
                post_accept_budget_aborts: 0,
            };
            assert_eq!(stats.tcp_admission(), before);
            p.driver.refuse_tun_direct_for_test();
            let ack = p.open().await;
            p.send(101, ack, ACK, b"");
            let (_upstream, _) = p.listener.accept().await.unwrap();
            while !p.driver.pending_tun_attach() {
                tokio::task::yield_now().await;
            }
            assert_eq!(stats.tcp_admission(), before);
            let pressure = p
                .budget
                .reserve(p.budget.limit() - p.budget.used())
                .unwrap();
            let (reset, h) = p.output().await;
            assert_ne!(h.flags & RST, 0);
            reset.release();
            drop(pressure);
            p.silent().await;
            assert_eq!(p.slots(), 1);
            p.finish().await;
            assert_eq!(
                stats.tcp_admission(),
                crate::stats::TcpAdmissionSnapshot {
                    pre_accept_capacity_drops: 1,
                    post_accept_budget_aborts: 1
                }
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bare_pending_capacity_never_answers_unfunded_syn() {
        tokio::time::timeout(Duration::from_secs(6), async {
            let mut p = Peer::new(false, false).await;
            let stats = p.ep.shared.stats.clone();
            let drops = || stats.tcp_admission().pre_accept_capacity_drops;
            let budget = p.budget.clone();
            let free = budget.limit() - budget.used();
            let sender = p.ep.sender.clone();
            let block = sender.try_reserve_many(INGRESS_CAPACITY).unwrap();
            p.syn();
            p.silent().await;
            assert_eq!(drops(), 1);
            drop(block);
            let permit = p.ep.shared.tcp_slots.clone().try_acquire_owned().unwrap();
            for n in 2..=3 {
                p.syn();
                p.silent().await;
                assert_eq!(drops(), n);
                assert!(!p.scope.has_pending_accept());
            }
            assert_eq!(stats.tcp_snapshot().capacity_rejections, 1);
            drop(permit);
            for (n, headroom) in [
                0,
                65536,
                crate::relay::COPY_BUFFER_MEMORY + crate::sniffing::SNIFF_MEMORY + 32768,
            ]
            .into_iter()
            .enumerate()
            {
                let held = budget.reserve(free - headroom).unwrap();
                p.syn();
                p.silent().await;
                assert_eq!(drops(), 4 + n as u64);
                drop(held);
                assert_eq!(budget.limit() - budget.used(), free);
                assert_eq!(p.slots(), 1);
            }
            assert!(futures::poll!(std::pin::pin!(p.listener.accept())).is_pending());
            p.syn();
            assert!(p.turn(Instant::now() + Duration::from_secs(26)).is_none());
            p.silent().await;
            assert_eq!(drops(), 6, "expired Pending is not capacity");
            p.open().await;
            assert_eq!(drops(), 6);
            p.finish().await;
        })
        .await
        .unwrap();
    }
}
