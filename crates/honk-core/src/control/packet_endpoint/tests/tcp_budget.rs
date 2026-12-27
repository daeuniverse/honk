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
        let (scope, owner) = crate::control::netstack::auxiliary_scope(
            1500,
            honk_netstack::CongestionControl::Cubic,
            &budget,
        )
        .unwrap();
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
        let (scope, owner) = crate::control::netstack::auxiliary_scope(
            1500,
            honk_netstack::CongestionControl::Cubic,
            &budget,
        )
        .unwrap();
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
pub(in crate::control) mod bare {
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
            &mut None,
            (scope.clone(), owner),
            (opts.max_udp_endpoints, idle),
            Arc::from([]),
        )
        .await
        .unwrap();
        let (fd, peer) = UnixDatagram::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut driver = drivers.into_iter().next().unwrap();
        let poll = driver.bind_bare(&budget);
        fd.set_nonblocking(true).unwrap();
        let last = std::cell::Cell::new(None);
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
        let mut turn = || {
            peak = peak.max(budget.used());
            let mut cx = Context::from_waker(Waker::noop());
            let now = tokio::time::Instant::now().into_std();
            let mut packet = [0; 1501];
            while let Ok(n) = fd.recv(&mut packet) {
                ep.receive_local_tun_on(&mut driver, &packet[..n], RxMeta::VERIFY, now)
                    .unwrap();
            }
            driver.poll_worker(&poll, &mut cx, now);
            last.set(driver.attached_flow());
            while let Some(out) = driver.take_output(&mut cx) {
                assert_eq!(fd.send(out.packet()).unwrap(), out.packet().len());
                out.release();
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
            let id = until(&mut turn, || last.get(), "Direct handoff").await;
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
            assert!(last.get().is_none());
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
        ep.close();
        drive(&mut driver, owner.run()).await.unwrap();
        drop((driver, poll, ep, scope));
        assert_eq!(budget.used(), 0);
    }

    struct Peer {
        scope: PacketScope,
        ep: PacketEndpoints,
        owner: PacketEndpointOwner,
        poll: Option<honk_io::epoll::Poller>,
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
            Self::configured(
                reactor,
                slots,
                half,
                tasks,
                |cfg| {
                    if sniff {
                        cfg.global.dial_mode = "domain".into();
                    }
                },
                |_| {},
            )
            .await
        }

        async fn configured(
            reactor: bool,
            slots: usize,
            half: u32,
            tasks: usize,
            config: impl FnOnce(&mut honk_config::Config),
            setup: impl FnOnce(&mut ControlPlane),
        ) -> Self {
            let budget = MemoryBudget::new(32 << 20);
            let (scope, owner) = limited_scope(&budget, slots, half);
            let (mut plane, _health) = local_plane_with(|cfg| {
                cfg.groups.clear();
                cfg.routing.default_outbound = "direct".into();
                config(cfg);
            })
            .await;
            setup(&mut plane);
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
            let (ep, mut owner, mut drivers) = PacketEndpoints::start_bare(
                &mut Some(plane),
                &mut None,
                (scope.clone(), owner),
                (1, idle),
                Arc::from([]),
            )
            .await
            .unwrap();
            let poll = reactor.then(|| drivers[0].bind_bare(&budget));
            owner.bare_ready().await.unwrap();
            ep.capture_ready().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            Self {
                scope,
                ep,
                owner,
                poll,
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
        fn client(&self) -> SocketAddr {
            if self.dst.is_ipv4() {
                "192.0.2.10:41000"
            } else {
                "[2001:db8::10]:41000"
            }
            .parse()
            .unwrap()
        }
        fn syn(&mut self) {
            self.syn_at(tokio::time::Instant::now().into_std());
        }
        fn syn_at(&mut self, now: Instant) {
            let mut packet = [0; 128];
            let len = syn_packet(self.dst, &mut packet);
            if self.poll.is_some() {
                self.ep
                    .receive_local_tun_on(&mut self.driver, &packet[..len], RxMeta::VERIFY, now)
                    .unwrap();
            } else {
                self.ep
                    .receive(self.scope.scope(), &packet[..len], now)
                    .unwrap();
            }
        }
        fn send(&mut self, seq: u32, ack: u32, flags: u8, data: &[u8]) {
            if self.poll.is_none() {
                return receive_segment(
                    &self.scope,
                    self.client(),
                    self.dst,
                    seq,
                    ack,
                    flags,
                    data,
                );
            }
            let client = self.client();
            let destination = self.dst;
            let payload = data;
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
            self.ep
                .receive_local_tun_on(
                    &mut self.driver,
                    &packet[..length],
                    RxMeta::VERIFY,
                    tokio::time::Instant::now().into_std(),
                )
                .unwrap();
        }
        fn step(&mut self, now: Instant) {
            let mut cx = Context::from_waker(Waker::noop());
            if let Some(poll) = &self.poll {
                self.driver.poll_worker(poll, &mut cx, now);
            } else {
                self.driver.service(&mut cx, now);
            }
        }
        async fn until<T>(&mut self, future: impl Future<Output = T>) -> T {
            let mut f = std::pin::pin!(future);
            loop {
                if let Poll::Ready(value) = futures::poll!(&mut f) {
                    return value;
                }
                self.step(tokio::time::Instant::now().into_std());
                tokio::task::yield_now().await;
            }
        }
        async fn accept(&mut self) -> (tokio::net::TcpStream, SocketAddr) {
            loop {
                if let Poll::Ready(r) = futures::poll!(std::pin::pin!(self.listener.accept())) {
                    return r.unwrap();
                }
                self.step(tokio::time::Instant::now().into_std());
                tokio::task::yield_now().await;
            }
        }
        fn turn(&mut self, now: Instant) -> Option<OutputLease> {
            let mut cx = Context::from_waker(Waker::noop());
            self.step(now);
            self.driver.take_output(&mut cx)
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
            drop(self.poll);
            drive(&mut self.driver, self.owner.run()).await.unwrap();
            drop((self.ep, self.scope, self.driver));
            assert_eq!(self.budget.used(), 0);
        }
    }

    // Only the current-thread fixture's original destination is intercepted. Keep
    // the real parser, selector, race, stock handler and packet output owners.
    thread_local! {
        static PROBE: std::cell::RefCell<Option<Arc<Dial>>> = const { std::cell::RefCell::new(None) };
    }
    struct Dial {
        target: SocketAddr,
        errno: Option<i32>,
        attempts: std::sync::atomic::AtomicUsize,
        started: Notify,
        release: Notify,
        raced: Notify,
        commit: Notify,
    }

    impl Dial {
        fn install(target: SocketAddr, errno: Option<i32>) -> Arc<Self> {
            let dial = Arc::new(Self {
                target,
                errno,
                attempts: 0.into(),
                started: Notify::new(),
                release: Notify::new(),
                raced: Notify::new(),
                commit: Notify::new(),
            });
            PROBE.replace(Some(dial.clone()));
            dial
        }
        fn lookup(target: SocketAddr) -> Option<Arc<Self>> {
            PROBE.with(|p| p.borrow().as_ref().filter(|d| d.target == target).cloned())
        }
        fn count(&self) -> usize {
            self.attempts.load(Ordering::Relaxed)
        }
    }

    pub(in crate::control) async fn connect<T>(
        target: SocketAddr,
        dial: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        if let Some(probe) = Dial::lookup(target) {
            probe.attempts.fetch_add(1, Ordering::Relaxed);
            probe.started.notify_one();
            probe.release.notified().await;
            if let Some(errno) = probe.errno {
                return Err(honk_outbound::util::DirectConnectFailure::annotate(
                    target,
                    io::Error::from_raw_os_error(errno),
                )
                .into());
            }
        }
        dial.await
    }

    pub(in crate::control) async fn after_race(target: SocketAddr) {
        if let Some(probe) = Dial::lookup(target) {
            probe.raced.notify_one();
            probe.commit.notified().await;
        }
    }

    const LIMIT: Duration = Duration::from_secs(5);
    const MATCH: &str = "l4proto(tcp) -> direct";
    const MUST: &str = "l4proto(tcp) -> direct(must)";

    impl Peer {
        async fn routed(
            worker: bool,
            mode: &str,
            rules: &str,
            action: &str,
            family6: bool,
        ) -> Self {
            let mut p = Self::configured(
                worker,
                8,
                1024,
                1,
                |cfg| {
                    cfg.global.dial_mode = mode.into();
                    cfg.routing = honk_config::parser::parse_dae_config(&format!(
                        "routing {{\n{rules}\n fallback: direct\n}}"
                    ))
                    .unwrap()
                    .routing;
                    if action == "group" {
                        cfg.groups.push(honk_config::node::Group {
                            name: "via".into(),
                            nodes: vec![honk_config::config::DIRECT_NODE_ID],
                            ..Default::default()
                        });
                    }
                },
                |plane| {
                    let state = crate::mode::ModeState::new(
                        if action == "mode" { "Direct" } else { "Rule" },
                        "",
                    );
                    plane.set_mode_state(Arc::new(parking_lot::RwLock::new(state)));
                },
            )
            .await;
            if family6 {
                p.listener = TcpListener::bind("[::1]:0").await.unwrap();
                p.dst = p.listener.local_addr().unwrap();
            }
            if action == "app" {
                p.tracker
                    .app_routes
                    .replace(Some(bypass_unknown()), None)
                    .await
                    .unwrap();
            }
            p
        }

        fn no_reply(&mut self) {
            assert!(
                self.turn(tokio::time::Instant::now().into_std()).is_none(),
                "unexpected reply before Direct commit"
            );
        }
        async fn held(&mut self, dial: &Dial) {
            self.syn();
            self.until(dial.started.notified()).await;
            self.no_reply();
            self.syn();
            self.no_reply();
            assert_eq!(self.scope.stats().unwrap().half_open, 1);
            assert_eq!(self.slots(), 0);
            assert_eq!(dial.count(), 1);
            assert!(self.tracker.snapshot().is_empty());
            dial.release.notify_one();
            dial.raced.notified().await;
            self.no_reply();
        }
        async fn retired(mut self) {
            while self.slots() == 0 || self.drain.active_count() != 0 {
                self.no_reply();
                tokio::task::yield_now().await;
            }
            self.no_reply();
            assert_eq!(self.slots(), 1);
            let stats = &self.ep.shared.stats;
            assert_eq!(stats.tcp_admission(), Default::default());
            assert_eq!(stats.tcp_snapshot().active_flows, 0);
            assert!(self.tracker.snapshot().is_empty());
            let stack = self.scope.stats().unwrap();
            assert_eq!(
                (stack.half_open, stack.flows, stack.control_dropped),
                (0, 0, 0)
            );
            PROBE.take();
            self.finish().await;
        }
        async fn handshake(&mut self) -> u32 {
            let (output, h) = self.output().await;
            assert_eq!((h.flags, h.ack), (SYN | ACK, 101));
            output.release();
            let ack = h.seq.wrapping_add(1);
            self.send(101, ack, ACK, b"");
            ack
        }
        async fn duplex(mut self, mut server: tokio::net::TcpStream, mut ack: u32, prefix: &[u8]) {
            let seq = 101 + prefix.len() as u32;
            self.send(seq, ack, ACK | FIN, b"u");
            let mut bytes = Vec::new();
            let read = server.read_to_end(&mut bytes);
            tokio::pin!(read);
            loop {
                if let Some(out) = self.turn(Instant::now()) {
                    let ip = wire::parse_ip(out.packet()).unwrap();
                    let (h, _) = wire::tcp::parse(&out.packet()[ip.payload]).unwrap();
                    assert_eq!(h.flags & (SYN | RST | FIN), 0);
                    out.release();
                }
                if let Poll::Ready(r) = futures::poll!(read.as_mut()) {
                    r.unwrap();
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(bytes, [prefix, b"u"].concat(), "one prefix and FIN");
            server.write_all(b"d").await.unwrap();
            server.shutdown().await.unwrap();
            let mut reply = Vec::new();
            loop {
                let (out, h) = self.output().await;
                assert_eq!(h.flags & (SYN | RST), 0);
                let ip = wire::parse_ip(out.packet()).unwrap();
                let segment = &out.packet()[ip.payload];
                let n = wire::tcp::parse(segment).unwrap().1;
                let data = &segment[n..];
                let fin = h.flags & FIN != 0;
                if fin || !data.is_empty() {
                    assert_eq!(h.seq, ack);
                    reply.extend_from_slice(data);
                    ack = ack.wrapping_add(data.len() as u32 + u32::from(fin));
                    self.send(seq + 2, ack, ACK, b"");
                }
                out.release();
                if fin {
                    break;
                }
            }
            assert_eq!(reply, b"d");
            self.retired().await;
        }
    }

    #[tokio::test]
    async fn deferred_direct_duplex_after_single_connect() {
        for (worker, v6, mode, rule, action) in [
            (false, false, "ip", MATCH, "rule"),
            (true, true, "domain++", MUST, "rule"),
            (true, false, "ip", "", "mode"),
            (false, true, "domain", "l4proto(tcp) -> block", "app"),
        ] {
            tokio::time::timeout(LIMIT, async {
                let mut p = Peer::routed(worker, mode, rule, action, v6).await;
                let d = Dial::install(p.dst, None);
                p.held(&d).await;
                let server = p.accept().await.0;
                d.commit.notify_one();
                let ack = p.handshake().await;
                if worker {
                    while p.driver.attached_flow().is_none() {
                        p.no_reply();
                        tokio::task::yield_now().await;
                    }
                }
                p.duplex(server, ack, b"").await;
                assert_eq!(d.count(), 1);
            })
            .await
            .unwrap_or_else(|_| panic!("duplex {action}/{mode} worker={worker}"));
        }
    }

    #[tokio::test]
    async fn deferred_direct_exact_icmp_and_reset() {
        for v6 in [false, true] {
            for (i, errno) in [
                libc::ENETUNREACH,
                libc::EHOSTUNREACH,
                libc::ENETDOWN,
                libc::EHOSTDOWN,
                libc::ECONNREFUSED,
                0,
            ]
            .into_iter()
            .enumerate()
            {
                tokio::time::timeout(LIMIT, async {
                    let mut p = Peer::routed(i % 2 == 1, "ip", MATCH, "rule", v6).await;
                    // A real bound but non-listening local port exercises SO_ERROR.
                    let closed = socket2::Socket::new(
                        socket2::Domain::for_address(p.dst),
                        socket2::Type::STREAM,
                        None,
                    )
                    .unwrap();
                    if errno == 0 {
                        closed.bind(&SocketAddr::new(p.dst.ip(), 0).into()).unwrap();
                        p.dst = closed.local_addr().unwrap().as_socket().unwrap();
                    }
                    let d = Dial::install(p.dst, (errno != 0).then_some(errno));
                    p.held(&d).await;
                    d.commit.notify_one();
                    let out = loop {
                        if let Some(out) = p.turn(Instant::now()) {
                            break out;
                        }
                        tokio::task::yield_now().await;
                    };
                    let ip = wire::parse_ip(out.packet()).unwrap();
                    assert_eq!((ip.src, ip.dst), (p.dst.ip(), p.client().ip()));
                    let msg = &out.packet()[ip.payload];
                    if errno == 0 || errno == libc::ECONNREFUSED {
                        assert_eq!(ip.proto, 6);
                        assert!(wire::tcp::verify_checksum(ip.src, ip.dst, msg));
                        let (h, n) = wire::tcp::parse(msg).unwrap();
                        assert_eq!((h.src_port, h.dst_port), (p.dst.port(), 41000));
                        assert_eq!((h.flags, h.seq, h.ack, n), (RST | ACK, 0, 101, msg.len()));
                    } else {
                        assert_eq!(
                            (ip.proto, msg[0], msg[1]),
                            if v6 { (58, 1, 3) } else { (1, 3, 1) }
                        );
                        let error = wire::icmp::parse(ip.src, ip.dst, msg).unwrap().unwrap();
                        let quote = wire::icmp::parse_quoted(&msg[error.quoted]).unwrap();
                        assert_eq!((quote.src, quote.dst), (p.client().ip(), p.dst.ip()));
                        assert_eq!(
                            (quote.src_port, quote.dst_port, quote.proto, quote.seq),
                            (41000, p.dst.port(), 6, Some(100))
                        );
                    }
                    assert!(out.flow_id().is_some());
                    assert_eq!(p.ep.shared.stats.snapshot()["direct"].errors, 1);
                    assert_eq!(
                        p.drain.active_count(),
                        1,
                        "control lease retains exact owner"
                    );
                    p.no_reply();
                    out.release();
                    p.retired().await;
                    assert_eq!(d.count(), 1);
                })
                .await
                .unwrap_or_else(|_| panic!("missing refusal v6={v6} errno={errno}"));
            }
        }
    }

    #[tokio::test]
    async fn deferred_direct_excludes_sniff_fallback_group_and_dns() {
        const RULES: &str = "domain(full:blocked.example) -> block\nl4proto(tcp) -> direct";
        for (mode, rules, action, blocked) in [
            ("domain++", RULES, "rule", true),
            ("domain++", RULES, "rule", false),
            ("domain+", RULES, "rule", false),
            ("domain", MATCH, "rule", false),
            ("ip", "", "fallback", false),
            ("ip", "l4proto(tcp) -> via", "group", false),
        ] {
            tokio::time::timeout(LIMIT, async {
                let mut p = Peer::routed(false, mode, rules, action, false).await;
                let d = Dial::install(p.dst, None);
                p.syn();
                let ack = tokio::time::timeout(Duration::from_secs(1), p.handshake())
                    .await
                    .expect("SYN-ACK required before sniff or upstream completion");
                if mode != "ip" {
                    assert_eq!(d.count(), 0, "dial before HTTP");
                }
                let request: &[u8] = if blocked || mode == "domain+" {
                    b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n".as_slice()
                } else if mode == "domain" {
                    // No name to verify: this test never uses a network resolver.
                    b"GET / HTTP/1.0\r\n\r\n"
                } else {
                    b"GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n"
                };
                p.send(101, ack, ACK, request);
                d.started.notified().await;
                let expected = if blocked {
                    "block"
                } else if action == "group" {
                    "via"
                } else {
                    "direct"
                };
                assert_eq!(p.ep.shared.stats.snapshot()[expected].active_conns, 1);
                d.release.notify_one();
                d.raced.notified().await;
                d.commit.notify_one();
                if blocked {
                    loop {
                        let (out, h) = p.output().await;
                        assert_eq!(h.flags & SYN, 0);
                        out.release();
                        if h.flags & RST != 0 {
                            break;
                        }
                    }
                    assert!(p.listener.accept().now_or_never().is_none());
                    p.retired().await;
                } else {
                    let server = p.accept().await.0;
                    p.duplex(server, ack, request).await;
                }
                assert_eq!(d.count(), 1);
            })
            .await
            .unwrap_or_else(|_| panic!("early acceptance {mode}/{action}/{blocked}"));
        }
        tokio::time::timeout(LIMIT,async {
            let mut p = Peer::configured(false,8,1024,1,|cfg| {
                let parsed = honk_config::parser::parse_dae_config(
                    "routing { dport(53) -> direct\n fallback: block }\ndns { routing { request { fallback: reject } } }"
                ).unwrap();
                cfg.routing = parsed.routing;
                cfg.dns = parsed.dns;
            }, |_| {}).await;
            p.dst.set_port(53);
            let d = Dial::install(p.dst,None);
            p.syn();
            let ack = p.handshake().await;
            let query = honk_dns::wire::build_dns_query("local.test",1);
            let frame = [&(query.len() as u16).to_be_bytes()[..], &query].concat();
            p.send(101,ack,ACK,&frame);
            loop {
                let (out,h) = p.output().await;
                let ip = wire::parse_ip(out.packet()).unwrap();
                let segment = &out.packet()[ip.payload];
                let n = wire::tcp::parse(segment).unwrap().1;
                assert_eq!(h.flags & (SYN|RST),0);
                if segment.len() > n {
                    assert_eq!(&segment[n+2..n+4], &query[..2]);
                    assert_ne!(segment[n+4] & 128,0);
                    out.release();
                    break;
                }
                out.release();
            }
            assert_eq!(d.count(),0);
            PROBE.take();
            p.finish().await;
        }).await.expect("local DNS must receive the first query");
    }

    #[tokio::test]
    async fn deferred_direct_policy_and_generation_fences() {
        if crate::test_support::run_exact_in_child(
            "HONK_SYN_CHILD",
            "control::packet_endpoint::tests::tcp_budget::bare::deferred_direct_policy_and_generation_fences",
        ) {
            return;
        }
        for (i, change) in [
            "network", "policy", "cancel", "shutdown", "routing", "mode", "runtime", "binding",
        ]
        .into_iter()
        .enumerate()
        {
            for errno in [None, Some(libc::ENETUNREACH)] {
                tokio::time::timeout(LIMIT, async {
                    let mode = Arc::new(parking_lot::RwLock::new(crate::mode::ModeState::new(
                        "Direct", "",
                    )));
                    let mut generation = None;
                    let mut p = Peer::configured(
                        i % 2 == 0,
                        8,
                        1024,
                        1,
                        |_| {},
                        |plane| {
                            plane.set_mode_state(mode.clone());
                            generation = Some(plane.published());
                        },
                    )
                    .await;
                    let generation = generation.unwrap();
                    let d = Dial::install(p.dst, errno);
                    p.held(&d).await;
                    let mut server = if errno.is_none() {
                        Some(p.accept().await.0)
                    } else {
                        None
                    };
                    let routes = p.tracker.app_routes.clone();
                    let mut cancel = std::pin::pin!(routes.replace(Some(bypass_unknown()), None));
                    match change {
                        "network" => {
                            honk_outbound::util::advance_network_epoch();
                        }
                        "policy" => {
                            routes
                                .replace(Some(Default::default()), None)
                                .await
                                .unwrap();
                        }
                        "cancel" => assert!(futures::poll!(&mut cancel).is_pending()),
                        "shutdown" => p.ep.shared.shutdown.request(),
                        "routing" => generation.update_for_test(|g| g.generation += 1),
                        "mode" => *mode.write() = crate::mode::ModeState::new("Rule", ""),
                        "runtime" => generation.load().runtime_registry.begin_retirement(),
                        "binding" => p.scope.close_admission(),
                        _ => unreachable!(),
                    }
                    d.commit.notify_one();
                    p.retired().await;
                    if change == "cancel" {
                        cancel.await.unwrap();
                    }
                    if let Some(server) = &mut server {
                        assert_eq!(
                            server.read(&mut [0]).await.unwrap(),
                            0,
                            "late socket leaked"
                        );
                    }
                    assert_eq!(d.count(), 1);
                })
                .await
                .unwrap_or_else(|_| panic!("{change}/{errno:?} did not retire"));
            }
        }
    }

    #[tokio::test]
    async fn deferred_direct_native_deadline_and_retirement() {
        use crate::observe::flows::read::Filters;
        if crate::test_support::run_exact_in_child(
            "HONK_SYN_CHILD",
            "control::packet_endpoint::tests::tcp_budget::bare::deferred_direct_native_deadline_and_retirement",
        ) {
            return;
        }
        for case in [
            "deadline",
            "driver_first",
            "network",
            "policy",
            "shutdown",
            "routing",
            "mode",
            "late",
        ] {
            let mut recorder = None;
            let mut generation = None;
            let mut flags = None;
            let mut p = Peer::configured(
                true,
                8,
                1024,
                1,
                |cfg| {
                    cfg.experimental.native_api.record_flows = true;
                    cfg.global.connect_timeout_ms = 12000;
                    cfg.routing = honk_config::parser::parse_dae_config(
                        "routing { l4proto(tcp) -> direct\n fallback: block }",
                    )
                    .unwrap()
                    .routing;
                },
                |plane| {
                    generation = Some(plane.published());
                    flags = Some(plane.ensure_datapath_flags_coordinator().unwrap());
                    // Before startup the recorder has exclusive access to the plane.
                    let native = crate::observe::test_support::attach(plane)
                        .now_or_never()
                        .expect("uncontended recorder setup");
                    native.flows.set_recording(true);
                    recorder = Some(native.flows.clone());
                },
            )
            .await;
            let flows = recorder.unwrap();
            let d = Dial::install(p.dst, None);
            let mut server = if case == "late" {
                tokio::time::timeout(LIMIT, p.held(&d)).await.unwrap();
                Some(p.accept().await.0)
            } else {
                p.syn();
                tokio::time::timeout(LIMIT, p.until(d.started.notified()))
                    .await
                    .unwrap();
                p.no_reply();
                None
            };
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(26)).await;
            if server.is_none() {
                tokio::time::timeout(LIMIT, d.raced.notified())
                    .await
                    .unwrap();
            }
            // The dial has stopped, but its owner has not yet committed the Held SYN.
            match case {
                "driver_first" => p.no_reply(),
                "network" => {
                    honk_outbound::util::advance_network_epoch();
                }
                "policy" => {
                    p.tracker
                        .app_routes
                        .replace(Some(Default::default()), None)
                        .await
                        .unwrap();
                }
                "shutdown" => p.ep.shared.shutdown.request(),
                "routing" => generation.unwrap().update_for_test(|g| g.generation += 1),
                "mode" => flags.unwrap().set_mode("Direct").await.unwrap(),
                "deadline" | "late" => (),
                _ => unreachable!(),
            }
            d.commit.notify_one();
            tokio::time::timeout(LIMIT, p.retired()).await.unwrap();
            tokio::time::resume();
            if let Some(peer) = &mut server {
                assert_eq!(
                    tokio::time::timeout(LIMIT, peer.read(&mut [0]))
                        .await
                        .unwrap()
                        .unwrap(),
                    0
                );
            }
            assert_eq!(d.count(), 1);
            let page = flows.test_page(
                Filters::new("tcp".into(), "all".into(), None, true, 2),
                None,
            );
            assert_eq!(page["flows"].as_array().unwrap().len(), 1, "{case}");
            let detail = flows.test_detail(page["flows"][0]["id"].as_str().unwrap());
            let (state, reason) = if matches!(case, "deadline" | "driver_first") {
                ("failed", "dial_failed")
            } else {
                ("closed", "intentional_retirement")
            };
            let steps = detail["trace"]["steps"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| s["stage"] == "connection")
                .map(|s| &s["data"])
                .collect::<Vec<_>>();
            assert_eq!(detail["state"], state, "{case}: {steps:?}");
            assert!(!detail["ended_at"].is_null());
            let terminal = steps
                .iter()
                .filter(|s| s["milestone"] == "terminal")
                .collect::<Vec<_>>();
            assert_eq!(terminal.len(), 1);
            assert_eq!(terminal[0]["state"], state);
            assert_eq!(terminal[0]["reason"], reason);
            assert!(
                !steps
                    .iter()
                    .any(|s| s["state"] == "active" || s["reason"] == "dial_succeeded")
            );
            assert_eq!(
                steps
                    .iter()
                    .filter(
                        |s| s["reason"] == "dial_deadline_exceeded" && s["error"] == "dial_timeout"
                    )
                    .count(),
                usize::from(case != "late")
            );
        }
    }

    #[tokio::test]
    async fn deferred_direct_uid_and_deadline_spend_original_syn_time() {
        let (resolver, mut calls) = crate::control::uid::tests::gated_resolver();
        let mut p = Peer::configured(
            false,
            8,
            1024,
            1,
            |cfg| cfg.global.connect_timeout_ms = 1000,
            |plane| plane.set_uid_resolver(Some(resolver)),
        )
        .await;
        let routes = p.tracker.app_routes.clone();
        routes.replace(Some(bypass_unknown()), None).await.unwrap();
        let d = Dial::install(p.dst, Some(libc::ECONNREFUSED));
        p.syn_at(Instant::now() - Duration::from_secs(4));
        let (_, src, dst, answer) = tokio::time::timeout(LIMIT, calls.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((src, dst), (p.client(), p.dst));
        assert_eq!(d.count(), 0);
        p.no_reply();
        answer.send(None).unwrap();
        tokio::time::timeout(LIMIT, p.retired()).await.unwrap();
        assert_eq!(d.count(), 0, "UID completion renewed the dial budget");

        for (case, errno) in [
            ("late", None),
            ("expired", Some(libc::EHOSTDOWN)),
            ("timeout", Some(libc::ENETDOWN)),
            ("before", Some(libc::ENETUNREACH)),
        ] {
            let mut p = Peer::configured(
                true,
                8,
                1024,
                1,
                |cfg| {
                    cfg.global.connect_timeout_ms = 12000;
                    cfg.routing = honk_config::parser::parse_dae_config(
                        "routing { l4proto(tcp) -> direct\n fallback: block }",
                    )
                    .unwrap()
                    .routing;
                },
                |_| {},
            )
            .await;
            let d = Dial::install(p.dst, errno);
            let mut server = None;
            if case == "timeout" {
                p.syn();
                tokio::time::timeout(LIMIT, p.until(d.started.notified()))
                    .await
                    .unwrap();
            } else {
                tokio::time::timeout(LIMIT, p.held(&d)).await.unwrap();
                if errno.is_none() {
                    server = Some(p.accept().await.0);
                }
            }
            // Do not service the driver: the deciding owner itself must notice expiry.
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(if case == "before" { 7 } else { 9 })).await;
            if case == "timeout" {
                tokio::time::timeout(LIMIT, d.raced.notified())
                    .await
                    .unwrap();
            }
            d.commit.notify_one();
            if case == "before" {
                loop {
                    if let Some(out) = p.turn(tokio::time::Instant::now().into_std()) {
                        let ip = wire::parse_ip(out.packet()).unwrap();
                        assert_eq!(ip.proto, 1);
                        out.release();
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            }
            while p.drain.active_count() != 0 {
                p.no_reply();
                tokio::task::yield_now().await;
            }
            tokio::time::resume();
            tokio::time::timeout(LIMIT, p.retired()).await.unwrap();
            if let Some(mut server) = server {
                assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            }
            assert_eq!(d.count(), 1);
        }
    }

    #[tokio::test]
    async fn deferred_direct_silent_local_failures() {
        use honk_outbound::util::{ProtectPolicy, SocketProtector};
        if crate::test_support::run_exact_in_child(
            "HONK_SYN_CHILD",
            "control::packet_endpoint::tests::tcp_budget::bare::deferred_direct_silent_local_failures",
        ) {
            return;
        }
        struct Deny(i32, std::sync::atomic::AtomicUsize);
        impl SocketProtector for Deny {
            fn protect(&self, _: std::os::fd::RawFd) -> io::Result<()> {
                self.1.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::from_raw_os_error(self.0))
            }
        }
        for errno in [libc::ENETUNREACH, libc::ECONNREFUSED, 0] {
            tokio::time::timeout(LIMIT, async {
                let disabled = errno == 0;
                let mut p = Peer::routed(!disabled, "ip", MATCH, "rule", disabled).await;
                let deny = Arc::new(Deny(errno, 0.into()));
                ProtectPolicy::Active(deny.clone()).install(None, disabled);
                if !disabled {
                    // The protector intentionally skips loopback; use this host only.
                    let ip = nix::ifaddrs::getifaddrs()
                        .unwrap()
                        .filter_map(|e| e.address?.as_sockaddr_in().map(|a| a.ip()))
                        .find(|ip| !ip.is_loopback())
                        .unwrap();
                    p.listener = TcpListener::bind((ip, 0)).await.unwrap();
                    p.dst = p.listener.local_addr().unwrap();
                }
                let d = Dial::install(p.dst, None);
                p.held(&d).await;
                assert_eq!(deny.1.load(Ordering::Relaxed), usize::from(!disabled));
                assert!(p.listener.accept().now_or_never().is_none());
                d.commit.notify_one();
                p.retired().await;
                assert_eq!(d.count(), 1);
                honk_outbound::util::set_protect_policy(ProtectPolicy::Inactive);
            })
            .await
            .unwrap();
        }
        for errno in [
            libc::EACCES,
            libc::EPERM,
            libc::EINVAL,
            libc::EADDRNOTAVAIL,
            libc::EAFNOSUPPORT,
            libc::EMSGSIZE,
            libc::ETIMEDOUT,
            libc::EMFILE,
            libc::ENOMEM,
        ] {
            tokio::time::timeout(LIMIT, async {
                let mut p = Peer::routed(false, "ip", MATCH, "rule", false).await;
                let d = Dial::install(p.dst, Some(errno));
                p.held(&d).await;
                d.commit.notify_one();
                p.retired().await;
                assert_eq!(d.count(), 1);
            })
            .await
            .unwrap();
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
                    p.driver.close_local_direct();
                }
                if path == "dns" {
                    p.dst = "198.51.100.53:53".parse().unwrap();
                }
                let baseline = p.budget.used();
                let ack = p.open().await;
                if path == "direct" {
                    while !p.driver.has_submitted_direct() {
                        p.no_reply();
                        tokio::task::yield_now().await;
                    }
                    p.no_reply();
                    assert!(
                        p.driver.has_submitted_direct(),
                        "SYN-RECEIVED must park the winning socket"
                    );
                    assert!(p.driver.attached_flow().is_none());
                }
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
                    let (mut upstream, _) = p.accept().await;
                    if !prefix.is_empty() {
                        let mut bytes = vec![0; prefix.len()];
                        p.until(upstream.read_exact(&mut bytes)).await.unwrap();
                        assert_eq!(bytes, prefix);
                    }
                    if path == "fallback" {
                        assert!(p.driver.attached_flow().is_none());
                    }
                    if path == "worker" {
                        assert!(!p.driver.has_submitted_direct());
                    }
                    if path == "direct" {
                        while p.driver.attached_flow().is_none() {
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
                    p.step(Instant::now());
                    assert_eq!(
                        p.until(upstream.read_u8())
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
                    p.tracker.app_routes.replace(Some(bypass_unknown()), None),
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
                    assert_eq!(p.until(closing).await, CloseOutcome::Closed);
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
    async fn bare_direct_fallback_api_close_resets_idle_flow() {
        use crate::connection_tracker::{CloseOutcome, ConnectionFilter};

        tokio::time::timeout(Duration::from_secs(2), async {
            let mut p = Peer::new(true, false).await;
            p.tracker.enable();
            p.driver.close_local_direct();
            let ack = p.open().await;
            p.send(101, ack, ACK, b"");
            let (mut upstream, _) = p.accept().await;
            while !p.driver.has_submitted_direct() {
                tokio::task::yield_now().await;
            }
            // A delivered byte after refusal proves the copy is active. Leave both peers open.
            p.send(101, ack, ACK, b"a");
            assert_eq!(p.until(upstream.read_u8()).await.unwrap(), b'a');
            assert!(p.driver.attached_flow().is_none());
            let selected = p
                .tracker
                .snapshot_close(ConnectionFilter::network("tcp"), 1)
                .unwrap()
                .pop()
                .unwrap();
            let mut closing = std::pin::pin!(p.tracker.start_close(selected).wait());
            let reset = loop {
                let (out, h) = p.output().await;
                assert_eq!(h.flags & FIN, 0, "API close sent FIN on Direct fallback");
                if h.flags & RST != 0 {
                    break out;
                }
                out.release();
            };
            p.step(Instant::now());
            assert!(futures::poll!(&mut closing).is_pending());
            assert_eq!(p.slots(), 0, "held reset released admission");
            reset.release();
            assert_eq!(p.until(closing).await, CloseOutcome::Closed);
            while p.slots() == 0 {
                p.no_reply();
                tokio::task::yield_now().await;
            }
            assert!(p.tracker.snapshot().is_empty());
            assert_eq!(p.scope.stats().unwrap().timewait_entries, 0);
            p.finish().await;
        })
        .await
        .expect("API close waited for peer FIN on Direct fallback");
    }

    #[tokio::test]
    async fn bare_app_cancel_waits_for_reset_not_peer_fin() {
        for path in ["pending", "fallback", "attached"] {
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut p = Peer::new(true, false).await;
                let routes = p.tracker.app_routes.clone();
                routes.replace(Some(bypass_unknown()), None).await.unwrap();
                if path == "fallback" {
                    p.driver.close_local_direct();
                }
                let ack = p.open().await;
                p.send(101, ack, ACK, b"");
                let (server, _) = p.accept().await;
                while !p.driver.has_submitted_direct() {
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
                    assert_eq!(p.driver.attached_flow().is_some(), path == "attached");
                }
                let mut replacing = std::pin::pin!(routes.replace(None, None));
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
                routes.replace(Some(bypass_unknown()), None).await.unwrap();
                let ack = p.open().await;
                p.send(101, ack, ACK, b"");
                let (server, _) = p.accept().await;
                while p.driver.attached_flow().is_none() {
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
                while p.driver.attached_flow().is_some() {
                    p.step(Instant::now());
                    if p.driver.attached_flow().is_some() {
                        tokio::task::yield_now().await;
                    }
                }
                // The native owner has already staged the FIN. Hold its exact receipt
                // across the control-class RST, or send its ACK before changing policy.
                let fin = p
                    .driver
                    .take_output(&mut Context::from_waker(Waker::noop()))
                    .expect("staged FIN");
                let ip = wire::parse_ip(fin.packet()).unwrap();
                let (h, _) = wire::tcp::parse(&fin.packet()[ip.payload]).unwrap();
                assert_ne!(h.flags & FIN, 0);
                let held = if finished_ready {
                    Some(fin)
                } else {
                    fin.release();
                    p.send(101, h.seq.wrapping_add(1), ACK, b"");
                    tokio::task::yield_now().await;
                    assert_eq!(p.slots(), 0);
                    None
                };
                // Otherwise this current-thread task has not yielded since publishing
                // Finished: both the policy signal and Finished are ready together.
                let mut replacing = std::pin::pin!(routes.replace(None, None));
                assert!(futures::poll!(&mut replacing).is_pending());
                tokio::task::yield_now().await;
                loop {
                    let (out, h) = p.output().await;
                    out.release();
                    if h.flags & RST != 0 {
                        break;
                    }
                }
                if let Some(fin) = held {
                    p.step(Instant::now());
                    assert!(
                        futures::poll!(&mut replacing).is_pending(),
                        "retired before original FIN returned"
                    );
                    fin.release();
                }
                p.until(replacing).await.unwrap();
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
            let (_upstream, _) = p.accept().await;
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
            assert_eq!(p.until(closing).await, CloseOutcome::Closed);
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
            let mut thresholds = Vec::new();
            for reactor in [false, true] {
                let mut low = 0;
                let mut high = 1 << 20;
                while low + 1 < high {
                    let room = (low + high) / 2;
                    if attempt(reactor, room).await.1 {
                        high = room;
                    } else {
                        low = room;
                    }
                }
                assert_eq!(attempt(reactor, high - 1).await, (true, false));
                assert_eq!(attempt(reactor, high).await, (true, true));
                let mut launch = high;
                low = 0;
                while low + 1 < launch {
                    let room = (low + launch) / 2;
                    if attempt(reactor, room).await.0 {
                        launch = room;
                    } else {
                        low = room;
                    }
                }
                assert_eq!(attempt(reactor, launch - 1).await, (false, false));
                assert_eq!(attempt(reactor, launch).await, (true, false));
                thresholds.push((launch, high));
                eprintln!("bare SYN worker={reactor} ingress={launch} task-inclusive={high}");
            }
            assert!(thresholds[1].0 < thresholds[0].0 && thresholds[1].1 < thresholds[0].1);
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
            p.driver.close_local_direct();
            let ack = p.open().await;
            p.send(101, ack, ACK, b"");
            let (_upstream, _) = p.accept().await;
            while !p.driver.has_submitted_direct() {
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
            let mut p = Peer::new(true, false).await;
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
            for (n, headroom) in [0, 1024, crate::control::netstack::remote::LOOKAHEAD_MEMORY]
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

    #[tokio::test]
    async fn bare_tun_copy_base_fits_mtu65535_and_releases_before_retire() {
        // Count the native poller and receive buffer as well as the protocol owner.
        let idle = ReplyIdle {
            unreplied: Duration::from_secs(10),
            replied: Duration::from_secs(30),
        };
        for (budget_bytes, mtu, max_startup) in [
            (24 << 20, 1500, 8 << 20),
            (24 << 20, 65535, 9 << 20),
            (32 << 20, 65535, 11 << 20),
        ] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let budget = MemoryBudget::new(budget_bytes);
                let (scope, owner) = PacketScope::bare_tun(mtu, &budget).unwrap();
                let (plane, _health) = local_plane_with(|cfg| {
                    cfg.groups.clear();
                    cfg.routing.default_outbound = "direct".into();
                })
                .await;
                let (ep, mut owner, mut drivers) = PacketEndpoints::start_bare(
                    &mut Some(plane),
                    &mut None,
                    (scope.clone(), owner),
                    (256, idle),
                    Arc::from([]),
                )
                .await
                .unwrap();
                let poll = drivers[0].bind_bare(&budget);
                let rx = budget
                    .reserve(usize::from(mtu) + 1 + size_of::<crate::tun::worker::ReceiveBuffer>())
                    .unwrap();
                owner.bare_ready().await.unwrap();
                ep.capture_ready().unwrap();
                let startup = budget.used();
                assert!(
                    startup <= max_startup,
                    "bare MTU {mtu} startup exceeded {max_startup} B for {budget_bytes}: {startup} B"
                );
                let mut driver = drivers.pop().unwrap();
                ep.close();
                drop((poll, rx));
                drive(&mut driver, owner.run()).await.unwrap();
                drop((ep, scope, driver));
                assert_eq!(budget.used(), 0);
            })
            .await
            .unwrap_or_else(|_| panic!("startup timeout for MTU {mtu}, budget {budget_bytes}"));
        }

        // Both paths refund their own copy grant before exact retirement.
        for path in ["task", "worker"] {
            tokio::time::timeout(Duration::from_secs(6), async {
                let mut p = Peer::new(path == "worker", true).await;
                let stats = p.ep.shared.stats.clone();
                let baseline = p.budget.used();
                let ack = p.open().await;
                let prefix = b"GET / HTTP/1.1\r\nHost: test.example\r\n\r\n";
                p.send(101, ack, ACK, prefix);
                let (mut upstream, _) = p.accept().await;
                let mut received = vec![0; prefix.len()];
                p.until(upstream.read_exact(&mut received)).await.unwrap();
                assert_eq!(&received, prefix);

                // The live relay must not reserve the full 144 KiB copy path.
                let used_during_relay = p.budget.used();
                assert!(
                    used_during_relay - baseline < crate::relay::COPY_BUFFER_MEMORY,
                    "{path}: bare relay reserved full COPY_BUFFER_MEMORY ({} B above baseline)",
                    used_during_relay - baseline
                );

                // Close upstream and send client FIN while holding the final output lease so
                // retire() parks; copy credit must already be refunded.
                upstream.shutdown().await.unwrap();
                let fin_ack = loop {
                    let (out, h) = p.output().await;
                    assert_eq!(h.flags & (SYN | RST), 0);
                    out.release();
                    if h.flags & FIN != 0 {
                        break h.seq.wrapping_add(1);
                    }
                };
                p.send(101 + prefix.len() as u32, fin_ack, ACK | FIN, b"");
                let (held, h) = p.output().await;
                assert_eq!(h.flags & (SYN | RST), 0);
                for _ in 0..50 {
                    if let Some(out) = p.turn(Instant::now()) {
                        out.release();
                    }
                    tokio::task::yield_now().await;
                }
                let used_in_retire = p.budget.used();
                assert!(
                    used_during_relay.saturating_sub(used_in_retire)
                        >= if path == "task" {
                            crate::relay::COPY_BUFFER_BASE
                        } else {
                            crate::control::netstack::remote::LOOKAHEAD_MEMORY
                        },
                    "{path}: pre-retire drop did not refund the copy grant ({} -> {})",
                    used_during_relay,
                    used_in_retire
                );
                held.release();
                assert_eq!(stats.tcp_admission().post_accept_budget_aborts, 0);
                p.finish().await;
            })
            .await
            .unwrap_or_else(|_| panic!("{path}: bare_tun_copy_base timeout"));
        }
    }
}
