use super::*;
use crate::xdp::{ReturnPath, worker::PeerAuthority};
use honk_netstack::wire::{self, tcp};
use std::time::Duration;

mod bulk_retirement;
mod pressure;
mod ready_dispatch;
mod retirement_aliases;

fn input(
    client: SocketAddr,
    destination: SocketAddr,
    sequence: u32,
    ack: u32,
    flags: u8,
    data: &[u8],
) -> Vec<u8> {
    let mut packet = vec![0; 60 + data.len()];
    let len = tcp::emit_packet(
        &mut packet,
        client.ip(),
        destination.ip(),
        &tcp::Header {
            src_port: client.port(),
            dst_port: destination.port(),
            seq: sequence,
            ack,
            flags,
            window: 65535,
            urgent: 0,
            options: Default::default(),
        },
        [data, &[]],
    )
    .unwrap();
    packet.truncate(len);
    packet
}
fn path() -> ReturnPath {
    ReturnPath {
        realm: 1,
        device: 0,
        mac: [2; 6],
        vlan_tci: [0; 2],
        vlan_proto: [0; 2],
        vlan_count: 0,
    }
}
fn receive(
    driver: &mut PacketDriver,
    authority: &Arc<PeerAuthority>,
    packet: &[u8],
    now: Instant,
) -> crate::control::packet_endpoint::PacketReceive {
    let scope = driver.scope();
    driver
        .receive_realm_timed(packet, now, now, &mut None, false, |source, pending| {
            authority.retain(scope, source, path(), now, pending)
        })
        .unwrap()
        .1
}
fn accept(
    driver: &mut PacketDriver,
    authority: &Arc<PeerAuthority>,
    client: SocketAddr,
    destination: SocketAddr,
    now: Instant,
) -> (FlowIo, u32) {
    receive(
        driver,
        authority,
        &input(client, destination, 100, 0, tcp::SYN, b""),
        now,
    );
    let (syn, flow) = driver.poll_accept_local().unwrap().unwrap();
    let mut bytes = [0; 1280];
    let MaterializedOutput::Packet(mut output) = driver
        .materialize_into(now, TxClass::Control, &mut bytes)
        .unwrap()
    else {
        panic!("SYN-ACK");
    };
    assert_eq!(output.owner.flow_id(), Some(syn.id));
    let ip = wire::parse_ip(&bytes[..output.l3_len]).unwrap();
    assert_eq!(output.destination, ip.dst);
    assert_eq!(ip.dst, client.ip());
    let (synack, _) = tcp::parse(&bytes[ip.payload]).unwrap();
    assert_eq!(synack.flags, tcp::SYN | tcp::ACK);
    assert_eq!(synack.ack, 101);
    let ack = synack.seq.wrapping_add(1);
    assert!(driver.complete_local(&mut output.owner));
    (flow, ack)
}

#[tokio::test]
async fn funded_bulk_prefix_keeps_each_original_output_through_independent_returns() {
    let now = Instant::now();
    let budget = MemoryBudget::new(32 << 20);
    let (realm, mut owners) = capture_realm(1280, 64, 16, 1, 1, &budget).unwrap();
    let owner = owners.pop().unwrap();
    let scope = realm.owners()[0].clone();
    let mut driver = owner.hand_off();
    driver.make_local(1).unwrap();
    let authority = PeerAuthority::new(Arc::new(AtomicBool::new(true)), &budget).unwrap();
    let client = "192.0.2.3:44000".parse().unwrap();
    let dst = "198.51.100.7:443".parse().unwrap();
    let (flow, ack) = accept(&mut driver, &authority, client, dst, now);
    receive(
        &mut driver,
        &authority,
        &input(client, dst, 101, ack, tcp::ACK, b""),
        now,
    );
    let id = flow.flow_id();
    assert_eq!(
        driver
            .local
            .as_mut()
            .unwrap()
            .inner
            .stack
            .as_mut()
            .unwrap()
            .tcp_write(id, &[0x42; 5000]),
        Ok(5000)
    );
    let target = driver.bulk_target(now).expect("learned bulk flow");
    assert_eq!(target.path, path());
    let mut buffers = [[0u8; 1280]; 8];
    let mut frames = buffers.each_mut().map(|data| &mut data[..]);
    let mut retained = Vec::new();
    let result = driver.materialize_burst_into(now, target, &mut frames, |i, tx, output| {
        assert_eq!(output.flow_id(), Some(id));
        assert!(tx.len > 40);
        if i == 2 {
            return Err(io::Error::other("writer stopped"));
        }
        retained.push(output);
        Ok(())
    });
    assert_eq!(result.unwrap_err().to_string(), "writer stopped");
    assert_eq!(retained.len(), 2);
    let mut cx = Context::from_waker(Waker::noop());
    driver.begin_local_turn(&cx, now);
    let count = |d: &PacketDriver| {
        let inner = &d.local.as_ref().unwrap().inner;
        inner
            .ledger
            .outstanding_tx()
            .filter(|p| p.owner == Some(id))
            .count()
    };
    assert_eq!(count(&driver), 2);
    for remaining in [1, 0] {
        let mut receipt = retained.pop().unwrap();
        assert!(driver.complete_local(&mut receipt));
        assert_eq!(count(&driver), remaining);
    }
    drop(flow);
    scope.shutdown(true);
    driver.service_closing(&mut cx, now);
    assert!(owner.reclaim().await);
    owner.run().await;
}

#[tokio::test]
async fn competing_generated_bursts_size_and_rotate_original_flow_owners() {
    let now = Instant::now();
    let budget = MemoryBudget::new(32 << 20);
    let (realm, mut owners) = capture_realm(1280, 64, 32, 1, 1, &budget).unwrap();
    let owner = owners.pop().unwrap();
    let scope = realm.owners()[0].clone();
    let mut driver = owner.hand_off();
    driver.make_local(1).unwrap();
    let peers = PeerAuthority::new(Arc::new(true.into()), &budget).unwrap();
    let mut flows = Vec::new();
    for (client, dst) in [
        ("192.0.2.3:44000", "198.51.100.7:443"),
        ("192.0.2.4:44001", "198.51.100.8:443"),
    ] {
        let (client, dst) = (client.parse().unwrap(), dst.parse().unwrap());
        let (flow, ack) = accept(&mut driver, &peers, client, dst, now);
        receive(
            &mut driver,
            &peers,
            &input(client, dst, 101, ack, tcp::ACK, b""),
            now,
        );
        flows.push((flow, client));
    }
    for ((flow, _), size) in flows.iter().zip([16000, 3500]) {
        assert_eq!(
            driver
                .local
                .as_mut()
                .unwrap()
                .inner
                .stack
                .as_mut()
                .unwrap()
                .tcp_write(flow.flow_id(), &vec![0x42; size]),
            Ok(size)
        );
    }
    let mut receipts = Vec::new();
    for (idx, (flow, client)) in flows.iter().enumerate() {
        let t = driver.bulk_target(now).expect("eligible competing sender");
        let demand = t.demand;
        assert!((2..=8).contains(&demand));
        if idx == 1 {
            assert!(demand < 8, "short flow over-reserved: {demand}");
        }
        assert_eq!(t.address, client.ip());
        let mut buffers = [[0; 1280]; 16];
        let mut frames = buffers.each_mut().map(|b| &mut b[..]);
        let n = driver
            .materialize_burst_into(now, t, &mut frames, |_, tx, o| {
                assert_eq!(tx.flow, Some(flow.flow_id()));
                assert_eq!(o.flow_id(), tx.flow);
                receipts.push(o);
                Ok(())
            })
            .unwrap();
        assert_eq!(n, demand);
        for frame in &buffers[..n] {
            assert_eq!(wire::packet_addresses(frame).unwrap().1, client.ip());
        }
    }
    for mut o in receipts.into_iter().rev() {
        assert!(driver.complete_local(&mut o));
    }
    drop(flows);
    scope.shutdown(true);
    driver.service_closing(&mut Context::from_waker(Waker::noop()), now);
    assert!(owner.reclaim().await);
    owner.run().await;
}

#[tokio::test]
async fn cached_output_cell_never_selects_another_clients_path() {
    let now = Instant::now();
    let budget = MemoryBudget::new(32 << 20);
    let (realm, mut owners) = capture_realm(1280, 64, 16, 1, 1, &budget).unwrap();
    let owner = owners.pop().unwrap();
    let scope = realm.owners()[0].clone();
    let mut driver = owner.hand_off();
    driver.make_local(1).unwrap();
    let authority = PeerAuthority::new(Arc::new(AtomicBool::new(true)), &budget).unwrap();
    let mut flows = Vec::new();
    for (client, destination) in [
        ("192.0.2.3:44000", "198.51.100.7:443"),
        ("[2001:db8::1]:44000", "[2001:db8::9]:443"),
    ] {
        let (flow, _) = accept(
            &mut driver,
            &authority,
            client.parse().unwrap(),
            destination.parse().unwrap(),
            now,
        );
        let inner = &mut driver.local.as_mut().unwrap().inner;
        let slot = inner.slot_index(flow.flow_id()).unwrap();
        let cell = inner.slots[slot].as_ref().unwrap().peer_cell.unwrap();
        flows.push((flow, slot, cell));
    }
    let (flow, slot, cell) = &flows[0];
    let target = OutputTarget {
        slot: Some(*slot),
        address: flow.peer_addr().ip(),
    };
    let inner = &mut driver.local.as_mut().unwrap().inner;
    for stale in [flows[1].2, usize::MAX] {
        inner.slots[*slot].as_mut().unwrap().peer_cell = Some(stale);
        let peer = inner.output_peer(target).unwrap();
        assert_eq!(peer.address(), target.address);
        assert_eq!(inner.slots[*slot].as_ref().unwrap().peer_cell, Some(*cell));
    }
    let local = inner.local_peers.as_ref().unwrap();
    let lookups = local.lookup_steps.load(Ordering::Relaxed);
    assert_eq!(inner.output_peer(target).unwrap().address(), target.address);
    assert_eq!(
        inner
            .local_peers
            .as_ref()
            .unwrap()
            .lookup_steps
            .load(Ordering::Relaxed),
        lookups
    );
    drop(flows);
    scope.shutdown(true);
    driver.service_closing(&mut Context::from_waker(Waker::noop()), now);
    assert!(owner.reclaim().await);
    owner.run().await;
}

#[tokio::test]
async fn eight_active_sources_do_not_probe_a_thousand_idle_peers() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (realm, mut owners) = capture_realm(1280, 1, 16, 1, 1, &budget).unwrap();
    let owner = owners.pop().unwrap();
    let scope = realm.owners()[0].clone();
    let mut driver = owner.hand_off();
    driver.make_local(1).unwrap();
    let now = Instant::now();
    let destination = "203.0.113.2:443".parse().unwrap();
    let authority = PeerAuthority::new(Arc::new(AtomicBool::new(true)), &budget).unwrap();
    let mut flow_peers = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    for n in 0..1008 {
        let client = SocketAddr::from(([10, 7, (n / 256) as u8, (n % 256) as u8], 45000));
        let (flow, ack) = accept(&mut driver, &authority, client, destination, now);
        receive(
            &mut driver,
            &authority,
            &input(client, destination, 101, ack, tcp::ACK, b""),
            now,
        );
        flow.mark_rx_admitted();
        driver.finish_turn(&mut cx, now);
        flow_peers.push((flow, ack));
    }
    let before = driver
        .local
        .as_ref()
        .unwrap()
        .inner
        .local_peers
        .as_ref()
        .unwrap();
    assert_eq!(before.index.len(), 1008);
    assert_eq!(before.tcp.len(), 1008);
    before.lookup_steps.store(0, Ordering::Relaxed);
    let mut checked = None;
    for (flow, ack) in &flow_peers[1000..] {
        let packet = input(flow.peer_addr(), destination, 101, *ack, tcp::ACK, b"a");
        let received = driver
            .try_local_established(&packet, (now, now), path(), &authority, &mut checked)
            .unwrap()
            .unwrap();
        assert!(received.taken_over && received.qualified_rx);
    }
    let state = driver
        .local
        .as_ref()
        .unwrap()
        .inner
        .local_peers
        .as_ref()
        .unwrap();
    assert_eq!(
        state.lookup_steps.load(Ordering::Relaxed),
        8,
        "each accepted packet consults its one indexed peer"
    );

    // An actual reassembly timer has one ancillary source. No idle TCP source is visited.
    let fragment = crate::xdp::routing_input::test_fragments();
    driver
        .reassemble_for_dispatch_with_peer(&fragment[0], now, now, None)
        .unwrap();
    let initial = driver
        .local
        .as_ref()
        .unwrap()
        .inner
        .local_peers
        .as_ref()
        .unwrap()
        .pending_visits;
    assert!(scope.retains_source("192.0.2.1".parse().unwrap()));
    driver.begin_turn(now + honk_netstack::FragmentLimits::default().timeout);
    let state = driver
        .local
        .as_ref()
        .unwrap()
        .inner
        .local_peers
        .as_ref()
        .unwrap();
    assert_eq!(
        state.pending_visits - initial,
        1,
        "one pending expiry quote, independent of the idle TCP fanout"
    );
    assert_eq!(state.index.len(), 1008);
    assert_eq!(state.lookup_steps.load(Ordering::Relaxed), 8);
    assert!(scope.retains_source(flow_peers[0].0.peer_addr().ip()));

    drop(flow_peers);
    scope.shutdown(true);
    for _ in 0..(1008_usize.div_ceil(BATCH) + 1) {
        driver.service_closing(
            &mut cx,
            now + honk_netstack::FragmentLimits::default().timeout,
        );
    }
    assert!(scope.0.inner.lock().finished);
    assert!(owner.reclaim().await);
    owner.run().await;
}

#[tokio::test]
async fn udp_validated_during_close_reports_source_without_taking_over() {
    let budget = MemoryBudget::new(32 << 20);
    let (realm, mut owners) = capture_realm(1280, 64, 1, 1, 1, &budget).unwrap();
    let owner = owners.pop().unwrap();
    let scope = realm.owners()[0].clone();
    let mut driver = owner.hand_off();
    driver.make_local(1).unwrap();
    let now = Instant::now();
    let authority = PeerAuthority::new(Arc::new(AtomicBool::new(true)), &budget).unwrap();
    let client = "192.0.2.1:45000".parse().unwrap();
    let destination = "203.0.113.2:53".parse().unwrap();
    let mut packet = [0; 128];
    let len = wire::udp::emit_packet(&mut packet, client, destination, b"in flight").unwrap();
    let (rx, report, work) = driver
        .receive_realm_timed(
            &packet[..len],
            now,
            now,
            &mut None,
            false,
            |source, pending| {
                let hold = authority
                    .retain(scope.scope(), source, path(), now, pending)
                    .unwrap();
                scope.shutdown(true);
                Some(hold)
            },
        )
        .unwrap();
    assert!(matches!(rx, Rx::Dropped(DropReason::Stale)));
    assert_eq!(report.source.unwrap().src, client);
    assert!(!report.taken_over && !report.qualified_rx && work.is_none());
    driver.service_closing(&mut Context::from_waker(Waker::noop()), now);
    assert!(owner.reclaim().await);
    owner.run().await;
}

fn direct_pair(
    budget: &Arc<MemoryBudget>,
) -> (
    DirectAttach,
    crate::control::direct_io::tcp::DirectObserver,
    crate::relay::RelayProgress,
    tokio::net::TcpStream,
) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    socket.set_nonblocking(true).unwrap();
    server.set_nonblocking(true).unwrap();
    let progress = crate::relay::RelayProgress {
        upload: Arc::new(AtomicU64::new(0)),
        download: Arc::new(AtomicU64::new(0)),
        outbound: None,
        first_response: None,
        on_transfer: None,
    };
    let (binding, observer) = DirectAttach::new(
        socket,
        &progress,
        DirectAttach::credit(|bytes| budget.reserve(bytes)).unwrap(),
        true,
    );
    (
        binding,
        observer,
        progress,
        tokio::net::TcpStream::from_std(server).unwrap(),
    )
}

#[tokio::test]
async fn submit_direct_finishes_and_retires_without_duplicate_close_wake() {
    use crate::control::direct_io::tcp::DirectOutcome;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (scope, owner, mut driver) = super::tests::physical();
    let authority = PeerAuthority::new(Arc::new(true.into()), &scope.0.budget).unwrap();
    let now = Instant::now();
    let client = "192.0.2.1:45000".parse().unwrap();
    let dst = "203.0.113.2:443".parse().unwrap();
    let (mut flow, ack) = accept(&mut driver, &authority, client, dst, now);
    let local = flow.local().unwrap().clone();
    let (done, mut retired) = oneshot::channel();
    flow.set_retirement_callback(move || done.send(()).unwrap())
        .unwrap();
    receive(
        &mut driver,
        &authority,
        &input(client, dst, 101, ack, tcp::ACK | tcp::FIN, b"a"),
        now,
    );
    let wake = Arc::new(TurnWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    driver.finish_turn(&mut cx, now);
    let (attach, mut observer, progress, mut server) = direct_pair(&scope.0.budget);
    server.shutdown().await.unwrap();
    local.submit_direct(attach).unwrap();
    assert!(observer.poll_update(&mut cx).is_pending());
    tokio::time::timeout(
        Duration::from_secs(2),
        poll_fn(|cx| {
            if driver.poll_local_io(cx, now).unwrap() {
                cx.waker().wake_by_ref();
            }
            while let Poll::Ready((snapshot, outcome)) = observer.poll_update(cx) {
                if let Some(outcome) = outcome {
                    assert!(snapshot.attached);
                    assert!(matches!(outcome, DirectOutcome::Finished(Ok(_))));
                    return Poll::Ready(());
                }
            }
            Poll::Pending
        }),
    )
    .await
    .unwrap();
    let mut delivered = Vec::new();
    server.read_to_end(&mut delivered).await.unwrap();
    assert_eq!(delivered, b"a");
    assert_eq!(progress.upload.load(Ordering::Relaxed), 1);
    assert_ne!(local.0.flags.load(Ordering::Acquire) & CLOSE, 0);
    assert!(
        !driver
            .local
            .as_mut()
            .unwrap()
            .inner
            .slot(flow.flow_id())
            .unwrap()
            .app_open
    );
    let shared = scope.0.local.get().unwrap();
    shared.wake.register(&waker);
    wake.0.store(false, Ordering::Relaxed);
    local.cancel_direct();
    assert_eq!(local.0.flags.load(Ordering::Acquire) & ABORT, 0);
    let mut retiring = std::pin::pin!(flow.retire());
    assert!(retiring.as_mut().poll(&mut cx).is_pending());
    assert!(!wake.0.load(Ordering::Relaxed));
    let mut bytes = [0; 1280];
    let mut fin = loop {
        let MaterializedOutput::Packet(output) = driver
            .materialize_into(now, TxClass::Control, &mut bytes)
            .unwrap()
        else {
            panic!("expected TCP FIN");
        };
        let ip = wire::parse_ip(&bytes[..output.l3_len]).unwrap();
        let (header, _) = tcp::parse(&bytes[ip.payload]).unwrap();
        if header.flags & tcp::FIN != 0 {
            assert_eq!(header.seq, ack);
            break output.owner;
        }
        let mut owner = output.owner;
        driver.complete_local(&mut owner);
    };
    receive(
        &mut driver,
        &authority,
        &input(client, dst, 103, ack.wrapping_add(1), tcp::ACK, b""),
        now,
    );
    driver.finish_turn(&mut cx, now);
    shared.deliver_callbacks();
    assert!(retired.try_recv().is_err());
    assert!(driver.complete_local(&mut fin));
    driver.finish_turn(&mut cx, now);
    shared.deliver_callbacks();
    retired.try_recv().unwrap();
    retiring.await.unwrap();
    scope.shutdown(true);
    driver.service_closing(&mut cx, now);
    assert!(owner.reclaim().await);
    owner.run().await;
}

#[tokio::test]
async fn direct_cancel_after_flag_snapshot_prevents_first_upload() {
    use crate::control::direct_io::tcp::DirectOutcome;
    use std::sync::Barrier;
    use tokio::io::AsyncReadExt;

    let (scope, owner, mut driver) = super::tests::physical();
    let budget = &scope.0.budget;
    let authority = PeerAuthority::new(Arc::new(true.into()), budget).unwrap();
    let now = Instant::now();
    let client = "192.0.2.1:45000".parse().unwrap();
    let dst = "203.0.113.2:443".parse().unwrap();
    let (flow, ack) = accept(&mut driver, &authority, client, dst, now);
    let payload = b"already buffered before cancellation";
    receive(
        &mut driver,
        &authority,
        &input(client, dst, 101, ack, tcp::ACK, payload),
        now,
    );
    let mut cx = Context::from_waker(Waker::noop());
    driver.finish_turn(&mut cx, now);
    let id = flow.flow_id();
    let local = flow.local().unwrap();
    let (attach, mut observer, progress, mut peer) = direct_pair(budget);
    local.submit_direct(attach).unwrap();

    let owner_state = driver.local.as_deref_mut().unwrap();
    let gate = Barrier::new(2);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            // Hold the real request until service_flow has consumed the ADMITTED flag.
            // From that instruction to the claim it cannot process a second ABORT.
            let request = local.0.request.lock();
            local.mark_rx_admitted();
            gate.wait();
            let until = Instant::now() + Duration::from_secs(5);
            while local.0.flags.load(Ordering::Acquire) & ADMITTED != 0 {
                assert!(Instant::now() < until, "worker did not consume its flags");
                std::thread::yield_now();
            }
            local.cancel_direct();
            drop(request);
        });
        gate.wait();
        owner_state.service_flow(&scope, id, FlowWork::App, now);
    });

    // A request serviced at the last dispatch slot is followed by this pump turn,
    // before any queued cancellation is dispatched. Exercise the actual writev path.
    let stack = owner_state.inner.stack.as_mut().unwrap();
    owner_state.direct.service(stack, now).unwrap();
    assert_eq!(progress.upload.load(Ordering::Relaxed), 0);
    let (parts, count, _) = stack.tcp_peek_rx(id, payload.len()).unwrap();
    assert!(
        parts[..count]
            .iter()
            .flat_map(|part| part.iter())
            .eq(payload)
    );
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), peer.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(matches!(
        observer.poll_update(&mut cx),
        Poll::Ready((snapshot, Some(DirectOutcome::Cancelled))) if !snapshot.attached
    ));
    assert!(!driver.local_direct_attached(client, dst));
    drop(flow);
    scope.shutdown(true);
    driver.service_closing(&mut cx, now);
    assert!(owner.reclaim().await);
    owner.run().await;
}

#[tokio::test]
async fn busy_submit_and_withdrawn_attach_return_their_original_sockets() {
    use crate::control::direct_io::tcp::DirectOutcome;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (scope, owner, mut driver) = super::tests::physical();
    let budget = &scope.0.budget;
    let authority = PeerAuthority::new(Arc::new(true.into()), budget).unwrap();
    let now = Instant::now();
    let client = "192.0.2.1:45000".parse().unwrap();
    let dst = "203.0.113.2:443".parse().unwrap();
    let (flow, ack) = accept(&mut driver, &authority, client, dst, now);
    receive(
        &mut driver,
        &authority,
        &input(client, dst, 101, ack, tcp::ACK, b""),
        now,
    );
    let mut cx = Context::from_waker(Waker::noop());
    driver.finish_turn(&mut cx, now);
    let local = flow.local().unwrap();
    let (attach, first, _, one) = direct_pair(budget);
    let mut waiting = Box::pin(local.attach_direct(attach));
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    let (attach, second, _, two) = direct_pair(budget);
    assert_eq!(
        local.submit_direct(attach).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(waiting);
    driver.poll_local_io(&mut cx, now).unwrap();
    assert!(!driver.local_direct_attached(client, dst));
    for (mut observer, mut peer, byte) in [(first, one, 1), (second, two, 2)] {
        let Poll::Ready((snapshot, Some(DirectOutcome::Fallback(socket)))) =
            observer.poll_update(&mut cx)
        else {
            panic!("lost preattach socket");
        };
        assert!(!snapshot.attached);
        let mut socket = tokio::net::TcpStream::from_std(socket).unwrap();
        socket.write_all(&[byte]).await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), byte);
        assert!(observer.poll_update(&mut cx).is_pending());
    }
    drop(flow);
    scope.shutdown(true);
    driver.service_closing(&mut cx, now);
    assert!(owner.reclaim().await);
    owner.run().await;
}

#[tokio::test]
async fn shutdown_during_open_turn_refuses_queued_direct_and_remote_attaches() {
    for abort in [false, true] {
        for post_rx in [false, true] {
            let (scope, owner, mut driver) = super::tests::physical();
            let budget = &scope.0.budget;
            let authority = PeerAuthority::new(Arc::new(AtomicBool::new(true)), budget).unwrap();
            let now = Instant::now();
            let dst = "203.0.113.2:443".parse().unwrap();
            let clients = ["192.0.2.1:45000", "192.0.2.2:45000"].map(|s| s.parse().unwrap());
            let [(direct, direct_ack), (mut remote, remote_ack)] =
                clients.map(|client| accept(&mut driver, &authority, client, dst, now));
            let ids = [direct.flow_id(), remote.flow_id()];
            for (client, ack) in clients.into_iter().zip([direct_ack, remote_ack]) {
                receive(
                    &mut driver,
                    &authority,
                    &input(client, dst, 101, ack, tcp::ACK, b""),
                    now,
                );
            }
            let mut cx = Context::from_waker(Waker::noop());
            driver.finish_turn(&mut cx, now);
            driver.begin_local_turn(&cx, now);
            let (binding, mut observer, _progress, _server) = direct_pair(budget);
            let mut direct_start = Box::pin(direct.local().unwrap().attach_direct(binding));
            let mut remote_start = Box::pin(remote.attach_remote());
            assert!(futures::poll!(&mut direct_start).is_pending());
            assert!(futures::poll!(&mut remote_start).is_pending());
            scope.shutdown(abort);

            if post_rx {
                driver.poll_local_io(&mut cx, now).unwrap();
            } else {
                driver.finish_turn(&mut cx, now);
            }
            for result in [
                futures::poll!(&mut direct_start),
                futures::poll!(&mut remote_start),
            ] {
                assert!(
                    matches!(result, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionAborted)
                );
            }
            let Poll::Ready((
                snapshot,
                Some(crate::control::direct_io::tcp::DirectOutcome::Cancelled),
            )) = observer.poll_update(&mut cx)
            else {
                panic!("rejected Direct socket")
            };
            assert!(!snapshot.attached);
            let inner = &mut driver.local.as_mut().unwrap().inner;
            assert!(inner.custody.closing);
            assert_eq!(inner.custody.aborted, abort);
            if !abort {
                for id in ids {
                    assert!(!inner.slot(id).unwrap().rx_admitted);
                }
            }
            drop((direct_start, remote_start));
            drop((direct, remote));
            scope.shutdown(true);
            driver.service_closing(&mut cx, now);
            assert!(owner.reclaim().await);
            owner.run().await;
        }
    }
}

#[tokio::test]
async fn failed_worker_wakes_live_apps_without_returning_device_debt() {
    let budget = MemoryBudget::new(32 << 20);
    let (realm, mut owners) = capture_realm(1280, 64, 1, 1, 1, &budget).unwrap();
    let owner = owners.pop().unwrap();
    let scope = realm.owners()[0].clone();
    let mut driver = owner.hand_off();
    driver.make_local(1).unwrap();
    let now = Instant::now();
    let authority = PeerAuthority::new(Arc::new(AtomicBool::new(true)), &budget).unwrap();
    let client = "192.0.2.1:45000".parse().unwrap();
    let destination = "203.0.113.2:443".parse().unwrap();
    let (mut flow, ack) = accept(&mut driver, &authority, client, destination, now);
    let (pending_flow, _) = accept(
        &mut driver,
        &authority,
        "192.0.2.2:45000".parse().unwrap(),
        destination,
        now,
    );
    let mut pending = Box::pin(pending_flow.local().unwrap().wait_established());
    assert!(futures::poll!(&mut pending).is_pending());
    let local = flow.local().unwrap().clone();
    let (tx, mut retirement) = oneshot::channel();
    flow.set_retirement_callback(move || {
        let _ = tx.send(());
    })
    .unwrap();
    let mut establishing = Box::pin(local.wait_established());
    assert!(futures::poll!(&mut establishing).is_pending());
    // Pull these SYN-ACKs before the first flow's payload queues a data ACK.
    let direct_client = "192.0.2.3:45000".parse().unwrap();
    let remote_client = "192.0.2.4:45000".parse().unwrap();
    let (direct, direct_ack) = accept(&mut driver, &authority, direct_client, destination, now);
    let (mut remote, remote_ack) = accept(&mut driver, &authority, remote_client, destination, now);
    receive(
        &mut driver,
        &authority,
        &input(client, destination, 101, ack, tcp::ACK, b"abc"),
        now,
    );
    let mut cx = Context::from_waker(Waker::noop());
    driver.finish_turn(&mut cx, now);
    establishing.await.unwrap();
    receive(
        &mut driver,
        &authority,
        &input(direct_client, destination, 101, direct_ack, tcp::ACK, b""),
        now,
    );
    receive(
        &mut driver,
        &authority,
        &input(remote_client, destination, 101, remote_ack, tcp::ACK, b""),
        now,
    );
    driver.finish_turn(&mut cx, now);

    let (binding, mut observer, progress, mut server) = direct_pair(&budget);
    let mut direct_start = Box::pin(direct.local().unwrap().attach_direct(binding));
    let mut remote_start = Box::pin(remote.attach_remote());
    assert!(futures::poll!(&mut direct_start).is_pending());
    assert!(futures::poll!(&mut remote_start).is_pending());
    let shared = scope.0.local.get().unwrap();
    assert!(shared.has_ready.load(Ordering::Acquire));
    // The requests woke the previous waker. Finishing below BATCH must wake the new
    // device waker for the Direct pump queued by dispatch.
    let wake = Arc::new(TurnWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    driver.finish_turn(&mut Context::from_waker(&waker), now);
    assert!(wake.0.load(Ordering::Relaxed));
    assert!(!shared.has_ready.load(Ordering::Acquire));
    direct_start.await.unwrap();
    remote_start.await.unwrap();
    assert!(driver.local_direct_attached(direct_client, destination));
    wake.0.store(false, Ordering::Relaxed);
    driver.finish_turn(&mut Context::from_waker(&waker), now);
    assert!(wake.0.load(Ordering::Relaxed), "pending Direct work alone");
    remote.mark_rx_admitted();
    driver.begin_local_turn(&cx, now);
    driver.begin_turn(now);
    receive(
        &mut driver,
        &authority,
        &input(direct_client, destination, 101, direct_ack, tcp::ACK, b"rx"),
        now,
    );
    driver.poll_local_io(&mut cx, now).unwrap();
    assert_eq!(progress.upload.load(Ordering::Relaxed), 2);
    driver.finish_turn(&mut cx, now);
    let remote_packet = input(remote_client, destination, 101, remote_ack, tcp::ACK, b"r");
    let report = receive(&mut driver, &authority, &remote_packet, now);
    assert!(report.taken_over && report.qualified_rx);
    driver.poll_local_io(&mut cx, now).unwrap();
    let mut remote_byte = [0];
    tokio::io::AsyncReadExt::read_exact(&mut remote, &mut remote_byte)
        .await
        .unwrap();
    assert_eq!(&remote_byte, b"r");
    let mut delivered = [0; 2];
    tokio::io::AsyncReadExt::read_exact(&mut server, &mut delivered)
        .await
        .unwrap();
    assert_eq!(&delivered, b"rx");
    let mut remote_buf = [0; 1];
    let mut remote_read = Box::pin(tokio::io::AsyncReadExt::read(&mut remote, &mut remote_buf));
    assert!(futures::poll!(&mut remote_read).is_pending());

    let mut attach = Box::pin(flow.attach_remote());
    assert!(futures::poll!(&mut attach).is_pending());
    let sender = scope.datagram_sender("203.0.113.2:53".parse().unwrap());
    let mut reply = Box::pin(sender.send_to(b"funded TX", client));
    assert!(futures::poll!(&mut reply).is_pending());
    driver.begin_turn(now);
    assert_eq!(reply.await.unwrap(), 9);
    let mut exported = [None];
    assert!(matches!(
        driver.poll_outputs_class(&mut cx, TxClass::Bulk, &mut exported),
        Poll::Ready(Some(1))
    ));
    let held = exported[0].take().unwrap();
    driver.fail_local_applications();
    let (_, direct_outcome) = poll_fn(|cx| observer.poll_update(cx)).await;
    assert!(matches!(
        direct_outcome,
        Some(crate::control::direct_io::tcp::DirectOutcome::Cancelled)
    ));
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            tokio::io::AsyncReadExt::read(&mut server, &mut byte)
        )
        .await
        .unwrap()
        .unwrap(),
        0
    );
    assert_eq!(
        remote_read.await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(attach.await.unwrap_err().kind(), io::ErrorKind::Other);
    assert_eq!(pending.await.unwrap_err().kind(), io::ErrorKind::Other);
    assert_eq!(local.wait().await.unwrap_err().kind(), io::ErrorKind::Other);
    assert!(matches!(
        retirement.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(!owner.reclaim().await);
    assert!(!scope.0.inner.lock().finished);
    assert_eq!(
        driver
            .local
            .as_ref()
            .unwrap()
            .inner
            .ledger
            .outstanding_tx()
            .count(),
        1
    );
    assert!(scope.retains_tcp(client, destination));
    assert!(held.packet().ends_with(b"funded TX"));
    drop((held, pending_flow, flow, direct, remote, driver));
    owner.run().await;
}
