use super::tests::{bind_poller, physical, physical_with_bulk};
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
fn receive_with_work(
    driver: &mut PacketDriver,
    authority: &Arc<PeerAuthority>,
    packet: &[u8],
    now: Instant,
) -> Received {
    let scope = driver.scope();
    let parsed = PhysicalPacket::parse(packet);
    driver
        .receive_realm_timed(&parsed, now, now, &mut None, false, |source, pending| {
            authority.retain(scope, source, path(), now, pending)
        })
        .unwrap()
}

fn receive(
    driver: &mut PacketDriver,
    authority: &Arc<PeerAuthority>,
    packet: &[u8],
    now: Instant,
) -> crate::control::packet_endpoint::PacketReceive {
    receive_with_work(driver, authority, packet, now).1
}

async fn close_local(
    owner: PacketOwner,
    driver: &mut PacketDriver,
    cx: &mut Context<'_>,
    now: Instant,
) {
    driver.owner_scope().shutdown(true);
    driver.service_closing(cx, now);
    assert!(owner.reclaim().await);
    owner.run().await;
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

fn established(
    driver: &mut PacketDriver,
    peers: &Arc<PeerAuthority>,
    client: SocketAddr,
    dst: SocketAddr,
    now: Instant,
) -> (FlowIo, u32) {
    let (flow, ack) = accept(driver, peers, client, dst, now);
    let packet = input(client, dst, 101, ack, tcp::ACK, b"");
    receive(driver, peers, &packet, now);
    (flow, ack)
}

#[tokio::test]
async fn host_binding_rejects_physical_input_without_waiting_for_the_scope_lock() {
    use crate::control::packet_endpoint::{PacketEndpoints, tests::scope};

    let budget = MemoryBudget::new(32 << 20);
    let (host, owner) = scope(&budget);
    assert!(!host.is_host());
    let pressure = budget.reserve(budget.limit() - budget.used()).unwrap();
    assert!(host.prepare_host().is_err());
    assert!(!host.is_host());
    drop(pressure);
    host.prepare_host().unwrap();
    assert!(host.is_host());
    assert!(host.prepare_host().is_err());
    assert!(host.is_host());

    let plane = crate::control::tests::support::control_plane(honk_config::Config::default());
    let (endpoints, mut supervisor, mut drivers) =
        PacketEndpoints::start_driven(plane, vec![(host.clone(), owner)], 1, None, ScopeId::HOST)
            .await
            .unwrap();
    let driver = &mut drivers[0];
    poll_fn(|cx| {
        driver.service(cx, Instant::now());
        supervisor.poll_ready(cx)
    })
    .await
    .unwrap();
    let now = Instant::now();
    let packet = PhysicalPacket::parse(&[]);
    let (foreign, foreign_owner) = scope(&budget);
    assert_eq!(
        endpoints
            .receive_on_timed(&foreign, &packet, now, now, false, |_, _| unreachable!())
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    foreign_owner.shutdown().await;

    let (done, wait) = std::sync::mpsc::channel();
    std::thread::scope(|threads| {
        let guard = host.0.inner.lock();
        assert!(guard.source_work.is_host());
        threads.spawn(|| {
            assert!(host.is_host());
            let reject = |_, _| unreachable!("Host input reached the physical callback");
            for result in [
                endpoints.receive_on_timed(&host, &packet, now, now, false, reject),
                endpoints.receive_local_on_timed(driver, &packet, now, now, false, reject),
            ] {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            }
            done.send(()).unwrap();
        });
        let result = wait.recv_timeout(Duration::from_secs(5));
        drop(guard);
        result.expect("physical rejection waited for the scope lock");
    });
    endpoints.close();
    let (_, joined) = poll_fn(|cx| {
        driver.service(cx, Instant::now());
        supervisor.poll_join_plane(cx)
    })
    .await
    .unwrap();
    joined.unwrap();
}

#[tokio::test]
async fn physical_headers_preserve_source_publication_peer_and_stack_verdict() {
    use crate::control::packet_endpoint::PacketReceive;
    use honk_netstack::ValidatedSource;

    let (scope, owner, mut driver) = physical();
    let shared = scope.0.local.get().unwrap();
    let authority = PeerAuthority::test_open(&scope.0.budget);
    let now = Instant::now();
    let v4: SocketAddr = "192.0.2.1:40000".parse().unwrap();
    let dst4 = "198.51.100.1:443".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::1]:40000".parse().unwrap();
    let dst6 = "[2001:db8::2]:443".parse().unwrap();
    let udp = |src, dst| {
        let mut bytes = vec![0; 128];
        let n = wire::udp::emit_packet(&mut bytes, src, dst, &[7; 32]).unwrap();
        bytes.truncate(n);
        bytes
    };
    let plain = udp(v4, dst4);
    let broadcast = udp(v4, "255.255.255.255:443".parse().unwrap());
    let multicast = udp(v6, "[ff02::1]:443".parse().unwrap());
    let mut options = plain.clone();
    options.splice(20..20, [1, 1, 0, 0]);
    options[0] = 0x46;
    let size = options.len() as u16;
    options[2..4].copy_from_slice(&size.to_be_bytes());
    options[10..12].fill(0);
    let checksum = wire::checksum::checksum(&options[..24]);
    options[10..12].copy_from_slice(&checksum.to_be_bytes());
    let mut bad_ip = plain.clone();
    bad_ip[10] ^= 1;
    let mut bad_udp = options.clone();
    bad_udp[30] ^= 1;
    let syn = input(v4, dst4, 100, 0, tcp::SYN, &[]);
    let mut bad_tcp = syn.clone();
    bad_tcp[36] ^= 1;
    let plain6 = udp(v6, dst6);
    let mut ext = plain6.clone();
    ext[6] = 60;
    ext.splice(40..40, [wire::PROTO_UDP, 0, 0, 0, 0, 0, 0, 0]);
    ext[4..6].copy_from_slice(&48u16.to_be_bytes());
    let mut fragment6 = ext.clone();
    fragment6[6] = 44;
    fragment6[43] = 1;
    fragment6.truncate(64);
    fragment6[4..6].copy_from_slice(&24u16.to_be_bytes());
    let mut short_fragment = fragment6[..44].to_vec();
    short_fragment[4..6].copy_from_slice(&4u16.to_be_bytes());
    let [fragment4, middle, tail] = crate::xdp::routing_input::test_fragments();
    let mut mapped = plain6.clone();
    mapped[8..24].copy_from_slice(&std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());

    let drops = |driver: &PacketDriver| {
        let local = driver.local.as_ref().unwrap();
        local.inner.stack.as_ref().unwrap().stats().drops
    };
    let unverified = |driver: &mut PacketDriver, packet: &PhysicalPacket<'_>| {
        let (rx, report, work) = driver
            .receive_realm_timed(packet, now, now, &mut None, true, |_, _| {
                panic!("unverified or partial packet reached peer learning")
            })
            .unwrap();
        assert_eq!(report, PacketReceive::default());
        assert!(work.is_none());
        rx
    };
    for (packet, reason) in [
        (&bad_ip[..], DropReason::Checksum),
        (&bad_udp, DropReason::Checksum),
        (&bad_tcp, DropReason::Checksum),
        (&plain[..19], DropReason::Malformed),
        (&ext[..46], DropReason::Malformed),
        (&short_fragment, DropReason::Malformed),
        (&mapped, DropReason::Unsupported),
        (&broadcast, DropReason::Unsupported),
        (&multicast, DropReason::Unsupported),
        (&[], DropReason::Malformed),
    ] {
        let parsed = PhysicalPacket::parse(packet);
        assert_eq!(
            parsed.source(),
            wire::packet_addresses(packet).ok().map(|(src, _)| src)
        );
        let mut expected = drops(&driver);
        expected[reason as usize] += 1;
        assert_eq!(unverified(&mut driver, &parsed), Rx::Dropped(reason));
        assert_eq!(drops(&driver), expected);
        assert!(
            shared
                .retained
                .as_ref()
                .unwrap()
                .lock()
                .publishing
                .is_none()
        );
        assert!(
            driver.local_peer_hold(v4.ip()).is_none() && driver.local_peer_hold(v6.ip()).is_none()
        );
    }
    for _ in 0..BATCH {
        let (_, _, work) = receive_with_work(&mut driver, &authority, &plain, now);
        assert_eq!(work.unwrap().source_mac(), Some(path().mac));
    }
    // Even a transient install raises the local table's high-water mark.
    assert_eq!(driver.local.as_ref().unwrap().inner.physical.peer_end, 0);
    for (packet, src) in [(&fragment4, v4), (&fragment6, v6), (&middle, v4)] {
        let parsed = PhysicalPacket::parse(packet);
        assert_eq!(parsed.ip(), &Err(wire::ParseError::Fragment));
        assert_eq!(parsed.source(), Some(src.ip()));
        assert_eq!(unverified(&mut driver, &parsed), Rx::Consumed);
        assert!(shared.retains_source(src.ip()));
        assert!(driver.local_peer_hold(src.ip()).is_none());
    }
    for (packet, src, dst, tcp_flags) in [
        (&tail, v4, dst4, None),
        (&plain, v4, dst4, None),
        (&options, v4, dst4, None),
        (&plain6, v6, dst6, None),
        (&ext, v6, dst6, None),
        (&syn, v4, dst4, Some(tcp::SYN)),
    ] {
        let parsed = PhysicalPacket::parse(packet);
        assert_eq!(parsed.source(), Some(src.ip()));
        let is_tcp = tcp_flags.is_some();
        let expected = ValidatedSource {
            src,
            dst,
            protocol: if is_tcp {
                wire::PROTO_TCP
            } else {
                wire::PROTO_UDP
            },
            tcp_flags,
        };
        let (rx, report, work) = driver
            .receive_realm_timed(&parsed, now, now, &mut None, true, |source, pending| {
                assert_eq!(
                    shared.retained.as_ref().unwrap().lock().publishing,
                    Some(src.ip())
                );
                // Both incomplete datagrams retain output until their last fragment arrives.
                assert_eq!(pending, packet == &tail || src == v6);
                assert_eq!(source, expected);
                authority.retain(scope.scope(), source, path(), now, pending)
            })
            .unwrap();
        assert_eq!(
            report,
            PacketReceive {
                source: Some(expected),
                taken_over: is_tcp,
                ..Default::default()
            }
        );
        assert!(
            shared
                .retained
                .as_ref()
                .unwrap()
                .lock()
                .publishing
                .is_none()
        );
        if is_tcp {
            assert_eq!(rx, Rx::Consumed);
            assert!(work.is_none());
            let peer = driver.local_peer_hold(src.ip()).unwrap();
            assert!(peer.learned());
            assert_eq!((peer.address(), peer.original_path()), (src.ip(), path()));
        } else {
            if packet == &tail {
                assert!(matches!(rx, Rx::TransparentOwned { .. }));
            } else {
                assert!(matches!(rx, Rx::Transparent { .. }));
            }
            assert_eq!(work.unwrap().source_mac(), Some(path().mac));
            assert_eq!(driver.local_peer_hold(src.ip()).is_some(), src == v6);
        }
    }
    let mut cx = Context::from_waker(Waker::noop());
    close_local(owner, &mut driver, &mut cx, now).await;
}

#[tokio::test]
async fn funded_bulk_prefix_keeps_each_original_output_through_independent_returns() {
    let now = Instant::now();
    let (scope, owner, mut driver) = physical_with_bulk(16);
    let authority = PeerAuthority::test_open(&scope.0.budget);
    let client = "192.0.2.3:44000".parse().unwrap();
    let dst = "198.51.100.7:443".parse().unwrap();
    let (flow, _) = established(&mut driver, &authority, client, dst, now);
    let id = flow.flow_id();
    let stack = driver.local.as_mut().unwrap().inner.stack.as_mut().unwrap();
    assert_eq!(stack.tcp_write(id, &[0x42; 5000]), Ok(5000));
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
    close_local(owner, &mut driver, &mut cx, now).await;
}

#[tokio::test]
async fn competing_generated_bursts_size_and_rotate_original_flow_owners() {
    let now = Instant::now();
    let (scope, owner, mut driver) = physical_with_bulk(32);
    let peers = PeerAuthority::test_open(&scope.0.budget);
    let mut flows = Vec::new();
    for (client, dst) in [
        ("192.0.2.3:44000", "198.51.100.7:443"),
        ("192.0.2.4:44001", "198.51.100.8:443"),
    ] {
        let (client, dst) = (client.parse().unwrap(), dst.parse().unwrap());
        let (flow, _) = established(&mut driver, &peers, client, dst, now);
        flows.push((flow, client));
    }
    let stack = driver.local.as_mut().unwrap().inner.stack.as_mut().unwrap();
    for ((flow, _), size) in flows.iter().zip([16000, 3500]) {
        assert_eq!(stack.tcp_write(flow.flow_id(), &vec![0x42; size]), Ok(size));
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
    let mut cx = Context::from_waker(Waker::noop());
    close_local(owner, &mut driver, &mut cx, now).await;
}

#[tokio::test]
async fn cached_output_cell_never_selects_another_clients_path() {
    let now = Instant::now();
    let (scope, owner, mut driver) = physical_with_bulk(16);
    let authority = PeerAuthority::test_open(&scope.0.budget);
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
    let mut cx = Context::from_waker(Waker::noop());
    close_local(owner, &mut driver, &mut cx, now).await;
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
    let authority = PeerAuthority::test_open(&budget);
    let mut flow_peers = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    for n in 0..1008 {
        let client = SocketAddr::from(([10, 7, (n / 256) as u8, (n % 256) as u8], 45000));
        let (flow, ack) = established(&mut driver, &authority, client, destination, now);
        flow.mark_rx_admitted();
        driver.finish_turn(&mut cx, now);
        flow_peers.push((flow, ack));
    }
    fn peers(driver: &PacketDriver) -> &LocalPeers {
        let local = driver.local.as_ref().unwrap();
        local.inner.local_peers.as_ref().unwrap()
    }
    let before = peers(&driver);
    assert_eq!(before.index.len(), 1008);
    assert_eq!(before.tcp.len(), 1008);
    before.lookup_steps.store(0, Ordering::Relaxed);
    let mut checked = None;
    for (flow, ack) in &flow_peers[1000..] {
        let packet = input(flow.peer_addr(), destination, 101, *ack, tcp::ACK, b"a");
        let parsed = PhysicalPacket::parse(&packet);
        let received = driver
            .try_local_established(&parsed, (now, now), path(), &authority, &mut checked)
            .unwrap()
            .unwrap();
        assert!(received.taken_over && received.qualified_rx);
    }
    let state = peers(&driver);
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
    let initial = peers(&driver).pending_visits;
    assert!(scope.retains_source("192.0.2.1".parse().unwrap()));
    driver.begin_turn(now + honk_netstack::FragmentLimits::default().timeout);
    let state = peers(&driver);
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
    let (scope, owner, mut driver) = physical();
    let now = Instant::now();
    let authority = PeerAuthority::test_open(&scope.0.budget);
    let client = "192.0.2.1:45000".parse().unwrap();
    let destination = "203.0.113.2:53".parse().unwrap();
    let mut packet = [0; 128];
    let len = wire::udp::emit_packet(&mut packet, client, destination, b"in flight").unwrap();
    let (rx, report, work) = driver
        .receive_realm_timed(
            &PhysicalPacket::parse(&packet[..len]),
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

#[tokio::test]
async fn physical_udp_last_release_wakes_the_closing_driver() {
    let (scope, owner, mut driver) = physical();
    let now = Instant::now();
    let peers = PeerAuthority::test_open(&scope.0.budget);
    let client = "192.0.2.1:45001".parse().unwrap();
    let dst = "203.0.113.2:443".parse().unwrap();
    let mut packet = [0; 64];
    let n = wire::udp::emit_packet(&mut packet, client, dst, b"work").unwrap();
    let (_, _, work) = receive_with_work(&mut driver, &peers, &packet[..n], now);
    let work = work.unwrap();
    let before = SourceWork::clone_count();
    let last = work.clone();
    assert_eq!(SourceWork::clone_count(), before + 1);
    scope.shutdown(true);
    let wake = Arc::new(TurnWake::default());
    let waker = Waker::from(wake.clone());
    let mut cx = Context::from_waker(&waker);
    driver.service_closing(&mut cx, now);
    {
        let mut reclaim = std::pin::pin!(owner.reclaim());
        assert!(futures::poll!(reclaim.as_mut()).is_pending());
        wake.0.store(false, Ordering::Relaxed);
        drop(work);
        assert!(!wake.0.load(Ordering::Relaxed));
        let inner = &scope.0.inner;
        assert!(inner.lock().source_work.retains_address(client.ip()));
        drop(last);
        assert!(wake.0.load(Ordering::Relaxed));
        assert!(inner.lock().source_work.is_empty());
        driver.service_closing(&mut cx, now);
        assert_eq!(futures::poll!(reclaim), Poll::Ready(true));
    }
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

    let (scope, owner, mut driver) = physical();
    let poll = bind_poller(&mut driver);
    let authority = PeerAuthority::test_open(&scope.0.budget);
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
            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];
            if poll.poll_nonblocking(&mut events).unwrap() != 0 {
                driver.direct_socket_ready(events[0].u64, events[0].events);
            }
            driver.poll_local_io_sync(cx, now).unwrap();
            cx.waker().wake_by_ref();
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
    close_local(owner, &mut driver, &mut cx, now).await;
}

#[tokio::test]
async fn direct_cancel_after_flag_snapshot_prevents_first_upload() {
    use crate::control::direct_io::tcp::DirectOutcome;
    use std::sync::Barrier;
    use tokio::io::AsyncReadExt;

    let (scope, owner, mut driver) = physical();
    let _poll = bind_poller(&mut driver);
    let budget = &scope.0.budget;
    let authority = PeerAuthority::test_open(budget);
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
    close_local(owner, &mut driver, &mut cx, now).await;
}

#[tokio::test]
async fn busy_submit_and_withdrawn_attach_return_their_original_sockets() {
    use crate::control::direct_io::tcp::DirectOutcome;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (scope, owner, mut driver) = physical();
    let _poll = bind_poller(&mut driver);
    let budget = &scope.0.budget;
    let authority = PeerAuthority::test_open(budget);
    let now = Instant::now();
    let client = "192.0.2.1:45000".parse().unwrap();
    let dst = "203.0.113.2:443".parse().unwrap();
    let (flow, _) = established(&mut driver, &authority, client, dst, now);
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
    driver.poll_local_io_sync(&mut cx, now).unwrap();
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
    close_local(owner, &mut driver, &mut cx, now).await;
}

#[tokio::test]
async fn shutdown_during_open_turn_refuses_queued_direct_and_remote_attaches() {
    for abort in [false, true] {
        for post_rx in [false, true] {
            let (scope, owner, mut driver) = physical();
            let _poll = bind_poller(&mut driver);
            let budget = &scope.0.budget;
            let authority = PeerAuthority::test_open(budget);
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
                driver.poll_local_io_sync(&mut cx, now).unwrap();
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
            close_local(owner, &mut driver, &mut cx, now).await;
        }
    }
}

#[tokio::test]
async fn failed_worker_wakes_live_apps_without_returning_device_debt() {
    let (scope, owner, mut driver) = physical();
    let _poll = bind_poller(&mut driver);
    let now = Instant::now();
    let authority = PeerAuthority::test_open(&scope.0.budget);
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

    let (binding, mut observer, progress, mut server) = direct_pair(&scope.0.budget);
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
    driver.poll_local_io_sync(&mut cx, now).unwrap();
    assert_eq!(progress.upload.load(Ordering::Relaxed), 2);
    driver.finish_turn(&mut cx, now);
    let remote_packet = input(remote_client, destination, 101, remote_ack, tcp::ACK, b"r");
    let report = receive(&mut driver, &authority, &remote_packet, now);
    assert!(report.taken_over && report.qualified_rx);
    driver.poll_local_io_sync(&mut cx, now).unwrap();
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
